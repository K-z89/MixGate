package vpnproviders

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"strconv"
	"strings"
)

const (
	MaxImportUploadBytes      = 10 << 20
	MaxImportZipEntries       = 200
	MaxImportEntryBytes       = 256 << 10
	MaxImportTotalBytes       = 10 << 20
	maxImportCompressionRatio = 100
	awgAdvisory               = "AmneziaWG obfuscation parameters detected; export a standard WireGuard configuration from the provider instead"
)

type ImportItem struct {
	Index           int               `json:"index"`
	Filename        string            `json:"filename"`
	Tag             string            `json:"tag"`
	Provider        string            `json:"provider"`
	CountryCode     string            `json:"country_code"`
	CountryName     string            `json:"country_name"`
	City            string            `json:"city"`
	Endpoint        string            `json:"endpoint"`
	MTU             int               `json:"mtu"`
	HasPresharedKey bool              `json:"has_preshared_key"`
	Valid           bool              `json:"valid"`
	Error           string            `json:"error,omitempty"`
	Settings        WireGuardSettings `json:"-"`
}

type parsedConf struct {
	privateKey   string
	publicKey    string
	presharedKey string
	endpoint     string
	addresses    []string
	mtu          int
	reserved     []int
}

var awgKeys = map[string]bool{
	"jc": true, "jmin": true, "jmax": true,
	"s1": true, "s2": true,
	"h1": true, "h2": true, "h3": true, "h4": true,
}

func ParseWireGuardConf(data []byte) (WireGuardSettings, error) {
	parsed, err := parseWireGuardConf(data)
	if err != nil {
		return WireGuardSettings{}, err
	}
	return WireGuardSettings{
		SecretKey:      parsed.privateKey,
		PublicKey:      parsed.publicKey,
		PresharedKey:   parsed.presharedKey,
		Endpoint:       parsed.endpoint,
		LocalAddresses: IPv4SafeAddresses(parsed.addresses),
		MTU:            NormalizeMTU(parsed.mtu),
		Reserved:       parsed.reserved,
	}, nil
}

func parseWireGuardConf(data []byte) (*parsedConf, error) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	section := ""
	peerCount := 0
	parsed := &parsedConf{}
	awgFound := false

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section == "peer" {
				peerCount++
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(key))
		val := strings.TrimSpace(value)
		if idx := strings.IndexAny(val, "#;"); idx >= 0 {
			val = strings.TrimSpace(val[:idx])
		}
		if awgKeys[name] {
			awgFound = true
			continue
		}
		switch section {
		case "interface":
			switch name {
			case "privatekey":
				parsed.privateKey = val
			case "address":
				for _, part := range strings.Split(val, ",") {
					if p := strings.TrimSpace(part); p != "" {
						parsed.addresses = append(parsed.addresses, p)
					}
				}
			case "mtu":
				if mtu, err := strconv.Atoi(val); err == nil {
					parsed.mtu = mtu
				}
			case "reserved":
				parsed.reserved = parseReserved(val)
			}
		case "peer":
			if peerCount > 1 {
				continue
			}
			switch name {
			case "publickey":
				parsed.publicKey = val
			case "presharedkey":
				parsed.presharedKey = val
			case "endpoint":
				parsed.endpoint = val
			case "reserved":
				parsed.reserved = parseReserved(val)
			}
		}
	}

	if awgFound {
		return nil, errors.New(awgAdvisory)
	}
	if peerCount == 0 {
		return nil, errors.New("wireguard config has no [Peer] section")
	}
	if peerCount > 1 {
		return nil, errors.New("wireguard config has multiple [Peer] sections; export one config per location")
	}
	if parsed.privateKey == "" {
		return nil, errors.New("wireguard config is missing Interface PrivateKey")
	}
	if err := ValidateWireGuardKey(parsed.privateKey); err != nil {
		return nil, fmt.Errorf("invalid Interface PrivateKey: %w", err)
	}
	if parsed.publicKey == "" {
		return nil, errors.New("wireguard config is missing Peer PublicKey")
	}
	if err := ValidateWireGuardKey(parsed.publicKey); err != nil {
		return nil, fmt.Errorf("invalid Peer PublicKey: %w", err)
	}
	if parsed.presharedKey != "" {
		if err := ValidateWireGuardKey(parsed.presharedKey); err != nil {
			return nil, fmt.Errorf("invalid Peer PresharedKey: %w", err)
		}
	}
	if parsed.endpoint == "" {
		return nil, errors.New("wireguard config is missing Peer Endpoint")
	}
	host, portStr, err := net.SplitHostPort(parsed.endpoint)
	if err != nil || strings.TrimSpace(host) == "" {
		return nil, errors.New("wireguard Peer Endpoint must be in host:port format")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("wireguard Peer Endpoint port must be between 1 and 65535")
	}
	addresses := IPv4SafeAddresses(parsed.addresses)
	if len(addresses) == 0 {
		return nil, errors.New("wireguard config is missing a valid Interface Address")
	}
	if !HasIPv4Address(addresses) {
		return nil, errors.New("wireguard config has no IPv4 Interface Address; export an IPv4 or dual-stack configuration")
	}
	parsed.addresses = addresses
	parsed.mtu = NormalizeMTU(parsed.mtu)
	return parsed, nil
}

func parseReserved(val string) []int {
	parts := strings.Split(strings.Trim(strings.TrimSpace(val), "[]"), ",")
	if len(parts) != 3 {
		return nil
	}
	reserved := make([]int, 0, 3)
	for _, part := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < 0 || n > 255 {
			return nil
		}
		reserved = append(reserved, n)
	}
	return reserved
}

func ParseImport(provider, filename string, data []byte) ([]ImportItem, error) {
	providerID := NormalizeProviderID(provider)
	if providerID == "" {
		providerID = "generic"
	}
	providerInfo, ok := LookupProvider(providerID)
	if !ok {
		return nil, fmt.Errorf("unknown provider %q", provider)
	}
	if providerInfo.Kind == KindLiveAPI {
		return nil, fmt.Errorf("provider %q uses live API sync; select a config import preset instead", providerInfo.Name)
	}
	if len(data) == 0 {
		return nil, errors.New("import file is empty")
	}
	if len(data) > MaxImportUploadBytes {
		return nil, errors.New("import file exceeds the 10 MiB limit")
	}
	filename = strings.TrimSpace(filename)
	if filename == "" {
		filename = "wireguard.conf"
	}
	if isZipData(data) || strings.HasSuffix(strings.ToLower(filename), ".zip") {
		return parseImportZip(providerID, filename, data)
	}
	if !isImportConfigName(filename) {
		return nil, errors.New("import file must be a .conf, .txt, or .zip file")
	}
	return []ImportItem{buildImportItem(providerID, 0, path.Base(filename), data)}, nil
}

func isZipData(data []byte) bool {
	return len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 3 && data[3] == 4
}

func isImportConfigName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return strings.HasSuffix(lower, ".conf") || strings.HasSuffix(lower, ".txt")
}

func isUnsafeZipEntryName(name string) bool {
	normalized := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(normalized, "/") {
		return true
	}
	if len(normalized) >= 2 && normalized[1] == ':' {
		return true
	}
	cleaned := path.Clean(normalized)
	return cleaned == ".." || strings.HasPrefix(cleaned, "../")
}

func parseImportZip(provider, filename string, data []byte) ([]ImportItem, error) {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, errors.New("import file is not a valid zip archive")
	}
	if len(reader.File) > MaxImportZipEntries {
		return nil, fmt.Errorf("zip archive contains more than %d entries", MaxImportZipEntries)
	}
	items := make([]ImportItem, 0, len(reader.File))
	var totalDecompressed int64
	for _, entry := range reader.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		entryName := entry.Name
		if isUnsafeZipEntryName(entryName) {
			items = append(items, invalidImportItem(provider, len(items), path.Base(strings.ReplaceAll(entryName, "\\", "/")), "zip entry path is unsafe and was rejected"))
			continue
		}
		if !isImportConfigName(entryName) {
			continue
		}
		if entry.UncompressedSize64 > MaxImportEntryBytes {
			items = append(items, invalidImportItem(provider, len(items), path.Base(entryName), "zip entry exceeds the 256 KiB decompressed limit"))
			continue
		}
		if entry.CompressedSize64 > 0 && entry.UncompressedSize64 > entry.CompressedSize64*maxImportCompressionRatio && entry.UncompressedSize64 > 64<<10 {
			items = append(items, invalidImportItem(provider, len(items), path.Base(entryName), "zip entry compression ratio is suspicious and was rejected"))
			continue
		}
		totalDecompressed += int64(entry.UncompressedSize64)
		if totalDecompressed > MaxImportTotalBytes {
			return nil, errors.New("zip archive decompressed size exceeds the 10 MiB limit")
		}
		content, err := readZipEntry(entry)
		if err != nil {
			items = append(items, invalidImportItem(provider, len(items), path.Base(entryName), "failed to read zip entry"))
			continue
		}
		items = append(items, buildImportItem(provider, len(items), entryName, content))
	}
	if len(items) == 0 {
		return nil, errors.New("zip archive contains no .conf or .txt wireguard configurations")
	}
	return items, nil
}

func readZipEntry(entry *zip.File) ([]byte, error) {
	rc, err := entry.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	content, err := io.ReadAll(io.LimitReader(rc, MaxImportEntryBytes+1))
	if err != nil {
		return nil, err
	}
	if len(content) > MaxImportEntryBytes {
		return nil, errors.New("zip entry exceeds the 256 KiB decompressed limit")
	}
	return content, nil
}

func invalidImportItem(provider string, index int, filename, message string) ImportItem {
	return ImportItem{
		Index:    index,
		Filename: filename,
		Provider: provider,
		MTU:      DefaultMTU,
		Valid:    false,
		Error:    message,
	}
}

func buildImportItem(provider string, index int, filename string, data []byte) ImportItem {
	item := ImportItem{
		Index:    index,
		Filename: filename,
		Provider: provider,
		MTU:      DefaultMTU,
	}
	parsed, err := parseWireGuardConf(data)
	if err != nil {
		item.Valid = false
		item.Error = err.Error()
		geo := extractImportGeo(provider, filename, "")
		item.CountryCode = geo.countryCode
		item.CountryName = geo.countryName
		item.City = geo.city
		item.Tag = geo.tag
		return item
	}
	geo := extractImportGeo(provider, filename, parsed.endpoint)
	item.Tag = geo.tag
	item.CountryCode = geo.countryCode
	item.CountryName = geo.countryName
	item.City = geo.city
	item.Endpoint = parsed.endpoint
	item.MTU = parsed.mtu
	item.HasPresharedKey = parsed.presharedKey != ""
	item.Valid = true
	item.Settings = WireGuardSettings{
		SecretKey:      parsed.privateKey,
		PublicKey:      parsed.publicKey,
		PresharedKey:   parsed.presharedKey,
		Endpoint:       parsed.endpoint,
		LocalAddresses: parsed.addresses,
		MTU:            parsed.mtu,
		Reserved:       parsed.reserved,
		Provider:       provider,
		CountryCode:    geo.countryCode,
		CountryName:    geo.countryName,
		City:           geo.city,
		Source:         SourceImport,
	}
	return item
}

type importGeo struct {
	countryCode string
	countryName string
	city        string
	tag         string
}

var importNoiseTokens = map[string]bool{
	"wireguard": true, "wg": true, "conf": true, "config": true,
	"nordvpn": true, "nord": true, "surfshark": true, "mullvad": true,
	"airvpn": true, "hideme": true, "hide": true, "me": true,
	"cryptostorm": true, "cstorm": true, "trustzone": true, "trust": true,
	"zone": true, "xeovo": true, "k1vpn": true, "k1": true,
	"protonvpn": true, "proton": true, "windscribe": true, "generic": true,
	"server": true, "free": true, "plus": true, "premium": true,
	"udp": true, "tcp": true, "ipv4": true, "ipv6": true, "dual": true,
	"stack": true, "standard": true, "wgudp": true,
}

var englishWordCountryCodes = map[string]bool{
	"my": true, "in": true, "at": true, "on": true, "be": true,
	"do": true, "go": true, "no": true, "so": true, "up": true,
	"am": true, "an": true, "as": true, "by": true, "if": true,
	"is": true, "it": true, "me": true, "of": true, "or": true,
	"we": true,
}

func extractImportGeo(provider, filename, endpoint string) importGeo {
	base := path.Base(strings.ReplaceAll(filename, "\\", "/"))
	stem := base
	if idx := strings.LastIndex(stem, "."); idx > 0 {
		stem = stem[:idx]
	}
	tokens := tokenizeImportName(stem)
	geo := importGeo{}

	for i, token := range tokens {
		if i == 0 && len(tokens) > 1 && englishWordCountryCodes[token] {
			continue
		}
		if len(token) == 2 && IsCountryCode(token) {
			geo.countryCode = strings.ToUpper(token)
			rest := append([]string{}, tokens[i+1:]...)
			rest = stripNoiseAndNumbers(rest)
			if len(rest) > 0 && CountryCodeForName(strings.Join(rest, " ")) == "" {
				geo.city = cityFromRestTokens(rest)
			}
			break
		}
	}
	if geo.countryCode == "" {
		for size := 3; size >= 1 && geo.countryCode == ""; size-- {
			for i := 0; i+size <= len(tokens); i++ {
				candidate := strings.Join(tokens[i:i+size], " ")
				if code := CountryCodeForName(candidate); code != "" {
					geo.countryCode = code
					rest := append([]string{}, tokens[i+size:]...)
					rest = stripNoiseAndNumbers(rest)
					if len(rest) > 0 && CountryCodeForName(strings.Join(rest, " ")) == "" {
						geo.city = cityFromRestTokens(rest)
					}
					break
				}
			}
		}
	}
	if geo.countryCode == "" {
		for size := 3; size >= 1 && geo.countryCode == ""; size-- {
			for i := 0; i+size <= len(tokens); i++ {
				candidate := strings.Join(tokens[i:i+size], " ")
				if code := CountryCodeForCity(candidate); code != "" {
					geo.countryCode = code
					geo.city = TitleWords(candidate)
					break
				}
			}
		}
	}
	if geo.countryCode == "" || geo.city == "" {
		endpointGeo := geoFromEndpoint(provider, endpoint)
		if geo.countryCode == "" {
			geo.countryCode = endpointGeo.countryCode
		}
		if geo.city == "" {
			geo.city = endpointGeo.city
		}
	}
	if geo.countryCode != "" {
		geo.countryName = CountryNameForCode(geo.countryCode)
	}
	if geo.city != "" && geo.countryCode == "" {
		geo.countryCode = CountryCodeForCity(geo.city)
		geo.countryName = CountryNameForCode(geo.countryCode)
	}

	tag := BuildTag(provider, geo.countryCode, geo.city)
	if geo.countryCode == "" && geo.city == "" {
		slug := Slugify(stem)
		slug = strings.TrimPrefix(slug, ProviderTagPrefix(provider)+"-")
		slug = strings.TrimPrefix(slug, provider+"-")
		if slug != "" && slug != ProviderTagPrefix(provider) {
			tag = ProviderTagPrefix(provider) + "-" + slug
		} else {
			tag = ProviderTagPrefix(provider) + "-wg"
		}
	}
	geo.tag = tag
	return geo
}

func tokenizeImportName(stem string) []string {
	lower := strings.ToLower(stem)
	replacer := strings.NewReplacer("_", " ", "-", " ", ".", " ", "+", " ", "(", " ", ")", " ", "[", " ", "]", " ", "#", " ", "@", " ")
	parts := strings.Fields(replacer.Replace(lower))
	tokens := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if split := splitTrailingNumber(part); len(split) > 0 {
			tokens = append(tokens, split...)
			continue
		}
		tokens = append(tokens, part)
	}
	return tokens
}

func splitTrailingNumber(token string) []string {
	i := len(token)
	for i > 0 && token[i-1] >= '0' && token[i-1] <= '9' {
		i--
	}
	if i == 0 || i == len(token) {
		return nil
	}
	head := token[:i]
	if len(head) == 2 && IsCountryCode(head) {
		return []string{head, token[i:]}
	}
	if _, ok := cityToCountryCode[head]; ok {
		return []string{head, token[i:]}
	}
	return nil
}

func cityFromRestTokens(tokens []string) string {
	for size := 3; size >= 1; size-- {
		if size > len(tokens) {
			continue
		}
		candidate := strings.Join(tokens[:size], " ")
		if CountryCodeForCity(candidate) != "" {
			return TitleWords(candidate)
		}
	}
	return TitleWords(strings.Join(tokens, " "))
}

func stripNoiseAndNumbers(tokens []string) []string {
	out := make([]string, 0, len(tokens))
	for _, token := range tokens {
		if importNoiseTokens[token] {
			continue
		}
		if _, err := strconv.Atoi(token); err == nil {
			continue
		}
		out = append(out, token)
	}
	return out
}

func geoFromEndpoint(provider, endpoint string) importGeo {
	geo := importGeo{}
	host := strings.TrimSpace(endpoint)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return geo
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		trimmed := strings.TrimRight(label, "0123456789")
		if code := CountryCodeForCity(trimmed); code != "" {
			geo.countryCode = code
			geo.city = TitleWords(trimmed)
			return geo
		}
	}
	for _, label := range labels {
		parts := strings.Split(label, "-")
		if len(parts) >= 2 && IsCountryCode(parts[0]) {
			geo.countryCode = strings.ToUpper(parts[0])
			rest := stripNoiseAndNumbers(parts[1:])
			if len(rest) > 0 {
				geo.city = TitleWords(strings.Join(rest, " "))
			}
			return geo
		}
		if len(label) == 2 && IsCountryCode(label) && provider != "generic" {
			geo.countryCode = strings.ToUpper(label)
			return geo
		}
	}
	return geo
}
