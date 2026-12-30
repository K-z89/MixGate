package vpnproviders

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"mixgate/internal/netsec"
)

const (
	DefaultNordBaseURL      = "https://api.nordvpn.com"
	DefaultSurfsharkBaseURL = "https://api.surfshark.com"
	DefaultMullvadBaseURL   = "https://api.mullvad.net"

	NordLocalAddress      = "10.5.0.2/32"
	SurfsharkLocalAddress = "10.14.0.2/32"

	defaultCatalogCacheTTL = 10 * time.Minute
	maxProviderResponse    = 32 << 20
)

type ClientOptions struct {
	HTTPClient       *http.Client
	NetsecOptions    netsec.Options
	Timeout          time.Duration
	NordBaseURL      string
	SurfsharkBaseURL string
	MullvadBaseURL   string
	CacheTTL         time.Duration
	DisableCache     bool
}

type catalogCacheEntry struct {
	servers   []CatalogServer
	expiresAt time.Time
}

type Client struct {
	httpClient       *http.Client
	nordBaseURL      string
	surfsharkBaseURL string
	mullvadBaseURL   string
	cacheTTL         time.Duration
	disableCache     bool

	mu    sync.Mutex
	cache map[string]catalogCacheEntry
}

func NewClient(opts ClientOptions) *Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		netsecOpts := opts.NetsecOptions
		netsecOpts.Timeout = timeout
		netsecOpts.DisallowCrossHostRedirects = true
		httpClient = netsec.NewSafeHTTPClient(netsecOpts)
	}
	cacheTTL := opts.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultCatalogCacheTTL
	}
	return &Client{
		httpClient:       httpClient,
		nordBaseURL:      trimBaseURL(opts.NordBaseURL, DefaultNordBaseURL),
		surfsharkBaseURL: trimBaseURL(opts.SurfsharkBaseURL, DefaultSurfsharkBaseURL),
		mullvadBaseURL:   trimBaseURL(opts.MullvadBaseURL, DefaultMullvadBaseURL),
		cacheTTL:         cacheTTL,
		disableCache:     opts.DisableCache,
		cache:            make(map[string]catalogCacheEntry),
	}
}

func trimBaseURL(raw, fallback string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return fallback
	}
	return trimmed
}

func (c *Client) Catalog(ctx context.Context, provider string) ([]CatalogServer, error) {
	provider = NormalizeProviderID(provider)
	if !IsLiveAPIProvider(provider) {
		return nil, fmt.Errorf("provider %q does not offer a live server catalog", provider)
	}
	if cached, ok := c.cachedCatalog(provider); ok {
		return cached, nil
	}
	var (
		servers []CatalogServer
		err     error
	)
	switch provider {
	case "nordvpn":
		servers, err = c.fetchNordCatalog(ctx)
	case "surfshark":
		servers, err = c.fetchSurfsharkCatalog(ctx)
	case "mullvad":
		servers, err = c.fetchMullvadCatalog(ctx)
	}
	if err != nil {
		return nil, err
	}
	SortCatalogServers(servers)
	c.storeCatalog(provider, servers)
	return cloneCatalog(servers), nil
}

func (c *Client) cachedCatalog(provider string) ([]CatalogServer, bool) {
	if c.disableCache {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.cache[provider]
	if !ok || time.Now().After(entry.expiresAt) {
		return nil, false
	}
	return cloneCatalog(entry.servers), true
}

func (c *Client) storeCatalog(provider string, servers []CatalogServer) {
	if c.disableCache {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cache[provider] = catalogCacheEntry{
		servers:   cloneCatalog(servers),
		expiresAt: time.Now().Add(c.cacheTTL),
	}
}

func cloneCatalog(servers []CatalogServer) []CatalogServer {
	out := make([]CatalogServer, len(servers))
	copy(out, servers)
	return out
}

func (c *Client) doRequest(ctx context.Context, req *http.Request) ([]byte, error) {
	resp, err := c.httpClient.Do(req.WithContext(ctx))
	if err != nil {
		return nil, netsec.SanitizeOutboundError(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponse+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxProviderResponse {
		return nil, errors.New("provider response exceeds maximum allowed size")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("provider API returned status %d", resp.StatusCode)
	}
	return body, nil
}

func (c *Client) getJSON(ctx context.Context, rawURL string, headers map[string]string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "MixGate/1.1")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	body, err := c.doRequest(ctx, req)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("decode provider response: %w", err)
	}
	return nil
}

func flexibleString(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		return n.String()
	}
	return ""
}

func flexibleInt(raw json.RawMessage) int {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return 0
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		return n
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err == nil {
		return int(f)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		parsed, _ := strconv.Atoi(strings.TrimSpace(s))
		return parsed
	}
	return 0
}

func flexibleBool(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return false
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.EqualFold(strings.TrimSpace(s), "true") || strings.TrimSpace(s) == "1"
	}
	return false
}

func validCatalogHostname(host string) bool {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" || len(trimmed) > 253 || strings.ContainsAny(trimmed, " \t\r\n/\\@?#") {
		return false
	}
	if ip := net.ParseIP(trimmed); ip != nil {
		return true
	}
	if h, p, err := net.SplitHostPort(trimmed); err == nil {
		port, convErr := strconv.Atoi(p)
		if convErr != nil || port < 1 || port > 65535 {
			return false
		}
		trimmed = h
	}
	for _, label := range strings.Split(trimmed, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func sanitizeCatalogServers(servers []CatalogServer) []CatalogServer {
	if len(servers) > 10000 {
		servers = servers[:10000]
	}
	seen := make(map[string]bool, len(servers))
	out := make([]CatalogServer, 0, len(servers))
	for _, server := range servers {
		server.Hostname = strings.TrimSpace(server.Hostname)
		server.PublicKey = strings.TrimSpace(server.PublicKey)
		server.CountryCode = strings.ToUpper(strings.TrimSpace(server.CountryCode))
		if len(server.CountryCode) != 2 {
			server.CountryCode = ""
		}
		if len(server.CountryName) > 128 {
			server.CountryName = server.CountryName[:128]
		}
		if len(server.City) > 128 {
			server.City = server.City[:128]
		}
		if server.Load < 0 {
			server.Load = 0
		}
		if server.Load > 100 {
			server.Load = 100
		}
		if !validCatalogHostname(server.Hostname) || ValidateWireGuardKey(server.PublicKey) != nil {
			continue
		}
		key := server.Provider + "\x00" + strings.ToLower(server.Hostname) + "\x00" + server.PublicKey
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, server)
	}
	return out
}

func endpointWithPort(host string, defaultPort int) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(host); err == nil && h != "" {
		if port, convErr := strconv.Atoi(p); convErr == nil && port >= 1 && port <= 65535 {
			return net.JoinHostPort(h, p)
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(defaultPort))
}

func (c *Client) NordPrivateKey(ctx context.Context, token string) (string, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", errors.New("nordvpn access token is required")
	}
	var payload map[string]json.RawMessage
	headers := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("token:"+token))}
	if err := c.getJSON(ctx, c.nordBaseURL+"/v1/users/services/credentials", headers, &payload); err != nil {
		return "", err
	}
	for _, key := range []string{"nordlynx_private_key", "private_key", "wireguard_private_key"} {
		if raw, ok := payload[key]; ok {
			if value := flexibleString(raw); value != "" {
				if err := ValidateWireGuardKey(value); err != nil {
					return "", fmt.Errorf("nordvpn returned an invalid wireguard private key: %w", err)
				}
				return value, nil
			}
		}
	}
	return "", errors.New("nordvpn credentials response did not contain a wireguard private key")
}

type nordServerPayload struct {
	ID        json.RawMessage `json:"id"`
	Hostname  string          `json:"hostname"`
	Name      string          `json:"name"`
	Station   string          `json:"station"`
	Load      json.RawMessage `json:"load"`
	Locations []struct {
		Country struct {
			Code string `json:"code"`
			Name string `json:"name"`
			City struct {
				Name string `json:"name"`
			} `json:"city"`
		} `json:"country"`
	} `json:"locations"`
	Technologies []struct {
		Identifier string `json:"identifier"`
		Metadata   []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"metadata"`
	} `json:"technologies"`
}

func parseNordCatalog(payload []nordServerPayload) []CatalogServer {
	servers := make([]CatalogServer, 0, len(payload))
	for _, entry := range payload {
		hostname := strings.TrimSpace(entry.Hostname)
		if hostname == "" {
			hostname = strings.TrimSpace(entry.Station)
		}
		if hostname == "" {
			continue
		}
		publicKey := ""
		for _, tech := range entry.Technologies {
			if !strings.EqualFold(strings.TrimSpace(tech.Identifier), "wireguard_udp") {
				continue
			}
			for _, meta := range tech.Metadata {
				if strings.EqualFold(strings.TrimSpace(meta.Name), "public_key") {
					publicKey = strings.TrimSpace(meta.Value)
				}
			}
		}
		if publicKey == "" {
			continue
		}
		countryCode := ""
		countryName := ""
		city := ""
		if len(entry.Locations) > 0 {
			countryCode = strings.ToUpper(strings.TrimSpace(entry.Locations[0].Country.Code))
			countryName = strings.TrimSpace(entry.Locations[0].Country.Name)
			city = strings.TrimSpace(entry.Locations[0].Country.City.Name)
		}
		if countryName == "" {
			countryName = CountryNameForCode(countryCode)
		}
		if city == "" {
			city = cityFromNordHostname(hostname)
		}
		id := flexibleString(entry.ID)
		if id == "" {
			id = hostname
		}
		servers = append(servers, CatalogServer{
			ID:          id,
			Provider:    "nordvpn",
			CountryCode: countryCode,
			CountryName: countryName,
			City:        city,
			Hostname:    hostname,
			Endpoint:    endpointWithPort(hostname, 51820),
			PublicKey:   publicKey,
			Load:        flexibleInt(entry.Load),
			Tag:         BuildTag("nordvpn", countryCode, city),
		})
	}
	return servers
}

func cityFromNordHostname(hostname string) string {
	first := strings.Split(strings.TrimSpace(hostname), ".")[0]
	parts := strings.Split(first, "-")
	if len(parts) >= 2 && IsCountryCode(parts[0]) {
		rest := parts[1:]
		for len(rest) > 0 {
			if _, err := strconv.Atoi(rest[len(rest)-1]); err == nil {
				rest = rest[:len(rest)-1]
				continue
			}
			break
		}
		if len(rest) > 0 {
			return TitleWords(strings.Join(rest, " "))
		}
	}
	return ""
}

func (c *Client) fetchNordCatalog(ctx context.Context) ([]CatalogServer, error) {
	query := url.Values{}
	query.Set("filters[servers_technologies][identifier]", "wireguard_udp")
	query.Set("limit", "0")
	var payload []nordServerPayload
	if err := c.getJSON(ctx, c.nordBaseURL+"/v1/servers?"+query.Encode(), nil, &payload); err != nil {
		return nil, err
	}
	servers := sanitizeCatalogServers(parseNordCatalog(payload))
	if len(servers) == 0 {
		return nil, errors.New("nordvpn catalog contained no wireguard servers")
	}
	return servers, nil
}

type surfsharkClusterPayload struct {
	Country        string          `json:"country"`
	CountryCode    string          `json:"countryCode"`
	Location       string          `json:"location"`
	ConnectionName string          `json:"connectionName"`
	Hostname       string          `json:"hostname"`
	PubKey         string          `json:"pubKey"`
	PublicKey      string          `json:"publicKey"`
	Load           json.RawMessage `json:"load"`
}

func parseSurfsharkCatalog(payload []surfsharkClusterPayload) []CatalogServer {
	servers := make([]CatalogServer, 0, len(payload))
	for _, entry := range payload {
		hostname := strings.TrimSpace(entry.ConnectionName)
		if hostname == "" {
			hostname = strings.TrimSpace(entry.Hostname)
		}
		publicKey := strings.TrimSpace(entry.PubKey)
		if publicKey == "" {
			publicKey = strings.TrimSpace(entry.PublicKey)
		}
		if hostname == "" || publicKey == "" {
			continue
		}
		countryName := strings.TrimSpace(entry.Country)
		countryCode := strings.ToUpper(strings.TrimSpace(entry.CountryCode))
		if countryCode == "" {
			countryCode = CountryCodeForName(countryName)
		}
		if countryName == "" {
			countryName = CountryNameForCode(countryCode)
		}
		city := strings.TrimSpace(entry.Location)
		if city == "" {
			city = cityFromSurfsharkHostname(hostname)
		}
		servers = append(servers, CatalogServer{
			ID:          hostname,
			Provider:    "surfshark",
			CountryCode: countryCode,
			CountryName: countryName,
			City:        city,
			Hostname:    hostname,
			Endpoint:    endpointWithPort(hostname, 51820),
			PublicKey:   publicKey,
			Load:        flexibleInt(entry.Load),
			Tag:         BuildTag("surfshark", countryCode, city),
		})
	}
	return servers
}

func cityFromSurfsharkHostname(hostname string) string {
	first := strings.Split(strings.TrimSpace(hostname), ".")[0]
	parts := strings.Split(first, "-")
	if len(parts) >= 2 && IsCountryCode(parts[0]) {
		rest := parts[1:]
		for len(rest) > 0 {
			if _, err := strconv.Atoi(rest[len(rest)-1]); err == nil {
				rest = rest[:len(rest)-1]
				continue
			}
			break
		}
		if len(rest) > 0 {
			return TitleWords(strings.Join(rest, " "))
		}
	}
	return ""
}

func (c *Client) fetchSurfsharkCatalog(ctx context.Context) ([]CatalogServer, error) {
	var payload []surfsharkClusterPayload
	if err := c.getJSON(ctx, c.surfsharkBaseURL+"/v4/server/clusters/generic", nil, &payload); err != nil {
		return nil, err
	}
	servers := sanitizeCatalogServers(parseSurfsharkCatalog(payload))
	if len(servers) == 0 {
		return nil, errors.New("surfshark catalog contained no wireguard servers")
	}
	return servers, nil
}

type mullvadRelayPayload struct {
	Hostname     string          `json:"hostname"`
	CountryCode  string          `json:"country_code"`
	CountryName  string          `json:"country_name"`
	CityCode     string          `json:"city_code"`
	CityName     string          `json:"city_name"`
	Active       json.RawMessage `json:"active"`
	IPv4AddrIn   string          `json:"ipv4_addr_in"`
	PublicKey    string          `json:"public_key"`
	MultihopPort json.RawMessage `json:"multihop_port"`
}

func parseMullvadCatalog(payload []mullvadRelayPayload) []CatalogServer {
	servers := make([]CatalogServer, 0, len(payload))
	for _, entry := range payload {
		hostname := strings.TrimSpace(entry.Hostname)
		publicKey := strings.TrimSpace(entry.PublicKey)
		ipv4 := strings.TrimSpace(entry.IPv4AddrIn)
		if hostname == "" || publicKey == "" || ipv4 == "" {
			continue
		}
		if len(entry.Active) > 0 && !flexibleBool(entry.Active) {
			continue
		}
		countryCode := strings.ToUpper(strings.TrimSpace(entry.CountryCode))
		countryName := strings.TrimSpace(entry.CountryName)
		if countryName == "" {
			countryName = CountryNameForCode(countryCode)
		}
		city := strings.TrimSpace(entry.CityName)
		servers = append(servers, CatalogServer{
			ID:          hostname,
			Provider:    "mullvad",
			CountryCode: countryCode,
			CountryName: countryName,
			City:        city,
			Hostname:    hostname,
			Endpoint:    endpointWithPort(ipv4, 51820),
			PublicKey:   publicKey,
			Load:        0,
			Tag:         BuildTag("mullvad", countryCode, city),
		})
	}
	return servers
}

func (c *Client) fetchMullvadCatalog(ctx context.Context) ([]CatalogServer, error) {
	var payload []mullvadRelayPayload
	if err := c.getJSON(ctx, c.mullvadBaseURL+"/www/relays/wireguard/", nil, &payload); err != nil {
		return nil, err
	}
	servers := sanitizeCatalogServers(parseMullvadCatalog(payload))
	if len(servers) == 0 {
		return nil, errors.New("mullvad catalog contained no wireguard relays")
	}
	return servers, nil
}

func (c *Client) MullvadRegister(ctx context.Context, accountNumber string) (privateKey string, localAddresses []string, err error) {
	accountNumber = normalizeMullvadAccountNumber(accountNumber)
	if accountNumber == "" {
		return "", nil, errors.New("mullvad account number is required")
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return "", nil, fmt.Errorf("generate wireguard keypair: %w", err)
	}
	form := url.Values{}
	form.Set("account", accountNumber)
	form.Set("pubkey", key.PublicKey().String())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.mullvadBaseURL+"/wg/", strings.NewReader(form.Encode()))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/plain")
	req.Header.Set("User-Agent", "MixGate/1.1")
	body, err := c.doRequest(ctx, req)
	if err != nil {
		return "", nil, err
	}
	addresses := ParseMullvadAssignedAddresses(string(body))
	if len(addresses) == 0 || !HasIPv4Address(addresses) {
		return "", nil, errors.New("mullvad registration did not return an IPv4 address")
	}
	return key.String(), IPv4SafeAddresses(addresses), nil
}

func ParseMullvadAssignedAddresses(body string) []string {
	fields := strings.FieldsFunc(body, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';'
	})
	addresses := make([]string, 0, len(fields))
	for _, field := range fields {
		candidate := strings.Trim(strings.TrimSpace(field), "\"'")
		if candidate == "" {
			continue
		}
		addresses = append(addresses, candidate)
	}
	return IPv4SafeAddresses(addresses)
}

func normalizeMullvadAccountNumber(secret string) string {
	return strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(secret))
}

func ValidateSecretFormat(provider, secret string) error {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return errors.New("provider secret is required")
	}
	if len(secret) > 4096 {
		return errors.New("provider secret is too long")
	}
	for _, r := range secret {
		if r == 127 || (r < 33 && NormalizeProviderID(provider) != "mullvad") {
			return errors.New("provider secret contains invalid characters")
		}
	}
	switch NormalizeProviderID(provider) {
	case "nordvpn":
		return nil
	case "surfshark":
		if err := ValidateWireGuardKey(secret); err != nil {
			return fmt.Errorf("surfshark secret must be a wireguard private key: %w", err)
		}
		return nil
	case "mullvad":
		account := normalizeMullvadAccountNumber(secret)
		if len(account) < 12 || len(account) > 20 {
			return errors.New("mullvad account number must contain 12 to 20 digits")
		}
		for _, r := range account {
			if r < '0' || r > '9' {
				return errors.New("mullvad account number must contain only digits")
			}
		}
		return nil
	default:
		return fmt.Errorf("provider %q does not support live credentials", provider)
	}
}

func (c *Client) ValidateSecret(ctx context.Context, provider, secret string) error {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return errors.New("provider secret is required")
	}
	if err := ValidateSecretFormat(provider, secret); err != nil {
		return err
	}
	switch NormalizeProviderID(provider) {
	case "nordvpn":
		_, err := c.NordPrivateKey(ctx, secret)
		return err
	case "surfshark", "mullvad":
		return nil
	default:
		return fmt.Errorf("provider %q does not support live credentials", provider)
	}
}

func (c *Client) ResolveCredentials(ctx context.Context, provider, secret string) (privateKey string, localAddresses []string, err error) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return "", nil, errors.New("provider secret is required")
	}
	if err := ValidateSecretFormat(provider, secret); err != nil {
		return "", nil, err
	}
	switch NormalizeProviderID(provider) {
	case "nordvpn":
		key, err := c.NordPrivateKey(ctx, secret)
		if err != nil {
			return "", nil, err
		}
		return key, []string{NordLocalAddress}, nil
	case "surfshark":
		if err := ValidateWireGuardKey(secret); err != nil {
			return "", nil, fmt.Errorf("surfshark secret must be a wireguard private key: %w", err)
		}
		return secret, []string{SurfsharkLocalAddress}, nil
	case "mullvad":
		return c.MullvadRegister(ctx, secret)
	default:
		return "", nil, fmt.Errorf("provider %q does not support live credentials", provider)
	}
}
