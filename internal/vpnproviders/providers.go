package vpnproviders

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	KindLiveAPI = "live_api"
	KindImport  = "import"

	SourceLiveAPI = "live_api"
	SourceImport  = "import"

	DefaultMTU = 1280
	MinMTU     = 576
	MaxMTU     = 9000
)

type Provider struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

var providerRegistry = []Provider{
	{ID: "nordvpn", Name: "NordVPN", Kind: KindLiveAPI},
	{ID: "surfshark", Name: "Surfshark", Kind: KindLiveAPI},
	{ID: "mullvad", Name: "Mullvad", Kind: KindLiveAPI},
	{ID: "airvpn", Name: "AirVPN", Kind: KindImport},
	{ID: "hideme", Name: "hide.me", Kind: KindImport},
	{ID: "cryptostorm", Name: "Cryptostorm", Kind: KindImport},
	{ID: "trustzone", Name: "Trust.Zone", Kind: KindImport},
	{ID: "xeovo", Name: "Xeovo", Kind: KindImport},
	{ID: "k1vpn", Name: "K1VPN", Kind: KindImport},
	{ID: "protonvpn", Name: "ProtonVPN", Kind: KindImport},
	{ID: "windscribe", Name: "Windscribe", Kind: KindImport},
	{ID: "generic", Name: "Generic WireGuard", Kind: KindImport},
}

var providerAliases = map[string]string{
	"nord":       "nordvpn",
	"hide.me":    "hideme",
	"hide-me":    "hideme",
	"hide_me":    "hideme",
	"cstorm":     "cryptostorm",
	"trust.zone": "trustzone",
	"trust-zone": "trustzone",
	"trust_zone": "trustzone",
	"k1":         "k1vpn",
	"proton":     "protonvpn",
	"wireguard":  "generic",
	"wg":         "generic",
	"custom":     "generic",
}

func Providers() []Provider {
	out := make([]Provider, len(providerRegistry))
	copy(out, providerRegistry)
	return out
}

func NormalizeProviderID(raw string) string {
	id := strings.TrimSpace(strings.ToLower(raw))
	if alias, ok := providerAliases[id]; ok {
		return alias
	}
	return id
}

func LookupProvider(raw string) (Provider, bool) {
	id := NormalizeProviderID(raw)
	for _, p := range providerRegistry {
		if p.ID == id {
			return p, true
		}
	}
	return Provider{}, false
}

func IsLiveAPIProvider(raw string) bool {
	p, ok := LookupProvider(raw)
	return ok && p.Kind == KindLiveAPI
}

func ProviderTagPrefix(provider string) string {
	switch NormalizeProviderID(provider) {
	case "nordvpn":
		return "nord"
	default:
		return NormalizeProviderID(provider)
	}
}

type CatalogServer struct {
	ID          string `json:"id"`
	Provider    string `json:"provider"`
	CountryCode string `json:"country_code"`
	CountryName string `json:"country_name"`
	City        string `json:"city"`
	Hostname    string `json:"hostname"`
	Endpoint    string `json:"endpoint"`
	PublicKey   string `json:"public_key"`
	Load        int    `json:"load"`
	Tag         string `json:"tag"`
}

type WireGuardSettings struct {
	SecretKey      string   `json:"secretKey"`
	PublicKey      string   `json:"publicKey"`
	PresharedKey   string   `json:"presharedKey,omitempty"`
	Endpoint       string   `json:"endpoint"`
	LocalAddresses []string `json:"localAddresses"`
	MTU            int      `json:"mtu"`
	Reserved       []int    `json:"reserved,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	Provider       string   `json:"provider,omitempty"`
	CountryCode    string   `json:"countryCode,omitempty"`
	CountryName    string   `json:"countryName,omitempty"`
	City           string   `json:"city,omitempty"`
	Source         string   `json:"source,omitempty"`
}

var nonSlugChars = regexp.MustCompile(`[^a-z0-9]+`)

func Slugify(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.NewReplacer(
		"ä", "ae", "ö", "oe", "ü", "ue", "ß", "ss",
		"à", "a", "á", "a", "â", "a", "ã", "a", "å", "a",
		"è", "e", "é", "e", "ê", "e", "ë", "e",
		"ì", "i", "í", "i", "î", "i", "ï", "i",
		"ò", "o", "ó", "o", "ô", "o", "õ", "o", "ø", "o",
		"ù", "u", "ú", "u", "û", "u",
		"ç", "c", "ñ", "n", "ý", "y", "ÿ", "y",
	).Replace(s)
	s = nonSlugChars.ReplaceAllString(s, "-")
	return strings.Trim(s, "-")
}

func BuildTag(provider, countryCode, city string) string {
	parts := []string{ProviderTagPrefix(provider)}
	if cc := Slugify(countryCode); cc != "" {
		parts = append(parts, cc)
	}
	if c := Slugify(city); c != "" {
		parts = append(parts, c)
	}
	return strings.Join(parts, "-")
}

func DedupeTag(base string, taken map[string]bool) string {
	base = strings.TrimSpace(base)
	if base == "" {
		base = "wg-outbound"
	}
	if !taken[base] {
		taken[base] = true
		return base
	}
	for i := 2; ; i++ {
		candidate := base + "-" + strconv.Itoa(i)
		if !taken[candidate] {
			taken[candidate] = true
			return candidate
		}
	}
}

func NormalizeMTU(mtu int) int {
	if mtu <= 0 {
		return DefaultMTU
	}
	if mtu < MinMTU {
		return MinMTU
	}
	if mtu > MaxMTU {
		return MaxMTU
	}
	return mtu
}

func IPv4SafeAddresses(addresses []string) []string {
	v4 := make([]string, 0, len(addresses))
	v6 := make([]string, 0, len(addresses))
	seen := make(map[string]bool)
	for _, raw := range addresses {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		host := addr
		if prefix, err := netip.ParsePrefix(addr); err == nil {
			host = prefix.Addr().String()
		} else if parsed, err := netip.ParseAddr(addr); err == nil {
			host = parsed.String()
			if parsed.Is4() || parsed.Is4In6() {
				addr = parsed.Unmap().String() + "/32"
			} else {
				addr = parsed.String() + "/128"
			}
		} else {
			continue
		}
		parsed, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		if seen[addr] {
			continue
		}
		seen[addr] = true
		if parsed.Is4() || parsed.Is4In6() {
			v4 = append(v4, addr)
		} else {
			v6 = append(v6, addr)
		}
	}
	if len(v4) > 0 {
		return v4
	}
	return v6
}

func HasIPv4Address(addresses []string) bool {
	for _, addr := range IPv4SafeAddresses(addresses) {
		host := addr
		if prefix, err := netip.ParsePrefix(addr); err == nil {
			host = prefix.Addr().String()
		}
		if parsed, err := netip.ParseAddr(host); err == nil && (parsed.Is4() || parsed.Is4In6()) {
			return true
		}
	}
	return false
}

func ValidateWireGuardKey(raw string) error {
	key := strings.TrimSpace(raw)
	if key == "" {
		return errors.New("wireguard key is required")
	}
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(key, "="))
		if err != nil {
			return errors.New("wireguard key must be base64")
		}
	}
	if len(decoded) != 32 {
		return fmt.Errorf("wireguard key must decode to 32 bytes, got %d", len(decoded))
	}
	return nil
}

func SortCatalogServers(servers []CatalogServer) {
	sort.SliceStable(servers, func(i, j int) bool {
		if servers[i].CountryCode != servers[j].CountryCode {
			return servers[i].CountryCode < servers[j].CountryCode
		}
		if servers[i].City != servers[j].City {
			return servers[i].City < servers[j].City
		}
		if servers[i].Load != servers[j].Load {
			return servers[i].Load < servers[j].Load
		}
		return servers[i].Hostname < servers[j].Hostname
	})
}
