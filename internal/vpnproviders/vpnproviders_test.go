package vpnproviders

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"mixgate/internal/netsec"
)

func testWGKey(fill byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
}

func testClient(server *httptest.Server) *Client {
	return NewClient(ClientOptions{
		NetsecOptions:    netsec.Options{AllowLoopbackForTest: true},
		NordBaseURL:      server.URL,
		SurfsharkBaseURL: server.URL,
		MullvadBaseURL:   server.URL,
	})
}

func TestNordCatalogAndCredentials(t *testing.T) {
	publicKey := testWGKey(2)
	privateKey := testWGKey(1)
	var catalogHits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/users/services/credentials":
			if r.Header.Get("Authorization") != "Basic dG9rZW46dGVzdC10b2tlbg==" {
				t.Errorf("expected basic token header, got %q", r.Header.Get("Authorization"))
			}
			_, _ = fmt.Fprintf(w, `{"nordlynx_private_key":%q}`, privateKey)
		case "/v1/servers":
			catalogHits.Add(1)
			if r.URL.Query().Get("filters[servers_technologies][identifier]") != "wireguard_udp" {
				t.Errorf("missing wireguard filter: %s", r.URL.RawQuery)
			}
			_, _ = fmt.Fprintf(w, `[
				{"id":101,"hostname":"de1234.nordvpn.com","name":"Germany #1234","load":42,
				 "locations":[{"country":{"code":"DE","name":"Germany","city":{"name":"Frankfurt"}}}],
				 "technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":%q}]}]},
				{"id":102,"hostname":"nl567.nordvpn.com","load":"17",
				 "locations":[{"country":{"code":"NL","name":"Netherlands","city":{"name":"Amsterdam"}}}],
				 "technologies":[{"identifier":"openvpn_udp","metadata":[]}]}
			]`, publicKey)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := testClient(server)
	servers, err := client.Catalog(context.Background(), "nordvpn")
	if err != nil {
		t.Fatalf("catalog: %v", err)
	}
	if len(servers) != 1 {
		t.Fatalf("expected 1 wireguard server, got %d", len(servers))
	}
	got := servers[0]
	if got.ID != "101" || got.Tag != "nord-de-frankfurt" || got.Endpoint != "de1234.nordvpn.com:51820" || got.PublicKey != publicKey || got.Load != 42 || got.CountryCode != "DE" || got.City != "Frankfurt" {
		t.Fatalf("unexpected server: %+v", got)
	}
	if _, err := client.Catalog(context.Background(), "nordvpn"); err != nil {
		t.Fatalf("cached catalog: %v", err)
	}
	if catalogHits.Load() != 1 {
		t.Fatalf("expected catalog cache to serve second call, hits=%d", catalogHits.Load())
	}
	key, addresses, err := client.ResolveCredentials(context.Background(), "nordvpn", "test-token")
	if err != nil {
		t.Fatalf("resolve credentials: %v", err)
	}
	if key != privateKey || len(addresses) != 1 || addresses[0] != NordLocalAddress {
		t.Fatalf("unexpected credentials key=%q addresses=%v", key, addresses)
	}
}

func TestSurfsharkCatalogAndCredentials(t *testing.T) {
	publicKey := testWGKey(3)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v4/server/clusters/generic" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprintf(w, `[
			{"country":"Germany","countryCode":"DE","location":"Frankfurt","connectionName":"de-fra.prod.surfshark.com","pubKey":%q,"load":31},
			{"country":"Netherlands","location":"Amsterdam","hostname":"nl-ams.prod.surfshark.com","publicKey":%q}
		]`, publicKey, publicKey)
	}))
	defer server.Close()

	client := testClient(server)
	servers, err := client.Catalog(context.Background(), "surfshark")
	if err != nil {
		t.Fatalf("catalog: %v", err)
	}
	if len(servers) != 2 {
		t.Fatalf("expected 2 servers, got %d", len(servers))
	}
	byTag := map[string]CatalogServer{}
	for _, s := range servers {
		byTag[s.Tag] = s
	}
	if s, ok := byTag["surfshark-de-frankfurt"]; !ok || s.Endpoint != "de-fra.prod.surfshark.com:51820" || s.Load != 31 {
		t.Fatalf("unexpected frankfurt server: %+v", byTag)
	}
	if s, ok := byTag["surfshark-nl-amsterdam"]; !ok || s.CountryCode != "NL" {
		t.Fatalf("unexpected amsterdam server: %+v", byTag)
	}

	privateKey := testWGKey(4)
	key, addresses, err := client.ResolveCredentials(context.Background(), "surfshark", privateKey)
	if err != nil {
		t.Fatalf("resolve credentials: %v", err)
	}
	if key != privateKey || len(addresses) != 1 || addresses[0] != SurfsharkLocalAddress {
		t.Fatalf("unexpected credentials key=%q addresses=%v", key, addresses)
	}
	if _, _, err := client.ResolveCredentials(context.Background(), "surfshark", "not-a-key"); err == nil {
		t.Fatal("expected invalid surfshark key to be rejected")
	}
}

func TestMullvadCatalogAndRegister(t *testing.T) {
	publicKey := testWGKey(5)
	var registerHits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/www/relays/wireguard/":
			_, _ = fmt.Fprintf(w, `[
				{"hostname":"de-fra-wg-001","country_code":"de","country_name":"Germany","city_code":"fra","city_name":"Frankfurt","active":true,"owned":true,"provider":"Example","ipv4_addr_in":"185.65.134.66","ipv6_addr_in":"2a03:1b20::1","public_key":%q,"multihop_port":51820},
				{"hostname":"de-ber-wg-001","country_code":"de","country_name":"Germany","city_name":"Berlin","active":false,"ipv4_addr_in":"185.65.134.67:51821","public_key":%q}
			]`, publicKey, publicKey)
		case "/wg/":
			registerHits.Add(1)
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse form: %v", err)
			}
			if r.Form.Get("account") != "1234567890123456" {
				t.Errorf("unexpected account form value")
			}
			if err := ValidateWireGuardKey(r.Form.Get("pubkey")); err != nil {
				t.Errorf("registered pubkey invalid: %v", err)
			}
			_, _ = w.Write([]byte("10.64.0.2/32,fc00:bbbb:bbbb:bb01::1:2/128\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := testClient(server)
	servers, err := client.Catalog(context.Background(), "mullvad")
	if err != nil {
		t.Fatalf("catalog: %v", err)
	}
	if len(servers) != 1 {
		t.Fatalf("expected 1 active relay, got %d", len(servers))
	}
	got := servers[0]
	if got.Tag != "mullvad-de-frankfurt" || got.Endpoint != "185.65.134.66:51820" || got.CountryCode != "DE" {
		t.Fatalf("unexpected relay: %+v", got)
	}
	key, addresses, err := client.ResolveCredentials(context.Background(), "mullvad", "1234567890123456")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := ValidateWireGuardKey(key); err != nil {
		t.Fatalf("generated private key invalid: %v", err)
	}
	if len(addresses) != 1 || addresses[0] != "10.64.0.2/32" {
		t.Fatalf("expected IPv4-only assigned addresses, got %v", addresses)
	}
	if registerHits.Load() != 1 {
		t.Fatalf("expected one registration, got %d", registerHits.Load())
	}
}

func testConf(endpoint string) string {
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.2.0.2/32, fd00::2/128\nDNS = 10.2.0.1\nMTU = 1420\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s\nPersistentKeepalive = 25\n",
		testWGKey(1), testWGKey(2), testWGKey(3), endpoint)
}

func TestImportProviderExtractionExamples(t *testing.T) {
	cases := []struct {
		provider string
		filename string
		endpoint string
		wantTag  string
		wantCC   string
	}{
		{"airvpn", "AirVPN_BE-Brussels_Alphard_UDP-1637.conf", "185.189.112.1:1637", "airvpn-be-brussels", "BE"},
		{"xeovo", "xeovo-fi.conf", "fi1.xeovo.example:51820", "xeovo-fi", "FI"},
		{"cryptostorm", "cryptostorm.conf", "frankfurt.cstorm.is:51820", "cryptostorm-de-frankfurt", "DE"},
		{"trustzone", "Netherlands.conf", "nl.trustzone.example:51820", "trustzone-nl", "NL"},
		{"trustzone", "NL.conf", "nl.trustzone.example:51820", "trustzone-nl", "NL"},
		{"trustzone", "trustzone-nl.conf", "nl.trustzone.example:51820", "trustzone-nl", "NL"},
		{"k1vpn", "k1vpn-de-frankfurt.conf", "de.k1.example:51820", "k1vpn-de-frankfurt", "DE"},
		{"hideme", "hideme-nl-amsterdam.conf", "nl.hide.example:51820", "hideme-nl-amsterdam", "NL"},
		{"protonvpn", "proton-nl-01.conf", "nl.proton.example:51820", "protonvpn-nl", "NL"},
		{"windscribe", "Windscribe-Netherlands-Amsterdam.conf", "nl.windscribe.example:51820", "windscribe-nl-amsterdam", "NL"},
		{"generic", "my-server.conf", "vpn.example.com:51820", "generic-my-server", ""},
	}
	for _, tc := range cases {
		items, err := ParseImport(tc.provider, tc.filename, []byte(testConf(tc.endpoint)))
		if err != nil {
			t.Fatalf("%s %s: %v", tc.provider, tc.filename, err)
		}
		if len(items) != 1 || !items[0].Valid {
			t.Fatalf("%s %s: expected one valid item, got %+v", tc.provider, tc.filename, items)
		}
		item := items[0]
		if item.Tag != tc.wantTag || item.CountryCode != tc.wantCC {
			t.Errorf("%s %s: tag=%q cc=%q, want tag=%q cc=%q", tc.provider, tc.filename, item.Tag, item.CountryCode, tc.wantTag, tc.wantCC)
		}
		if !item.HasPresharedKey || item.Settings.PresharedKey != testWGKey(3) {
			t.Errorf("%s %s: preshared key not preserved", tc.provider, tc.filename)
		}
		if len(item.Settings.LocalAddresses) != 1 || item.Settings.LocalAddresses[0] != "10.2.0.2/32" {
			t.Errorf("%s %s: expected IPv4-safe addresses, got %v", tc.provider, tc.filename, item.Settings.LocalAddresses)
		}
		if item.MTU != 1420 {
			t.Errorf("%s %s: mtu=%d want 1420", tc.provider, tc.filename, item.MTU)
		}
		if item.Settings.Provider != tc.provider || item.Settings.Source != SourceImport {
			t.Errorf("%s %s: metadata not set: %+v", tc.provider, tc.filename, item.Settings)
		}
	}
}

func TestImportAWGRejected(t *testing.T) {
	conf := strings.Replace(testConf("vpn.example.com:51820"), "MTU = 1420", "MTU = 1280\nJc = 5\nJmin = 50\nS1 = 10\nH1 = 123", 1)
	items, err := ParseImport("generic", "awg.conf", []byte(conf))
	if err != nil {
		t.Fatalf("parse import: %v", err)
	}
	if len(items) != 1 || items[0].Valid || !strings.Contains(items[0].Error, "standard WireGuard") {
		t.Fatalf("expected AWG item invalid with advisory, got %+v", items)
	}
}

func TestImportZipSlipAndLimits(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	good, _ := zw.Create("Netherlands.conf")
	_, _ = good.Write([]byte(testConf("nl.example.com:51820")))
	evil, _ := zw.Create("../evil.conf")
	_, _ = evil.Write([]byte(testConf("evil.example.com:51820")))
	ignored, _ := zw.Create("readme.md")
	_, _ = ignored.Write([]byte("hello"))
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	items, err := ParseImport("trustzone", "trustzone.zip", buf.Bytes())
	if err != nil {
		t.Fatalf("parse zip: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 items (good + rejected slip), got %d: %+v", len(items), items)
	}
	if !items[0].Valid || items[0].Tag != "trustzone-nl" {
		t.Fatalf("unexpected first item: %+v", items[0])
	}
	if items[1].Valid || !strings.Contains(items[1].Error, "unsafe") {
		t.Fatalf("expected zip-slip entry rejected, got %+v", items[1])
	}

	var bigBuf bytes.Buffer
	bigZW := zip.NewWriter(&bigBuf)
	bigEntry, _ := bigZW.Create("big.conf")
	_, _ = bigEntry.Write(bytes.Repeat([]byte("a"), MaxImportEntryBytes+1))
	_ = bigZW.Close()
	bigItems, err := ParseImport("generic", "big.zip", bigBuf.Bytes())
	if err != nil {
		t.Fatalf("parse big zip: %v", err)
	}
	if len(bigItems) != 1 || bigItems[0].Valid {
		t.Fatalf("expected oversized entry invalid, got %+v", bigItems)
	}

	var manyBuf bytes.Buffer
	manyZW := zip.NewWriter(&manyBuf)
	for i := 0; i <= MaxImportZipEntries; i++ {
		entry, _ := manyZW.Create(fmt.Sprintf("server-%d.conf", i))
		_, _ = entry.Write([]byte(testConf("vpn.example.com:51820")))
	}
	_ = manyZW.Close()
	if _, err := ParseImport("generic", "many.zip", manyBuf.Bytes()); err == nil {
		t.Fatal("expected entry-count limit error")
	}
}

func TestImportInvalidConfigs(t *testing.T) {
	if _, err := ParseImport("generic", "x.conf", []byte("[Interface]\nPrivateKey = "+testWGKey(1)+"\nAddress = 10.0.0.2/32\n")); err != nil {
		t.Fatalf("missing peer should be item error, not parse error: %v", err)
	}
	items, _ := ParseImport("generic", "x.conf", []byte("[Interface]\nPrivateKey = "+testWGKey(1)+"\nAddress = 10.0.0.2/32\n"))
	if len(items) != 1 || items[0].Valid || !strings.Contains(items[0].Error, "[Peer]") {
		t.Fatalf("expected missing peer error, got %+v", items)
	}
	v6Only := strings.Replace(testConf("vpn.example.com:51820"), "Address = 10.2.0.2/32, fd00::2/128", "Address = fd00::2/128", 1)
	items, _ = ParseImport("generic", "v6.conf", []byte(v6Only))
	if len(items) != 1 || items[0].Valid || !strings.Contains(items[0].Error, "IPv4") {
		t.Fatalf("expected IPv6-only error, got %+v", items)
	}
}

func TestSettingsHelpers(t *testing.T) {
	if NormalizeMTU(0) != 1280 || NormalizeMTU(100) != 576 || NormalizeMTU(99999) != 9000 || NormalizeMTU(1420) != 1420 || NormalizeMTU(576) != 576 || NormalizeMTU(9000) != 9000 {
		t.Fatal("unexpected MTU normalization")
	}
	taken := map[string]bool{"nord-de-frankfurt": true}
	if got := DedupeTag("nord-de-frankfurt", taken); got != "nord-de-frankfurt-2" {
		t.Fatalf("dedupe got %q", got)
	}
	if got := DedupeTag("nord-de-frankfurt", taken); got != "nord-de-frankfurt-3" {
		t.Fatalf("dedupe got %q", got)
	}
	addresses := IPv4SafeAddresses([]string{"fd00::2/128", "10.0.0.2", "10.0.0.2/32", "junk"})
	if len(addresses) != 1 || addresses[0] != "10.0.0.2/32" {
		t.Fatalf("unexpected IPv4-safe addresses: %v", addresses)
	}
	if got := Slugify("Frankfurt am Main"); got != "frankfurt-am-main" {
		t.Fatalf("slugify got %q", got)
	}
	if got := BuildTag("nordvpn", "DE", "Frankfurt"); got != "nord-de-frankfurt" {
		t.Fatalf("build tag got %q", got)
	}
}
