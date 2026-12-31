package classicvpn

import (
	"testing"
)

func TestScan2ValidateSettingsRejectsBadClassicSettings(t *testing.T) {
	cases := []struct {
		protocol string
		raw      string
	}{
		{"l2tp_ipsec", `{"psk":""}`},
		{"l2tp_ipsec", `{"psk":"ok-psk","subnet_cidr":"999.0.0.0/24"}`},
		{"l2tp_ipsec", `{"psk":"ok-psk","dns":"not-an-ip"}`},
		{"l2tp_ipsec", `{"psk":"ok-psk","mtu":100}`},
		{"ikev2", `{"server_id":"bad id!"}`},
		{"ikev2", `{"cert_pem":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}`},
		{"openvpn", `{"cipher":"DES"}`},
		{"openvpn", `{"transport":"sctp"}`},
		{"openvpn", `{"ca_pem":"x","server_cert_pem":"y"}`},
		{"openvpn", `{"tls_crypt_key":"garbage"}`},
	}
	for _, tc := range cases {
		if err := ValidateSettings(tc.protocol, []byte(tc.raw)); err == nil {
			t.Fatalf("ValidateSettings(%s, %s) accepted invalid settings", tc.protocol, tc.raw)
		}
	}
	valid := []struct {
		protocol string
		raw      string
	}{
		{"l2tp_ipsec", `{"psk":"ok-psk-123"}`},
		{"ikev2", `{}`},
		{"openvpn", `{}`},
	}
	for _, tc := range valid {
		if err := ValidateSettings(tc.protocol, []byte(tc.raw)); err != nil {
			t.Fatalf("ValidateSettings(%s, %s) rejected valid settings: %v", tc.protocol, tc.raw, err)
		}
	}
}
