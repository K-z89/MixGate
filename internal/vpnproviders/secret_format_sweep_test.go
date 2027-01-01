package vpnproviders

import (
	"context"
	"strings"
	"testing"
)

func TestValidateSecretFormatProviders(t *testing.T) {
	validKey := testWGKey(7)
	cases := []struct {
		provider string
		secret   string
		wantErr  bool
	}{
		{"nordvpn", "test-token", false},
		{"nordvpn", "bad token", true},
		{"surfshark", validKey, false},
		{"surfshark", "not-a-key", true},
		{"mullvad", "1234567890123456", false},
		{"mullvad", "1234 5678 9012 3456", false},
		{"mullvad", "12345", true},
		{"mullvad", "12345678901a", true},
		{"unknown", "secret", true},
		{"nordvpn", strings.Repeat("a", 4097), true},
	}
	for _, tc := range cases {
		err := ValidateSecretFormat(tc.provider, tc.secret)
		if tc.wantErr && err == nil {
			t.Fatalf("ValidateSecretFormat(%q) expected error", tc.provider)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("ValidateSecretFormat(%q) error: %v", tc.provider, err)
		}
	}
	client := NewClient(ClientOptions{})
	if err := client.ValidateSecret(context.Background(), "surfshark", validKey); err != nil {
		t.Fatalf("ValidateSecret surfshark: %v", err)
	}
	if err := client.ValidateSecret(context.Background(), "mullvad", "1234567890123456"); err != nil {
		t.Fatalf("ValidateSecret mullvad: %v", err)
	}
}
