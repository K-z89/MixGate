package agenthub

import "testing"

func TestSafeAssetNameRejectsTraversal(t *testing.T) {
	for _, bad := range []string{"../evil.tar.gz", "a/b.tar.gz", "..", "", "x y.zip", "/etc/passwd"} {
		if _, err := safeAssetName(bad); err == nil {
			t.Fatalf("expected rejection for %q", bad)
		}
	}
	if got, err := safeAssetName("gost_3.2.6_linux_amd64.tar.gz"); err != nil || got == "" {
		t.Fatalf("valid name rejected: %v", err)
	}
}

func TestValidateArtifactDownloadURL(t *testing.T) {
	if err := validateArtifactDownloadURL("https://github.com/a/b/releases/download/v1/x.tar.gz"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"http://github.com/x", "https://169.254.169.254/latest", "https://evil.example/x", "https://github.com.evil.example/x"} {
		if err := validateArtifactDownloadURL(bad); err == nil {
			t.Fatalf("expected rejection for %s", bad)
		}
	}
}
