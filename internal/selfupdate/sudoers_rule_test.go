package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSudoersRuleMatchesSelfUpdatePrivilegedHelperInvocation(t *testing.T) {
	scripts := []string{
		filepath.Join("..", "..", "scripts", "install.sh"),
		filepath.Join("..", "..", "scripts", "mix.sh"),
	}
	for _, scriptPath := range scripts {
		raw, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatalf("read %s: %v", scriptPath, err)
		}
		text := string(raw)
		for _, want := range []string{
			`APPLY_UPDATE_HELPER="` + DefaultApplyHelperPath + `"`,
			`${APPLY_UPDATE_HELPER} v[0-9]*`,
			`chown root:root "${tmp_sudoers}"`,
			`chmod 0440 "${tmp_sudoers}"`,
			`visudo -cf "${tmp_sudoers}"`,
			`chown root:root "${sudoers_file}"`,
			`chmod 0440 "${sudoers_file}"`,
			`chown root:root "${APPLY_UPDATE_HELPER}"`,
			`chmod 0755 "${APPLY_UPDATE_HELPER}"`,
			`ELF_MAGIC`,
			`7f454c46`,
			`usage: mixgate-apply-update <release-tag>`,
			`^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?$`,
			`https://github.com/Mrzinex/MixGate/releases/download/${TAG}`,
			`mixgate-master-linux-${ARCH}`,
			`checksums.txt`,
			`sha256sum -c -`,
			`mktemp -d /root/.mixgate-apply-update.XXXXXX`,
			`chmod 0700 "${TMP_DIR}"`,
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("%s missing required sudoers/helper check %q", scriptPath, want)
			}
		}
	}

	mixRaw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "mix.sh"))
	if err != nil {
		t.Fatalf("read mix.sh: %v", err)
	}
	mixText := string(mixRaw)
	idx := strings.Index(mixText, "atomic_upgrade_tag()")
	if idx < 0 {
		t.Fatalf("mix.sh missing atomic_upgrade_tag()")
	}
	upgradeBlock := mixText[idx:]
	if end := strings.Index(upgradeBlock, "\noption_show_info()"); end > 0 {
		upgradeBlock = upgradeBlock[:end]
	}
	if !strings.Contains(upgradeBlock, "install_apply_update_helper") || !strings.Contains(upgradeBlock, "configure_mixgate_sudoers") {
		t.Fatalf("mix.sh atomic_upgrade_tag must refresh both apply-update helper and sudoers")
	}

	payload := append([]byte{0x7f, 'E', 'L', 'F'}, []byte("mixgate-master-test-binary")...)
	sum := sha256.Sum256(payload)
	expectedHex := hex.EncodeToString(sum[:])

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer ts.Close()

	stageDir := t.TempDir()
	var gotName string
	var gotArgs []string
	err = ApplyUpdate(context.Background(), UpdateOptions{
		BinaryName:      "mixgate-master",
		TargetVersion:   "v0.9.7",
		ExpectedSHA256:  expectedHex,
		ReleaseBaseURL:  ts.URL,
		GOARCH:          "amd64",
		ExecutablePath:  "/usr/local/bin/mixgate-master",
		StagingDir:      stageDir,
		ApplyHelperPath: DefaultApplyHelperPath,
		IsNonRoot:       func() bool { return true },
		HTTPClient:      ts.Client(),
		ExecCommand: func(_ context.Context, name string, args ...string) ([]byte, error) {
			gotName = name
			gotArgs = append([]string(nil), args...)
			return []byte("ok"), nil
		},
	})
	if err != nil {
		t.Fatalf("ApplyUpdate failed: %v", err)
	}

	if gotName != "sudo" || len(gotArgs) != 3 || gotArgs[0] != "-n" || gotArgs[1] != DefaultApplyHelperPath {
		t.Fatalf("unexpected privileged helper command: %s %v", gotName, gotArgs)
	}
	if gotArgs[2] != "v0.9.7" {
		t.Fatalf("privileged helper must receive only the release tag, got %q", gotArgs[2])
	}
	_ = stageDir
}
