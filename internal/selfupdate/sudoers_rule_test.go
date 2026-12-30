package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"regexp"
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

func parseScriptSudoersHelperCommand(t *testing.T, scriptPath string) (string, string) {
	t.Helper()
	raw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read %s: %v", scriptPath, err)
	}
	text := string(raw)
	helperVar := regexp.MustCompile(`(?m)^APPLY_UPDATE_HELPER="([^"]+)"$`).FindStringSubmatch(text)
	if helperVar == nil {
		t.Fatalf("%s missing APPLY_UPDATE_HELPER assignment", scriptPath)
	}
	if helperVar[1] != DefaultApplyHelperPath {
		t.Fatalf("%s APPLY_UPDATE_HELPER=%q, want %q", scriptPath, helperVar[1], DefaultApplyHelperPath)
	}
	prefix := ApplyHelperSudoersUser + " ALL=(root) NOPASSWD: "
	var sudoersLine string
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "NOPASSWD") {
			if sudoersLine != "" {
				t.Fatalf("%s has multiple NOPASSWD sudoers lines: %q and %q", scriptPath, sudoersLine, line)
			}
			sudoersLine = line
		}
	}
	if !strings.HasPrefix(sudoersLine, prefix) {
		t.Fatalf("%s sudoers line %q must start with %q", scriptPath, sudoersLine, prefix)
	}
	var helperCommand string
	for _, entry := range strings.Split(strings.TrimPrefix(sudoersLine, prefix), ", ") {
		expanded := strings.ReplaceAll(entry, "${APPLY_UPDATE_HELPER}", helperVar[1])
		if strings.Contains(expanded, DefaultApplyHelperPath) {
			if helperCommand != "" {
				t.Fatalf("%s sudoers line has duplicate helper entries: %q", scriptPath, sudoersLine)
			}
			helperCommand = expanded
		}
	}
	if helperCommand == "" {
		t.Fatalf("%s sudoers line %q missing helper command", scriptPath, sudoersLine)
	}
	return sudoersLine, helperCommand
}

func TestSudoersLineParsesToExactPrivilegedHelperCommand(t *testing.T) {
	scripts := []string{
		filepath.Join("..", "..", "scripts", "install.sh"),
		filepath.Join("..", "..", "scripts", "mix.sh"),
	}
	var firstLine string
	for _, scriptPath := range scripts {
		line, helperCommand := parseScriptSudoersHelperCommand(t, scriptPath)
		if firstLine == "" {
			firstLine = line
		} else if line != firstLine {
			t.Fatalf("sudoers line mismatch:\ninstall.sh: %q\n%s: %q", firstLine, scriptPath, line)
		}
		if helperCommand != ApplyHelperSudoersCommand() {
			t.Fatalf("%s helper sudoers command %q, want %q", scriptPath, helperCommand, ApplyHelperSudoersCommand())
		}
		fields := strings.Fields(helperCommand)
		if len(fields) != 2 || fields[0] != DefaultApplyHelperPath || fields[1] != ApplyHelperSudoersArgPattern {
			t.Fatalf("%s helper sudoers command must be exactly helper path plus one arg pattern, got %q", scriptPath, helperCommand)
		}
		for _, tag := range []string{"v0.9.7", "v1.2.3", "v1.2.3-rc.1"} {
			matched, err := path.Match(fields[1], tag)
			if err != nil || !matched {
				t.Fatalf("%s sudoers arg pattern %q must match executed tag %q (matched=%v err=%v)", scriptPath, fields[1], tag, matched, err)
			}
		}
		for _, arg := range []string{"latest", "v", "-n", "1.2.3"} {
			matched, err := path.Match(fields[1], arg)
			if err != nil || matched {
				t.Fatalf("%s sudoers arg pattern %q must not match %q (matched=%v err=%v)", scriptPath, fields[1], arg, matched, err)
			}
		}
		raw, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatalf("read %s: %v", scriptPath, err)
		}
		text := string(raw)
		configureIdx := strings.Index(text, "configure_mixgate_sudoers() {")
		if configureIdx < 0 {
			t.Fatalf("%s missing configure_mixgate_sudoers", scriptPath)
		}
		configureBlock := text[configureIdx:]
		if end := strings.Index(configureBlock, "\n}\n"); end > 0 {
			configureBlock = configureBlock[:end]
		}
		ordered := []string{
			`local stale_sudoers_file="/etc/sudoers.d/mixgate-update"`,
			`visudo -cf "${tmp_sudoers}"`,
			`mv -f "${tmp_sudoers}" "${sudoers_file}"`,
			`chown root:root "${sudoers_file}"`,
			`chmod 0440 "${sudoers_file}"`,
			`visudo -cf "${sudoers_file}"`,
			`rm -f "${stale_sudoers_file}"`,
		}
		pos := -1
		for _, want := range ordered {
			idx := strings.Index(configureBlock, want)
			if idx < 0 {
				t.Fatalf("%s configure_mixgate_sudoers missing %q", scriptPath, want)
			}
			if idx <= pos {
				t.Fatalf("%s configure_mixgate_sudoers has %q out of order", scriptPath, want)
			}
			pos = idx
		}
	}
	args := privilegedHelperArgs(DefaultApplyHelperPath, "v1.2.3")
	if len(args) != 3 || args[0] != "-n" || args[1] != DefaultApplyHelperPath || args[2] != "v1.2.3" {
		t.Fatalf("privileged helper invocation must be sudo -n %s <tag>, got sudo %v", DefaultApplyHelperPath, args)
	}
	mixRaw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "mix.sh"))
	if err != nil {
		t.Fatalf("read mix.sh: %v", err)
	}
	mixText := string(mixRaw)
	if !strings.Contains(mixText, "2) option_install_update ;;") {
		t.Fatalf("mix.sh menu option 2 must run option_install_update")
	}
	optionIdx := strings.Index(mixText, "option_install_update() {")
	if optionIdx < 0 || !strings.Contains(mixText[optionIdx:], `atomic_upgrade_tag "latest"`) {
		t.Fatalf("mix.sh option_install_update must refresh existing servers via atomic_upgrade_tag")
	}
}

func TestPrivilegedHelperErrorRefreshHint(t *testing.T) {
	hint := "mix update latest"
	for _, out := range []string{
		"sudo: a password is required",
		"sudo: a terminal is required to read the password",
		"mixgate is not allowed to execute '/usr/local/libexec/mixgate-apply-update v1.2.3' as root",
		"usage: mixgate-apply-update <release-tag>",
		"invalid release tag",
		"must run as root",
		"sudo: /usr/local/libexec/mixgate-apply-update: command not found",
	} {
		err := privilegedHelperError(DefaultApplyHelperPath, []byte(out), errors.New("exit status 1"))
		if !strings.Contains(err.Error(), hint) {
			t.Fatalf("helper output %q must include refresh hint, got %v", out, err)
		}
	}
	for _, out := range []string{
		"curl: (22) The requested URL returned error: 404",
		"sha256sum: WARNING: 1 computed checksum did NOT match",
		"downloaded binary is not a valid ELF executable",
	} {
		err := privilegedHelperError(DefaultApplyHelperPath, []byte(out), errors.New("exit status 1"))
		if strings.Contains(err.Error(), "mix update") {
			t.Fatalf("helper output %q must not include refresh hint, got %v", out, err)
		}
		if !strings.Contains(err.Error(), "privileged apply helper") {
			t.Fatalf("helper output %q must keep helper context, got %v", out, err)
		}
	}
}

func extractHelperBody(t *testing.T, scriptPath string) string {
	t.Helper()
	raw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read %s: %v", scriptPath, err)
	}
	text := string(raw)
	marker := "cat >> \"${tmp_helper}\" <<'EOF'\n"
	start := strings.Index(text, marker)
	if start < 0 {
		t.Fatalf("%s missing helper heredoc", scriptPath)
	}
	rest := text[start+len(marker):]
	end := strings.Index(rest, "\nEOF\n")
	if end < 0 {
		t.Fatalf("%s helper heredoc not terminated", scriptPath)
	}
	return rest[:end]
}

func TestApplyUpdateHelperParityWatchdogAndRefresh(t *testing.T) {
	installBody := extractHelperBody(t, filepath.Join("..", "..", "scripts", "install.sh"))
	mixBody := extractHelperBody(t, filepath.Join("..", "..", "scripts", "mix.sh"))
	if installBody != mixBody {
		t.Fatal("install.sh and mix.sh privileged helper bodies must be identical")
	}
	for _, want := range []string{
		"--watchdog",
		"systemd-run",
		"MIXGATE_UPDATE_RESTART_SCHEDULED",
		"refresh-update-helper",
		"wait_healthy",
		"restore_backups",
		"rolled_back",
		"update-status.json",
		"mix.sh",
		"DOWNLOADED_VERSION",
		"--retry 3",
	} {
		if !strings.Contains(mixBody, want) {
			t.Fatalf("helper missing %q", want)
		}
	}
	mixRaw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "mix.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"refresh_update_helper()",
		`"refresh-update-helper"`,
		`"update"`,
		"ensure_sudo_present",
		"CapabilityBoundingSet=|NoNewPrivileges=",
		"ProtectSystem=",
	} {
		if !strings.Contains(string(mixRaw), want) {
			t.Fatalf("mix.sh missing %q", want)
		}
	}
	installRaw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ensure_update_prerequisites", "KillMode=mixed", "UMask=0027"} {
		if !strings.Contains(string(installRaw), want) {
			t.Fatalf("install.sh missing %q", want)
		}
	}
	if strings.Contains(string(installRaw), "NoNewPrivileges=true\nEnvironmentFile") {
		t.Fatal("panel unit must not set NoNewPrivileges or sudo helper cannot elevate")
	}
}
