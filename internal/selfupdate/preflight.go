package selfupdate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	CodeHelperMissing       = "helper_missing"
	CodeHelperNotExecutable = "helper_not_executable"
	CodeHelperUntrusted     = "helper_untrusted"
	CodeSudoMissing         = "sudo_missing"
	CodeSudoersStale        = "sudoers_stale"
	CodeHelperFailed        = "helper_failed"
	CodeDownloadFailed      = "download_failed"
	CodeChecksumFailed      = "checksum_failed"
	CodeVerifyFailed        = "verify_failed"
	CodeRolledBack          = "rolled_back"
	CodeStagingUnwritable   = "staging_unwritable"
)

type UpdateError struct {
	Code        string
	Message     string
	Remediation string
	Err         error
}

func (e *UpdateError) Error() string {
	if e == nil {
		return ""
	}
	msg := strings.TrimSpace(e.Message)
	if msg == "" && e.Err != nil {
		msg = e.Err.Error()
	}
	if strings.TrimSpace(e.Remediation) != "" {
		return msg + "; run this exact command as root on the server: " + e.Remediation
	}
	return msg
}

func (e *UpdateError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func AsUpdateError(err error) *UpdateError {
	var ue *UpdateError
	if errors.As(err, &ue) {
		return ue
	}
	return nil
}

func RemediationCommand(tag string) string {
	clean := strings.TrimSpace(tag)
	if ValidateTargetVersion(clean) != nil {
		clean = "latest"
	}
	base := "https://github.com/Mrzinex/MixGate/releases/download/" + clean
	if clean == "latest" {
		base = "https://github.com/Mrzinex/MixGate/releases/latest/download"
	}
	return "sudo bash -c 'set -e; d=$(mktemp -d); trap \"rm -rf $d\" EXIT; curl -fsSL " + base + "/checksums.txt -o \"$d/checksums.txt\"; curl -fsSL " + base + "/mix.sh -o \"$d/mix.sh\"; (cd \"$d\" && grep -E \"^[0-9a-fA-F]{64}[[:space:]]+\\*?mix\\.sh$\" checksums.txt | sha256sum -c -); install -o root -g root -m 0755 \"$d/mix.sh\" /usr/local/bin/mix; ln -sf /usr/local/bin/mix /usr/local/bin/mixgate; mix update " + clean + "'"
}

type Preflight struct {
	HelperPath              string   `json:"helper_path"`
	HelperPresent           bool     `json:"helper_present"`
	HelperExecutable        bool     `json:"helper_executable"`
	HelperRootOwned         bool     `json:"helper_root_owned"`
	HelperWritableByNonRoot bool     `json:"helper_writable_by_non_root"`
	SudoPresent             bool     `json:"sudo_present"`
	SudoPath                string   `json:"sudo_path,omitempty"`
	NeedsPrivilegedHelper   bool     `json:"needs_privileged_helper"`
	Ready                   bool     `json:"ready"`
	Code                    string   `json:"code,omitempty"`
	Message                 string   `json:"message,omitempty"`
	Remediation             string   `json:"remediation,omitempty"`
	SelfHealed              []string `json:"self_healed,omitempty"`
}

type PreflightOptions struct {
	HelperPath string
	TargetTag  string
	StagingDir string
	LookPath   func(string) (string, error)
	Stat       func(string) (os.FileInfo, error)
	Euid       func() int
}

func ownerUID(info os.FileInfo) (int, bool) {
	if info == nil {
		return 0, false
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return int(st.Uid), true
	}
	return 0, false
}

func CheckPreflight(opts PreflightOptions) Preflight {
	helperPath := strings.TrimSpace(opts.HelperPath)
	if helperPath == "" {
		helperPath = DefaultApplyHelperPath
	}
	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	statFn := opts.Stat
	if statFn == nil {
		statFn = os.Stat
	}
	euidFn := opts.Euid
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	pf := Preflight{HelperPath: helperPath, NeedsPrivilegedHelper: true, SelfHealed: []string{}}
	if sudoPath, err := lookPath("sudo"); err == nil && strings.TrimSpace(sudoPath) != "" {
		pf.SudoPresent = true
		pf.SudoPath = sudoPath
	}
	if staging := strings.TrimSpace(opts.StagingDir); staging != "" {
		if err := os.MkdirAll(staging, 0o700); err == nil {
			if info, err := statFn(staging); err == nil && info.IsDir() {
				if uid, ok := ownerUID(info); ok && uid == euidFn() && info.Mode().Perm() != 0o700 {
					if chmodErr := os.Chmod(staging, 0o700); chmodErr == nil {
						pf.SelfHealed = append(pf.SelfHealed, "staging_dir_permissions")
					}
				}
			}
		}
	}
	info, err := statFn(helperPath)
	if err != nil {
		pf.Code = CodeHelperMissing
		pf.Message = fmt.Sprintf("privileged update helper %s is not installed; the panel runs as a non-root user and cannot replace /usr/local/bin/mixgate-master or restart the service by itself", helperPath)
		pf.Remediation = RemediationCommand(opts.TargetTag)
		return pf
	}
	pf.HelperPresent = true
	if uid, ok := ownerUID(info); ok {
		pf.HelperRootOwned = uid == 0
		if !info.IsDir() && info.Mode().Perm()&0o111 == 0 && uid == euidFn() {
			if chmodErr := os.Chmod(helperPath, info.Mode().Perm()|0o755); chmodErr == nil {
				pf.SelfHealed = append(pf.SelfHealed, "helper_executable_bit")
				if refreshed, rErr := statFn(helperPath); rErr == nil {
					info = refreshed
				}
			}
		}
	}
	pf.HelperExecutable = !info.IsDir() && info.Mode().Perm()&0o111 != 0
	pf.HelperWritableByNonRoot = info.Mode().Perm()&0o022 != 0
	switch {
	case info.IsDir() || !pf.HelperExecutable:
		pf.Code = CodeHelperNotExecutable
		pf.Message = fmt.Sprintf("privileged update helper %s exists but is not an executable file", helperPath)
		pf.Remediation = RemediationCommand(opts.TargetTag)
	case !pf.HelperRootOwned || pf.HelperWritableByNonRoot:
		pf.Code = CodeHelperUntrusted
		pf.Message = fmt.Sprintf("privileged update helper %s is not root-owned or is writable by non-root users, so sudo must not run it", helperPath)
		pf.Remediation = RemediationCommand(opts.TargetTag)
	case !pf.SudoPresent:
		pf.Code = CodeSudoMissing
		pf.Message = "sudo is not installed or not in PATH for the panel service user, so the panel cannot invoke the privileged update helper"
		pf.Remediation = RemediationCommand(opts.TargetTag)
	default:
		pf.Ready = true
	}
	return pf
}

func (pf Preflight) Err() error {
	if pf.Ready {
		return nil
	}
	code := pf.Code
	if code == "" {
		code = CodeHelperFailed
	}
	return &UpdateError{Code: code, Message: pf.Message, Remediation: pf.Remediation}
}

func classifyHelperFailure(out []byte, helperErr error) string {
	haystack := strings.ToLower(strings.TrimSpace(string(out)) + " " + helperErr.Error())
	for _, marker := range []string{
		"a password is required",
		"password is required",
		"password for",
		"incorrect password",
		"a terminal is required",
		"is not allowed to execute",
		"not in the sudoers",
		"sudoers",
		"usage: mixgate-apply-update",
		"invalid release tag",
		"must run as root",
		"helper version",
		"version mismatch",
		"command not found",
		"no such file or directory",
		"permission denied",
		"operation not permitted",
		"executable file not found",
	} {
		if strings.Contains(haystack, marker) {
			return CodeSudoersStale
		}
	}
	if strings.Contains(haystack, "sha256") || strings.Contains(haystack, "checksum") {
		return CodeChecksumFailed
	}
	if strings.Contains(haystack, "curl:") || strings.Contains(haystack, "could not resolve") || strings.Contains(haystack, "connection") {
		return CodeDownloadFailed
	}
	return CodeHelperFailed
}

func privilegedHelperErrorForTag(helperPath, tag string, out []byte, helperErr error) error {
	msg := strings.TrimSpace(string(out))
	if len(msg) > 2000 {
		msg = msg[len(msg)-2000:]
	}
	var message string
	if msg != "" {
		message = fmt.Sprintf("privileged apply helper %s failed: %v (%s)", helperPath, helperErr, msg)
	} else {
		message = fmt.Sprintf("privileged apply helper %s failed: %v", helperPath, helperErr)
	}
	code := classifyHelperFailure(out, helperErr)
	ue := &UpdateError{Code: code, Message: message, Err: helperErr}
	if code == CodeSudoersStale {
		ue.Message += "; the privileged update helper or sudoers rule is stale, missing, or mismatched for the panel service user"
		ue.Remediation = RemediationCommand(tag)
	}
	return ue
}

func RestoreBackup(exePath, backupPath string) error {
	exePath = filepath.Clean(strings.TrimSpace(exePath))
	backupPath = filepath.Clean(strings.TrimSpace(backupPath))
	if exePath == "." || backupPath == "." {
		return errors.New("backup restore requires executable and backup paths")
	}
	if _, err := os.Stat(backupPath); err != nil {
		return fmt.Errorf("backup binary %s unavailable: %w", backupPath, err)
	}
	if err := copyFile(backupPath, exePath, 0o755); err != nil {
		return fmt.Errorf("restore backup binary: %w", err)
	}
	return nil
}

func VerifyVersionOutput(targetVersion string) func(ctx context.Context, exePath string) error {
	return func(ctx context.Context, exePath string) error {
		verifyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(verifyCtx, exePath, "version")
		var buf bytes.Buffer
		cmd.Stdout = &buf
		cmd.Stderr = &buf
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("run %s version: %w (%s)", exePath, err, strings.TrimSpace(buf.String()))
		}
		if !strings.Contains(buf.String(), strings.TrimSpace(targetVersion)) {
			return fmt.Errorf("%s version reported %q, want %s", exePath, strings.TrimSpace(buf.String()), targetVersion)
		}
		return nil
	}
}
