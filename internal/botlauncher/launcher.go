package botlauncher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	botbundle "mixgate/bot"
)

const (
	DefaultInstallDir  = "/opt/mixgate-bot"
	DefaultServiceName = "mixgate-bot"
	DefaultServiceFile = "/etc/systemd/system/mixgate-bot.service"
	VersionFilename    = ".mixgate-bot-version"
	EnvFilename        = ".env"
	maxInstallLogLines = 200
)

var (
	ErrJobInProgress  = errors.New("a bot install or update job is already running")
	ErrInvalidConfig  = errors.New("invalid bot configuration")
	ErrUnsafePath     = errors.New("unsafe install path")
	ErrNoSystemd      = errors.New("systemd is not available in this environment")
	tokenPattern      = regexp.MustCompile(`\b[0-9]{6,12}:[A-Za-z0-9_-]{20,}\b`)
	apiKeyPattern     = regexp.MustCompile(`\bmgapi_[A-Za-z0-9_-]{8,}\b`)
	bearerPattern     = regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._\-]{8,}`)
	geminiKeyPattern  = regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{20,}\b`)
	adminIDDigitCheck = regexp.MustCompile(`^[0-9]{4,20}$`)
	fullTokenPattern  = regexp.MustCompile(`^[0-9]{6,12}:[A-Za-z0-9_-]{20,}$`)
	serviceNameCheck  = regexp.MustCompile(`^[A-Za-z0-9_.@-]+$`)
	fingerprintCheck  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	logChanCheck      = regexp.MustCompile(`^-?[0-9]{4,20}$`)
)

type CmdRunner func(ctx context.Context, dir string, name string, args ...string) ([]byte, error)

type limitedCommandBuffer struct {
	buf bytes.Buffer
}

func (b *limitedCommandBuffer) Write(p []byte) (int, error) {
	remaining := (1 << 20) - b.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			_, _ = b.buf.Write(p[:remaining])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func defaultRunner(ctx context.Context, dir string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	buf := &limitedCommandBuffer{}
	cmd.Stdout = buf
	cmd.Stderr = buf
	err := cmd.Run()
	return buf.buf.Bytes(), err
}

type Manager struct {
	installDir  string
	serviceName string
	serviceFile string
	runner      CmdRunner
	lookPath    func(string) (string, error)
	extractFn   func(string) error
	hashFn      func() string
	isNonRoot   func() bool

	mu          sync.Mutex
	jobRunning  bool
	jobAction   string
	jobStep     string
	jobError    string
	installLogs []string
}

type Options struct {
	InstallDir  string
	ServiceName string
	ServiceFile string
	Runner      CmdRunner
	LookPath    func(string) (string, error)
	ExtractFn   func(string) error
	HashFn      func() string
	IsNonRoot   func() bool
}

func defaultIsNonRoot() bool {
	return runtime.GOOS == "linux" && os.Geteuid() != 0
}

func NewManager(opts Options) *Manager {
	dir := strings.TrimSpace(opts.InstallDir)
	if dir == "" {
		dir = DefaultInstallDir
	}
	svc := strings.TrimSpace(opts.ServiceName)
	if svc == "" {
		svc = DefaultServiceName
	}
	unit := strings.TrimSpace(opts.ServiceFile)
	if unit == "" {
		unit = DefaultServiceFile
	}
	runner := opts.Runner
	if runner == nil {
		runner = defaultRunner
	}
	lp := opts.LookPath
	if lp == nil {
		lp = exec.LookPath
	}
	ext := opts.ExtractFn
	if ext == nil {
		ext = botbundle.ExtractTo
	}
	hf := opts.HashFn
	if hf == nil {
		hf = botbundle.BundleHash
	}
	nonRoot := opts.IsNonRoot
	if nonRoot == nil {
		nonRoot = defaultIsNonRoot
	}
	return &Manager{
		installDir:  filepath.Clean(dir),
		serviceName: svc,
		serviceFile: unit,
		runner:      runner,
		lookPath:    lp,
		extractFn:   ext,
		hashFn:      hf,
		isNonRoot:   nonRoot,
	}
}

type InstallConfig struct {
	BotToken               string
	AdminIDs               string
	MixGateURL             string
	MixGateAPIKey          string
	MixGateCACert          string
	MixGateCertFingerprint string
	LogChannelID           string
	GeminiAPIKey           string
	BotLang                string
}

type ConfigSummary struct {
	BotTokenSet      bool   `json:"bot_token_set"`
	AdminIDs         string `json:"admin_ids"`
	APIKeyPrefix     string `json:"api_key_prefix"`
	MixGateURL       string `json:"mixgate_url"`
	GeminiConfigured bool   `json:"gemini_configured"`
	LogChannelID     string `json:"log_channel_id"`
	BotLang          string `json:"bot_lang"`
}

type RuntimeStatusFile struct {
	Running          bool   `json:"running"`
	StartedAt        string `json:"started_at"`
	MixGateConnected bool   `json:"mixgate_connected"`
	BotUsername      string `json:"bot_username"`
	LastError        string `json:"last_error"`
	UpdatedAt        string `json:"updated_at"`
}

type StatusReport struct {
	State               string        `json:"state"`
	Installed           bool          `json:"installed"`
	NeedsInstall        bool          `json:"needs_install"`
	UnitInstalled       bool          `json:"unit_installed"`
	SystemdAvailable    bool          `json:"systemd_available"`
	SystemdNotice       string        `json:"systemd_notice,omitempty"`
	PID                 int           `json:"pid"`
	UptimeSec           int64         `json:"uptime_sec"`
	PythonVersion       string        `json:"python_version"`
	InstalledBundleHash string        `json:"installed_bundle_hash"`
	LatestBundleHash    string        `json:"latest_bundle_hash"`
	UpdateAvailable     bool          `json:"update_available"`
	Config              ConfigSummary `json:"config"`
	BotUsername         string        `json:"bot_username"`
	MixGateConnected    bool          `json:"mixgate_connected"`
	LastError           string        `json:"last_error"`
	StatusUpdatedAt     string        `json:"status_updated_at,omitempty"`
	JobRunning          bool          `json:"job_running"`
	JobAction           string        `json:"job_action,omitempty"`
	JobStep             string        `json:"job_step,omitempty"`
	JobError            string        `json:"job_error,omitempty"`
	InstallLogs         []string      `json:"install_logs"`
}

func ResolveLocalPanelEndpoint(panelPort int, panelDomain string, sslMode string, certPath string, nginxProxyHTTP bool) (baseURL string, caCert string, fingerprint string) {
	if panelPort <= 0 {
		panelPort = 8080
	}
	mode := strings.ToLower(strings.TrimSpace(sslMode))
	if mode == "" || mode == "none" || mode == "off" || nginxProxyHTTP {
		return fmt.Sprintf("http://127.0.0.1:%d", panelPort), "", ""
	}
	host := strings.TrimSpace(panelDomain)
	if host == "" {
		host = "127.0.0.1"
	}
	if panelPort == 443 {
		baseURL = "https://" + host
	} else {
		baseURL = fmt.Sprintf("https://%s:%d", host, panelPort)
	}
	cleanCert := strings.TrimSpace(certPath)
	if cleanCert != "" {
		if fp := certFileSHA256(cleanCert); fp != "" {
			if host == "127.0.0.1" {
				fingerprint = fp
			} else {
				caCert = cleanCert
			}
		}
	}
	return baseURL, caCert, fingerprint
}

func certFileSHA256(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func NormalizeAdminIDs(raw string) (string, error) {
	if len(raw) > 4096 {
		return "", fmt.Errorf("%w: admin_ids is too long", ErrInvalidConfig)
	}
	cleaned := strings.NewReplacer(";", ",", " ", ",", "\t", ",").Replace(strings.TrimSpace(raw))
	parts := strings.Split(cleaned, ",")
	seen := make(map[string]bool)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !adminIDDigitCheck.MatchString(p) {
			return "", fmt.Errorf("%w: admin_ids must contain numeric Telegram user IDs", ErrInvalidConfig)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return "", fmt.Errorf("%w: at least one admin Telegram ID is required", ErrInvalidConfig)
	}
	if len(out) > 100 {
		return "", fmt.Errorf("%w: at most 100 admin Telegram IDs are allowed", ErrInvalidConfig)
	}
	return strings.Join(out, ","), nil
}

func ValidateInstallConfig(cfg InstallConfig, requireToken bool) (InstallConfig, error) {
	out := cfg
	out.BotToken = strings.TrimSpace(cfg.BotToken)
	out.MixGateURL = strings.TrimRight(strings.TrimSpace(cfg.MixGateURL), "/")
	out.MixGateAPIKey = strings.TrimSpace(cfg.MixGateAPIKey)
	out.MixGateCACert = strings.TrimSpace(cfg.MixGateCACert)
	out.MixGateCertFingerprint = strings.TrimSpace(cfg.MixGateCertFingerprint)
	out.LogChannelID = strings.TrimSpace(cfg.LogChannelID)
	out.GeminiAPIKey = strings.TrimSpace(cfg.GeminiAPIKey)
	out.BotLang = strings.ToLower(strings.TrimSpace(cfg.BotLang))
	if out.BotLang == "" {
		out.BotLang = "fa"
	}
	if out.BotLang != "fa" && out.BotLang != "en" {
		return out, fmt.Errorf("%w: bot_lang must be fa or en", ErrInvalidConfig)
	}
	for _, v := range []string{
		out.BotToken, out.AdminIDs, out.MixGateURL, out.MixGateAPIKey,
		out.MixGateCACert, out.MixGateCertFingerprint, out.LogChannelID, out.GeminiAPIKey,
	} {
		if strings.ContainsAny(v, "\r\n\x00") {
			return out, fmt.Errorf("%w: control characters are not allowed", ErrInvalidConfig)
		}
	}
	if requireToken {
		if out.BotToken == "" || !fullTokenPattern.MatchString(out.BotToken) {
			return out, fmt.Errorf("%w: valid Telegram bot_token is required", ErrInvalidConfig)
		}
	} else if out.BotToken != "" && !fullTokenPattern.MatchString(out.BotToken) {
		return out, fmt.Errorf("%w: invalid Telegram bot_token format", ErrInvalidConfig)
	}
	if out.MixGateURL != "" {
		parsed, err := url.Parse(out.MixGateURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || len(out.MixGateURL) > 2048 {
			return out, fmt.Errorf("%w: mixgate_url is invalid", ErrInvalidConfig)
		}
	}
	if len(out.MixGateAPIKey) > 512 || strings.ContainsAny(out.MixGateAPIKey, " \t") {
		return out, fmt.Errorf("%w: mixgate_api_key is invalid", ErrInvalidConfig)
	}
	if len(out.MixGateCACert) > 4096 || strings.ContainsAny(out.MixGateCACert, "\r\n\x00") {
		return out, fmt.Errorf("%w: mixgate_ca_cert is invalid", ErrInvalidConfig)
	}
	if out.MixGateCertFingerprint != "" && !fingerprintCheck.MatchString(out.MixGateCertFingerprint) {
		return out, fmt.Errorf("%w: mixgate_cert_fingerprint must be a SHA-256 hex digest", ErrInvalidConfig)
	}
	if len(out.GeminiAPIKey) > 512 || strings.ContainsAny(out.GeminiAPIKey, " \t") {
		return out, fmt.Errorf("%w: gemini_api_key is invalid", ErrInvalidConfig)
	}
	if strings.TrimSpace(out.AdminIDs) != "" || requireToken {
		ids, err := NormalizeAdminIDs(out.AdminIDs)
		if err != nil {
			return out, err
		}
		out.AdminIDs = ids
	}
	if out.LogChannelID != "" && !logChanCheck.MatchString(out.LogChannelID) {
		return out, fmt.Errorf("%w: log_channel_id must be a numeric Telegram chat/channel ID", ErrInvalidConfig)
	}
	return out, nil
}

func escapeEnvValue(val string) string {
	val = strings.ReplaceAll(val, "\r", "")
	val = strings.ReplaceAll(val, "\n", "")
	val = strings.ReplaceAll(val, "\x00", "")
	escaped := strings.ReplaceAll(val, "\\", "\\\\")
	escaped = strings.ReplaceAll(escaped, "\"", "\\\"")
	escaped = strings.ReplaceAll(escaped, "$", "\\$")
	escaped = strings.ReplaceAll(escaped, "`", "\\`")
	return "\"" + escaped + "\""
}

func RenderEnvFile(cfg InstallConfig) []byte {
	var b strings.Builder
	writeKV := func(k, v string) {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(escapeEnvValue(v))
		b.WriteByte('\n')
	}
	writeKV("BOT_TOKEN", cfg.BotToken)
	writeKV("ADMIN_IDS", cfg.AdminIDs)
	writeKV("MIXGATE_URL", cfg.MixGateURL)
	writeKV("MIXGATE_API_KEY", cfg.MixGateAPIKey)
	if cfg.MixGateCACert != "" {
		writeKV("MIXGATE_CA_CERT", cfg.MixGateCACert)
	}
	if cfg.MixGateCertFingerprint != "" {
		writeKV("MIXGATE_CERT_FINGERPRINT", cfg.MixGateCertFingerprint)
	}
	if cfg.LogChannelID != "" {
		writeKV("MIXGATE_LOG_CHANNEL_ID", cfg.LogChannelID)
	}
	if cfg.GeminiAPIKey != "" {
		writeKV("GEMINI_API_KEY", cfg.GeminiAPIKey)
	}
	lang := cfg.BotLang
	if lang != "en" {
		lang = "fa"
	}
	writeKV("BOT_LANG", lang)
	return []byte(b.String())
}

func ParseEnvFile(path string) map[string]string {
	out := make(map[string]string)
	file, err := os.Open(path)
	if err != nil {
		return out
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, (256<<10)+1))
	if err != nil || len(data) > 256<<10 {
		return out
	}
	lines := strings.Split(string(data), "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
			v = strings.ReplaceAll(v, "\\`", "`")
			v = strings.ReplaceAll(v, "\\$", "$")
			v = strings.ReplaceAll(v, "\\\"", "\"")
			v = strings.ReplaceAll(v, "\\\\", "\\")
		} else if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
			v = v[1 : len(v)-1]
		}
		out[k] = v
	}
	return out
}

func WriteEnvAtomic(path string, cfg InstallConfig) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".env.tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(RenderEnvFile(cfg)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	ok = true
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	return nil
}

func RedactLogs(raw string, extraSecrets ...string) string {
	out := raw
	for _, s := range extraSecrets {
		s = strings.TrimSpace(s)
		if len(s) >= 6 {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
		}
	}
	out = tokenPattern.ReplaceAllString(out, "[REDACTED_TOKEN]")
	out = apiKeyPattern.ReplaceAllString(out, "[REDACTED_API_KEY]")
	out = geminiKeyPattern.ReplaceAllString(out, "[REDACTED_GEMINI_KEY]")
	out = bearerPattern.ReplaceAllString(out, "Bearer [REDACTED]")
	return out
}

func (m *Manager) appendLog(line string) {
	clean := RedactLogs(strings.TrimSpace(line))
	if clean == "" {
		return
	}
	ts := time.Now().UTC().Format("15:04:05")
	m.mu.Lock()
	defer m.mu.Unlock()
	m.installLogs = append(m.installLogs, fmt.Sprintf("[%s] %s", ts, clean))
	if len(m.installLogs) > maxInstallLogLines {
		m.installLogs = m.installLogs[len(m.installLogs)-maxInstallLogLines:]
	}
}

func (m *Manager) setStep(step string) {
	m.mu.Lock()
	m.jobStep = step
	m.mu.Unlock()
	m.appendLog(step)
}

func (m *Manager) tryBeginJob(action string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.jobRunning {
		return false
	}
	m.jobRunning = true
	m.jobAction = action
	m.jobStep = "Starting " + action
	m.jobError = ""
	m.installLogs = []string{}
	return true
}

func (m *Manager) endJob(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.jobRunning = false
	if err != nil {
		m.jobError = RedactLogs(err.Error())
		m.jobStep = "Failed"
	} else {
		m.jobError = ""
		m.jobStep = "Completed"
	}
}

func (m *Manager) SystemdAvailable(ctx context.Context) bool {
	if _, err := m.lookPath("systemctl"); err != nil {
		return false
	}
	out, err := m.runner(ctx, "", "systemctl", "is-system-running")
	if err == nil {
		return true
	}
	txt := strings.ToLower(strings.TrimSpace(string(out)))
	return txt == "running" || txt == "degraded" || txt == "starting"
}

func (m *Manager) hasMainPy() bool {
	_, err := os.Stat(filepath.Join(m.installDir, "main.py"))
	return err == nil
}

func (m *Manager) hasVenvPython() bool {
	_, err := os.Stat(filepath.Join(m.installDir, ".venv", "bin", "python"))
	return err == nil
}

func (m *Manager) hasServiceUnit() bool {
	_, err := os.Stat(m.serviceFile)
	return err == nil
}

func (m *Manager) Installed() bool {
	return m.hasMainPy() && m.hasVenvPython() && m.hasServiceUnit()
}

func (m *Manager) InstalledBundleHash() string {
	b, err := os.ReadFile(filepath.Join(m.installDir, VersionFilename))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (m *Manager) ReadEnvMap() map[string]string {
	return ParseEnvFile(filepath.Join(m.installDir, EnvFilename))
}

func (m *Manager) readStatusJSON() RuntimeStatusFile {
	var st RuntimeStatusFile
	b, err := os.ReadFile(filepath.Join(m.installDir, "data", "status.json"))
	if err != nil {
		return st
	}
	_ = json.Unmarshal(b, &st)
	return st
}

func (m *Manager) pythonVersion(ctx context.Context) string {
	venvPy := filepath.Join(m.installDir, ".venv", "bin", "python")
	bin := "python3"
	if _, err := os.Stat(venvPy); err == nil {
		bin = venvPy
	}
	out, err := m.runner(ctx, "", bin, "--version")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (m *Manager) systemdServiceInfo(ctx context.Context) (state string, pid int, uptimeSec int64) {
	out, err := m.runner(ctx, "", "systemctl", "show", m.serviceName, "--property=ActiveState,MainPID,ActiveEnterTimestampMonotonic", "--no-pager")
	if err != nil && len(out) == 0 {
		return "inactive", 0, 0
	}
	activeState := "inactive"
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ActiveState=") {
			activeState = strings.TrimSpace(strings.TrimPrefix(line, "ActiveState="))
		} else if strings.HasPrefix(line, "MainPID=") {
			pid, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "MainPID=")))
		}
	}
	switch activeState {
	case "active":
		state = "active"
	case "failed":
		state = "failed"
	case "activating":
		state = "installing"
	default:
		state = "inactive"
	}
	return state, pid, 0
}

func (m *Manager) Status(ctx context.Context) StatusReport {
	latestHash := m.hashFn()
	hasMain := m.hasMainPy()
	hasVenv := m.hasVenvPython()
	hasUnit := m.hasServiceUnit()
	installed := hasMain && hasVenv && hasUnit
	installedHash := m.InstalledBundleHash()
	systemdOK := m.SystemdAvailable(ctx)

	envMap := m.ReadEnvMap()
	apiKey := envMap["MIXGATE_API_KEY"]
	prefix := ""
	if len(apiKey) > 14 {
		prefix = apiKey[:14] + "..."
	} else if apiKey != "" {
		prefix = "[REDACTED]"
	}
	lang := envMap["BOT_LANG"]
	if lang != "en" {
		lang = "fa"
	}

	rt := m.readStatusJSON()
	var uptimeSec int64
	if rt.Running && rt.StartedAt != "" {
		if t, err := time.Parse(time.RFC3339, rt.StartedAt); err == nil {
			d := int64(time.Since(t).Seconds())
			if d > 0 {
				uptimeSec = d
			}
		}
	}

	m.mu.Lock()
	jobRunning := m.jobRunning
	jobAction := m.jobAction
	jobStep := m.jobStep
	jobError := m.jobError
	logsCopy := make([]string, len(m.installLogs))
	copy(logsCopy, m.installLogs)
	m.mu.Unlock()

	state := "not_installed"
	pid := 0
	if jobRunning {
		state = "installing"
	} else if installed {
		if systemdOK {
			s, p, u := m.systemdServiceInfo(ctx)
			state = s
			pid = p
			if u > 0 {
				uptimeSec = u
			}
		} else if rt.Running {
			state = "active"
		} else {
			state = "inactive"
		}
	} else if jobError != "" {
		state = "failed"
	} else if hasMain || hasVenv {
		state = "incomplete"
	}

	notice := ""
	if !systemdOK {
		notice = "systemd is not available (for example inside Docker). You can still extract the bundled bot files and run /opt/mixgate-bot/.venv/bin/python /opt/mixgate-bot/main.py under your container supervisor."
	}

	return StatusReport{
		State:               state,
		Installed:           installed,
		NeedsInstall:        !installed,
		UnitInstalled:       hasUnit,
		SystemdAvailable:    systemdOK,
		SystemdNotice:       notice,
		PID:                 pid,
		UptimeSec:           uptimeSec,
		PythonVersion:       m.pythonVersion(ctx),
		InstalledBundleHash: installedHash,
		LatestBundleHash:    latestHash,
		UpdateAvailable:     installed && installedHash != "" && installedHash != latestHash,
		Config: ConfigSummary{
			BotTokenSet:      strings.TrimSpace(envMap["BOT_TOKEN"]) != "",
			AdminIDs:         envMap["ADMIN_IDS"],
			APIKeyPrefix:     prefix,
			MixGateURL:       envMap["MIXGATE_URL"],
			GeminiConfigured: strings.TrimSpace(envMap["GEMINI_API_KEY"]) != "",
			LogChannelID:     envMap["MIXGATE_LOG_CHANNEL_ID"],
			BotLang:          lang,
		},
		BotUsername:      rt.BotUsername,
		MixGateConnected: rt.MixGateConnected,
		LastError:        RedactLogs(rt.LastError),
		StatusUpdatedAt:  rt.UpdatedAt,
		JobRunning:       jobRunning,
		JobAction:        jobAction,
		JobStep:          jobStep,
		JobError:         jobError,
		InstallLogs:      logsCopy,
	}
}

func (m *Manager) runSystemctlPrivileged(ctx context.Context, args ...string) ([]byte, error) {
	directOut, directErr := m.runner(ctx, "", "systemctl", args...)
	if directErr == nil || !m.isNonRoot() {
		return directOut, directErr
	}
	bin := "systemctl"
	if resolved, err := m.lookPath("systemctl"); err == nil {
		bin = resolved
	}
	sudoArgs := append([]string{"-n", bin}, args...)
	return m.runner(ctx, "", "sudo", sudoArgs...)
}

var pyMinorVersionPattern = regexp.MustCompile(`^3\.[0-9]+$`)

func (m *Manager) detectPythonMinorVersion(ctx context.Context) string {
	out, err := m.runner(ctx, "", "python3", "-c", "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
	if err != nil {
		return ""
	}
	ver := strings.TrimSpace(string(out))
	if pyMinorVersionPattern.MatchString(ver) {
		return ver
	}
	return ""
}

func (m *Manager) ensurePythonToolchain(ctx context.Context) error {
	m.setStep("Checking Python 3 toolchain (venv & ensurepip)")
	_, pyErr := m.lookPath("python3")
	var ensureErr error
	if pyErr == nil {
		_, ensureErr = m.runner(ctx, "", "python3", "-c", "import venv, ensurepip")
	}
	if pyErr == nil && ensureErr == nil {
		m.appendLog("Python 3, venv, and ensurepip modules are ready")
		return nil
	}
	if m.isNonRoot() {
		pyMinor := ""
		if pyErr == nil {
			pyMinor = m.detectPythonMinorVersion(ctx)
		}
		if pyMinor != "" {
			return fmt.Errorf("python3-venv / ensurepip is missing (Python %s) and mixgate is running as non-root; run as root: apt-get update && apt-get install -y python3-venv python%s-venv python3-pip", pyMinor, pyMinor)
		}
		return errors.New("python3-venv / ensurepip is missing and mixgate is running as non-root; run as root: apt-get update && apt-get install -y python3-venv python3-pip")
	}

	m.setStep("Installing python3, python3-venv, and python3-pip")
	if _, err := m.lookPath("apt-get"); err == nil {
		_, _ = m.runner(ctx, "", "apt-get", "update", "-y")
		aptArgs := []string{"install", "-y", "python3", "python3-venv", "python3-pip"}
		if pyErr == nil {
			if pyMinor := m.detectPythonMinorVersion(ctx); pyMinor != "" {
				aptArgs = []string{"install", "-y", "python3", "python3-venv", "python" + pyMinor + "-venv", "python3-pip"}
			}
		}
		if out, err := m.runner(ctx, "", "apt-get", aptArgs...); err != nil {
			return fmt.Errorf("apt-get install python3-venv failed: %w (%s)", err, RedactLogs(string(out)))
		}
		if out, err := m.runner(ctx, "", "python3", "-c", "import venv, ensurepip"); err != nil {
			return fmt.Errorf("python3 ensurepip still unavailable after install: %w (%s)", err, RedactLogs(string(out)))
		}
		return nil
	}
	if _, err := m.lookPath("dnf"); err == nil {
		if out, err := m.runner(ctx, "", "dnf", "install", "-y", "python3", "python3-pip"); err != nil {
			return fmt.Errorf("dnf install python3 failed: %w (%s)", err, RedactLogs(string(out)))
		}
		return nil
	}
	if _, err := m.lookPath("yum"); err == nil {
		if out, err := m.runner(ctx, "", "yum", "install", "-y", "python3", "python3-pip"); err != nil {
			return fmt.Errorf("yum install python3 failed: %w (%s)", err, RedactLogs(string(out)))
		}
		return nil
	}
	if _, err := m.lookPath("apk"); err == nil {
		if out, err := m.runner(ctx, "", "apk", "add", "--no-cache", "python3", "py3-pip"); err != nil {
			return fmt.Errorf("apk add python3 failed: %w (%s)", err, RedactLogs(string(out)))
		}
		return nil
	}
	return errors.New("python3 / python3-venv is missing and no supported package manager (apt-get/dnf/yum/apk) was found")
}

func (m *Manager) renderUnitFile() string {
	return fmt.Sprintf(`[Unit]
Description=MixGate Sales Bot
After=network-online.target
Wants=network-online.target
ConditionPathExists=%s

[Service]
Type=simple
User=mixgate
Group=mixgate
PrivateTmp=true
ProtectHome=true
NoNewPrivileges=true
UMask=0027
WorkingDirectory=%s
EnvironmentFile=%s
ExecStart=%s %s
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1
Environment=MPLCONFIGDIR=%s

[Install]
WantedBy=multi-user.target
`,
		filepath.ToSlash(filepath.Join(m.installDir, "main.py")),
		filepath.ToSlash(m.installDir),
		filepath.ToSlash(filepath.Join(m.installDir, EnvFilename)),
		filepath.ToSlash(filepath.Join(m.installDir, ".venv", "bin", "python")),
		filepath.ToSlash(filepath.Join(m.installDir, "main.py")),
		filepath.ToSlash(filepath.Join(m.installDir, "data", ".matplotlib")),
	)
}

func (m *Manager) ensureUnitFile() (bool, error) {
	desired := m.renderUnitFile()
	if existing, err := os.ReadFile(m.serviceFile); err == nil {
		normExisting := strings.TrimSpace(strings.ReplaceAll(string(existing), "\r\n", "\n"))
		normDesired := strings.TrimSpace(strings.ReplaceAll(desired, "\r\n", "\n"))
		if normExisting == normDesired {
			return false, nil
		}
		if m.isNonRoot() {
			return false, fmt.Errorf("systemd unit %s exists with outdated configuration and mixgate is running as non-root; run 'mix' as root to refresh %s.service", m.serviceFile, m.serviceName)
		}
	} else if !os.IsNotExist(err) {
		return false, err
	} else if m.isNonRoot() {
		return false, fmt.Errorf("systemd unit %s is missing and mixgate is running as non-root; run 'mix' as root to initialize %s.service", m.serviceFile, m.serviceName)
	}

	if err := os.MkdirAll(filepath.Dir(m.serviceFile), 0o755); err != nil {
		return false, err
	}
	if err := os.WriteFile(m.serviceFile, []byte(desired), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

func (m *Manager) writeVersionMarker() error {
	return os.WriteFile(filepath.Join(m.installDir, VersionFilename), []byte(m.hashFn()+"\n"), 0o644)
}

func (m *Manager) validateManagerPaths() error {
	if strings.ContainsAny(m.installDir, "\r\n\x00") || strings.ContainsAny(m.serviceFile, "\r\n\x00") || !serviceNameCheck.MatchString(m.serviceName) {
		return fmt.Errorf("%w: unsafe bot service configuration", ErrUnsafePath)
	}
	return nil
}

func (m *Manager) jobInProgress() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.jobRunning
}

func (m *Manager) StartInstall(cfg InstallConfig) error {
	if err := m.validateManagerPaths(); err != nil {
		return err
	}
	validated, err := ValidateInstallConfig(cfg, true)
	if err != nil {
		return err
	}
	if !m.tryBeginJob("install") {
		return ErrJobInProgress
	}
	go m.runInstallJob(validated)
	return nil
}

func (m *Manager) runInstallJob(cfg InstallConfig) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	var jobErr error
	defer func() {
		m.endJob(jobErr)
	}()

	if err := m.ensurePythonToolchain(ctx); err != nil {
		jobErr = err
		m.appendLog("ERROR: " + err.Error())
		return
	}

	if m.SystemdAvailable(ctx) && m.isNonRoot() {
		if _, err := m.ensureUnitFile(); err != nil {
			jobErr = err
			m.appendLog("ERROR: " + err.Error())
			return
		}
	}

	m.setStep("Extracting bundled bot files into " + m.installDir)
	if err := m.extractFn(m.installDir); err != nil {
		jobErr = fmt.Errorf("extract bot bundle: %w", err)
		m.appendLog("ERROR: " + jobErr.Error())
		return
	}
	_ = os.MkdirAll(filepath.Join(m.installDir, "data", ".matplotlib"), 0o755)

	m.setStep("Creating Python virtual environment")
	venvDir := filepath.Join(m.installDir, ".venv")
	if err := os.RemoveAll(venvDir); err != nil {
		jobErr = fmt.Errorf("clean stale venv failed: %w", err)
		m.appendLog("ERROR: " + jobErr.Error())
		return
	}
	if out, err := m.runner(ctx, m.installDir, "python3", "-m", "venv", venvDir); err != nil {
		_ = os.RemoveAll(venvDir)
		jobErr = fmt.Errorf("create venv failed: %w (%s)", err, RedactLogs(string(out)))
		m.appendLog("ERROR: " + jobErr.Error())
		return
	}

	pipBin := filepath.Join(venvDir, "bin", "pip")
	if _, err := os.Stat(pipBin); err != nil {
		_ = os.RemoveAll(venvDir)
		jobErr = fmt.Errorf("python virtual environment is missing pip (%s); install python3-venv as root: apt-get update && apt-get install -y python3-venv python3-pip", pipBin)
		m.appendLog("ERROR: " + jobErr.Error())
		return
	}
	m.setStep("Upgrading pip and installing Python requirements")
	_, _ = m.runner(ctx, m.installDir, pipBin, "install", "--upgrade", "pip")
	reqFile := filepath.Join(m.installDir, "requirements.txt")
	if out, err := m.runner(ctx, m.installDir, pipBin, "install", "-r", reqFile); err != nil {
		jobErr = fmt.Errorf("pip install failed: %w (%s)", err, RedactLogs(string(out)))
		m.appendLog("ERROR: " + jobErr.Error())
		return
	}

	m.setStep("Writing bot environment configuration (0600)")
	if err := WriteEnvAtomic(filepath.Join(m.installDir, EnvFilename), cfg); err != nil {
		jobErr = fmt.Errorf("write .env failed: %w", err)
		m.appendLog("ERROR: " + jobErr.Error())
		return
	}
	if err := m.writeVersionMarker(); err != nil {
		jobErr = fmt.Errorf("write version marker failed: %w", err)
		m.appendLog("ERROR: " + jobErr.Error())
		return
	}

	if m.SystemdAvailable(ctx) {
		m.setStep("Configuring and starting " + m.serviceName + ".service")
		unitChanged, err := m.ensureUnitFile()
		if err != nil {
			jobErr = fmt.Errorf("systemd unit check failed: %w", err)
			m.appendLog("ERROR: " + jobErr.Error())
			return
		}
		if unitChanged {
			if out, err := m.runSystemctlPrivileged(ctx, "daemon-reload"); err != nil {
				jobErr = fmt.Errorf("systemctl daemon-reload failed: %w (%s)", err, RedactLogs(string(out)))
				m.appendLog("ERROR: " + jobErr.Error())
				return
			}
		} else {
			m.appendLog("Pre-installed " + m.serviceName + ".service verified")
		}
		if out, err := m.runSystemctlPrivileged(ctx, "enable", m.serviceName); err != nil {
			jobErr = fmt.Errorf("systemctl enable failed: %w (%s)", err, RedactLogs(string(out)))
			m.appendLog("ERROR: " + jobErr.Error())
			return
		}
		if out, err := m.runSystemctlPrivileged(ctx, "restart", m.serviceName); err != nil {
			jobErr = fmt.Errorf("systemctl start failed: %w (%s)", err, RedactLogs(string(out)))
			m.appendLog("ERROR: " + jobErr.Error())
			return
		}
		m.appendLog("Bot service started successfully")
	} else {
		m.appendLog("systemd unavailable; bundled bot files and .venv are ready in " + m.installDir)
	}
}

func (m *Manager) UpdateConfig(ctx context.Context, next InstallConfig) error {
	if err := m.validateManagerPaths(); err != nil {
		return err
	}
	if m.jobInProgress() {
		return ErrJobInProgress
	}
	existing := m.ReadEnvMap()
	if strings.TrimSpace(next.BotToken) == "" {
		next.BotToken = existing["BOT_TOKEN"]
	}
	if strings.TrimSpace(next.AdminIDs) == "" {
		next.AdminIDs = existing["ADMIN_IDS"]
	}
	if strings.TrimSpace(next.MixGateURL) == "" {
		next.MixGateURL = existing["MIXGATE_URL"]
	}
	if strings.TrimSpace(next.MixGateAPIKey) == "" {
		next.MixGateAPIKey = existing["MIXGATE_API_KEY"]
	}
	if strings.TrimSpace(next.MixGateCACert) == "" {
		next.MixGateCACert = existing["MIXGATE_CA_CERT"]
	}
	if strings.TrimSpace(next.MixGateCertFingerprint) == "" {
		next.MixGateCertFingerprint = existing["MIXGATE_CERT_FINGERPRINT"]
	}
	if strings.TrimSpace(next.GeminiAPIKey) == "" {
		next.GeminiAPIKey = existing["GEMINI_API_KEY"]
	}
	if strings.TrimSpace(next.BotLang) == "" {
		next.BotLang = existing["BOT_LANG"]
	}
	validated, err := ValidateInstallConfig(next, true)
	if err != nil {
		return err
	}
	envPath := filepath.Join(m.installDir, EnvFilename)
	previousEnv, previousErr := os.ReadFile(envPath)
	hadPreviousEnv := previousErr == nil
	if err := WriteEnvAtomic(envPath, validated); err != nil {
		return err
	}
	if m.SystemdAvailable(ctx) {
		if out, err := m.runSystemctlPrivileged(ctx, "restart", m.serviceName); err != nil {
			if hadPreviousEnv {
				tmpPath := envPath + ".rollback"
				if writeErr := os.WriteFile(tmpPath, previousEnv, 0o600); writeErr == nil {
					_ = os.Rename(tmpPath, envPath)
				}
			}
			return fmt.Errorf("systemctl restart failed: %w (%s)", err, RedactLogs(string(out)))
		}
	}
	return nil
}

func (m *Manager) StartUpdate() error {
	if err := m.validateManagerPaths(); err != nil {
		return err
	}
	if !m.Installed() {
		return errors.New("bot is not installed")
	}
	if !m.tryBeginJob("update") {
		return ErrJobInProgress
	}
	go m.runUpdateJob()
	return nil
}

func (m *Manager) runUpdateJob() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	var jobErr error
	defer func() {
		m.endJob(jobErr)
	}()

	m.setStep("Extracting updated bundled bot files (preserving .env and data/)")
	if err := m.extractFn(m.installDir); err != nil {
		jobErr = fmt.Errorf("extract updated bundle: %w", err)
		m.appendLog("ERROR: " + jobErr.Error())
		return
	}
	_ = os.MkdirAll(filepath.Join(m.installDir, "data", ".matplotlib"), 0o755)

	pipBin := filepath.Join(m.installDir, ".venv", "bin", "pip")
	reqFile := filepath.Join(m.installDir, "requirements.txt")
	if _, err := os.Stat(pipBin); err == nil {
		m.setStep("Updating Python dependencies")
		if out, err := m.runner(ctx, m.installDir, pipBin, "install", "-r", reqFile); err != nil {
			jobErr = fmt.Errorf("pip install failed: %w (%s)", err, RedactLogs(string(out)))
			m.appendLog("ERROR: " + jobErr.Error())
			return
		}
	}

	if err := m.writeVersionMarker(); err != nil {
		jobErr = fmt.Errorf("write version marker failed: %w", err)
		m.appendLog("ERROR: " + jobErr.Error())
		return
	}

	if m.SystemdAvailable(ctx) {
		m.setStep("Restarting " + m.serviceName + ".service")
		if out, err := m.runSystemctlPrivileged(ctx, "restart", m.serviceName); err != nil {
			jobErr = fmt.Errorf("systemctl restart failed: %w (%s)", err, RedactLogs(string(out)))
			m.appendLog("ERROR: " + jobErr.Error())
			return
		}
	}
	m.appendLog("Bot updated to bundled version " + m.hashFn())
}

func (m *Manager) ServiceAction(ctx context.Context, action string) error {
	if err := m.validateManagerPaths(); err != nil {
		return err
	}
	if m.jobInProgress() {
		return ErrJobInProgress
	}
	switch action {
	case "start", "stop", "restart":
		if !m.SystemdAvailable(ctx) {
			return ErrNoSystemd
		}
		if (action == "start" || action == "restart") && !m.hasServiceUnit() {
			return fmt.Errorf("systemd unit %s is missing; run bot installation first", m.serviceFile)
		}
		if out, err := m.runSystemctlPrivileged(ctx, action, m.serviceName); err != nil {
			return fmt.Errorf("systemctl %s failed: %w (%s)", action, err, RedactLogs(string(out)))
		}
		return nil
	default:
		return fmt.Errorf("unsupported service action: %s", action)
	}
}

func isSafeUninstallDir(dir string) bool {
	cleaned := filepath.Clean(dir)
	if cleaned == "/" || cleaned == "." || cleaned == ".." || len(cleaned) < 5 {
		return false
	}
	base := filepath.Base(cleaned)
	return strings.Contains(strings.ToLower(base), "mixgate-bot") || strings.Contains(strings.ToLower(cleaned), "mixgate-bot")
}

func (m *Manager) Uninstall(ctx context.Context, keepData bool) error {
	if err := m.validateManagerPaths(); err != nil {
		return err
	}
	if m.jobInProgress() {
		return ErrJobInProgress
	}
	if !isSafeUninstallDir(m.installDir) {
		return fmt.Errorf("%w: refusing to remove %q", ErrUnsafePath, m.installDir)
	}
	if m.SystemdAvailable(ctx) {
		_, _ = m.runSystemctlPrivileged(ctx, "stop", m.serviceName)
		_, _ = m.runSystemctlPrivileged(ctx, "disable", m.serviceName)
		if err := os.Remove(m.serviceFile); err != nil && !os.IsNotExist(err) {
			return err
		}
		if out, err := m.runSystemctlPrivileged(ctx, "daemon-reload"); err != nil {
			return fmt.Errorf("systemctl daemon-reload failed: %w (%s)", err, RedactLogs(string(out)))
		}
	}

	if !keepData {
		if err := os.RemoveAll(m.installDir); err == nil {
			return nil
		}
		entries, readErr := os.ReadDir(m.installDir)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				return nil
			}
			return readErr
		}
		for _, entry := range entries {
			if err := os.RemoveAll(filepath.Join(m.installDir, entry.Name())); err != nil {
				return err
			}
		}
		return nil
	}

	entries, err := os.ReadDir(m.installDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, entry := range entries {
		if entry.Name() == "data" {
			continue
		}
		if err := os.RemoveAll(filepath.Join(m.installDir, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) ReadLogs(ctx context.Context, lines int) ([]string, error) {
	if err := m.validateManagerPaths(); err != nil {
		return nil, err
	}
	if lines < 1 {
		lines = 100
	}
	if lines > 500 {
		lines = 500
	}
	if !m.SystemdAvailable(ctx) {
		return []string{}, ErrNoSystemd
	}
	out, err := m.runner(ctx, "", "journalctl", "-u", m.serviceName, "-n", strconv.Itoa(lines), "--no-pager")
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("journalctl failed: %w", err)
	}
	envMap := m.ReadEnvMap()
	redacted := RedactLogs(string(out), envMap["BOT_TOKEN"], envMap["MIXGATE_API_KEY"], envMap["GEMINI_API_KEY"])
	rawLines := strings.Split(strings.TrimRight(redacted, "\n"), "\n")
	res := make([]string, 0, len(rawLines))
	for _, l := range rawLines {
		res = append(res, strings.TrimRight(l, "\r"))
	}
	return res, nil
}
