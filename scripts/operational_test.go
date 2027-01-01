package scripts

import (
	"os"
	"strings"
	"testing"
)

func readScript(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(raw)
}

func requireContains(t *testing.T, name string, body string, needles ...string) {
	t.Helper()
	for _, needle := range needles {
		if !strings.Contains(body, needle) {
			t.Errorf("%s missing %q", name, needle)
		}
	}
}

func requireNotContains(t *testing.T, name string, body string, needles ...string) {
	t.Helper()
	for _, needle := range needles {
		if strings.Contains(body, needle) {
			t.Errorf("%s must not contain %q", name, needle)
		}
	}
}

func TestMenuGuardsRequireEnrolledUnit(t *testing.T) {
	for _, name := range []string{"node_mix_menu.sh", "mixel_menu.sh"} {
		body := readScript(t, name)
		requireContains(t, name, body,
			"require_service_unit() {",
			`systemctl cat "${SERVICE_NAME}" >/dev/null 2>&1`,
			"Node is not enrolled yet; run the bootstrap command from Master",
		)
		if got := strings.Count(body, "require_service_unit || return 0"); got != 3 {
			t.Errorf("%s guard call sites = %d, want 3 for update, toggle and restart", name, got)
		}
		updateIdx := strings.Index(body, "option_update_sync() {")
		guardIdx := strings.Index(body, "require_service_unit || return 0")
		downloadIdx := strings.Index(body[updateIdx:], "curl -fsSL") + updateIdx
		if updateIdx < 0 || guardIdx < updateIdx || downloadIdx < guardIdx {
			t.Errorf("%s update guard must run before any download or rollback path", name)
		}
	}
}

func TestNodeDataDirStandardizedWithLegacyFallback(t *testing.T) {
	install := readScript(t, "install.sh")
	requireContains(t, "install.sh", install,
		`NODE_DATA_DIR="/var/lib/mixgate/node_mix"`,
		`NODE_LEGACY_CRED_DIR="/etc/mixgate/node_mix"`,
		`[[ -f "${NODE_LEGACY_CRED_DIR}/agent.json" ]]`,
		`NODE_CRED_DIR="$(resolve_node_data_dir)"`,
		"run --data-dir ${NODE_CRED_DIR}",
	)
	menu := readScript(t, "node_mix_menu.sh")
	requireContains(t, "node_mix_menu.sh", menu,
		`[[ -f "/etc/mixgate/node_mix/agent.json" ]]`,
		`DATA_DIR="/etc/mixgate/node_mix"`,
		`DATA_DIR="/var/lib/mixgate/node_mix"`,
	)
	mix := readScript(t, "mix.sh")
	requireContains(t, "mix.sh", mix,
		`NODE_DATA_DIR="/var/lib/mixgate/node_mix"`,
		`NODE_LEGACY_CRED_DIR="/etc/mixgate/node_mix"`,
		"resolve_local_node_data_dir() {",
		"ensure_local_node_unit_data_dir() {",
	)
}

func TestMixUninstallRemovesEverythingThenDaemonReload(t *testing.T) {
	mix := readScript(t, "mix.sh")
	start := strings.Index(mix, "option_uninstall() {")
	end := strings.Index(mix, "option_bbr_manager() {")
	if start < 0 || end <= start {
		t.Fatalf("option_uninstall bounds not found")
	}
	body := mix[start:end]
	requireContains(t, "mix.sh option_uninstall", body,
		"systemctl stop mixgate-bot.service",
		"systemctl stop node_mix.service",
		"rm -f /etc/systemd/system/mixgate-bot.service",
		"rm -f /etc/systemd/system/node_mix.service",
		"rm -f /etc/systemd/system/mixgate.service",
		"rm -f /usr/local/bin/node_mix\n",
		"rm -f /usr/local/bin/node_mix-bin",
		"rm -rf /var/lib/mixgate/node_mix",
		"rm -rf /etc/mixgate",
		"systemctl daemon-reload",
	)
	reloadIdx := strings.LastIndex(body, "systemctl daemon-reload")
	for _, removal := range []string{
		"rm -f /etc/systemd/system/mixgate-bot.service",
		"rm -f /etc/systemd/system/node_mix.service",
		"rm -f /etc/systemd/system/mixgate.service",
		"rm -f /usr/local/bin/node_mix-bin",
		"rm -rf /var/lib/mixgate/node_mix",
		"rm -rf /etc/mixgate",
	} {
		if idx := strings.Index(body, removal); idx < 0 || idx > reloadIdx {
			t.Errorf("daemon-reload must follow removal %q", removal)
		}
	}
}

func TestInstallRandomControlPortNotHardcoded(t *testing.T) {
	install := readScript(t, "install.sh")
	requireNotContains(t, "install.sh", install,
		"MIXGATE_CONTROL_PORT=2083",
		"Control Port : 2083",
	)
	requireContains(t, "install.sh", install,
		"MIXGATE_CONTROL_PORT=${CONTROL_PORT}",
		`CONTROL_PORT="$(pick_random_port "${PANEL_PORT}" "${SUB_PORT}")"`,
		"% 50001 + 10000",
		"ss -tln",
		"--control-port",
		`CONTROL_PORT_OVERRIDE="${MIXGATE_CONTROL_PORT:-}"`,
		"existing_control_port() {",
		`sync_local_agent_control_port "${CONTROL_PORT}"`,
		`MIXGATE_CONTROL_PORT="${CONTROL_PORT}" "${BIN_PATH}" "${enroll_args[@]}"`,
		"allow_control_port_firewall() {",
	)
}

func TestMixChangeControlPortOption(t *testing.T) {
	mix := readScript(t, "mix.sh")
	requireContains(t, "mix.sh", mix,
		"option_change_control_port() {",
		"22) Change Control Port (mTLS)",
		"22) option_change_control_port ;;",
		`set_env_value "${ENV_FILE}" "MIXGATE_CONTROL_PORT" "${new_port}"`,
		`sync_local_agent_control_port "${new_port}"`,
		`update_control_port_firewall "${current_port}" "${new_port}"`,
		`pick_random_port "${panel_port}" "${sub_port}" "${current_port}"`,
		"validate_new_port_input",
		"systemctl restart node_mix.service",
		"re-run the bootstrap command from Master on each remote node",
	)
	requireNotContains(t, "mix.sh", mix,
		"ctrl_port:-2083",
		"echo '2083'",
	)
	for _, kept := range []string{
		" 1) Show Panel URL & Access Info",
		"14) Uninstall Panel",
		"21) Network Speedtest (Ookla / LibreSpeed)",
	} {
		requireContains(t, "mix.sh", mix, kept)
	}
}

func TestMixResetDatabaseOption(t *testing.T) {
	mix := readScript(t, "mix.sh")
	requireContains(t, "mix.sh", mix,
		"option_reset_database() {",
		"24) Reset Panel Database to Fresh Install (Danger Zone)",
		"24) option_reset_database ;;",
		"Select an option [0-24]: ",
		`run_master_cli reset-db --confirm "RESET DATABASE"`,
		"wallet.db",
		"nodes must be re-enrolled",
	)
	start := strings.Index(mix, "option_reset_database() {")
	end := strings.Index(mix, "option_toggle_service() {")
	if start < 0 || end <= start {
		t.Fatalf("option_reset_database bounds not found")
	}
	body := mix[start:end]
	confirmIdx := strings.Index(body, `read -r -p "Type RESET DATABASE to confirm: " confirm`)
	stopIdx := strings.Index(body, `systemctl stop "${SERVICE_NAME}"`)
	resetIdx := strings.Index(body, `run_master_cli reset-db --confirm "RESET DATABASE"`)
	startIdx := strings.LastIndex(body, `systemctl start "${SERVICE_NAME}"`)
	if confirmIdx < 0 || stopIdx < 0 || resetIdx < 0 || startIdx < 0 {
		t.Fatalf("option_reset_database missing confirm/stop/reset/start steps")
	}
	if !(confirmIdx < stopIdx && stopIdx < resetIdx && resetIdx < startIdx) {
		t.Errorf("option_reset_database order must be confirm -> stop -> reset-db -> start")
	}
	requireContains(t, "mix.sh option_reset_database", body,
		`if [[ "${confirm}" != "RESET DATABASE" ]]`,
		"Database reset cancelled.",
		"Restarted ${SERVICE_NAME} with the previous database state.",
		"Save the new initial super-admin credentials shown above.",
	)
}
