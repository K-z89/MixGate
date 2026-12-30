package external

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const (
	capNetAdminBit = 12
	capNetRawBit   = 13
)

func parseCapEff(status string) (uint64, bool) {
	for _, line := range strings.Split(status, "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		v, err := strconv.ParseUint(raw, 16, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}
	return 0, false
}

func CheckUDP2RawPreflight() error {
	if os.Geteuid() != 0 {
		raw, err := os.ReadFile("/proc/self/status")
		if err != nil {
			return fmt.Errorf("udp2raw FakeTCP needs root or CAP_NET_RAW plus CAP_NET_ADMIN; agent is not root and capabilities could not be verified")
		}
		capEff, ok := parseCapEff(string(raw))
		if !ok || capEff&(1<<capNetRawBit) == 0 || capEff&(1<<capNetAdminBit) == 0 {
			return fmt.Errorf("udp2raw FakeTCP needs root or CAP_NET_RAW plus CAP_NET_ADMIN (raw socket plus iptables RST-drop rule); run the agent as root or add AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN to the agent service, then restart the tunnel")
		}
	}
	if _, err := exec.LookPath("iptables"); err != nil {
		if _, nftErr := exec.LookPath("iptables-nft"); nftErr != nil {
			return fmt.Errorf("udp2raw FakeTCP requires iptables for its RST-drop rule; install it (apt install iptables / dnf install iptables) on this server, then restart the tunnel")
		}
	}
	return nil
}
