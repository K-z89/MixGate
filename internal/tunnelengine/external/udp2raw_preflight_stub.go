//go:build !linux

package external

import "errors"

func CheckUDP2RawPreflight() error {
	return errors.New("udp2raw FakeTCP requires a Linux server with root or CAP_NET_RAW plus CAP_NET_ADMIN and iptables")
}
