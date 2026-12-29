//go:build linux

package wg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type execCommandRunner struct{}

func (execCommandRunner) Run(name string, args ...string) error {
	binPath, err := exec.LookPath(name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

type trackedNAT struct {
	bin   string
	rules []IPTablesRule
}

type LinuxDriver struct {
	mu           sync.Mutex
	appliedNAT   map[string]trackedNAT
	runner       CommandRunner
	linkByName   func(string) (netlink.Link, error)
	linkDel      func(netlink.Link) error
	writeFile    func(string, []byte, os.FileMode) error
	detectEgress func(bool) (string, error)
}

func (d *LinuxDriver) commandRunner() CommandRunner {
	if d.runner != nil {
		return d.runner
	}
	return execCommandRunner{}
}

func (d *LinuxDriver) lookupLink(name string) (netlink.Link, error) {
	if d.linkByName != nil {
		return d.linkByName(name)
	}
	return netlink.LinkByName(name)
}

func (d *LinuxDriver) deleteLink(link netlink.Link) error {
	if d.linkDel != nil {
		return d.linkDel(link)
	}
	return netlink.LinkDel(link)
}

func (d *LinuxDriver) writeProcFile(path string, data []byte) error {
	if d.writeFile != nil {
		return d.writeFile(path, data, 0o644)
	}
	return os.WriteFile(path, data, 0o644)
}

func (d *LinuxDriver) egressInterface(isIPv6 bool) (string, error) {
	if d.detectEgress != nil {
		return d.detectEgress(isIPv6)
	}
	return detectDefaultEgressInterface(isIPv6)
}

func isLinkNotFound(err error) bool {
	var notFound netlink.LinkNotFoundError
	return errors.As(err, &notFound)
}

func NewDefaultDriver() Driver {
	return &LinuxDriver{
		appliedNAT: make(map[string]trackedNAT),
	}
}

func (d *LinuxDriver) ReconcileInterface(spec InterfaceSpec) error {
	if err := ValidateInterfaceName(spec.InterfaceName); err != nil {
		return err
	}
	privKey, err := wgtypes.ParseKey(spec.PrivateKey)
	if err != nil {
		return fmt.Errorf("parse wg private key for %s: %w", spec.InterfaceName, err)
	}
	peerConfigs := make([]wgtypes.PeerConfig, 0, len(spec.Peers))
	for _, peer := range spec.Peers {
		pubKey, err := wgtypes.ParseKey(peer.PublicKey)
		if err != nil {
			return fmt.Errorf("parse wg peer public key for client %d on %s: %w", peer.ClientID, spec.InterfaceName, err)
		}
		if len(peer.AllowedIPs) == 0 {
			return fmt.Errorf("wg peer for client %d on %s has no allowed ips", peer.ClientID, spec.InterfaceName)
		}
		allowed := make([]net.IPNet, 0, len(peer.AllowedIPs))
		for _, cidr := range peer.AllowedIPs {
			_, ipNet, parseErr := net.ParseCIDR(cidr)
			if parseErr != nil || ipNet == nil {
				return fmt.Errorf("parse wg peer allowed ip %q for client %d on %s: %w", cidr, peer.ClientID, spec.InterfaceName, parseErr)
			}
			allowed = append(allowed, *ipNet)
		}
		pc := wgtypes.PeerConfig{
			PublicKey:         pubKey,
			ReplaceAllowedIPs: true,
			AllowedIPs:        allowed,
		}
		if peer.PresharedKey != "" {
			psk, pskErr := wgtypes.ParseKey(peer.PresharedKey)
			if pskErr != nil {
				return fmt.Errorf("parse wg peer preshared key for client %d on %s: %w", peer.ClientID, spec.InterfaceName, pskErr)
			}
			pc.PresharedKey = &psk
		}
		peerConfigs = append(peerConfigs, pc)
	}
	var addr *netlink.Addr
	if spec.AddressCIDR != "" {
		parsed, err := netlink.ParseAddr(spec.AddressCIDR)
		if err != nil {
			return fmt.Errorf("parse cidr %s: %w", spec.AddressCIDR, err)
		}
		addr = parsed
	}

	link, err := d.lookupLink(spec.InterfaceName)
	if err != nil {
		if !isLinkNotFound(err) {
			return fmt.Errorf("lookup wg interface %s: %w", spec.InterfaceName, err)
		}
		la := netlink.NewLinkAttrs()
		la.Name = spec.InterfaceName
		la.MTU = spec.MTU
		wgLink := &netlink.Wireguard{LinkAttrs: la}
		if addErr := netlink.LinkAdd(wgLink); addErr != nil {
			return fmt.Errorf("create wg interface %s: %w", spec.InterfaceName, addErr)
		}
		link, err = d.lookupLink(spec.InterfaceName)
		if err != nil {
			return fmt.Errorf("lookup created wg interface %s: %w", spec.InterfaceName, err)
		}
	}

	if spec.MTU > 0 && link.Attrs().MTU != spec.MTU {
		if err := netlink.LinkSetMTU(link, spec.MTU); err != nil {
			return fmt.Errorf("set mtu on %s: %w", spec.InterfaceName, err)
		}
	}

	if addr != nil {
		existingAddrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
		if err != nil {
			return fmt.Errorf("list addresses on %s: %w", spec.InterfaceName, err)
		}
		hasAddr := false
		for _, ea := range existingAddrs {
			if ea.IPNet.String() == addr.IPNet.String() {
				hasAddr = true
				break
			}
		}
		if !hasAddr {
			if err := netlink.AddrReplace(link, addr); err != nil {
				return fmt.Errorf("assign addr %s to %s: %w", spec.AddressCIDR, spec.InterfaceName, err)
			}
		}
	}

	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring up %s: %w", spec.InterfaceName, err)
	}

	client, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("open wgctrl client: %w", err)
	}
	defer client.Close()

	listenPort := spec.ListenPort
	cfg := wgtypes.Config{
		PrivateKey:   &privKey,
		ListenPort:   &listenPort,
		ReplacePeers: true,
		Peers:        peerConfigs,
	}
	if err := client.ConfigureDevice(spec.InterfaceName, cfg); err != nil {
		return fmt.Errorf("configure wg device %s: %w", spec.InterfaceName, err)
	}

	if err := d.configureNATAndForwarding(spec); err != nil {
		return fmt.Errorf("configure wg nat on %s: %w", spec.InterfaceName, err)
	}
	return nil
}

func (d *LinuxDriver) configureNATAndForwarding(spec InterfaceSpec) error {
	if err := d.writeProcFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n")); err != nil {
		return fmt.Errorf("enable ipv4 ip_forward: %w", err)
	}
	if spec.AddressCIDR == "" {
		return nil
	}
	_, isIPv6, err := NormalizeSubnetCIDR(spec.AddressCIDR)
	if err != nil {
		return err
	}
	if isIPv6 {
		if err := d.writeProcFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1\n")); err != nil {
			return fmt.Errorf("enable ipv6 forwarding: %w", err)
		}
	}

	wanIface, err := d.egressInterface(isIPv6)
	if err != nil {
		return fmt.Errorf("detect default egress interface: %w", err)
	}
	rules, _, err := BuildNATRules(spec.InterfaceName, spec.AddressCIDR, wanIface)
	if err != nil {
		return err
	}
	bin := "iptables"
	if isIPv6 {
		bin = "ip6tables"
	}

	runner := d.commandRunner()
	d.mu.Lock()
	if d.appliedNAT == nil {
		d.appliedNAT = make(map[string]trackedNAT)
	}
	prev, exists := d.appliedNAT[spec.InterfaceName]
	d.mu.Unlock()
	if exists && (prev.bin != bin || !natRulesEqual(prev.rules, rules)) {
		if err := RemoveNATRules(runner, prev.bin, prev.rules); err != nil {
			return fmt.Errorf("remove previous wg nat rules on %s: %w", spec.InterfaceName, err)
		}
	}

	d.mu.Lock()
	d.appliedNAT[spec.InterfaceName] = trackedNAT{bin: bin, rules: rules}
	d.mu.Unlock()

	if err := ApplyNATRules(runner, bin, rules); err != nil {
		return err
	}
	return nil
}

func detectDefaultEgressInterface(isIPv6 bool) (string, error) {
	family := netlink.FAMILY_V4
	if isIPv6 {
		family = netlink.FAMILY_V6
	}
	routes, err := netlink.RouteList(nil, family)
	if err != nil {
		return "", err
	}
	for _, r := range routes {
		if isDefaultRoute(r.Dst) && r.LinkIndex > 0 {
			link, lErr := netlink.LinkByIndex(r.LinkIndex)
			if lErr == nil && link != nil && link.Attrs() != nil {
				name := strings.TrimSpace(link.Attrs().Name)
				if name != "" && name != "lo" {
					return name, nil
				}
			}
		}
	}
	return "", fmt.Errorf("no default route found")
}

func isDefaultRoute(dst *net.IPNet) bool {
	if dst == nil {
		return true
	}
	ones, _ := dst.Mask.Size()
	return ones == 0
}

func (d *LinuxDriver) RemoveInterface(name string) error {
	d.mu.Lock()
	prev, exists := d.appliedNAT[name]
	d.mu.Unlock()

	if exists {
		if err := RemoveNATRules(d.commandRunner(), prev.bin, prev.rules); err != nil {
			return fmt.Errorf("remove wg nat rules on %s: %w", name, err)
		}
	}

	link, err := d.lookupLink(name)
	if err != nil {
		if isLinkNotFound(err) {
			d.mu.Lock()
			delete(d.appliedNAT, name)
			d.mu.Unlock()
			return nil
		}
		return fmt.Errorf("lookup wg interface %s for removal: %w", name, err)
	}
	if err := d.deleteLink(link); err != nil {
		return fmt.Errorf("delete wg interface %s: %w", name, err)
	}
	d.mu.Lock()
	delete(d.appliedNAT, name)
	d.mu.Unlock()
	return nil
}

func (d *LinuxDriver) ListPeers(ifaceName string) ([]PeerObservation, error) {
	client, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer client.Close()

	dev, err := client.Device(ifaceName)
	if err != nil {
		return nil, err
	}

	out := make([]PeerObservation, 0, len(dev.Peers))
	for _, p := range dev.Peers {
		endpointIP := ""
		if p.Endpoint != nil && p.Endpoint.IP != nil {
			endpointIP = p.Endpoint.IP.String()
		}
		out = append(out, PeerObservation{
			PublicKey:     p.PublicKey.String(),
			RxBytes:       p.ReceiveBytes,
			TxBytes:       p.TransmitBytes,
			LastHandshake: p.LastHandshakeTime,
			EndpointIP:    endpointIP,
		})
	}
	return out, nil
}
