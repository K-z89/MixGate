package wg

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

type IPTablesRule struct {
	Table string
	Chain string
	Spec  []string
}

func (r IPTablesRule) CheckArgs() []string {
	return r.buildArgs("-C")
}

func (r IPTablesRule) AddArgs() []string {
	return r.buildArgs("-A")
}

func (r IPTablesRule) DeleteArgs() []string {
	return r.buildArgs("-D")
}

func (r IPTablesRule) buildArgs(op string) []string {
	args := make([]string, 0, len(r.Spec)+4)
	if r.Table != "" {
		args = append(args, "-t", r.Table)
	}
	args = append(args, op, r.Chain)
	args = append(args, r.Spec...)
	return args
}

type CommandRunner interface {
	Run(name string, args ...string) error
}

func ValidateInterfaceName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || len(trimmed) > 15 {
		return fmt.Errorf("invalid interface name length: %q", name)
	}
	if trimmed[0] == '-' {
		return fmt.Errorf("interface name must not start with dash: %q", name)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			return fmt.Errorf("invalid character in interface name: %q", name)
		}
	}
	return nil
}

func NormalizeSubnetCIDR(addrCIDR string) (string, bool, error) {
	ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(addrCIDR))
	if err != nil || ipNet == nil {
		return "", false, fmt.Errorf("invalid subnet cidr %q", addrCIDR)
	}
	return ipNet.String(), ip.To4() == nil, nil
}

func BuildNATRules(wgIface, addrCIDR, wanIface string) ([]IPTablesRule, bool, error) {
	if err := ValidateInterfaceName(wgIface); err != nil {
		return nil, false, err
	}
	if err := ValidateInterfaceName(wanIface); err != nil {
		return nil, false, err
	}
	subnet, isIPv6, err := NormalizeSubnetCIDR(addrCIDR)
	if err != nil {
		return nil, false, err
	}
	owner := []string{"-m", "comment", "--comment", "mixgate-wg:" + wgIface}
	withOwner := func(match []string, target ...string) []string {
		out := make([]string, 0, len(match)+len(owner)+len(target))
		out = append(out, match...)
		out = append(out, owner...)
		out = append(out, target...)
		return out
	}
	rules := []IPTablesRule{
		{
			Table: "nat",
			Chain: "POSTROUTING",
			Spec:  withOwner([]string{"-s", subnet, "-o", wanIface}, "-j", "MASQUERADE"),
		},
		{
			Table: "",
			Chain: "FORWARD",
			Spec:  withOwner([]string{"-i", wgIface}, "-j", "ACCEPT"),
		},
		{
			Table: "",
			Chain: "FORWARD",
			Spec:  withOwner([]string{"-o", wgIface, "-m", "state", "--state", "RELATED,ESTABLISHED"}, "-j", "ACCEPT"),
		},
		{
			Table: "mangle",
			Chain: "FORWARD",
			Spec:  withOwner([]string{"-i", wgIface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN"}, "-j", "TCPMSS", "--clamp-mss-to-pmtu"),
		},
	}
	return rules, isIPv6, nil
}

func isNATRuleNotFound(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "does a matching rule exist") ||
		strings.Contains(msg, "no chain/target/match") ||
		strings.Contains(msg, "rule not found") ||
		strings.Contains(msg, "bad rule")
}

func natRulesEqual(a, b []IPTablesRule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Table != b[i].Table || a[i].Chain != b[i].Chain || len(a[i].Spec) != len(b[i].Spec) {
			return false
		}
		for j := range a[i].Spec {
			if a[i].Spec[j] != b[i].Spec[j] {
				return false
			}
		}
	}
	return true
}

func ApplyNATRules(runner CommandRunner, bin string, rules []IPTablesRule) error {
	if bin == "" {
		bin = "iptables"
	}
	for _, r := range rules {
		if err := runner.Run(bin, r.CheckArgs()...); err == nil {
			continue
		} else if !isNATRuleNotFound(err) {
			return fmt.Errorf("check %s %s: %w", bin, strings.Join(r.CheckArgs(), " "), err)
		}
		if err := runner.Run(bin, r.AddArgs()...); err != nil {
			return fmt.Errorf("%s %s: %w", bin, strings.Join(r.AddArgs(), " "), err)
		}
	}
	return nil
}

func RemoveNATRules(runner CommandRunner, bin string, rules []IPTablesRule) error {
	if bin == "" {
		bin = "iptables"
	}
	var errs []error
	for i := len(rules) - 1; i >= 0; i-- {
		r := rules[i]
		if err := runner.Run(bin, r.CheckArgs()...); err != nil {
			if isNATRuleNotFound(err) {
				continue
			}
			errs = append(errs, fmt.Errorf("check %s %s: %w", bin, strings.Join(r.CheckArgs(), " "), err))
			continue
		}
		if err := runner.Run(bin, r.DeleteArgs()...); err != nil && !isNATRuleNotFound(err) {
			errs = append(errs, fmt.Errorf("%s %s: %w", bin, strings.Join(r.DeleteArgs(), " "), err))
		}
	}
	return errors.Join(errs...)
}
