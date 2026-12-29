package wg

import (
	"errors"
	"strings"
	"testing"
)

type mockNATRunner struct {
	installed map[string]bool
	calls     []string
}

func newMockNATRunner() *mockNATRunner {
	return &mockNATRunner{
		installed: make(map[string]bool),
	}
}

func (m *mockNATRunner) Run(name string, args ...string) error {
	cmdStr := name + " " + strings.Join(args, " ")
	m.calls = append(m.calls, cmdStr)

	opIdx := 0
	if len(args) >= 2 && args[0] == "-t" {
		opIdx = 2
	}
	if opIdx >= len(args) {
		return errors.New("missing op")
	}
	op := args[opIdx]
	keyParts := append([]string{}, args[:opIdx]...)
	keyParts = append(keyParts, args[opIdx+1:]...)
	key := name + " " + strings.Join(keyParts, " ")

	switch op {
	case "-C":
		if m.installed[key] {
			return nil
		}
		return errors.New("rule not found")
	case "-A":
		m.installed[key] = true
		return nil
	case "-D":
		delete(m.installed, key)
		return nil
	default:
		return errors.New("unexpected op: " + op)
	}
}

func TestBuildAndApplyNATRulesIdempotentAndRemoval(t *testing.T) {
	rules, isIPv6, err := BuildNATRules("wg10", "10.66.66.1/24", "eth0")
	if err != nil {
		t.Fatalf("BuildNATRules failed: %v", err)
	}
	if isIPv6 {
		t.Fatalf("expected IPv4 subnet")
	}
	if len(rules) != 4 {
		t.Fatalf("expected 4 NAT/forwarding/MSS rules, got %d", len(rules))
	}

	wantAdd := []string{
		"-t nat -A POSTROUTING -s 10.66.66.0/24 -o eth0 -m comment --comment mixgate-wg:wg10 -j MASQUERADE",
		"-A FORWARD -i wg10 -m comment --comment mixgate-wg:wg10 -j ACCEPT",
		"-A FORWARD -o wg10 -m state --state RELATED,ESTABLISHED -m comment --comment mixgate-wg:wg10 -j ACCEPT",
		"-t mangle -A FORWARD -i wg10 -p tcp --tcp-flags SYN,RST SYN -m comment --comment mixgate-wg:wg10 -j TCPMSS --clamp-mss-to-pmtu",
	}
	for i, want := range wantAdd {
		got := strings.Join(rules[i].AddArgs(), " ")
		if got != want {
			t.Fatalf("rule %d mismatch:\ngot:  %s\nwant: %s", i, got, want)
		}
	}

	runner := newMockNATRunner()
	if err := ApplyNATRules(runner, "iptables", rules); err != nil {
		t.Fatalf("first ApplyNATRules failed: %v", err)
	}
	if len(runner.installed) != 4 {
		t.Fatalf("expected 4 installed rules, got %d", len(runner.installed))
	}

	callsBefore := len(runner.calls)
	if err := ApplyNATRules(runner, "iptables", rules); err != nil {
		t.Fatalf("second ApplyNATRules failed: %v", err)
	}
	for _, c := range runner.calls[callsBefore:] {
		if strings.Contains(c, " -A ") {
			t.Fatalf("expected idempotent second apply with zero -A calls, saw: %s", c)
		}
	}

	if err := RemoveNATRules(runner, "iptables", rules); err != nil {
		t.Fatalf("RemoveNATRules failed: %v", err)
	}
	if len(runner.installed) != 0 {
		t.Fatalf("expected 0 remaining rules after removal, got %d", len(runner.installed))
	}
}

func TestBuildNATRulesRejectsUnsafeInputs(t *testing.T) {
	badInputs := [][3]string{
		{"wg0; rm -rf /", "10.66.66.1/24", "eth0"},
		{"-wg0", "10.66.66.1/24", "eth0"},
		{"wg0", "10.66.66.1/24", "eth0 && id"},
		{"wg0", "not-a-cidr", "eth0"},
		{"", "10.66.66.1/24", "eth0"},
	}
	for _, tc := range badInputs {
		if _, _, err := BuildNATRules(tc[0], tc[1], tc[2]); err == nil {
			t.Fatalf("expected error for unsafe input %+v", tc)
		}
	}
}

type failingCheckRunner struct {
	checkErr error
	adds     int
	deletes  int
}

func (r *failingCheckRunner) Run(name string, args ...string) error {
	for _, arg := range args {
		if arg == "-C" {
			return r.checkErr
		}
		if arg == "-A" {
			r.adds++
		}
		if arg == "-D" {
			r.deletes++
		}
	}
	return nil
}

func TestNATRuleCheckErrorDistinction(t *testing.T) {
	rules, _, err := BuildNATRules("wg11", "10.66.11.1/24", "eth0")
	if err != nil {
		t.Fatalf("BuildNATRules failed: %v", err)
	}

	transient := &failingCheckRunner{checkErr: errors.New("permission denied")}
	if err := RemoveNATRules(transient, "iptables", rules); err == nil {
		t.Fatalf("expected transient check error to surface on removal")
	}
	if transient.deletes != 0 {
		t.Fatalf("expected no delete attempts after failed ownership check, got %d", transient.deletes)
	}
	if err := ApplyNATRules(transient, "iptables", rules); err == nil {
		t.Fatalf("expected transient check error to surface on apply")
	}
	if transient.adds != 0 {
		t.Fatalf("expected no add attempts after failed check, got %d", transient.adds)
	}

	absent := &failingCheckRunner{checkErr: errors.New("iptables: Bad rule (does a matching rule exist in that chain?)")}
	if err := RemoveNATRules(absent, "iptables", rules); err != nil {
		t.Fatalf("expected absent rules to remove cleanly, got %v", err)
	}
	if err := ApplyNATRules(absent, "iptables", rules); err != nil {
		t.Fatalf("expected absent rules to apply, got %v", err)
	}
	if absent.adds != len(rules) {
		t.Fatalf("expected %d adds for absent rules, got %d", len(rules), absent.adds)
	}
}
