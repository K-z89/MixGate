package xray

import (
	"encoding/json"
	"strings"
	"testing"

	"mixgate/internal/agenthub"
)

func TestStatsIdentityUniquePerInbound(t *testing.T) {
	a := statsIdentity("alice@example.com", 7, 10)
	b := statsIdentity("alice@example.com", 7, 11)
	if a == b {
		t.Fatalf("identity must differ per inbound: %q", a)
	}
	if strings.Contains(statsIdentity("evil>>>traffic>>>downlink", 7, 10), ">>>") {
		t.Fatalf("identity must not contain stats separator")
	}
}

func TestBuildConfigSameClientTwoInbounds(t *testing.T) {
	clCfg := json.RawMessage(`{"uuid":"11111111-1111-1111-1111-111111111111"}`)
	mk := func(id int64, tag string, port int) agenthub.SyncInbound {
		return agenthub.SyncInbound{
			InboundID: id, Tag: tag, Protocol: "vless", Engine: "xray", ListenPort: port, Enabled: true,
			Settings: json.RawMessage(`{}`),
			Clients:  []agenthub.SyncClient{{ClientID: 7, EmailOrName: "alice@example.com", Enabled: true, Config: clCfg}},
		}
	}
	_, idx, err := BuildFullConfig([]agenthub.SyncInbound{mk(10, "in-a", 443), mk(11, "in-b", 8443)}, nil, nil, 10085)
	if err != nil {
		t.Fatalf("build config: %v", err)
	}
	if len(idx) != 2 {
		t.Fatalf("expected 2 index entries for same client on 2 inbounds, got %v", idx)
	}
	if meta := idx[statsIdentity("alice@example.com", 7, 10)]; meta.InboundID != 10 {
		t.Fatalf("inbound 10 meta wrong: %+v", meta)
	}
	if meta := idx[statsIdentity("alice@example.com", 7, 11)]; meta.InboundID != 11 {
		t.Fatalf("inbound 11 meta wrong: %+v", meta)
	}
}

func TestParseStatsQueryJSONPerInbound(t *testing.T) {
	sample := []byte(`{"stat":[
		{"name":"user>>>alice@example.com#7-10>>>traffic>>>downlink","value":100},
		{"name":"user>>>alice@example.com#7-11>>>traffic>>>downlink","value":300}
	]}`)
	idx := map[string]clientMeta{
		statsIdentity("alice@example.com", 7, 10): {ClientID: 7, InboundID: 10},
		statsIdentity("alice@example.com", 7, 11): {ClientID: 7, InboundID: 11},
	}
	agg := ParseStatsQueryJSON(sample, idx)
	if len(agg) != 2 {
		t.Fatalf("expected per-inbound stats, got %v", agg)
	}
	if agg[[2]int64{7, 10}].RxBytes != 100 || agg[[2]int64{7, 11}].RxBytes != 300 {
		t.Fatalf("wrong attribution: %v", agg)
	}
}
