package agenthub

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/models"
)

func TestScan2HeartbeatReplayDoesNotDoubleCountDelta(t *testing.T) {
	store, _, hub := setupHubTestEnv(t)
	ctx := context.Background()
	passHash, _ := crypto.HashPassword("SuperSecret123!")
	adminID, err := store.CreateAdmin(ctx, &models.Admin{Username: "owner2", PasswordHash: passHash, Role: models.RoleReseller, CustomPath: "/o2", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := store.CreateNode(ctx, &models.Node{NodeUUID: "uuid-replay", Name: "r", Host: "127.0.0.3", Status: "online"})
	if err != nil {
		t.Fatal(err)
	}
	inbID, err := store.CreateInbound(ctx, &models.Inbound{NodeID: nodeID, Tag: "wg-r", Protocol: "wireguard", Engine: "kernel_wg", ListenPort: 51822, SettingsJSON: `{"interface_name":"wg2"}`, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	clientID, err := store.CreateClient(ctx, &models.Client{AdminID: adminID, InboundID: inbID, EmailOrName: "replay", SubToken: "tok-replay", ConfigJSON: `{"public_key":"xyz"}`, TrafficLimitBytes: 1000000, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	hb := HeartbeatPayload{
		HeartbeatID:  "hb-replay-1",
		AgentVersion: "test",
		PeerStats: []PeerTrafficStat{{
			ClientID: clientID, InboundID: inbID, RxBytes: 4000, TxBytes: 6000,
			IsDelta: true, Online: true, LastHandshakeUnix: time.Now().UTC().Unix(),
		}},
	}
	if !hub.processHeartbeat(ctx, nodeID, hb) {
		t.Fatal("first heartbeat must be ackable")
	}
	if !hub.processHeartbeat(ctx, nodeID, hb) {
		t.Fatal("replayed heartbeat must still be ackable so the agent stops resending")
	}
	cl, err := store.GetClientByID(ctx, clientID)
	if err != nil {
		t.Fatal(err)
	}
	if cl.TrafficUsedBytes != 10000 {
		t.Fatalf("replayed delta double counted: used=%d, want 10000", cl.TrafficUsedBytes)
	}
	hb.HeartbeatID = "hb-replay-2"
	hub.ProcessHeartbeat(ctx, nodeID, hb)
	cl, err = store.GetClientByID(ctx, clientID)
	if err != nil {
		t.Fatal(err)
	}
	if cl.TrafficUsedBytes != 20000 {
		t.Fatalf("new heartbeat delta not applied: used=%d, want 20000", cl.TrafficUsedBytes)
	}
}

func TestScan2HeartbeatTrackerResendsUntilAck(t *testing.T) {
	builds := 0
	build := func() Envelope {
		builds++
		raw, _ := json.Marshal(HeartbeatPayload{HeartbeatID: NewHeartbeatID()})
		return Envelope{Type: TypeHeartbeatTelemetry, Payload: raw}
	}
	var tracker HeartbeatTracker
	first := tracker.Next(build)
	second := tracker.Next(build)
	if builds != 2 {
		t.Fatalf("without ack support the tracker must not resend to a legacy panel, builds=%d", builds)
	}
	var secondHB HeartbeatPayload
	if err := json.Unmarshal(second.Payload, &secondHB); err != nil {
		t.Fatal(err)
	}
	tracker.Ack(secondHB.HeartbeatID)
	third := tracker.Next(build)
	var thirdHB HeartbeatPayload
	if err := json.Unmarshal(third.Payload, &thirdHB); err != nil {
		t.Fatal(err)
	}
	resent := tracker.Next(build)
	var resentHB HeartbeatPayload
	if err := json.Unmarshal(resent.Payload, &resentHB); err != nil {
		t.Fatal(err)
	}
	if resentHB.HeartbeatID != thirdHB.HeartbeatID {
		t.Fatalf("unacked heartbeat must be resent verbatim, got %q want %q", resentHB.HeartbeatID, thirdHB.HeartbeatID)
	}
	tracker.Ack(thirdHB.HeartbeatID)
	fourth := tracker.Next(build)
	var fourthHB HeartbeatPayload
	if err := json.Unmarshal(fourth.Payload, &fourthHB); err != nil {
		t.Fatal(err)
	}
	if fourthHB.HeartbeatID == thirdHB.HeartbeatID {
		t.Fatal("acked heartbeat must not be resent")
	}
	_ = first
}
