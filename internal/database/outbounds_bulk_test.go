package database

import (
	"context"
	"fmt"
	"testing"

	"mixgate/internal/models"
)

func TestCreateOutboundsBulkPartialFailureAndChunks(t *testing.T) {
	store := openMultiTestStore(t)
	ctx := context.Background()
	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "bulk-node", Name: "bulk", Host: "198.51.100.40",
		NodeRole: models.NodeRoleMix, AgentVersion: "1.1.0", CertFingerprint: "fp-bulk", Status: "online",
	})
	if err != nil {
		t.Fatal(err)
	}
	outs := make([]*models.Outbound, 0, 120)
	for i := 0; i < 120; i++ {
		tag := fmt.Sprintf("tor-%03d", i)
		if i == 75 {
			tag = "tor-000"
		}
		outs = append(outs, &models.Outbound{
			NodeID: nodeID, Tag: tag, Protocol: "tor",
			SettingsJSON: `{"provider":"tor","exitCountry":"DE","socksPort":19050}`, Enabled: true,
		})
	}
	created, errs := store.CreateOutboundsBulk(ctx, outs)
	if len(created) != len(outs) || len(errs) != len(outs) {
		t.Fatalf("bulk result lengths = %d/%d, want %d", len(created), len(errs), len(outs))
	}
	failures := 0
	for i := range outs {
		if errs[i] != nil {
			failures++
			if created[i] != nil {
				t.Fatalf("failed item %d must not report created", i)
			}
			continue
		}
		if created[i] == nil || created[i].ID <= 0 || created[i].NodeName != "bulk" {
			t.Fatalf("created item %d incomplete: %+v", i, created[i])
		}
	}
	if failures != 1 || errs[75] == nil {
		t.Fatalf("expected exactly the duplicate tag to fail, failures=%d err75=%v", failures, errs[75])
	}
	stored, err := store.ListOutbounds(ctx, nodeID, "tor")
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 119 {
		t.Fatalf("stored = %d, want 119 after partial failure", len(stored))
	}
}
