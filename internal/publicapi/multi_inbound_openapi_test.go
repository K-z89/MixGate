package publicapi

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestOpenAPIDocumentsMultiInboundAndCoefficient(t *testing.T) {
	raw, err := json.Marshal(BuildOpenAPISpec())
	if err != nil {
		t.Fatalf("marshal spec: %v", err)
	}
	spec := string(raw)
	for _, want := range []string{"inbounds", "traffic_coefficient", "effective_coefficient", "coefficient_source", "inbound_id"} {
		if !strings.Contains(spec, want) {
			t.Fatalf("openapi spec missing %q", want)
		}
	}
	lower := strings.ToLower(spec)
	if !strings.Contains(lower, "max") || !strings.Contains(lower, "gaming") {
		t.Fatalf("openapi spec missing coefficient max-gaming rule")
	}
}
