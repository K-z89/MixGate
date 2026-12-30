package publicapi

import "testing"

func TestOpenAPIDocumentsNodeAndTunnelParityRoutes(t *testing.T) {
	spec := BuildOpenAPISpec()
	paths, ok := spec["paths"].(map[string]any)
	if !ok {
		t.Fatalf("paths missing or wrong type: %T", spec["paths"])
	}
	assertOperation := func(path, method string) map[string]any {
		t.Helper()
		item, ok := paths[path].(map[string]any)
		if !ok {
			t.Fatalf("path %s missing or wrong type: %T", path, paths[path])
		}
		operation, ok := item[method].(map[string]any)
		if !ok {
			t.Fatalf("operation %s %s missing or wrong type: %T", method, path, item[method])
		}
		return operation
	}
	assertOperation("/api/nodes/{id}", "delete")
	assertOperation("/api/nodes/xray-version-all", "post")
	assertOperation("/api/tunnels/{id}", "patch")
	assertOperation("/api/tunnels/{id}", "put")
	restart := assertOperation("/api/nodes/{id}/restart-engine", "post")
	body, ok := restart["requestBody"].(map[string]any)
	if !ok {
		t.Fatalf("restart requestBody missing or wrong type: %T", restart["requestBody"])
	}
	content, ok := body["content"].(map[string]any)
	if !ok {
		t.Fatalf("restart content missing or wrong type: %T", body["content"])
	}
	jsonContent, ok := content["application/json"].(map[string]any)
	if !ok {
		t.Fatalf("restart JSON content missing or wrong type: %T", content["application/json"])
	}
	schema, ok := jsonContent["schema"].(map[string]any)
	if !ok {
		t.Fatalf("restart schema missing or wrong type: %T", jsonContent["schema"])
	}
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("restart properties missing or wrong type: %T", schema["properties"])
	}
	engine, ok := properties["engine"].(map[string]any)
	if !ok {
		t.Fatalf("restart engine schema missing or wrong type: %T", properties["engine"])
	}
	values, ok := engine["enum"].([]string)
	if !ok {
		t.Fatalf("restart engine enum missing or wrong type: %T", engine["enum"])
	}
	foundAgent := false
	for _, value := range values {
		if value == "agent" {
			foundAgent = true
		}
	}
	if !foundAgent {
		t.Fatalf("restart engine enum missing agent: %v", values)
	}
}
