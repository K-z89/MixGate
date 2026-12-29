package subserver

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"mixgate/internal/models"
)

func TestSendWireGuardAttachmentHeadersAndFilename(t *testing.T) {
	rec := httptest.NewRecorder()
	sendWireGuardAttachment(rec, models.ExportedConfigItem{
		Filename: "علی رضا 🚀.conf.txt",
		Content:  "[Interface]\nPrivateKey = test\n\n[Peer]\nPublicKey = test\n",
	}, 42)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/octet-stream" {
		t.Fatalf("Content-Type = %q, want application/octet-stream", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := rec.Header().Get("Content-Disposition"); got != `attachment; filename="wg-42.conf"` {
		t.Fatalf("Content-Disposition = %q, want sanitized wg-42.conf attachment", got)
	}
}
