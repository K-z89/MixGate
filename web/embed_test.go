package web

import (
	"io/fs"
	"testing"
)

func TestDistFSAlwaysEmbedsOnCleanCheckout(t *testing.T) {
	sub, err := DistFS()
	if err != nil {
		t.Fatalf("DistFS() failed: %v", err)
	}
	entries, err := fs.ReadDir(sub, ".")
	if err != nil {
		t.Fatalf("ReadDir on embedded dist FS failed: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected embedded dist FS to contain at least one file")
	}
}
