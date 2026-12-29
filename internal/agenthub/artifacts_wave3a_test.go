package agenthub

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestArtifactKeyLockMapPruning(t *testing.T) {
	cache := NewArtifactCache(t.TempDir())
	for i := 0; i < 1000; i++ {
		unlock := cache.acquireKeyLock(fmt.Sprintf("artifact-%d", i))
		unlock()
	}
	if got := cache.inFlightLockCount(); got != 0 {
		t.Fatalf("lock map must not retain released keys, got %d entries", got)
	}
}

func TestArtifactKeyLockMutualExclusionAndRefcount(t *testing.T) {
	cache := NewArtifactCache(t.TempDir())
	var inFlight atomic.Int64
	var maxInFlight atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := cache.acquireKeyLock("same-key")
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(time.Millisecond)
			inFlight.Add(-1)
			unlock()
		}()
	}
	wg.Wait()
	if maxInFlight.Load() != 1 {
		t.Fatalf("same key must be mutually exclusive, max concurrent=%d", maxInFlight.Load())
	}
	if got := cache.inFlightLockCount(); got != 0 {
		t.Fatalf("lock entry must be evicted after last release, got %d entries", got)
	}
}
