package notify

import (
	"sync"
	"time"
)

const (
	MaxSpikeTrackedClients   = 10000
	MaxSpikeSamplesPerClient = 4096
	maxSpikeWindowMinutes    = 1440
	spikePruneInterval       = time.Minute
)

type trafficSample struct {
	at    time.Time
	bytes int64
}

type SpikeDetector struct {
	mu        sync.Mutex
	samples   map[int64][]trafficSample
	lastAlert map[int64]time.Time
	lastPrune time.Time
}

func NewSpikeDetector() *SpikeDetector {
	return &SpikeDetector{
		samples:   make(map[int64][]trafficSample),
		lastAlert: make(map[int64]time.Time),
	}
}

func (d *SpikeDetector) RecordDelta(clientID int64, deltaBytes int64, now time.Time, cfg TrafficSpikeConfig) (bool, int64) {
	if !cfg.Enabled || cfg.ThresholdGB <= 0 || clientID <= 0 || deltaBytes <= 0 {
		return false, 0
	}
	windowMin := cfg.WindowMinutes
	if windowMin <= 0 {
		windowMin = 60
	}
	if windowMin > maxSpikeWindowMinutes {
		windowMin = maxSpikeWindowMinutes
	}
	cooldownMin := cfg.CooldownMinutes
	if cooldownMin <= 0 {
		cooldownMin = 60
	}
	if cooldownMin > maxSpikeWindowMinutes {
		cooldownMin = maxSpikeWindowMinutes
	}
	window := time.Duration(windowMin) * time.Minute
	cooldown := time.Duration(cooldownMin) * time.Minute
	cutoff := now.Add(-window)

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.lastPrune.IsZero() || !now.Before(d.lastPrune.Add(spikePruneInterval)) || len(d.samples) > MaxSpikeTrackedClients {
		d.pruneLocked(now, cutoff, cooldown)
		d.lastPrune = now
	}

	if _, exists := d.samples[clientID]; !exists && len(d.samples) >= MaxSpikeTrackedClients {
		d.evictOldestLocked()
	}

	cur := d.samples[clientID]
	kept := cur[:0]
	var total int64
	for _, s := range cur {
		if !s.at.Before(cutoff) {
			kept = append(kept, s)
			total += s.bytes
		}
	}
	if len(kept) >= MaxSpikeSamplesPerClient {
		last := &kept[len(kept)-1]
		last.bytes += deltaBytes
		last.at = now
	} else {
		kept = append(kept, trafficSample{at: now, bytes: deltaBytes})
	}
	total += deltaBytes
	d.samples[clientID] = kept

	thresholdBytes := int64(cfg.ThresholdGB * 1024 * 1024 * 1024)
	if thresholdBytes <= 0 || total < thresholdBytes {
		return false, total
	}
	if last, ok := d.lastAlert[clientID]; ok && now.Sub(last) < cooldown {
		return false, total
	}
	d.lastAlert[clientID] = now
	return true, total
}

func (d *SpikeDetector) pruneLocked(now, cutoff time.Time, cooldown time.Duration) {
	for id, cur := range d.samples {
		kept := cur[:0]
		for _, s := range cur {
			if !s.at.Before(cutoff) {
				kept = append(kept, s)
			}
		}
		if len(kept) == 0 {
			delete(d.samples, id)
			continue
		}
		d.samples[id] = kept
	}
	for id, last := range d.lastAlert {
		if now.Sub(last) >= cooldown {
			delete(d.lastAlert, id)
		}
	}
}

func (d *SpikeDetector) evictOldestLocked() {
	var oldestID int64
	var oldestAt time.Time
	found := false
	for id, cur := range d.samples {
		if len(cur) == 0 {
			delete(d.samples, id)
			delete(d.lastAlert, id)
			return
		}
		lastAt := cur[len(cur)-1].at
		if !found || lastAt.Before(oldestAt) {
			oldestID = id
			oldestAt = lastAt
			found = true
		}
	}
	if found {
		delete(d.samples, oldestID)
		delete(d.lastAlert, oldestID)
	}
}

func (d *SpikeDetector) trackedClients() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.samples)
}
