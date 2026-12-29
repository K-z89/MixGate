package wg

import (
	"errors"
	"fmt"
	"net"
	"sync"

	"mixgate/internal/agenthub"
)

type PBRBridgeSpec struct {
	InboundID     int64
	InterfaceName string
	SubnetCIDR    string
	TableID       int
	TProxyPort    int
}

type PBRDriver interface {
	ApplyBridge(spec PBRBridgeSpec) error
	RemoveBridge(spec PBRBridgeSpec) error
}

type MemoryPBRDriver struct {
	mu      sync.RWMutex
	bridges map[int64]PBRBridgeSpec
}

func NewMemoryPBRDriver() *MemoryPBRDriver {
	return &MemoryPBRDriver{
		bridges: make(map[int64]PBRBridgeSpec),
	}
}

func (d *MemoryPBRDriver) ApplyBridge(spec PBRBridgeSpec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.bridges[spec.InboundID] = spec
	return nil
}

func (d *MemoryPBRDriver) RemoveBridge(spec PBRBridgeSpec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.bridges, spec.InboundID)
	return nil
}

func (d *MemoryPBRDriver) GetBridge(inboundID int64) (PBRBridgeSpec, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	s, ok := d.bridges[inboundID]
	return s, ok
}

func (d *MemoryPBRDriver) ActiveBridges() []PBRBridgeSpec {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]PBRBridgeSpec, 0, len(d.bridges))
	for _, s := range d.bridges {
		out = append(out, s)
	}
	return out
}

func PBRTableID(inboundID int64) int {
	slot := int(inboundID % 1000)
	if slot < 0 {
		slot = -slot
	}
	return 200 + slot
}

func PBRTProxyPort(inboundID int64) int {
	return 42000 + int(inboundID%15000)
}

func normalizeSubnetCIDR(addrCIDR string) (string, error) {
	_, ipNet, err := net.ParseCIDR(addrCIDR)
	if err != nil {
		return "", fmt.Errorf("parse wg subnet cidr %q: %w", addrCIDR, err)
	}
	return ipNet.String(), nil
}

func (m *Manager) SetPBRDriver(driver PBRDriver) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if driver == nil {
		driver = NewDefaultPBRDriver()
	}
	m.pbrDriver = driver
}

func (m *Manager) ReconcilePBR(inbounds []agenthub.SyncInbound, rules []agenthub.SyncRoutingRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.pbrDriver == nil {
		m.pbrDriver = NewDefaultPBRDriver()
	}

	activeRulesByInbound := make(map[int64]agenthub.SyncRoutingRule)
	for _, r := range rules {
		if r.Enabled {
			activeRulesByInbound[r.InboundID] = r
		}
	}

	desired := make(map[int64]PBRBridgeSpec)
	var errs []error
	for _, spec := range m.active {
		if _, hasRule := activeRulesByInbound[spec.InboundID]; !hasRule {
			continue
		}
		subnet, err := normalizeSubnetCIDR(spec.AddressCIDR)
		if err != nil {
			errs = append(errs, fmt.Errorf("wg pbr inbound %d: %w", spec.InboundID, err))
			if prev, existed := m.activePBR[spec.InboundID]; existed {
				desired[spec.InboundID] = prev
			}
			continue
		}
		if protectedIP, conflicts := m.protectedIPInCIDR(subnet); conflicts {
			errs = append(errs, fmt.Errorf("wg pbr inbound %d: subnet %s contains protected master control IP %s, refusing pbr bridge", spec.InboundID, subnet, protectedIP.String()))
			continue
		}
		desired[spec.InboundID] = PBRBridgeSpec{
			InboundID:     spec.InboundID,
			InterfaceName: spec.InterfaceName,
			SubnetCIDR:    subnet,
			TableID:       PBRTableID(spec.InboundID),
			TProxyPort:    PBRTProxyPort(spec.InboundID),
		}
	}

	nextActive := make(map[int64]PBRBridgeSpec)
	for inboundID, prev := range m.activePBR {
		want, keep := desired[inboundID]
		if keep && want == prev {
			continue
		}
		if err := m.pbrDriver.RemoveBridge(prev); err != nil {
			errs = append(errs, fmt.Errorf("remove wg pbr bridge for inbound %d: %w", inboundID, err))
			nextActive[inboundID] = prev
			if keep {
				delete(desired, inboundID)
			}
		}
	}
	for inboundID, spec := range desired {
		if err := m.pbrDriver.ApplyBridge(spec); err != nil {
			errs = append(errs, fmt.Errorf("apply wg pbr bridge for inbound %d: %w", inboundID, err))
			if prev, existed := m.activePBR[inboundID]; existed {
				nextActive[inboundID] = prev
			}
			continue
		}
		nextActive[inboundID] = spec
	}

	m.activePBR = nextActive
	return errors.Join(errs...)
}
