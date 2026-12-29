//go:build linux

package wg

import (
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type LinuxPBRDriver struct{}

func NewDefaultPBRDriver() PBRDriver {
	return &LinuxPBRDriver{}
}

func (d *LinuxPBRDriver) ApplyBridge(spec PBRBridgeSpec) error {
	if spec.TableID < 200 {
		return fmt.Errorf("refusing to modify reserved routing table %d", spec.TableID)
	}
	_, srcNet, err := net.ParseCIDR(spec.SubnetCIDR)
	if err != nil {
		return fmt.Errorf("parse pbr subnet %q: %w", spec.SubnetCIDR, err)
	}

	lo, err := netlink.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("lookup loopback link: %w", err)
	}

	var defaultDst *net.IPNet
	family := netlink.FAMILY_V4
	if srcNet.IP.To4() != nil {
		_, defaultDst, _ = net.ParseCIDR("0.0.0.0/0")
	} else {
		_, defaultDst, _ = net.ParseCIDR("::/0")
		family = netlink.FAMILY_V6
	}

	localRoute := &netlink.Route{
		LinkIndex: lo.Attrs().Index,
		Table:     spec.TableID,
		Type:      unix.RTN_LOCAL,
		Dst:       defaultDst,
	}
	if err := netlink.RouteReplace(localRoute); err != nil {
		return fmt.Errorf("replace pbr local route in table %d: %w", spec.TableID, err)
	}

	priority := 1000 + spec.TableID
	existingRules, err := netlink.RuleList(family)
	if err != nil {
		return fmt.Errorf("list pbr policy rules: %w", err)
	}
	for _, r := range existingRules {
		if r.Table == spec.TableID && r.Priority == priority && r.Src != nil && r.Src.String() == srcNet.String() {
			return nil
		}
	}

	rule := netlink.NewRule()
	rule.Family = family
	rule.Src = srcNet
	rule.Table = spec.TableID
	rule.Priority = priority
	if err := netlink.RuleAdd(rule); err != nil {
		return fmt.Errorf("add pbr policy rule for %s table %d: %w", spec.SubnetCIDR, spec.TableID, err)
	}
	return nil
}

func (d *LinuxPBRDriver) RemoveBridge(spec PBRBridgeSpec) error {
	if spec.TableID < 200 {
		return fmt.Errorf("refusing to modify reserved routing table %d", spec.TableID)
	}
	_, srcNet, err := net.ParseCIDR(spec.SubnetCIDR)
	if err != nil {
		return fmt.Errorf("parse pbr subnet %q: %w", spec.SubnetCIDR, err)
	}
	family := netlink.FAMILY_V4
	if srcNet.IP.To4() == nil {
		family = netlink.FAMILY_V6
	}

	var errs []error
	priority := 1000 + spec.TableID
	existingRules, err := netlink.RuleList(family)
	if err != nil {
		return fmt.Errorf("list pbr policy rules: %w", err)
	}
	for _, r := range existingRules {
		if r.Table == spec.TableID && r.Priority == priority && r.Src != nil && r.Src.String() == srcNet.String() {
			ruleCopy := r
			if err := netlink.RuleDel(&ruleCopy); err != nil {
				errs = append(errs, fmt.Errorf("delete pbr policy rule for %s table %d: %w", spec.SubnetCIDR, spec.TableID, err))
			}
		}
	}

	routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: spec.TableID}, netlink.RT_FILTER_TABLE)
	if err != nil {
		errs = append(errs, fmt.Errorf("list pbr routes in table %d: %w", spec.TableID, err))
		return errors.Join(errs...)
	}
	for _, rt := range routes {
		if rt.Table != spec.TableID || rt.Type != unix.RTN_LOCAL || !isDefaultRoute(rt.Dst) {
			continue
		}
		rtCopy := rt
		if err := netlink.RouteDel(&rtCopy); err != nil {
			errs = append(errs, fmt.Errorf("delete pbr local route in table %d: %w", spec.TableID, err))
		}
	}
	return errors.Join(errs...)
}
