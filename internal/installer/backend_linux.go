//go:build linux

package installer

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
)

// Kernel seg6 iptunnel modes (include/uapi/linux/seg6_iptunnel.h).
// The netlink library names only INLINE (0) and ENCAP (1); ENCAP_RED
// (3) is passed through as a raw mode value, which the library's
// encoder writes verbatim into the encap state.
const (
	kernelModeEncap    = 1 // SEG6_IPTUN_MODE_ENCAP
	kernelModeEncapRed = 3 // SEG6_IPTUN_MODE_ENCAP_RED
)

// NewBackend returns the production netlink backend. outInterface,
// when non-empty, is resolved to an interface index that installed
// routes are bound to.
func NewBackend(outInterface string) (Backend, error) {
	b := &netlinkBackend{}
	if outInterface != "" {
		link, err := netlink.LinkByName(outInterface)
		if err != nil {
			return nil, fmt.Errorf("resolve out-interface %q: %w", outInterface, err)
		}
		b.oif = link.Attrs().Index
	}
	return b, nil
}

// netlinkBackend implements Backend over the kernel's rtnetlink
// interface via vishvananda/netlink. Routes are IPv6-only.
type netlinkBackend struct {
	oif int // egress interface index for installed routes, 0 = unset
}

func kernelMode(m Mode) int {
	if m == ModeEncapRed {
		return kernelModeEncapRed
	}
	return kernelModeEncap
}

func modeFromKernel(m int) Mode {
	if m == kernelModeEncapRed {
		return ModeEncapRed
	}
	return ModeEncap
}

func toIPNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{
		IP:   net.IP(p.Addr().AsSlice()),
		Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen()),
	}
}

// The kernel stores a seg6 encap segment list last-segment-first
// (the order iproute2 writes and displays reversed back to path
// order). The netlink library's encoder writes the slice it is
// given verbatim, so the backend reverses the path-ordered list on
// the way in and restores path order on the way out. Verified in
// the M3 lab against iproute2-installed routes and wire captures:
// without the reversal the kernel emits packets whose first hop is
// the LAST segment.
func reversedSegments(segments []netip.Addr) []net.IP {
	out := make([]net.IP, 0, len(segments))
	for i := len(segments) - 1; i >= 0; i-- {
		out = append(out, net.IP(segments[i].AsSlice()))
	}
	return out
}

func (b *netlinkBackend) toNetlinkRoute(r Route) *netlink.Route {
	segments := reversedSegments(r.Segments)
	return &netlink.Route{
		Family:    netlink.FAMILY_V6,
		Dst:       toIPNet(r.Dst),
		Table:     r.Table,
		LinkIndex: b.oif,
		Encap: &netlink.SEG6Encap{
			Mode:     kernelMode(r.Mode),
			Segments: segments,
		},
	}
}

func fromNetlinkRoute(r netlink.Route) (Route, bool) {
	encap, ok := r.Encap.(*netlink.SEG6Encap)
	if !ok || r.Dst == nil {
		return Route{}, false
	}
	addr, ok := netip.AddrFromSlice(r.Dst.IP)
	if !ok {
		return Route{}, false
	}
	ones, _ := r.Dst.Mask.Size()
	out := Route{
		Table: r.Table,
		Dst:   netip.PrefixFrom(addr, ones).Masked(),
		Mode:  modeFromKernel(encap.Mode),
	}
	// Undo the kernel's last-segment-first storage order.
	for i := len(encap.Segments) - 1; i >= 0; i-- {
		a, ok := netip.AddrFromSlice(encap.Segments[i])
		if !ok {
			return Route{}, false
		}
		out.Segments = append(out.Segments, a)
	}
	return out, true
}

func (b *netlinkBackend) AddRoute(r Route) error {
	nr, err := b.buildRoute(r)
	if err != nil {
		return err
	}
	if err := netlink.RouteAdd(nr); err != nil {
		return fmt.Errorf("add route %s table %d: %w", r.Dst, r.Table, err)
	}
	return nil
}

func (b *netlinkBackend) DelRoute(r Route) error {
	// The installed route's nexthop was resolved from the main
	// table at installation time and cannot always be recomputed
	// (the topology may have changed since — which is usually
	// exactly why the route is being replaced). Identify the
	// route to delete by (table, destination) in the kernel's own
	// listing instead. Deleting an absent route is not an error:
	// removal is idempotent.
	listed, err := netlink.RouteListFiltered(netlink.FAMILY_V6,
		&netlink.Route{Table: r.Table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("list routes in table %d for delete: %w", r.Table, err)
	}
	for i := range listed {
		if listed[i].Dst != nil && samePrefix(listed[i].Dst, r.Dst) {
			if err := netlink.RouteDel(&listed[i]); err != nil {
				return fmt.Errorf("delete route %s table %d: %w", r.Dst, r.Table, err)
			}
			return nil
		}
	}
	return nil
}

// buildRoute converts a model route to its netlink form, resolving
// the egress when no fixed out-interface is configured: the route
// to the first segment is looked up in the main table and its
// nexthop (gateway and device) is adopted. A gateway taken from
// the segment itself is not an option — the kernel requires a
// directly reachable nexthop (or a device) for lightweight-tunnel
// routes, and a remote gateway is rejected even with the onlink
// flag (both measured). Resolution happens at installation time;
// if the topology later changes, the installed route keeps its
// nexthop until the policy is reinstalled (e.g. by a PCUpdate),
// while deletion above does not depend on re-resolution.
func (b *netlinkBackend) buildRoute(r Route) (*netlink.Route, error) {
	nr := b.toNetlinkRoute(r)
	if b.oif != 0 || len(r.Segments) == 0 {
		return nr, nil
	}
	rs, err := netlink.RouteGet(net.IP(r.Segments[0].AsSlice()))
	if err != nil {
		return nil, fmt.Errorf("resolve egress via first segment %s: %w", r.Segments[0], err)
	}
	if len(rs) == 0 {
		return nil, fmt.Errorf("resolve egress via first segment %s: no route", r.Segments[0])
	}
	nr.Gw = rs[0].Gw
	nr.LinkIndex = rs[0].LinkIndex
	return nr, nil
}

// samePrefix reports whether a listed route destination equals a
// model destination prefix.
func samePrefix(dst *net.IPNet, p netip.Prefix) bool {
	ones, _ := dst.Mask.Size()
	return dst.IP.Equal(net.IP(p.Addr().AsSlice())) && ones == p.Bits()
}

func (b *netlinkBackend) ListRoutes(table int) ([]Route, error) {
	filter := &netlink.Route{Table: table}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V6, filter, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, err
	}
	out := make([]Route, 0, len(routes))
	for _, r := range routes {
		if converted, ok := fromNetlinkRoute(r); ok {
			out = append(out, converted)
		}
	}
	return out, nil
}

func toNetlinkRule(r Rule) netlink.Rule {
	// Start from NewRule, not a literal: the library encodes
	// several fields whenever they are >= 0, and the zero values
	// of a literal (Flow 0, Goto 0) would add a FRA_FLOW and turn
	// the rule into a goto rule, which the kernel rejects with
	// EINVAL. NewRule initializes those fields to -1 (unset).
	nr := netlink.NewRule()
	nr.Priority = r.Priority
	nr.Family = netlink.FAMILY_V6
	nr.Dst = toIPNet(r.Dst)
	nr.Table = r.Table
	// The VRF scope is the rule's iif selector naming the VRF
	// device: with l3mdev, a packet received on any interface of
	// the VRF is looked up with the VRF device as its iif, so this
	// matches exactly the tenant's traffic.
	nr.IifName = r.VRF
	return *nr
}

func fromNetlinkRule(r netlink.Rule) (Rule, bool) {
	if r.Dst == nil {
		return Rule{}, false
	}
	addr, ok := netip.AddrFromSlice(r.Dst.IP)
	if !ok {
		return Rule{}, false
	}
	ones, _ := r.Dst.Mask.Size()
	return Rule{
		Priority: r.Priority,
		Dst:      netip.PrefixFrom(addr, ones).Masked(),
		Table:    r.Table,
		VRF:      r.IifName,
	}, true
}

func (b *netlinkBackend) AddRule(r Rule) error {
	nr := toNetlinkRule(r)
	return netlink.RuleAdd(&nr)
}

func (b *netlinkBackend) DelRule(r Rule) error {
	nr := toNetlinkRule(r)
	return netlink.RuleDel(&nr)
}

func (b *netlinkBackend) ListRules() ([]Rule, error) {
	rules, err := netlink.RuleListFiltered(netlink.FAMILY_V6, &netlink.Rule{}, 0)
	if err != nil {
		return nil, err
	}
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		if converted, ok := fromNetlinkRule(r); ok {
			out = append(out, converted)
		}
	}
	return out, nil
}

// CheckVRF reports whether a VRF device with the given name
// exists. A link that exists but is not a VRF device is an error
// too: the binding names a tenant VRF, and steering by a plain
// interface of the same name would silently scope the policy to
// the wrong traffic.
func (b *netlinkBackend) CheckVRF(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrNoSuchVRF, name)
	}
	if _, ok := link.(*netlink.Vrf); !ok {
		return fmt.Errorf("link %q exists but is not a VRF device", name)
	}
	return nil
}

// Probe installs a scratch steering route (documentation prefix,
// one documentation segment) with the requested mode and removes it
// again. It answers the only question feature detection asks: does
// this kernel accept the mode at all.
func (b *netlinkBackend) Probe(mode Mode, table int) error {
	// The scratch route cannot use the gateway form of installed
	// routes: its documentation-prefix segment is, by construction,
	// not reachable, and the kernel refuses a route whose gateway
	// it cannot resolve. Bind the probe to a concrete device
	// instead — the configured out-interface if any, else the
	// loopback, else the first link that is up. Mode acceptance is
	// a property of the kernel's seg6 support, not of the device.
	idx, err := b.probeLinkIndex()
	if err != nil {
		return err
	}
	nr := netlink.Route{
		Family:    netlink.FAMILY_V6,
		Dst:       toIPNet(netip.MustParsePrefix("2001:db8::1/128")),
		Table:     table,
		LinkIndex: idx,
		Encap: &netlink.SEG6Encap{
			Mode:     kernelMode(mode),
			Segments: []net.IP{net.IP(netip.MustParseAddr("2001:db8::2").AsSlice())},
		},
	}
	if err := netlink.RouteAdd(&nr); err != nil {
		return err
	}
	return netlink.RouteDel(&nr)
}

// probeLinkIndex picks the device a Probe route is bound to.
func (b *netlinkBackend) probeLinkIndex() (int, error) {
	if b.oif != 0 {
		return b.oif, nil
	}
	links, err := netlink.LinkList()
	if err != nil {
		return 0, fmt.Errorf("list links for probe: %w", err)
	}
	firstUp := 0
	for _, l := range links {
		attrs := l.Attrs()
		if attrs.Flags&net.FlagLoopback != 0 {
			return attrs.Index, nil
		}
		if firstUp == 0 && attrs.Flags&net.FlagUp != 0 {
			firstUp = attrs.Index
		}
	}
	if firstUp != 0 {
		return firstUp, nil
	}
	return 0, errors.New("no usable link for probe route")
}
