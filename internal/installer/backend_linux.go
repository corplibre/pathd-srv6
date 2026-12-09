//go:build linux

package installer

import (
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

func (b *netlinkBackend) toNetlinkRoute(r Route) netlink.Route {
	segments := reversedSegments(r.Segments)
	return netlink.Route{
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
	nr := b.toNetlinkRoute(r)
	return netlink.RouteAdd(&nr)
}

func (b *netlinkBackend) DelRoute(r Route) error {
	nr := b.toNetlinkRoute(r)
	return netlink.RouteDel(&nr)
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
	scratch := Route{
		Table:    table,
		Dst:      netip.MustParsePrefix("2001:db8::1/128"),
		Segments: []netip.Addr{netip.MustParseAddr("2001:db8::2")},
		Mode:     mode,
	}
	if err := b.AddRoute(scratch); err != nil {
		return err
	}
	return b.DelRoute(scratch)
}
