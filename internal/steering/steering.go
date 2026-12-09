package steering

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Binding ties the traffic of one tenant VRF to the SR Policies of
// one color: on the headend, traffic arriving from that VRF is
// steered by the policies carrying the color (see
// internal/installer for how the binding is realized in the
// kernel). A color with no binding is not VRF-scoped: its policies
// keep the global steering of M3.
type Binding struct {
	VRF   string
	Color uint32
}

// Bindings is a parsed set of VRF-to-color bindings (the stage-1
// static rule file). Lookups are by color, because that is what a
// received policy carries; the VRF side is provisioning, which
// belongs to the generic configuration layer, not to PCEP.
type Bindings struct {
	byColor map[uint32][]string // color -> sorted VRF names
	vrfs    []string            // all bound VRF names, sorted
	count   int                 // number of distinct bindings
}

// Parse reads bindings in the static rule file format: one binding
// per line,
//
//	<vrf-name> <color>
//
// with blank lines and lines starting with '#' ignored. The same
// pair listed twice counts once. Any other shape is an error that
// names the line: a steering file that is silently misread would
// steer a tenant's traffic by the wrong policies, so nothing is
// guessed or skipped.
func Parse(r io.Reader) (*Bindings, error) {
	b := &Bindings{byColor: make(map[uint32][]string)}
	seen := make(map[Binding]bool)
	vrfSet := make(map[string]bool)

	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("steering file line %d: want \"<vrf-name> <color>\", got %q", lineNo, line)
		}
		if err := ValidateVRFName(fields[0]); err != nil {
			return nil, fmt.Errorf("steering file line %d: %w", lineNo, err)
		}
		color, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("steering file line %d: invalid color %q: %w", lineNo, fields[1], err)
		}
		bind := Binding{VRF: fields[0], Color: uint32(color)}
		if seen[bind] {
			continue
		}
		seen[bind] = true
		b.byColor[bind.Color] = append(b.byColor[bind.Color], bind.VRF)
		vrfSet[bind.VRF] = true
		b.count++
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read steering file: %w", err)
	}
	for _, v := range b.byColor {
		sort.Strings(v)
	}
	for name := range vrfSet {
		b.vrfs = append(b.vrfs, name)
	}
	sort.Strings(b.vrfs)
	return b, nil
}

// Load reads and parses the bindings file at path.
func Load(path string) (*Bindings, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(f)
}

// ScopesFor returns the VRF names the policies of the given color
// are bound to, sorted. It returns nil when the color has no
// binding (the policy is then steered globally, as at M3).
func (b *Bindings) ScopesFor(color uint32) []string {
	if b == nil {
		return nil
	}
	v := b.byColor[color]
	if len(v) == 0 {
		return nil
	}
	return append([]string(nil), v...)
}

// Bound reports whether the color has any VRF binding.
func (b *Bindings) Bound(color uint32) bool {
	return b != nil && len(b.byColor[color]) > 0
}

// VRFs returns every VRF name mentioned in the bindings, sorted.
// The installer uses this stable order to derive per-VRF rule
// priorities deterministically.
func (b *Bindings) VRFs() []string {
	if b == nil {
		return nil
	}
	return append([]string(nil), b.vrfs...)
}

// Len returns the number of distinct bindings.
func (b *Bindings) Len() int {
	if b == nil {
		return 0
	}
	return b.count
}

// ValidateVRFName checks a name against the kernel's interface-name
// constraints (IFNAMSIZ: at most 15 bytes, no '/' or NUL, not empty
// and not "." or ".."). The name is used verbatim as the iif
// selector of a policy-routing rule and as a netlink link name, so
// it is validated once, at parse time.
func ValidateVRFName(name string) error {
	if name == "" {
		return fmt.Errorf("VRF name is empty")
	}
	if len(name) > 15 {
		return fmt.Errorf("VRF name %q is longer than 15 bytes (kernel IFNAMSIZ)", name)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("VRF name %q is not a valid interface name", name)
	}
	if strings.ContainsAny(name, "/ \t\x00") {
		return fmt.Errorf("VRF name %q contains a character the kernel rejects in interface names", name)
	}
	return nil
}
