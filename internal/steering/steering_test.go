package steering

import (
	"strings"
	"testing"
)

func TestParseBindings(t *testing.T) {
	input := `# stage-1 steering bindings
vrfB 200

vrfA 100
vrfA 200
vrfA 100
`
	b, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if b.Len() != 3 {
		t.Errorf("Len = %d, want 3 (duplicate pair counted once)", b.Len())
	}
	if got := b.ScopesFor(100); len(got) != 1 || got[0] != "vrfA" {
		t.Errorf("ScopesFor(100) = %v, want [vrfA]", got)
	}
	if got := b.ScopesFor(200); len(got) != 2 || got[0] != "vrfA" || got[1] != "vrfB" {
		t.Errorf("ScopesFor(200) = %v, want [vrfA vrfB] (sorted)", got)
	}
	if got := b.ScopesFor(300); got != nil {
		t.Errorf("ScopesFor(300) = %v, want nil (unbound color)", got)
	}
	if !b.Bound(100) || b.Bound(300) {
		t.Errorf("Bound: 100=%v 300=%v, want true/false", b.Bound(100), b.Bound(300))
	}
	if got := b.VRFs(); len(got) != 2 || got[0] != "vrfA" || got[1] != "vrfB" {
		t.Errorf("VRFs = %v, want [vrfA vrfB]", got)
	}
}

func TestParseEmptyFile(t *testing.T) {
	b, err := Parse(strings.NewReader("# nothing bound\n\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if b.Len() != 0 || b.ScopesFor(100) != nil {
		t.Errorf("empty file: Len=%d ScopesFor=%v, want 0/nil", b.Len(), b.ScopesFor(100))
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	cases := map[string]string{
		"one field":        "vrfA\n",
		"three fields":     "vrfA 100 extra\n",
		"color not number": "vrfA blue\n",
		"color negative":   "vrfA -1\n",
		"color too large":  "vrfA 4294967296\n",
		"name too long":    "vrfNameThatIsTooLong 100\n",
		"name with slash":  "vrf/A 100\n",
		"name dotdot":      ".. 100\n",
		"error on line 3":  "vrfA 100\n# ok\nvrfB\n",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(strings.NewReader(input)); err == nil {
				t.Errorf("Parse(%q) succeeded, want error", input)
			}
		})
	}
}

// TestParseErrorNamesLine pins that a malformed line is reported
// with its line number: an operator fixing a steering file should
// not have to guess which line the daemon rejected.
func TestParseErrorNamesLine(t *testing.T) {
	_, err := Parse(strings.NewReader("vrfA 100\nvrfB\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("err = %v, want a line-2 error", err)
	}
}

func TestNilBindings(t *testing.T) {
	var b *Bindings
	if b.ScopesFor(100) != nil || b.Bound(100) || b.VRFs() != nil || b.Len() != 0 {
		t.Error("nil Bindings must behave as no bindings")
	}
}

func TestValidateVRFName(t *testing.T) {
	for _, ok := range []string{"vrfA", "tenant-1", "vrf.100", "a"} {
		if err := ValidateVRFName(ok); err != nil {
			t.Errorf("ValidateVRFName(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "has space", "has/slash", "0123456789abcdef"} {
		if err := ValidateVRFName(bad); err == nil {
			t.Errorf("ValidateVRFName(%q) = nil, want error", bad)
		}
	}
}
