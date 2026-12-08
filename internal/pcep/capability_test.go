package pcep

import (
	"testing"

	wire "github.com/nttcom/pola/pkg/packet/pcep"
)

// TestAdvertisedCapabilitiesRoundTrip serializes our OPEN with Pola's
// own codec and decodes it back, asserting the capability set the M1
// acceptance criteria require: stateful U/I flags, PST=3 with the
// SRv6 sub-TLV, and the SR Policy association type.
func TestAdvertisedCapabilitiesRoundTrip(t *testing.T) {
	msg := wire.NewOpenMessage(1, 30, 120, AdvertisedCapabilities())

	b, err := msg.Serialize()
	if err != nil {
		t.Fatalf("serialize OPEN: %v", err)
	}

	var header wire.CommonHeader
	if err := header.DecodeFromBytes(b); err != nil {
		t.Fatalf("decode common header: %v", err)
	}
	if header.MessageType != wire.MessageTypeOpen {
		t.Fatalf("message type = %v, want Open", header.MessageType)
	}
	if int(header.MessageLength) != len(b) {
		t.Fatalf("message length = %d, serialized = %d", header.MessageLength, len(b))
	}

	var decoded wire.OpenMessage
	if err := decoded.DecodeFromBytes(b[wire.CommonHeaderLength:]); err != nil {
		t.Fatalf("decode OPEN: %v", err)
	}

	var (
		stateful *wire.StatefulPCECapability
		pstCap   *wire.PathSetupTypeCapability
		assoc    *wire.AssocTypeList
	)
	for _, c := range wire.FlattenCapabilities(decoded.OpenObject.Caps) {
		switch c := c.(type) {
		case *wire.StatefulPCECapability:
			stateful = c
		case *wire.PathSetupTypeCapability:
			pstCap = c
		case *wire.AssocTypeList:
			assoc = c
		}
	}

	if stateful == nil {
		t.Fatal("STATEFUL-PCE-CAPABILITY missing")
	}
	if !stateful.LSPUpdateCapability || !stateful.LSPInstantiationCapability {
		t.Errorf("stateful flags U=%v I=%v, want both true",
			stateful.LSPUpdateCapability, stateful.LSPInstantiationCapability)
	}
	if !stateful.ColorCapability {
		t.Error("stateful Color flag not set")
	}

	if pstCap == nil {
		t.Fatal("PATH-SETUP-TYPE-CAPABILITY missing")
	}
	if !pstCap.HasPathSetupType(wire.PathSetupTypeSRv6TE) {
		t.Errorf("PST list = %v, want it to contain SRv6-TE (3)", pstCap.PathSetupTypes)
	}
	if pstCap.HasPathSetupType(wire.PathSetupTypeSRTE) {
		t.Error("PST list must not advertise SR-TE (1): this daemon is the SRv6 PCC")
	}

	foundSRv6Sub := false
	for _, sub := range pstCap.SubTLVs {
		if _, ok := sub.(*wire.SRv6PCECapability); ok {
			foundSRv6Sub = true
		}
	}
	if !foundSRv6Sub {
		t.Error("SRv6-PCE-CAPABILITY sub-TLV missing under PATH-SETUP-TYPE-CAPABILITY")
	}

	if assoc == nil {
		t.Fatal("ASSOC-TYPE-LIST missing")
	}
	foundAssoc := false
	for _, at := range assoc.AssocTypes {
		if at == wire.AssocTypeSRPolicyAssociation {
			foundAssoc = true
		}
	}
	if !foundAssoc {
		t.Errorf("assoc types = %v, want SR Policy association", assoc.AssocTypes)
	}
}
