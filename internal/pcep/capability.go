package pcep

import (
	wire "github.com/nttcom/pola/pkg/packet/pcep"
)

// AdvertisedCapabilities returns the capabilities this PCC advertises in
// its OPEN object:
//
//   - STATEFUL-PCE-CAPABILITY (RFC 8231/8281) with the LSP Update (U)
//     and LSP Instantiation (I) flags, plus the Color flag (RFC 9863),
//     so the PCE may update and instantiate delegated SR Policies.
//   - PATH-SETUP-TYPE-CAPABILITY (RFC 8408) listing only PST=3
//     (SRv6-TE), with the SRv6-PCE-CAPABILITY sub-TLV (RFC 9603).
//     The trial showed that a PCE (Pola) refuses SRv6 policy
//     instantiation when this advertisement is missing (trial §7-3).
//   - ASSOC-TYPE-LIST with the SR Policy association type (RFC 9862).
//
// PST=1 (SR-MPLS) is deliberately not advertised: this daemon is the
// SRv6 PCC. The session layer stays PST-generic (design §3.6), so a
// future integration only widens this list in one place.
func AdvertisedCapabilities() []wire.CapabilityInterface {
	return []wire.CapabilityInterface{
		&wire.StatefulPCECapability{
			LSPUpdateCapability:        true,
			LSPInstantiationCapability: true,
			ColorCapability:            true,
		},
		&wire.PathSetupTypeCapability{
			PathSetupTypes: wire.Psts{wire.PathSetupTypeSRv6TE},
			SubTLVs: []wire.TLVInterface{
				&wire.SRv6PCECapability{},
			},
		},
		&wire.AssocTypeList{
			AssocTypes: []wire.AssocType{wire.AssocTypeSRPolicyAssociation},
		},
	}
}
