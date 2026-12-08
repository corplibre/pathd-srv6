// Package pcep implements the PCEP client (PCC) session layer.
//
// Responsibilities (MVP plan section 3.1):
//   - Session establishment with a Stateful PCE (Pola), including the
//     OPEN send ordering learned in the trial: send our OPEN before
//     answering the peer's OPEN with a Keepalive.
//   - Capability advertisement in OPEN: PATH-SETUP-TYPE-CAPABILITY
//     with PST=3 and the SRv6-PCE-CAPABILITY sub-TLV (RFC 8408/9603).
//   - RFC 8231 state synchronization: report all local LSPs followed
//     by the PLSP-ID 0 end-of-sync marker.
//   - Delegation handling for PCInitiate / PCUpdate / delete-form
//     PCInitiate (RFC 8281), and PCRpt reporting that carries the
//     IPV6-LSP-IDENTIFIERS TLV and the SR Policy association
//     (RFC 9862) so the PCE can register the policy.
//   - Reconnection control: wait until the PCE has fully closed the
//     previous session before reconnecting.
//
// The wire codec (objects, TLVs, capabilities) is reused from Pola's
// pkg/packet/pcep; this package owns only the client session behavior
// and the message framing the library does not provide (PCRpt send
// framing, PCInitiate/PCUpdate receive framing). See
// docs/pola-reuse.md for the exact reuse boundary.
//
// The package is kept PST-generic: SRv6 specifics live in the ERO
// interpretation and in internal/installer, so a future integration
// with FRR pathd only replaces the owner of this session layer.
package pcep
