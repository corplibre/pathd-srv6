# Pola v1.4.0 library reuse boundary (M0 determination)

Determined 2026-12-09 by reading the v1.4.0 source of
github.com/nttcom/pola (tag v1.4.0). This resolves the "unconfirmed"
item in MVP plan sections 3.2 / 6.3.

## Reusable as-is: pkg/packet/pcep (+ pkg/table)

The object/TLV layer is a symmetric wire codec and is client-usable:

- Non-test files of `pkg/packet/pcep` import only the standard
  library, `pkg/table`, and (object.go only) `internal/safecast`.
  The safecast import is internal to the pola module tree, so it
  does not block an external module from importing pkg/packet/pcep.
  `pkg/table` itself imports only the standard library. Neither
  package pulls in pkg/server, the CSPF engine, or the logger.
- Constructors and serializers exist for everything a PCC sends in
  OPEN (NewOpenMessage), Keepalive, and for all objects (SRP, LSP,
  ERO incl. SRv6-ERO subobjects, END-POINTS, ASSOCIATION) and TLVs
  (incl. IPV6-LSP-IDENTIFIERS and the SRv6-PCE-CAPABILITY /
  PATH-SETUP-TYPE capability types, which are exported structs we
  can populate ourselves; Pola's own preset helper
  polaPathSetupTypeCapability is unexported).
- Decoders exist for what a PCC receives at message level: OPEN,
  PCErr, Close.

## To write ourselves (bounded gaps in the library)

1. PCRpt send framing: `PCRptMessage` has DecodeFromBytes but no
   Serialize (the server only receives reports). We assemble a
   report from the per-object Serialize methods of StateReport's
   objects plus a CommonHeader of type PCRpt.
2. PCInitiate / PCUpdate receive framing: both message types have
   Serialize only, no DecodeFromBytes (the server only sends them).
   We frame them from CommonObjectHeader + per-object
   DecodeFromBytes, which all relevant objects provide.
3. The whole client session layer: `pkg/server` is listener-side
   only (Server.ListenTCP/acceptLoop; NewSession takes an accepted
   net.Conn together with a *table.LsTED). There is no Dial/connect
   path anywhere in non-test code. OPEN negotiation, state sync,
   keepalive handling, delegation, and reconnect/close-wait are
   written here, in internal/pcep.

## Boundary note

The codec's message constructors take `pkg/table` types (SRPolicy,
Segment, SegmentSRv6, CandidatePath). Those types are used only at
the pcep boundary; internal/policy keeps its own model and converts.

## Dependency pin

Module: github.com/nttcom/pola, version v1.4.0 (fixed; do not track
latest). The require line is added to go.mod as a separate step.
