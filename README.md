# pathd-srv6 (working name)

A standalone SRv6 PCC daemon for Linux: it receives SRv6 SR Policies
from a Stateful PCE (Pola) over PCEP (RFC 9603) and installs them
into the Linux kernel as seg6 steering routes, coexisting with FRR
(which keeps owning the routing underlay).

Status: M2 (policy reception + PCRpt completeness + state ledger)
done and verified against Pola v1.4.0 in the lab. The daemon holds a
session (M1) and gives PCInitiate / PCUpdate substance: received SR
Policies are recorded in the state ledger and answered with complete
PCRpt reports (IPV6-LSP-IDENTIFIERS TLV + SR Policy association), so
the PCE can register, update, and delete them. Kernel installation
of the policies lands in M3; at M2 the ledger is the boundary. See
the MVP plan and the M1/M2 results in the VM workspace
(`~/workspace/pathd-srv6/mvp-plan.md`, `mvp-m1-result.md`,
`mvp-m2-result.md`).

Layout:

- `cmd/pathd-srv6d/` - daemon entry point
- `internal/pcep` - PCEP client session layer (wire codec reused
  from Pola's pkg/packet/pcep; see docs/pola-reuse.md)
- `internal/policy` - protocol-independent SR Policy model
- `internal/installer` - netlink programming of seg6 routes
- `internal/steering` - VRF/prefix to color binding
- `internal/state` - installed-policy ledger and reconciliation
- `internal/api` - local show CLI
- `lab/` - verification scaffolding (from the trial)

Pending decisions (owner: user): the daemon's final name and
publication form, and the license. The name used here is a working
name only.
