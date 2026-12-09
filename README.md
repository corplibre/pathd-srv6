# pathd-srv6 (working name)

A standalone SRv6 PCC daemon for Linux: it receives SRv6 SR Policies
from a Stateful PCE (Pola) over PCEP (RFC 9603) and installs them
into the Linux kernel as seg6 steering routes, coexisting with FRR
(which keeps owning the routing underlay).

Status: M4 (VRF-scoped steering) done and verified against Pola
v1.4.0 in the 6-node lab (`lab/lab7/`, an extension of the M3 lab
in `lab/lab6/`). Received SR Policies are programmed into the
Linux kernel by the installer: H.Encaps steering routes in a
dedicated table range (default 10000–11023), one table per
policy, with startup reconciliation against the ledger (orphan
cleanup). A static bindings file (`-steering-file`, one
"<vrf-name> <color>" pair per line) scopes a color's policies to
tenant VRFs: the installer then places one policy-routing rule
per VRF (iif = the VRF device, priorities below the kernel's
l3mdev rule) instead of the single global rule, so only that
tenant's traffic takes the policy's path. A policy bound to a
VRF that does not exist fails installation and is reported
operationally down in PCRpt. Installation outcomes are reported
via the LSP operational state in PCRpt. H.Encaps.Red is
installable on the lab kernel but not selected by default: the
M3 measurements showed reduced-SRH forwarding depends on the
segment endpoints' kernels (see the M3 result). See the MVP plan
and the milestone results in the VM workspace
(`~/workspace/pathd-srv6/mvp-plan.md`, `mvp-m1-result.md`,
`mvp-m2-result.md`, `mvp-m3-result.md`, `mvp-m4-result.md`).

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
