# pathd-srv6 (working name)

A standalone SRv6 PCC daemon for Linux: it receives SRv6 SR Policies
from a Stateful PCE (Pola) over PCEP (RFC 9603) and installs them
into the Linux kernel as seg6 steering routes, coexisting with FRR
(which keeps owning the routing underlay).

Status: M1 (PCEP client session + RFC 8231 state synchronization)
done and verified against Pola v1.4.0 in the lab. The daemon holds a
session (OPEN with PST=3 + SRv6 capability advertisement, state
synchronization with the PLSP-ID 0 end-of-sync marker, keepalives,
reconnect with close-wait) but no policies yet; policy handling
lands in M2. See the MVP plan and the M1 result in the VM workspace
(`~/workspace/pathd-srv6/mvp-plan.md`, `mvp-m1-result.md`).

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
