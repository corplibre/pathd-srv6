// Package state is the ledger of installed policies and the source
// of truth for what the daemon believes is programmed in the kernel.
//
// Responsibilities:
//   - Record installed policies (as reported via PCRpt).
//   - On startup, reconcile the ledger with the routes actually
//     present in the kernel before synchronizing to the PCE.
//   - Track RFC 8231 State Timeout: policies whose state timeout
//     expires after a PCE disconnect are removed, not kept.
package state
