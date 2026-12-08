// Package installer programs the internal policy model into the
// Linux kernel via netlink (seg6 H.Encaps / H.Encaps.Red routes in a
// dedicated routing-table range).
//
// Installer semantics fixed by the trial (MVP plan section 2):
//   - A received segment list is steering-only. The installer never
//     creates local SIDs from ERO contents; ERO SIDs describe SIDs
//     that already exist (RFC 9603).
//   - Only this node's own SIDs may be selected where local handling
//     is required. Installing another node's SID locally was measured
//     to break forwarding (trial result section 8.3).
//   - The Binding SID is the single exception: it is the entry point
//     this node itself terminates. How it is represented in the
//     kernel is an M3 decision item.
//   - Install and removal are symmetric: PCUpdate removes the old
//     segment list's routes before installing the new one, and a
//     failed install rolls back partial state.
//
// No zebra API is used; routes stay inside the dedicated table range
// so they cannot collide with FRR's routing.
package installer
