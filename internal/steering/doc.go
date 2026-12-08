// Package steering binds traffic to policies: VRF (tenant) and
// destination prefix to color, realized as ip rules pointing at the
// per-color tables maintained by internal/installer.
//
// The steering unit of the first stage is the tenant (= VRF). The
// overlay itself (VXLAN VNI/VTEP management) is out of scope; this
// package only decides which policy carries a tenant's traffic.
// Stage 1 classification is a static rule file; FlowSpec integration
// is a later, separately designed step.
package steering
