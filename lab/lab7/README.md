# lab7 — M4 verification lab (VRF-scoped steering)

Extension of the M3 lab (`../lab6/`), which stays untouched, as do
the trial scaffolding and `bgpls/`. This lab lives on the Mac at
`~/pathd-srv6-lab7/` and runs on the same Colima profile `pcep`.

## Prerequisite: the vrf kernel module in the Colima VM

The Colima VM kernel (6.8.0-117-generic) has `CONFIG_NET_VRF=m`
but the image ships without the module, so `ip link add type vrf`
fails with "Unknown device type" until the module package is
installed **inside the VM** (once per profile lifetime):

    colima ssh -p pcep -- sudo apt-get install -y linux-modules-extra-$(uname -r)
    colima ssh -p pcep -- sudo modprobe vrf

## Topology

- Underlay `srv6net7` (fd00:100::/64): `pola` (PCE, ::254),
  `r1`..`r6` (SR nodes, locators 5f00:1:\<n\>::/48, End SID
  5f00:1:\<n\>:1::, fixed MACs), `h2` (policy endpoint, ::12)
- Tenant A `tenantA7` (fd00:200::/64): r1 (::1) <-> hA (::11)
- Tenant B `tenantB7` (fd00:300::/64): r1 (::1) <-> hB (::11)

On r1, the tenant-facing interfaces are enslaved to real l3mdev
VRF devices `vrfA` (table 1101) and `vrfB` (table 1102). Note the
provisioning order measured on this kernel: enslaving an
interface **flushes its global IPv6 addresses**, so the tenant
addresses docker assigned are re-added after enslaving (their
connected routes then land in the VRF tables). Each VRF
table carries the plain underlay route (fd00:100::/64) for
non-steered traffic; the global table carries the return routes
into the VRFs (`dev vrfA` / `dev vrfB`). Interface names are
discovered by address in `node-setup7.sh`, not assumed from
docker's assignment order.

## Policy and binding under test

`policy-r1.yaml` (explicit, color 100, endpoint fd00:100::12):
r1 encapsulates towards h2 via r2 → r4 → r6 (the M3 detour).
`steering.txt` binds color 100 to `vrfA` only. Expected outcome:

- hA → h2 traffic takes the SR detour (SRH visible, transits r2)
- hB → h2 traffic goes direct, no SRH, never transits r2
- deleting the policy returns hA to the direct path
- deleting `vrfA` and then delivering the policy fails the
  install; Pola shows the policy State: down

## Run outline

    docker compose up -d
    # wait for SETUP_DONE in every container, then:
    docker cp pathd-srv6d pcep7-r1:/usr/local/bin/pathd-srv6d
    docker cp steering.txt pcep7-r1:/steering.txt
    docker exec -d pcep7-r1 pathd-srv6d -pce "[fd00:100::254]:4189" \
        -local "[fd00:100::1]:0" -keepalive 10 \
        -locators "5f00:1:1::/48" -oif <r1 underlay dev> \
        -steering-file /steering.txt
    docker exec pcep7-pola pola session            # sync finished
    docker exec pcep7-pola pola sr-policy add -f /pola/policy-r1.yaml --no-sid-validate
    docker exec pcep7-r1 ip -6 rule show           # iif vrfA rule, priority 101
    docker exec pcep7-r1 ip -6 route show table 10001
    docker exec pcep7-ha ping -c 3 fd00:100::12    # via detour (SRH)
    docker exec pcep7-hb ping -c 3 fd00:100::12    # direct, no SRH
    docker exec pcep7-pola pola sr-policy delete -f /pola/policy-r1.yaml
    docker compose down
