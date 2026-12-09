# lab6 — M3 verification lab (6 nodes)

Separate scaffolding for the M3 acceptance tests. The trial's
3-node lab (`../`, Mac `~/pathd-srv6-trial/`) is untouched; this
lab lives on the Mac at `~/pathd-srv6-lab6/` and runs on the same
Colima profile `pcep`.

## Topology

One L2 segment (docker bridge `srv6net6`, fd00:100::/64) with:

- `pola` — Pola PCE v1.4.0, fd00:100::254, PCEP port 4189
- `r1`..`r6` — SRv6 nodes, fd00:100::1–6, locators 5f00:1:\<n\>::/48,
  End SID 5f00:1:\<n\>:1:: each; fixed MACs 02:00:00:00:00:0\<n\>
- `h1` / `h2` — traffic endpoints, fd00:100::11 / fd00:100::12

Every node carries static neighbor entries for all other nodes'
End SIDs (End SIDs are `local` routes on `lo`, so they never answer
ND on eth0 — the trial T3 lesson). h1 routes h2's address via r1,
so h1→h2 traffic always enters the headend.

The daemon under test runs only on r1 (the headend):

    pathd-srv6d -pce "[fd00:100::254]:4189" -local "[fd00:100::1]:0" \
        -keepalive 10 -locators "5f00:1:1::/48" -oif eth0

## Policy under test

`policy-r1.yaml` (explicit, 3 segments): r1 encapsulates towards
h2 via r2 → r4 → r6. `policy-r1-v2.yaml` re-adds the same policy
with the segment list r3 → r5 → r6, which Pola turns into a
PCUpdate. Deleting the policy must remove the daemon's routes.

## Run outline

    docker compose up -d
    # wait for SETUP_DONE in every node, then copy the daemon in:
    docker cp pathd-srv6d pcep6-r1:/usr/local/bin/pathd-srv6d
    docker exec -d pcep6-r1 pathd-srv6d ... (flags above)
    docker exec pcep6-pola pola session          # sync finished
    docker exec pcep6-pola pola sr-policy add -f /pola/policy-r1.yaml --no-sid-validate
    docker exec pcep6-r1 ip -6 route show table 10001   # encap seg6 route
    docker exec pcep6-r1 ip -6 rule show                # steering rule
    docker exec pcep6-h1 ping -c 3 fd00:100::12         # traffic flows
    # tcpdump on r2/r4/r6: SRH segleft 2 -> 1 -> 0, decap at r6
    docker compose down
