# lab

Verification scaffolding for the MVP acceptance tests (M1-M5).

The trial scaffolding is reused: the Docker Compose form that the
trial actually ran is canonical (Mac Colima profile `pcep`). The
files here are copies of the trial set in the VM workspace
(`~/workspace/pathd-srv6/trial/`: compose.yaml, polad.yaml,
policy-*.yaml, node-setup-docker.sh, host-setup-docker.sh); the
working copy the lab actually runs from is `~/pathd-srv6-trial/` on
the Mac. The trial topology definition is `topo.clab.yaml` in the
VM trial directory.

M1 usage: bring up `pola` and a node (e.g. `r2`), build the daemon
for the container (`GOOS=linux GOARCH=arm64 go build
./cmd/pathd-srv6d`), copy it into the node, and run it in place of
OpenPCC:

    pathd-srv6d -pce "[fd00:100::254]:4189" -local "[fd00:100::2]:0" -keepalive 10

Then check `pola session` inside the pola container: the session
must be `up` with `LSP-DB Sync: finished` and SRv6-PCE-CAPABILITY /
PATH-SETUP-TYPE-CAPABILITY: SRv6-TE in the Common capabilities.
