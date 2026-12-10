# Operator assets

What a node exports is specified in [spec 11](../spec/11-telemetry.md); a test (`crates/orange-metrics/tests/ops.rs`) keeps these files in step with it.

- `alerts.yml` — Prometheus alert rules: the conditions of spec 11 §7, with the thresholds `orange doctor` judges by.
- `prometheus.yml` — a scrape configuration for one node on this machine (`127.0.0.1:8545`).
- `grafana-orange.json` — the orange dashboard: chain progress, kernel calls, peers, mempool, emitted metrics, kernel upgrades and feature gates.
- `Dockerfile`, `docker-compose.yml`, `prometheus-devnet.yml`, `grafana/` — the compose stack below.
- `testnet/` — the genesis ceremony, per-host configuration (systemd unit, container, `node.env`), the `orange-ops` and `orange-host` deploy and operate scripts and the runbook for a network of several operators on several hosts: [`testnet/README.md`](testnet/README.md); `tools/rehearse-testnet.sh` rehearses all of it on this machine.
- `networks.json` — the registry of launched networks: name, kind, chain id, genesis hash, launch date.

## The compose stack

`docker-compose.yml` runs the topology of `orange devnet init --validators 4` as containers: one image built once from `Dockerfile` (the host in release mode plus the committed kernel fixtures `kernel.elf` and `kernel_v2.elf`), an `init` service that writes genesis, keys and the recompiled kernel to a volume, four validators that dial each other by service name (resolved at every dial, spec 09 §5), with the others as bootstrap addresses and their own fixed addresses advertised for peer exchange (spec 09 §5a; a signed record carries an ip:port, never a name), Prometheus scraping all four with `alerts.yml` loaded, and Grafana with the dashboard provisioned.

```sh
docker compose -f ops/docker-compose.yml up --build -d
orange devnet status --rpc 127.0.0.1:8545,127.0.0.1:8546,127.0.0.1:8547,127.0.0.1:8548
open http://127.0.0.1:3000   # Grafana, anonymous admin; Prometheus is on :9090
docker compose -f ops/docker-compose.yml down -v
```

The nodes' JSON-RPC is published on `127.0.0.1:8545` to `8548`, Prometheus on `127.0.0.1:9090` and Grafana on `127.0.0.1:3000`: loopback only, since the RPC is unauthenticated (the nodes run without `--rpc-stop`, so it serves no `orange_stop`, and answers no browser page, spec 20 §8.5) and Grafana runs as an anonymous admin. The genesis has epochs of 20 blocks, DKG phases of 5 and a known governance key (`ORANGE_GOVERNANCE_KEY`, default `0x60…60`; `ORANGE_EPOCH_BLOCKS` and `ORANGE_DKG_PHASE_BLOCKS` change the epochs). The `devnet` volume keeps the chain's identities and each node's driver state (`node-<i>/driver.state` and `persist.log`) across `up` and `down`; `down -v` starts over.

`tools/compose-smoke.sh` is the stack's test, and CI runs it whenever the image or the stack changes (`.github/workflows/compose.yml`): it builds the image, brings the stack up from an empty volume, waits for every node to answer `eth_chainId`, make blocks and finalize them, checks that they agree on a finalized block's hash, that each serves `/health`, `/status` and `/metrics` with its three peers, that `orange doctor` passes, that Prometheus scrapes all four with the alert rules loaded and evaluating, and that Grafana has its data source, the dashboard and answers a query through Prometheus; then it stops one validator, checks the others go on, starts it and checks it catches up, and takes the stack down (`down -v`), printing the containers' logs if anything failed. `SMOKE_EXTERNAL=1` checks a stack that is already up and leaves it running; `RPCS`, `PROMETHEUS_URL` and `GRAFANA_URL` point it elsewhere (an empty URL skips that part), so the node checks also run against `orange devnet up`.

```sh
tools/compose-smoke.sh                                   # build, up, check, restart one, down
SMOKE_EXTERNAL=1 tools/compose-smoke.sh                  # check a running stack
```

To rehearse a kernel upgrade on the stack, as `tools/rehearse-upgrade.sh` does on a local devnet:

```sh
ORANGE_DOCKER=1 tools/compose-rehearsal.sh              # up --build, rehearse, down -v
# or by hand, against a running stack:
DEVNET_DRIVER=compose RPCS=127.0.0.1:8545,127.0.0.1:8546,127.0.0.1:8547,127.0.0.1:8548 \
  GOVERNANCE_KEY=6060606060606060606060606060606060606060606060606060606060606060 \
  tools/rehearse-upgrade.sh compose crates/orange-node/tests/fixtures/kernel_v2.elf
```

The compose driver stops and starts validators with `docker compose stop` and `start`; a restarted container resumes the view its driver state on the volume records, so it never votes twice in one view, opens the chain state its store on the volume holds without executing anything again (spec 22 §5) and syncs the rest from its peers (spec 08 §7), as a restarted process does; `docker compose stop` and `start` of the whole stack brings the chain back where it was. `cargo test -p orange-cli --test devnet` runs the compose rehearsal only when `ORANGE_DOCKER` is set.

## Prometheus and Grafana by hand

For nodes on this machine, point Prometheus at them and import the dashboard:

```sh
prometheus --config.file=ops/prometheus.yml    # edit the targets for more nodes
# Grafana: add the Prometheus data source, import ops/grafana-orange.json
```

The dashboard's `Node` variable lists every scraped instance; the "Kernel upgrades" row shows each node's kernel version, the activation height of a pending upgrade, the active feature gates and the upgrade alerts of spec 13 §7.2.
