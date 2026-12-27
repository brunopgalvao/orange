# 11 — Telemetry (version 0)

## 1. Overview

A node reports what it is doing as metrics, a status document and a health verdict, so that an operator can graph it, alert on it and ask it whether it is well without reading logs. This document fixes the endpoints, the exposition format, every metric a node exports with its type and labels, how metrics emitted by the kernel and its modules (05 §4.7, 06 §4.2) are exported, the status document, and the alert and health semantics that ship with the framework (codex decision 0014).

Telemetry is *consensus-ignored*. Nothing a kernel can observe depends on it: `metric_emit` and `log_emit` return `0` whether or not the host records anything (05 §5), and the `Metric` effect produces no input. Two nodes that record differently, or a node that records nothing, execute and vote identically. Metric values are node-local observations (wall-clock durations, peer counts, traffic) and are never chain data.

## 2. Endpoints

Telemetry is served by the node's JSON-RPC HTTP server, on the same address (`--rpc`, `127.0.0.1:8545` by default), next to JSON-RPC on `POST`:

| Request | Response |
|---|---|
| `GET /metrics` | `200`, `Content-Type: text/plain; version=0.0.4; charset=utf-8`, every metric family of §4 in the format of §3 |
| `GET /status` | `200`, `Content-Type: application/json`, the document of §6; `503` with a plain-text reason when the kernel cannot answer the chain id query |
| `GET /health` | `200`, `ok`: the server is accepting connections |

One address keeps the deployment to one port to open and one process to scrape. An operator who must not expose JSON-RPC to the monitoring network fronts the address with a proxy that forwards only these paths. Answering a request reads node state on the node's own thread; it never blocks consensus for longer than rendering takes. The one kernel call telemetry makes is the chain id query (`kernel_query`): the node asks it on a `/metrics` or `/status` request until the kernel first answers, then keeps the id for its life and asks no more. Each such call is a kernel call like any other and is counted in the `orange_kernel_*` families of §4, faults included.

## 3. Exposition format

`/metrics` is the Prometheus text exposition format, version 0.0.4:

- Families appear in bytewise order of name. Each starts with `# HELP <name> <text>` and `# TYPE <name> <counter|gauge|histogram>`, followed by its samples, one per line: the sample name, the label set in braces if not empty, a space, the value, a line feed. No timestamps are written.
- A family is listed, with its `HELP` and `TYPE` lines, from the moment the node opens, even before it has samples. A labelled series appears once it is first recorded and stays until the node exits, except that the series of `orange_kernel_faults_total` for every `entrypoint` of 06 §3 and every `status` of §4, and of `orange_emitted_dropped_total` for every `reason` of §5, and `orange_queries_aborted_total`, exist at `0` from the moment the node opens.
- Label values are written between double quotes with `\` as `\\`, `"` as `\"` and line feed as `\n`; `HELP` text escapes `\` and line feed the same way. Label names are written in the order §4 lists them.
- Values are written as the shortest decimal that reads back as the same IEEE 754 double, or `NaN`, `+Inf`, `-Inf`.
- A counter's family name ends in `_total`. A histogram family `h` writes, per series, one `h_bucket` sample per bucket bound with the label `le` (the bound, last label) counting the observations less than or equal to it, a final `h_bucket{le="+Inf"}` equal to the count, then `h_sum` and `h_count`.

## 4. Metrics

Names follow EIP-2159 where it defines a metric (`ethereum_*`); every other name starts with `orange_` and is not an EIP-2159 name. Heights are heights, `ethereum_blockchain_height` included: on a chain that continues another they are below the Ethereum block numbers of its RPC by the `base` of spec 20 §3.7, and equal to them on every other. Durations are seconds, sizes bytes.

| Name | Type | Labels | Meaning |
|---|---|---|---|
| `ethereum_blockchain_height` | gauge | — | The current height of the canonical chain: the last block this node executed (EIP-2159), or, until it executes one, the height it took up from its chain store or a snapshot (22 §5, §7). |
| `ethereum_best_known_block_number` | gauge | — | The estimated highest block available (EIP-2159). The node does not know a sync target, so this equals the head, as EIP-2159 prescribes for a node that is not syncing. |
| `ethereum_peer_count` | gauge | — | Peers that completed the handshake (09 §3) (EIP-2159), each counted once however many connections it holds (two nodes that both dial each other hold two, 09 §5). Absent on a node without a peer-to-peer transport. |
| `orange_chain_finalized_height` | gauge | — | The last height this node finalized, or, until it finalizes one, the height it took up from its chain store or a snapshot, all of which is finalized (22 §5, §7). A restarted node therefore never reports a lower height than it held, while it waits for its peers. |
| `orange_chain_head_age_seconds` | gauge | — | Seconds since the head last advanced, or since the node opened if it has executed no block. Computed at scrape time. |
| `orange_chain_id` | gauge | — | The chain id the kernel reports (§2). Absent until the kernel has answered once, then kept. |
| `orange_blocks_executed_total` | counter | — | Blocks this node executed (`ExecuteBlock` applied). |
| `orange_blocks_finalized_total` | counter | — | Blocks this node finalized (`FinalizeBlock` applied). |
| `orange_block_transactions_total` | counter | — | Transactions in executed blocks, from each `ExecuteSummary.tx_count`. |
| `orange_block_gas_used_total` | counter | — | Gas used by executed blocks, from each `ExecuteSummary.gas_used`. |
| `orange_mempool_transactions` | gauge | — | Transactions waiting in the mempool. Computed at scrape time. |
| `orange_mempool_bytes` | gauge | — | Raw bytes of those transactions. Computed at scrape time. |
| `orange_driver_timers` | gauge | — | Timers the driver has armed and not yet seen fire. Computed at scrape time. |
| `orange_kernel_call_duration_seconds` | histogram | `entrypoint` | Wall-clock duration of each top-level kernel entrypoint call (06 §3), from entry to termination; `_count` is the number of calls. |
| `orange_kernel_gas_used_total` | counter | `entrypoint` | VM gas those calls consumed. |
| `orange_kernel_faults_total` | counter | `entrypoint`, `status` | Calls that ended in anything but `Halt` (06 §6). A fault of a `kernel_driver_*` entrypoint is a driver fault. A query aborted by its own budget is not a fault and is counted below instead. |
| `orange_queries_aborted_total` | counter | — | `kernel_query` calls, traces (20 §9) included, that ended in `OutOfGas` within a budget below the kernel gas (06 §6): whoever asked chose the work, so any client can raise it. A query given the whole kernel gas that exhausts it is a fault. |
| `orange_kernel_logs_total` | counter | `level` | Lines written with `log_emit` by the kernel and the instances it invoked. |
| `orange_emitted_counter_total` | counter | `origin`, `name` | Counters emitted by the driver, the kernel and sandboxed instances (§5). |
| `orange_emitted_gauge` | gauge | `origin`, `name` | Gauges emitted by the kernel and sandboxed instances (§5). |
| `orange_emitted_dropped_total` | counter | `reason` | Emitted metrics the node discarded (§5). |
| `orange_p2p_bytes_total` | counter | `direction` | Bytes the transport read from and wrote to its connections. |
| `orange_p2p_frames_total` | counter | `direction`, `kind` | Frames (09 §2) the transport received, and queued for sending, including each connection's `Hello`. |
| `orange_upgrade_blocked` | gauge | — | `1` while a pending kernel upgrade cannot be enacted by this host (13 §7.2), else `0`. |
| `orange_upgrade_missing_gates` | gauge | — | Feature gates the chain has locked in that this host release does not support (13 §7.2). |
| `orange_upgrade_activation_height` | gauge | — | The activation height of the pending kernel upgrade (13 §4), or `0` while none is pending. |
| `orange_kernel_version` | gauge | — | The running kernel's version (06 §7.1), as its `upgrade_status` reports it; `0` for a kernel that does not serve the query. |
| `orange_gate_active` | gauge | `gate` | `1` while the feature gate is active for the next block and served by this host (13 §8.6), else `0`. One series per gate the host release supports, from the moment the node opens. |
| `orange_build_info` | gauge | `version` | Always `1`; `version` is the node release. |
| `orange_node_start_time_seconds` | gauge | — | Unix time at which the node opened. |
| `orange_node_open_seconds` | gauge | — | Seconds from opening the chain store to the node being ready to serve: the restart time (22 §5). |
| `orange_store_size_bytes` | gauge | — | Size of the chain store file on disk (22 §4). Absent on a node that keeps its state in memory, as are the three below. |
| `orange_store_write_bytes_total` | counter | — | Bytes of keys, values and trie nodes the chain store wrote since the node opened; per block, its write amplification (22 §8). |
| `orange_store_versions` | gauge | — | Block versions the chain store keeps the state of (20 §5.1). |
| `orange_store_nodes` | gauge | — | Trie nodes the chain store holds: those the kept roots reach, and those only older versions reached until a prune drops them (22 §3.2). |
| `orange_writes_blocked` | gauge | — | `1` while the node cannot write to its data directory, `writeAlert` of §6 not being `null`, else `0`. |
| `orange_write_failures_total` | counter | — | Writes to the data directory that the disk refused: each try of the driver store (08 §7), and the block the chain store could not write (22 §4). |
| `orange_disk_free_bytes` | gauge | — | Bytes the file system of the data directory still has for this node. Computed at scrape time. Absent on a node that keeps nothing on disk. |

Label values:

- `entrypoint`: the export name called, one of the names of 06 §3.
- `status`: `out_of_gas`, `trap`, `memory_fault`, `invalid_jump`, `host_error` or `step_limit` (01 §6).
- `level`: `error`, `warn`, `info`, `debug`, `trace` for `log_emit` levels 0 to 4; `other` for any other level.
- `direction`: `in` or `out`.
- `kind`: `hello`, `message`, `tx`, `request`, `response`, `sync_request`, `sync_response`, `get_peers`, `peers`, `auth`, the frame variants of 09 §2.
- `gate`: a feature gate's index (13 §8.1), in decimal.
- `origin`, `name`, `reason`: §5.

`orange_kernel_call_duration_seconds` has the bucket bounds 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5 and 10 seconds. Calls made by `invoke` inside a kernel call are part of that call and are not counted separately. The calls a kernel switch makes (06 §7) are counted like any other: `kernel_version` of the running kernel and of a pending upgrade's module, when the host prepares it and at the switch, and the new kernel's `kernel_migrate`, so a `kernel_migrate` that halts the node is a fault in `orange_kernel_faults_total`.

## 5. Emitted metrics

The driver emits metrics with the `Metric { name, value }` effect (06 §4.2); any instance emits them with `metric_emit` (05 §4.7), whose `kind` argument this document defines:

| `kind` | Meaning | Exported as |
|---|---|---|
| 0 | counter step: `value` (≥ 0) is added to the counter `name` | `orange_emitted_counter_total` |
| 1 | gauge: the gauge `name` is set to `value` | `orange_emitted_gauge` |

The `Metric` effect is a counter step (kind 0). The `origin` label says who emitted: `driver` for the effect, `kernel` for `metric_emit` from a `Privileged` instance, `sandboxed` for `metric_emit` from a `Sandboxed` instance (a kernel module or contract run through `invoke`). The same `name` from two origins is two series, so a contract cannot move a kernel metric, and the series limit below is kept per origin, so a contract cannot keep a kernel or driver metric from being recorded.

A name is 1 to 64 bytes of ASCII letters, digits, `_`, `.`, `:` and `-`, exported verbatim as the `name` label. The node drops an emitted metric, and counts it in `orange_emitted_dropped_total` with `reason`:

- `name`: the name breaks the rule above;
- `kind`: `kind` is neither 0 nor 1;
- `negative`: a counter step is negative;
- `cardinality`: the name is new and the family already holds 256 series of the same origin.

Dropping is the "MAY drop" of 05 §4.7; it never changes what the instance observes. Emitted metrics are recorded after the call that emitted them ends, whatever its status, since they are not state.

## 6. Status document

`GET /status` returns one JSON object:

| Field | Type | Meaning |
|---|---|---|
| `version` | string | Node release, as in `orange_build_info`. |
| `chainId` | number | Chain id from the kernel. |
| `chainName` | string | The chain's name (20 §3.4) from its genesis parameters, or `""` for a chain without one. |
| `head` | number | `ethereum_blockchain_height`. |
| `headAgeSeconds` | number | `orange_chain_head_age_seconds`. |
| `finalized` | number | `orange_chain_finalized_height`. |
| `p2p` | boolean | Whether the node runs a peer-to-peer transport. |
| `peers` | number | `ethereum_peer_count`, or `0` without a transport. |
| `mempool` | number | `orange_mempool_transactions`. |
| `uptimeSeconds` | number | Seconds since the node opened. |
| `validator` | string or null | The node's validator id (08 §2) as `0x` hex, or `null` for a node without a consensus key. |
| `upgradeAlert` | string or null | Why the pending kernel upgrade cannot be enacted by this host (13 §7.2), or `null` when there is none or it can. |
| `missingGates` | array of numbers | The gates (13 §8.1) the chain has locked in that this host release does not support, ascending; empty when there are none. |
| `kernelVersion` | number | `orange_kernel_version`. |
| `kernelHash` | string | The code hash (03 §1) of the running kernel, as `0x` hex. |
| `activeGates` | array of numbers | The gates active for the next block that this host serves (13 §8.6), ascending; empty when there are none. |
| `pendingUpgrade` | object or null | The pending kernel upgrade (13 §4) as `{"codeHash": string, "activationHeight": number}`, or `null` while none is pending. |
| `syncAlert` | string or null | Why the node cannot catch up from its peers' blocks (09 §6a, step 6): a peer reported a finalized height at or above the next block the node needs and no longer holds that block, as a node further behind than its peers keep blocks finds (22 §8.1); the remedy, `--sync-from-peers` or `--snapshot`, is named. `null` otherwise. |
| `writeAlert` | string or null | Why the node cannot write to its data directory, and what ends it (§6.1), or `null` while it can. |
| `diskFreeBytes` | number or null | `orange_disk_free_bytes`, or `null` on a node that keeps nothing on disk. |

Fields are only ever added; a client ignores fields it does not know, and reads the fields an earlier release does not send as absent: `upgradeAlert`, `pendingUpgrade`, `syncAlert`, `writeAlert` and `diskFreeBytes` as `null`, `missingGates` and `activeGates` as empty, `kernelVersion` as `0`, `kernelHash` as zero and `chainName` as `""`.

### 6.1 A node that cannot write

A node sends nothing that depends on a write the disk refused (08 §7), so a validator with a full disk, or one mounted read-only, casts no vote. It keeps running and answering, and says why in `writeAlert`:

- **The driver store** refused (`driver store: …`). Nothing is lost: the node keeps what it could not write, tries again with every poll, and goes on by itself, with `writeAlert` `null` again, as soon as the disk takes it.
- **The chain store** refused a block (`chain store: …`). The driver counts that block as executed, and the commit may or may not have reached the disk, which only opening the file again tells. So the node has stopped (22 §4), and has to be restarted once there is room; it goes on from the last block on disk. `writeAlert` stays until then, also when there is room again.

A node that follows the others runs into the second soon after the first, since it goes on executing their blocks.

The node logs an error that goes on once, again after 10 seconds and then after twice as long each time, at most 10 minutes, with how often it came up and for how long. When `writeAlert` becomes `null` it logs that too.

## 7. Alerts and the health verdict

The framework ships alert rules for Prometheus (`ops/alerts.yml`), a scrape configuration (`ops/prometheus.yml`) and a Grafana dashboard (`ops/grafana-orange.json`) over the metrics of §4. A test keeps them honest: every metric name in an alert expression or a dashboard query must be one a node exports; every threshold in the rule file, in the table below and in the list of health checks must equal the default the health verdict uses; and every series an alert reads with `increase` must exist at `0` when the node opens (§3), since `increase` sees no step in a series whose first sample is already `1`, and the first fault would otherwise go unalerted.

| Alert | Condition | For | Severity |
|---|---|---|---|
| `OrangeNodeDown` | the scrape fails (`up == 0`) | 1 m | critical |
| `OrangeHeadNotAdvancing` | `orange_chain_head_age_seconds > 60` | 1 m | critical |
| `OrangeFinalityLag` | `ethereum_blockchain_height − orange_chain_finalized_height > 16` | 2 m | warning |
| `OrangeNoPeers` | `ethereum_peer_count < 1` (only nodes with a transport have the series) | 2 m | critical |
| `OrangeMempoolBacklog` | `orange_mempool_transactions > 1000` | 5 m | warning |
| `OrangeDriverFault` | `orange_kernel_faults_total` of a `kernel_driver_*` entrypoint increased in the last 5 m; the host drops a peer's input that faults, else restarts the driver, and halts when it goes on faulting (06 §6) | — | critical |
| `OrangeKernelFault` | `orange_kernel_faults_total` of any other entrypoint increased in the last 5 m; queries aborted by their own budget are not among them (§4) | — | warning |
| `OrangeKernelCallSlow` | p99 of `orange_kernel_call_duration_seconds` over 5 m `> 1` s, per entrypoint | 10 m | warning |
| `OrangeUpgradeBlocked` | `orange_upgrade_blocked + orange_upgrade_missing_gates > 0` | — | critical |
| `OrangeWritesBlocked` | `orange_writes_blocked > 0` | — | critical |
| `OrangeDiskLow` | `orange_disk_free_bytes < 2147483648` (2 GiB; only nodes with a data directory have the series) | 5 m | warning |
| `OrangeEmittedMetricsDropped` | `orange_emitted_dropped_total` increased in the last 15 m | — | info |

`orange doctor [--rpc <addr>]` reads `/status` and `/metrics` once and judges the node by the same conditions on that snapshot. The node is unhealthy, with one reason per failed check, when:

1. `headAgeSeconds` exceeds the head-age limit (default 60 s, `--max-head-age`);
2. `head − finalized` exceeds the finality-lag limit (default 16, `--max-finality-lag`);
3. `p2p` is true and `peers` is below the peer minimum (default 1, `--min-peers`);
4. `mempool` exceeds the mempool limit (default 1000, `--max-mempool`);
5. any `orange_kernel_faults_total` series is above zero: a fault since the node opened, which `orange_queries_aborted_total` does not count (§4), so that no client can make a node unhealthy with a query that costs too much;
6. for any entrypoint but `kernel_init`, `kernel_migrate` and `kernel_version`, which run only at open or around a kernel switch, `orange_kernel_call_duration_seconds` `_sum / _count` exceeds the call-time limit (default 1 s, `--max-call-ms`): a mean since the node opened, where the alert uses a recent p99;
7. `upgradeAlert` is not `null`, or `missingGates` is not empty: the node cannot run what the chain is upgrading to (13 §7.2);
8. `syncAlert` is not `null`: the node is too far behind to catch up from its peers' blocks (22 §8.1), and the reason names the remedy;
9. `writeAlert` is not `null`: the node cannot write and votes on nothing, and the reason says whether room on the disk is enough or a restart is needed too (§6.1);
10. `diskFreeBytes` is below the free-space minimum (default 2048 MiB, `--min-disk-free`).

The doctor prints a summary line and `healthy` and exits with status 0, or prints the summary, `unhealthy:` and the reasons to standard error and exits with status 2. A node it cannot reach, or whose answers do not parse, is reported the same way with the reason.

## 8. Cost

Recording is a constant number of map updates per kernel call, block and transport poll; rendering happens only when `/metrics` is requested, and a request runs no kernel call once the chain id is known (§2). The budget of decision 0014, under 2% of node CPU, holds with a scrape interval of one second or more.
