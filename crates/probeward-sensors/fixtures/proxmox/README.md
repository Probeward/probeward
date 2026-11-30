# Proxmox fixtures

Answers a Proxmox VE 9.1 host gave to a read-only API token (`PVEAuditor`), scrubbed. The rows that say
"three-node" or "cluster" with a state come from a Proxmox VE 9.3 cluster of three nodes instead. Guests are
renamed (`ct-gateway`, `vm-router`, `test-debian` and so on), the tags of the lab's own guests are dropped,
and the certificate fingerprint that `/nodes` lists is removed. Values, field names, error texts and the
field order within an object (sorted here) are the host's own. The node has the default name, `pve`.

| File | Request | Notes |
| :--- | :--- | :--- |
| `nodes.json` | `GET /nodes` | One online node. |
| `nodes-no-audit.json` | `GET /nodes` | The same node as a token with no role sees it: name and status only. |
| `cluster-resources-vm.json` | `GET /cluster/resources?type=vm` | Eleven guests: two running and six stopped of the lab's own (renamed), and three running test containers. `disk` is 0 for every virtual machine. |
| `cluster-resources-vm-later.json` | the same | Taken 29 seconds later, as the guests' `uptime` shows, so rates can be checked against real counters. |
| `cluster-resources-vm-no-audit.json` | the same | What a token with no role gets: an empty list. |
| `storage-list.json` | `GET /nodes/pve/storage` | The host's two storages. |
| `storage-status-local.json`, `storage-status-local-lvm.json` | `GET /nodes/pve/storage/{id}/status` | A directory storage and an LVM-thin pool. |
| `error-no-such-storage.json` (400), `error-wrong-node.json` (500), `error-no-privilege.json` (403) | the same | The bodies of the refusals. A wrong or revoked token gets HTTP 401 with an empty body. |
| `cluster-status-standalone.json` | `GET /cluster/status` | A node that is not in a cluster. The address is replaced by one from the documentation range. |
| `login-page.html`, `version.json` | `GET /`, `GET /api2/json/version` | What discovery reads. The build id is zeroed. |
| `backup-tasks.json` | `GET /nodes/pve/tasks?typefilter=vzdump` | Three real `vzdump` tasks of the test containers: one guest alone, a job of two guests, and a backup that failed at once. Times are shifted so that the recording moment is 1_800_000_000, the tests' clock zero. Task ids are numbered and the user is `monitor@pve`. |
| `backup-log-single.json`, `backup-log-multi.json`, `backup-log-failed.json` | `GET /nodes/pve/tasks/{upid}/log` | The logs of those three tasks, with the container names replaced. |
| `backup-content-auditor.json` | `GET /nodes/pve/storage/local/content?content=backup` | What a `PVEAuditor` token gets while backups exist there: an empty list. This is why the backup sensor reads task logs. |
| `cluster-status-healthy.json`, `cluster-status-one-offline.json`, `cluster-status-quorum-lost.json` | `GET /cluster/status` | A three-node cluster with every node up; with one node shut down (quorum holds); with two shut down (the survivor has lost quorum). The nodes are listed in a different order in each answer, as the cluster does. |
| `cluster-nodes-healthy.json`, `cluster-nodes-one-offline.json`, `cluster-nodes-quorum-lost.json` | `GET /nodes` | The same three moments. An offline node keeps its name, status and the sizes it last had, and nothing it measures. |
| `cluster-resources-vm-healthy.json`, `cluster-resources-vm-one-offline.json`, `cluster-resources-vm-quorum-lost.json` | `GET /cluster/resources?type=vm` | Three containers, one per node. After a clean shutdown the guests of the stopped nodes read as stopped. |
| `cluster-resources-vm-crashed-node.json`, `cluster-resources-node-crashed-node.json` | the same, and `?type=node` | One node powered off without warning: its running container is still listed as running, with the figures it had. Only the node list says the node is offline. |
| `cluster-resources-node-healthy.json` | `GET /cluster/resources?type=node` | All three nodes up. |
| `cluster-storage-list-healthy.json`, `cluster-storage-status-shared-healthy.json` | `GET /nodes/{node}/storage`, `.../storage/{id}/status` | A storage shared by the three nodes (LVM on a disk they all see) beside the local ones. |

The cluster recordings are scrubbed like the rest: nodes are `node1` to `node3`, the cluster is `lab`, guests are
`ct-one` to `ct-three`, addresses are from the documentation range, certificate fingerprints are removed, and the
cluster id and the guests' unique ids are replaced. Every request to an offline node (`/nodes/{node}/status`,
`/nodes/{node}/storage`) was answered with HTTP 595 and an empty body, which the tests write themselves.

No file here is written by hand. The hosts could not give an inactive or disabled storage; the tests write those. Re-record with `record_raw` in
`crates/probeward-sensors/tests/pve_live.rs`.
