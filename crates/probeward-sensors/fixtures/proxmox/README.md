# Proxmox fixtures

Answers a Proxmox VE 9.1 host gave to a read-only API token (`PVEAuditor`), scrubbed. Guests are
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
| `handwritten-cluster-status-3-nodes.json` | `GET /cluster/status` | **Written by hand**: a cluster of three nodes with quorum. The tests take a node offline or lose quorum by editing it. |

The only file that is not a recording starts with `handwritten-`, so that nobody mistakes it for one. The
host could not give an offline node, an inactive or disabled storage, or a node answering 595; the tests write
those by hand. Re-record with `record_raw` in `crates/probeward-sensors/tests/pve_live.rs`.
