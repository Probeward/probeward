# Kubernetes cluster (`k8s_cluster`)

Reports the state of a Kubernetes cluster as a whole, read from its API server: whether the API server is ready and the
names of the readiness checks that fail, its version, the days left on the certificate it serves, the nodes that are
not ready or cordoned, the pods that are pending or have failed, and the share of the nodes' CPU and memory in use. It
needs a service account that can only read, described with the role on [the Kubernetes page](kubernetes.md#the-service-account).
Nothing is installed in the cluster, and the sensor changes nothing in it.

## What it looks like

![The page of a k8s_cluster sensor in the light theme](../../ui/e2e/screenshots/sensors/k8s_cluster-sensor-light.png)

The page of a Kubernetes cluster sensor after a few polls, counting the pods of one namespace of a three-node lab
cluster with one node cordoned, two pods that cannot pull their image, one that cannot be scheduled and a failed job.
The two pod channels are over their warning limit, so the sensor is a warning. In the dark theme:
[the sensor's page](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_cluster-sensor-dark.png). The form for adding it, with its parameters filled in:
[light](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_cluster-form-light.png), [dark](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_cluster-form-dark.png).

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `ready` | API server ready: 1 Ready, 0 Not ready (`/readyz`) | | Not ready is down |
| `checks_failing` | Readiness checks failing | | none |
| `minor_version` | Kubernetes minor version: 30 for 1.30 | | none |
| `cert_days_remaining` | Days until the certificate the API server presents expires | days | warning below 30, error below 7 |
| `nodes_total` | Nodes | | none |
| `nodes_not_ready` | Nodes whose `Ready` condition is not `True` (`False` or `Unknown`) | | warning above 0 |
| `nodes_cordoned` | Nodes marked unschedulable (`kubectl cordon`, or drained) | | none |
| `pods_pending` | Pods in phase `Pending`, in every namespace or in `namespace` | | warning above 0 |
| `pods_failed` | Pods in phase `Failed`, in the same scope | | warning above 0 |
| `cpu_used_pct` | CPU in use, of all the nodes' allocatable CPU (metrics API) | % | warning above 85, error above 95 |
| `mem_used_pct` | Memory in use, of all the nodes' allocatable memory (metrics API) | % | warning above 85, error above 95 |
| `api_ms` | Time the API server took to answer `/readyz` | ms | warning above 3000 |

**An API server that answers but is not ready is a reading, not a failed poll**: the sensor is Down, `ready` is 0,
and the message names the failing checks (`the API server (v1.31.2) is not ready, failing: etcd, etcd-readiness`).
The rest is read as usual when the server still answers; when it does not, the node and pod channels are unknown and
the message says why. A certificate that has expired, or is not yet valid, makes the sensor Down as well.

The node channels always cover the whole cluster; `namespace` only narrows the pod counts. A pod that is `Pending` for
a moment while its image is pulled is counted too, so with a short interval a busy cluster can touch the warning
limit for a poll; raise the limit on the sensor if that matters. Failed pods are the ones the
cluster keeps: a cron job keeps its last failed run by default (`failedJobsHistoryLimit`), so one failed run
stays a warning until a run succeeds and the old pod is removed, or someone deletes it. Pods in `CrashLoopBackOff` are
`Running` as far as their phase goes and are not counted here; the workload sensors see them.

CPU and memory add up the usage the metrics API reports for each node and divide by the allocatable capacity of the
same nodes. Without the metrics API they are unknown and the message ends `CPU and memory unknown: the cluster has
no metrics API`; when the account may not read it, the message says that instead. Neither fails the poll.

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `namespace` | none | Count the pending and failed pods of this namespace only. Without it, every namespace is counted. |
| `port` | 6443 | Port of the API server: 6443 for kubeadm, k3s and RKE2, often 443 for a managed cluster. |
| `verify_tls` | true | Check the API server's certificate against the authority in the credential, or the system store when the credential has none. Ignored when `tls_fingerprint` is set. |
| `tls_fingerprint` | none | Trust exactly the one certificate with this SHA-256 fingerprint, instead of checking its chain, dates and name. |

Suggested interval: 60 seconds. Credential: a `kubernetes` credential, inherited as the **Kubernetes credential** of the
sensor, its device or a group above it; see [the credential](kubernetes.md#the-credential).

## What it reads

Each poll makes five requests, all `GET`, and a sixth when the cluster has the metrics API:

| Request | For |
| :--- | :--- |
| `/readyz?verbose` | `ready`, `checks_failing`, `api_ms`, and the certificate |
| `/version` | `minor_version` and the version in the message |
| `/api/v1/nodes` | the node channels and the allocatable CPU and memory |
| `/api/v1/pods` or `/api/v1/namespaces/<namespace>/pods`, with `fieldSelector=status.phase!=Running,status.phase!=Succeeded` | the pod channels; the selector leaves the many running pods on the server |
| `/apis/metrics.k8s.io/v1beta1/nodes` | `cpu_used_pct`, `mem_used_pct` |

Lists are read 500 objects at a time; the sensor gives up beyond 20 000.

## Failures

| Message | Meaning |
| :--- | :--- |
| a refused connection (kind `unreachable`), a timeout (kind `timeout`) | Nothing listens on that address and port, or a firewall drops the traffic. |
| `TLS error: the certificate is not trusted ...` (kind `protocol`) | The API server's certificate is from an authority the sensor does not know: put the cluster's authority in the credential, or set `tls_fingerprint`. |
| `the API server refused the token (HTTP 401): it is wrong, has expired, or its service account was deleted` (kind `auth_failed`) | Put a new token in the credential. |
| `the service account may not list pods in namespace shop (HTTP 403); add that permission to its role: ...` (kind `auth_failed`) | The role lacks a permission. The message names it, followed by the server's own words. |
| `this sensor needs a kubernetes credential (a service account token) and none is assigned to it or inherited` (kind `config`) | Assign one. |
| `the kubernetes credential's token is empty or has spaces or line breaks in it` (kind `config`) | The token was pasted with something else. The token itself is never in a message. |
| `the API server answered HTTP 503: ...` (kind `protocol`) | The server answered `/readyz` but not the rest, and its checks passed. |

## Verification

Checked against answers recorded from a k3s cluster (Kubernetes 1.37.3, three nodes on Debian 13, one of them
cordoned, metrics-server present) by the read-only account of [the Kubernetes page](kubernetes.md#the-service-account):
the readiness checks, the version, the nodes, the pods not running in every namespace and in one (two that cannot
pull their image, one that cannot be scheduled, a failed job), the node metrics, a refused token (401), a refused
permission (403) and an API the server does not serve (404). A failing readiness check and a node that stopped
reporting could not be produced in the lab without taking it apart; those answers are written by hand from the
recordings, and the fixtures' README says so. The same cluster live: the counts cluster-wide and for one namespace, the
cordoned node, the certificate days, CPU and memory, a wrong token and a certificate authority that did not sign the
server's certificate. **Not seen:** a cluster without the metrics API (the recorded 404 of another API stands in), a
real failing readiness check, a node that really stopped reporting, a managed cluster, a cluster of more than 500 nodes
or pods not running, an API server behind a load balancer.

## Testing

The unit tests are in `crates/probeward-sensors/tests/sensors_k8s.rs`, against the recordings in
`crates/probeward-sensors/fixtures/kubernetes`. The live tests in `crates/probeward-sensors/tests/k8s_live.rs` need
the variables of the [Kubernetes area](../dev/live-tests.md#kubernetes); without them they print one line and return.
