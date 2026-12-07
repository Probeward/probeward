# Kubernetes node (`k8s_node`)

Reports one node of a Kubernetes cluster, read from its API server: whether the node is ready, whether the kubelet
reports memory, disk or PID pressure, whether it is cordoned, how many pods it runs of the number it may, and the share
of its allocatable CPU and memory in use. It needs a service account that can only read, described with the role on
[the Kubernetes page](kubernetes.md#the-service-account). Nothing is installed in the cluster, and the sensor changes
nothing in it.

## What it looks like

![The page of a k8s_node sensor in the light theme](../../ui/e2e/screenshots/sensors/k8s_node-sensor-light.png)

The page of a Kubernetes node sensor after a few polls, watching the cordoned worker of a three-node lab cluster. The
node is ready and under no pressure; the `cordoned` channel is over its warning limit, so the sensor is a warning. In
the dark theme: [the sensor's page](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_node-sensor-dark.png).
The form for adding it, with its parameters filled in:
[light](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_node-form-light.png), [dark](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_node-form-dark.png).

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `ready` | Node ready: 1 Ready, 0 Not ready (the `Ready` condition) | | Not ready is down |
| `memory_pressure` | The kubelet reports `MemoryPressure`: 1 Yes, 0 No | | warning above 0 |
| `disk_pressure` | The kubelet reports `DiskPressure`: 1 Yes, 0 No | | warning above 0 |
| `pid_pressure` | The kubelet reports `PIDPressure`: 1 Yes, 0 No | | warning above 0 |
| `cordoned` | Marked unschedulable (`kubectl cordon`, or drained): 1 Cordoned, 0 Schedulable | | warning above 0 |
| `pods` | Pods bound to the node that have not finished (phase neither `Succeeded` nor `Failed`) | | none |
| `pods_capacity` | Pods the node may run (its allocatable `pods`, 110 by default) | | none |
| `pods_used_pct` | `pods` of `pods_capacity` | % | warning above 90 |
| `cpu_used_pct` | CPU in use, of the node's allocatable CPU (metrics API) | % | warning above 85, error above 95 |
| `mem_used_pct` | Memory in use, of the node's allocatable memory (metrics API) | % | warning above 85, error above 95 |

**A node that is not ready is Down**, whatever the limits say, and the message gives the condition's own words: a
node whose kubelet stopped reporting reads `k8s-w1 is not ready: Kubelet stopped posting node status.
(NodeStatusUnknown)`. The pressure channels are then unknown, because the node controller sets every condition to
`Unknown` when the kubelet goes quiet, and the sensor does not guess.

**A cordoned node is a warning, not Down.** Cordoning is usually deliberate (a drain before maintenance, a node being
retired), and the node keeps running the pods it has, so it should be visible but should not page. The judgement sits
in the `cordoned` channel's limit, not in the sensor, so it can be changed per sensor: remove the limit for a node that
stays cordoned on purpose, or make it an error limit (`error_max: 0`) where a cordoned node must never go unnoticed.

The pressure conditions mean the kubelet has started, or is about to start, evicting pods to protect the node. They are
warnings by default for the same reason: one poll under pressure is common on a busy node, and the eviction itself
shows on the workload sensors. Raise them to error limits where that suits. Conditions other than `Ready` and the
three pressures that are `True` (such as `NetworkUnavailable`, or those node-problem-detector adds) are named in the
message (`also reports KernelDeadlock`) without changing the health.

`pods` counts what holds a place against the kubelet's limit, including pods still pulling their image; pods of a
finished job do not. CPU and memory come from the metrics API's sample of this node, divided by the node's allocatable
CPU and memory, as `kubectl top node` does. Without the metrics API they are unknown and the message says `CPU and
memory unknown: the cluster has no metrics API`; for a node that has just joined, `the metrics API has no sample of
this node yet`; when the account may not read it, the message says that instead. None of these fails the poll.

**A node that no longer exists is Down** with every channel unknown and the message `there is no node k8s-w3 in the
cluster: it was removed, or the name is wrong`. That is a reading, not a failed poll: the API server answered, and the
answer is what the sensor is there to notice.

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `node` | required | The node's name, as `kubectl get nodes` shows it. |
| `port` | 6443 | Port of the API server: 6443 for kubeadm, k3s and RKE2, often 443 for a managed cluster. |
| `verify_tls` | true | Check the API server's certificate against the authority in the credential, or the system store when the credential has none. Ignored when `tls_fingerprint` is set. |
| `tls_fingerprint` | none | Trust exactly the one certificate with this SHA-256 fingerprint, instead of checking its chain, dates and name. |

Suggested interval: 60 seconds. Credential: a `kubernetes` credential, inherited as the **Kubernetes credential** of the
sensor, its device or a group above it; see [the credential](kubernetes.md#the-credential). The device is the cluster's
API server, as for the other Kubernetes sensors; one device carries a node sensor per node worth watching.

## What it reads

Each poll makes three requests, all `GET`:

| Request | For |
| :--- | :--- |
| `/api/v1/nodes/<node>` | `ready`, the pressure channels, `cordoned`, `pods_capacity`, the allocatable CPU and memory, the kubelet version in the message |
| `/api/v1/pods` with `fieldSelector=spec.nodeName=<node>,status.phase!=Succeeded,status.phase!=Failed` | `pods`; the selector leaves every other pod on the server |
| `/apis/metrics.k8s.io/v1beta1/nodes/<node>` | `cpu_used_pct`, `mem_used_pct` |

The pod list needs `list pods` across the cluster, which the read-only role gives.

## Failures

| Message | Meaning |
| :--- | :--- |
| a refused connection (kind `unreachable`), a timeout (kind `timeout`) | Nothing listens on that address and port, or a firewall drops the traffic. |
| `TLS error: the certificate is not trusted ...` (kind `protocol`) | The API server's certificate is from an authority the sensor does not know: put the cluster's authority in the credential, or set `tls_fingerprint`. |
| `the API server refused the token (HTTP 401): it is wrong, has expired, or its service account was deleted` (kind `auth_failed`) | Put a new token in the credential. |
| `the service account may not list pods (HTTP 403); add that permission to its role: ...` (kind `auth_failed`) | The role lacks a permission. The message names it, followed by the server's own words. |
| `this sensor needs a kubernetes credential (a service account token) and none is assigned to it or inherited` (kind `config`) | Assign one. |

## Verification

Checked against answers recorded from a k3s cluster (Kubernetes 1.37.3, three nodes on Debian 13, one worker cordoned,
metrics-server present) by the read-only account of [the Kubernetes page](kubernetes.md#the-service-account): a ready
worker and the cordoned one, the pods bound to each (one of them pending on an image that does not exist), the metrics
of one node, a node that does not exist (404), a refused token (401) and a refused permission (403). A node whose kubelet
stopped reporting, a node under disk pressure and a condition added by node-problem-detector could not be produced in
the lab without taking it apart; the tests write those from the recording, and say so. The same cluster live: the ready
worker (ready, schedulable, no pressure, pods and CPU and memory from the metrics API), the cordoned worker (a warning
through its limit, not Down) and a node that does not exist (Down). **Not seen:** a real `NotReady` node, real
pressure, a cluster without the metrics API (the recorded 404 of another API stands in), a node that has just joined
and has no metrics sample (a `Status` 404 written by hand stands in), a managed cluster, a node with more than 500 pods.

## Testing

The unit tests are in `crates/probeward-sensors/tests/sensors_k8s_node_workload.rs`, against the recordings in
`crates/probeward-sensors/fixtures/kubernetes`. The live tests in `crates/probeward-sensors/tests/k8s_live.rs` need
the variables of the [Kubernetes area](../dev/live-tests.md#kubernetes); without them they print one line and return.
