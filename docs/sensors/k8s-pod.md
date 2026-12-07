# Kubernetes pods (`k8s_pod`)

Reports the pods a label selector matches in one namespace. The names of a deployment's pods change with every rollout,
so the sensor follows a selector such as `app=web`, the one `kubectl get pods -l` takes, and not a name. It reports how
many pods there are and how many are ready, their phases, the containers ready, the restarts in all and since the
previous poll, why containers are not running (a crash loop, an image that cannot be pulled, a configuration error, no
node to run on), how a container last ended (out of memory among the reasons), and the CPU and memory the pods use. It
needs a service account that can only read, described with the role on
[the Kubernetes page](kubernetes.md#the-service-account). Nothing is installed in the cluster, and the sensor changes
nothing in it.

## What it looks like

![The page of a k8s_pod sensor in the light theme](../../ui/e2e/screenshots/sensors/k8s_pod-sensor-light.png)

The page of a pods sensor watching `app=crashy` in a lab cluster: a deployment of one pod whose container exits with an
error a few seconds after it starts, so that Kubernetes restarts it with a growing back-off. No pod is ready, so the
sensor is Down; the message names the pod, `CrashLoopBackOff`, the restarts and how the container last ended. In the
dark theme: [the sensor's page](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_pod-sensor-dark.png).
The form for adding it, with its parameters filled in:
[light](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_pod-form-light.png), [dark](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_pod-form-dark.png).

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `pods` | Pods the selector matches | | none (see `min_pods`) |
| `pods_ready` | Pods whose `Ready` condition is `True` | | none |
| `pods_not_ready` | Pods not ready, leaving out pods that finished (`Succeeded`) | | warning above 0 |
| `pods_running` | Pods in phase `Running` | | none |
| `pods_pending` | Pods in phase `Pending` | | none |
| `pods_failed` | Pods in phase `Failed` (evicted, or a job's pod that failed) | | warning above 0 |
| `containers_ready` | Containers ready, in the pods that have not finished | | none |
| `containers_total` | Containers in the same pods | | none |
| `restarts` | Container restarts in all, as the pods count them (init containers included) | | none |
| `restarts_new` | Container restarts since the previous poll | | warning above 0 |
| `problem` | Why containers are not running, the worst of the pods: 0 None, 1 Starting, 2 Waiting (another reason), 3 Evicted, 4 Crash loop, 5 Image cannot be pulled, 6 Configuration error, 7 Not schedulable | | shown as up for 0 and 1, warning for 2 and 3, down for 4 to 7 |
| `last_termination` | How the most recently ended container ended: 0 Not ended, 1 Completed, 2 Error, 3 Out of memory (`OOMKilled`), 4 Other | | none: it is history, see below |
| `cpu_pct` | CPU the pods use, summed; 100 is one core (metrics API) | % | none |
| `memory_bytes` | Memory the pods use, summed: the working set (metrics API) | B | none |
| `api_ms` | Time the API server took to list the pods | ms | warning above 3000 |

**Down** when the selector matches fewer pods than `min_pods` (one by default), or when it matches pods and none of
those that have not finished is ready: nothing is serving. When some pods are ready and others crash, cannot pull their
image, cannot be scheduled or were evicted, the sensor is a warning, as the ready replicas still carry the load. A
selector that matches nothing reads `no pod in shop matches app=web`; with `min_pods: 0` that is allowed, for a workload
that is scaled to zero at times.

**Restarts since the previous poll** come from the restart count of each pod, kept between polls in the sensor's state
by the pod's uid. The first poll has nothing to compare with, so `restarts_new` is **unknown** there, and the message
gives the total and says it counts from the next poll. A pod that was not there at the previous poll (a new replica, or
one that replaced a deleted pod) adds **zero** for that poll: its own count may hold restarts from before the sensor saw
it, and they are in `restarts`. From its second poll on it counts like the others. A count that went down adds zero.

**Why containers are not running.** For each pod the sensor reads the reason its containers (init containers too)
wait: `CrashLoopBackOff` is a crash loop; `ImagePullBackOff`, `ErrImagePull`, `InvalidImageName` and the like are an
image that cannot be pulled; `CreateContainerConfigError`, `CreateContainerError` and `RunContainerError` are a
configuration error (a missing config map or secret, a command that does not exist); `ContainerCreating` and
`PodInitializing` are starting. A pending pod whose scheduling condition says `Unschedulable` is not schedulable; a
failed pod with the reason `Evicted` was evicted. Of several pods the worst is the channel's value, and the message
describes up to three pods that are not ready, the worst first, with the waiting message where it says something a
person needs (the image that could not be pulled), once.

**How a container last ended** is the most recent termination of any container of the matched pods, from its
`lastState` or, for a container that has stopped, its `state`: the reason (`Completed`, `Error`, `OOMKilled`), the exit
code and how long ago. Kubernetes keeps a container's last termination until it ends again, so a pod that was killed
for memory once and has run well since still says so: the channel is history and has no health of its own. Alert on
`restarts_new` instead; the message says why the last restart happened.

CPU and memory add up what the metrics API reports for the matched pods (`metrics.k8s.io`, provided by
metrics-server). Without the metrics API they are unknown and the message ends `CPU and memory unknown: the cluster
has no metrics API`; when the account may not read it, the message says that instead. A container that crashes within
seconds is never measured, so for a crash loop they are unknown with that reason. When only some pods are measured the
figures are theirs and the message says of how many. None of this fails the poll.

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `namespace` | required | The namespace of the pods. |
| `selector` | required | Which pods: a label selector, such as `app=web`, `app.kubernetes.io/name=shop,tier!=cache` or `tier in (front,back)`. Letters, digits, spaces and `- _ . / = ! , ( )`, at most 512 characters; the API server judges the rest. |
| `min_pods` | 1 | Fewer matching pods than this is Down. 0 allows the selector to match nothing. |
| `port` | 6443 | Port of the API server: 6443 for kubeadm, k3s and RKE2, often 443 for a managed cluster. |
| `verify_tls` | true | Check the API server's certificate against the authority in the credential, or the system store when the credential has none. Ignored when `tls_fingerprint` is set. |
| `tls_fingerprint` | none | Trust exactly the one certificate with this SHA-256 fingerprint, instead of checking its chain, dates and name. |

Suggested interval: 60 seconds. Credential: a `kubernetes` credential, inherited as the **Kubernetes credential** of the
sensor, its device or a group above it; see [the credential](kubernetes.md#the-credential).

## What it reads

Each poll makes one request, all `GET`, and a second when the selector matches a pod:

| Request | For |
| :--- | :--- |
| `/api/v1/namespaces/<namespace>/pods?labelSelector=<selector>` | every channel but CPU and memory |
| `/apis/metrics.k8s.io/v1beta1/namespaces/<namespace>/pods?labelSelector=<selector>` | `cpu_pct`, `memory_bytes` |

The list is read 500 pods at a time; the sensor gives up beyond 20 000.

## Failures

| Message | Meaning |
| :--- | :--- |
| a refused connection (kind `unreachable`), a timeout (kind `timeout`), `TLS error: ...` (kind `protocol`) | As for [the cluster sensor](k8s-cluster.md#failures). |
| `the API server refused the token (HTTP 401): ...` (kind `auth_failed`) | Put a new token in the credential. |
| `the service account may not list pods in namespace shop (HTTP 403); add that permission to its role: ...` (kind `auth_failed`) | The role lacks a permission. The message names it, followed by the server's own words. |
| `the API server answered HTTP 400: unable to parse requirement: ...` (kind `protocol`) | The selector is not one the server understands. |
| `this sensor needs a kubernetes credential ...` (kind `config`) | Assign one. |

A namespace that does not exist is not an error to the API server: its pods list is empty, so the sensor reads that no
pod matches.

## Verification

Checked against answers recorded from a k3s cluster (Kubernetes 1.37.3, three nodes, metrics-server present) by the
read-only account of [the Kubernetes page](kubernetes.md#the-service-account): the pods of a healthy deployment of two
replicas with their metrics, of one in a crash loop (exit code 1), of one whose container is killed for memory, of one
whose image does not exist, and a selector that matches nothing. The restarts since the previous poll were tested by
raising the recorded counts, and a replaced pod with a state that names another uid. The metrics API absent (the
recorded 404 of another API) and refused (the recorded 403), a refused token, a refused permission and a selector the
server cannot parse were tested with recorded or written refusals. The same cluster live: the healthy deployment over two
polls, the crash loop with its restarts and its last termination, the container killed for memory, the image that cannot
be pulled, and a selector that matches nothing with and without `min_pods: 0`. **Not seen:** an evicted pod, a
configuration error, a pod with init containers that fail, a cluster without the metrics API, more than 500 matching pods.

## Testing

The unit tests are in `crates/probeward-sensors/tests/sensors_k8s_pod.rs`, against the recordings in
`crates/probeward-sensors/fixtures/kubernetes`. The live tests in `crates/probeward-sensors/tests/k8s_objects_live.rs`
need the variables of the [Kubernetes area](../dev/live-tests.md#kubernetes) and the lab's workloads; without the
variables they print one line and return.
