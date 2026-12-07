# Kubernetes workload (`k8s_workload`)

Reports one Deployment, StatefulSet or DaemonSet of a Kubernetes cluster, read from its API server: how many replicas
it wants, how many are ready, available and of the current version, and whether its rollout is complete, under way,
paused or stalled. When replicas are not ready, the message names the pods and why: an image that cannot be pulled, a
crash loop, a container killed for memory. It needs a service account that can only read, described with the role on
[the Kubernetes page](kubernetes.md#the-service-account). Nothing is installed in the cluster, and the sensor changes
nothing in it.

## What it looks like

![The page of a k8s_workload sensor in the light theme](../../ui/e2e/screenshots/sensors/k8s_workload-sensor-light.png)

The page of a Kubernetes workload sensor after a few polls, watching a lab deployment of two replicas whose image does
not exist. Kubernetes gave up on the rollout (`ProgressDeadlineExceeded`) and no replica is ready, so the sensor is
Down, and the message names both pods with `ImagePullBackOff`. In the dark theme:
[the sensor's page](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_workload-sensor-dark.png).
The form for adding it, with its parameters filled in:
[light](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_workload-form-light.png), [dark](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_workload-form-dark.png).

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `replicas_desired` | Replicas wanted: `spec.replicas` (1 when unset) of a Deployment or StatefulSet, the nodes it should run on (`desiredNumberScheduled`) for a DaemonSet | | none |
| `replicas_ready` | Replicas whose pod is ready (`readyReplicas`, `numberReady`) | | none |
| `replicas_available` | Replicas ready for at least `minReadySeconds` (`availableReplicas`, `numberAvailable`) | | none |
| `replicas_updated` | Replicas of the current version (`updatedReplicas`, `updatedNumberScheduled`) | | none |
| `replicas_unready` | Replicas wanted that are not ready: `replicas_desired` less `replicas_ready`, never below 0 | | warning above 0 |
| `rollout` | 0 Complete, 1 Paused, 2 In progress, 3 Stalled | | warning above 2 (Stalled) |

**A workload that wants replicas and has none ready is Down**, whatever the limits say: nothing serves. Fewer ready
than wanted is a warning through the `replicas_unready` limit. During an ordinary rolling update a replica or two can be
briefly unready, so with a short interval a busy deployment can touch the warning for a poll; warnings page nobody
unless a notification rule opts in.

**A workload scaled to zero is a reading, not a failure.** `replicas_desired` is 0, `replicas_unready` is 0, the
sensor is Up and the message says `deployment web-zero is scaled to 0: nothing is meant to run`. A DaemonSet whose node
selector matches no node reads the same way (`has no node to run on`).

**A stalled rollout is a warning on its own, and Down when nothing is ready.** Kubernetes stalls a Deployment's rollout
when the new version makes no progress for `progressDeadlineSeconds` (600 by default): the `Progressing` condition turns
`False` with reason `ProgressDeadlineExceeded`, and the message quotes the controller (`rollout stalled: ReplicaSet
"web-stalled-7b88f764b9" has timed out progressing.`). A stalled rollout does not fix itself, so it should be seen, but
while old replicas still serve the service is up, which is why the `rollout` channel's limit is a warning and not an
error. When the new version replaced everything and none of it is ready, as in the picture above, the workload is Down
through the rule above. Make the limit an error (`error_max: 2`) where every stalled rollout should page.

The rollout of a Deployment is complete once the controller says so (`NewReplicaSetAvailable`) or all replicas are of
the new version and available; it is in progress while the controller has not seen the newest change
(`observedGeneration` behind `generation`) or old replicas remain; it is paused after `kubectl rollout pause`. A
Deployment whose pods crash after a finished rollout, like the lab's `crashy`, shows `rollout complete` and is Down for
having no replica ready: the version is out, the pods are the problem, and the message names them (`not ready:
crashy-59d69d8d8f-2mc52 (Error, 14 restarts)`).

**StatefulSets and DaemonSets have no progress deadline**, so the sensor keeps one. Their rollout is in progress while
pods of an older version remain to be replaced: a StatefulSet's `updatedReplicas` is below its replicas less the
`partition`, or its `currentRevision` and `updateRevision` differ; a DaemonSet's `updatedNumberScheduled` is below
`desiredNumberScheduled`; or for either, the controller has not seen the newest change. While it is, the sensor
remembers the counts (version, updated, ready, available) and when they last changed; when they have not changed for
`progress_deadline_secs` (600 by default, the Deployment default), the rollout is stalled, and the message says for how
long (`rollout stalled: 1 of 3 updated and no change for 10 min`). That is what happens when an updated pod never
becomes ready: both controllers wait for it before replacing the next. Readiness alone is not a rollout: a DaemonSet pod
that crashes long after its update is a replica not ready. With the `OnDelete` update strategy pods are replaced only
when someone deletes them, so the sensor never calls such a rollout in progress or stalled. The clock starts at the
first poll that sees the rollout, so a rollout that was already stuck before the sensor existed is stalled one deadline
after the sensor's first poll.

When replicas are not ready, the sensor lists the workload's pods by its selector and names up to three that are not
ready, each with the reason Kubernetes gives (the waiting reason of a container, or how it last ended), its restarts,
and how the container last ended when that differs (`last OOMKilled`). If the pods cannot be read, the message says so
and the poll still counts. **A workload that no longer exists is Down** with every channel unknown and the message
`there is no deployment web in namespace shop: it was deleted, or the name or the namespace is wrong`.

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `namespace` | required | The namespace the workload is in. |
| `kind` | required | `deployment`, `statefulset` or `daemonset`. `Deployment`, `StatefulSet` and `DaemonSet`, as Kubernetes writes them, are accepted too. |
| `name` | required | The workload's name. |
| `progress_deadline_secs` | 600 | For a StatefulSet or DaemonSet: a rollout whose counts have not moved for this many seconds is stalled. Between 60 and 86400. A Deployment has its own deadline (`progressDeadlineSeconds`) and ignores this. |
| `port` | 6443 | Port of the API server: 6443 for kubeadm, k3s and RKE2, often 443 for a managed cluster. |
| `verify_tls` | true | Check the API server's certificate against the authority in the credential, or the system store when the credential has none. Ignored when `tls_fingerprint` is set. |
| `tls_fingerprint` | none | Trust exactly the one certificate with this SHA-256 fingerprint, instead of checking its chain, dates and name. |

Suggested interval: 60 seconds. Credential: a `kubernetes` credential, inherited as the **Kubernetes credential** of the
sensor, its device or a group above it; see [the credential](kubernetes.md#the-credential). The device is the cluster's
API server, as for the other Kubernetes sensors.

## What it reads

Each poll makes one request, and a second when replicas are not ready, all `GET`:

| Request | For |
| :--- | :--- |
| `/apis/apps/v1/namespaces/<namespace>/{deployments,statefulsets,daemonsets}/<name>` | every channel |
| `/api/v1/namespaces/<namespace>/pods?labelSelector=<the workload's selector>` | the pods named in the message, only when `replicas_unready` is above 0 |

A selector with an operator Kubernetes does not define is not turned into a query, and the pods are then not named.

## Failures

| Message | Meaning |
| :--- | :--- |
| a refused connection (kind `unreachable`), a timeout (kind `timeout`) | Nothing listens on that address and port, or a firewall drops the traffic. |
| `TLS error: the certificate is not trusted ...` (kind `protocol`) | The API server's certificate is from an authority the sensor does not know: put the cluster's authority in the credential, or set `tls_fingerprint`. |
| `the API server refused the token (HTTP 401): it is wrong, has expired, or its service account was deleted` (kind `auth_failed`) | Put a new token in the credential. |
| `the service account may not get statefulsets.apps db in namespace shop (HTTP 403); add that permission to its role: ...` (kind `auth_failed`) | The role lacks a permission. The message names it, followed by the server's own words. |
| `this sensor needs a kubernetes credential (a service account token) and none is assigned to it or inherited` (kind `config`) | Assign one. |

## Verification

Checked against answers recorded from a k3s cluster (Kubernetes 1.37.3, three nodes on Debian 13) by the read-only
account of [the Kubernetes page](kubernetes.md#the-service-account): a healthy deployment of two replicas, one whose
image does not exist (rollout stalled with `ProgressDeadlineExceeded`, both pods in `ImagePullBackOff`), one scaled to
zero, one in a crash loop, a stateful set of one replica with a volume, a daemon set on all three nodes, the pods of the
two that are not ready, and a stateful set that does not exist (404). A deployment stalled with an old replica still
serving, a paused deployment, a stateful set of three in the middle of an update that stops moving and then moves again,
and a daemon set with the `OnDelete` strategy could not be produced in the lab without changing its scenarios; the tests
write those from the recordings, and say so. The same cluster live: `web-ok` healthy, `web-stalled` stalled and Down,
`web-zero` Up with 0 wanted, `crashy` Down with its pod named, `db` ready, `node-agent` 3 of 3, and a stateful set that
does not exist (Down). **Not seen:** a real stateful set or daemon set rollout (stalled or not), a real paused
deployment, a workload with more than 500 pods, a managed cluster.

## Testing

The unit tests are in `crates/probeward-sensors/tests/sensors_k8s_node_workload.rs`, against the recordings in
`crates/probeward-sensors/fixtures/kubernetes`. The live tests in `crates/probeward-sensors/tests/k8s_live.rs` need
the variables of the [Kubernetes area](../dev/live-tests.md#kubernetes); without them they print one line and return.
