# Kubernetes volume claim (`k8s_pvc`)

Reports one PersistentVolumeClaim: whether it is bound, and when it is pending, why; the capacity it was given; how many
running pods mount it; and how full the volume is, where the kubelet of a node that runs such a pod reports it. It needs
a service account that can only read, described with the role on [the Kubernetes page](kubernetes.md#the-service-account),
including `get` on `nodes/proxy` for the space. Nothing is installed in the cluster, and the sensor changes nothing in it.

## What it looks like

![The page of a k8s_pvc sensor in the light theme](../../ui/e2e/screenshots/sensors/k8s_pvc-sensor-light.png)

The page of a volume claim sensor watching the claim of a stateful set's database in a lab cluster. The claim is bound
to a local-path volume, so the space is that of the node's disk, which the message says. In the dark theme:
[the sensor's page](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_pvc-sensor-dark.png).
The form for adding it, with its parameters filled in:
[light](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_pvc-form-light.png), [dark](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_pvc-form-dark.png).

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `phase` | Claim state: 0 Missing, 1 Bound, 2 Waiting for a pod, 3 Pending, 4 Provisioning failed, 5 Lost | | Missing, Provisioning failed and Lost are down; Pending is a warning |
| `capacity_bytes` | Capacity of the bound volume (`status.capacity.storage`); unknown until bound | B | none |
| `pods_mounting` | Running pods that mount the claim | | none |
| `size_bytes` | Size of the file system the kubelet measures for the volume | B | none |
| `used_bytes` | Space used on it | B | none |
| `free_bytes` | Space free on it | B | none |
| `used_pct` | Space used, as `df` counts it: used of used plus free | % | warning above 80, error above 90 |
| `inodes_used_pct` | Inodes used | % | warning above 80, error above 90 |
| `api_ms` | Time the API server took to answer for the claim | ms | warning above 3000 |

**A pending claim is told apart by its events.** The sensor reads the claim's events and takes the newest:
`WaitForFirstConsumer` means the storage class binds only once a pod uses the claim, which is how local-path and many
CSI drivers work, so the claim is *waiting for a pod* and that is fine. A `ProvisioningFailed` warning (a storage class
that does not exist, a driver that refuses) is *provisioning failed* and Down, with the event's own words in the message:
`orphan-claim is pending, 1.0 GiB asked for, class fast; ProvisioningFailed: storageclass.storage.k8s.io "fast" not
found`. Any other pending claim is a warning. A claim that does not exist is Down (`there is no claim data-db-0 in
namespace shop`), and so is a lost one, whose volume has gone.

**The space comes from the kubelet**, read through the API server at `/api/v1/nodes/<node>/proxy/stats/summary` on the
node of the first running pod (by name) that mounts the claim. With no running pod mounting it, the space channels are
unknown and the message says `space unknown: no running pod mounts the claim`. A kubelet that cannot be read, or does not
list the volume (raw block volumes, and some drivers, are not measured), leaves them unknown with the reason. None of
this fails the poll.

**What the kubelet measures is the file system the volume is on.** Storage that gives each claim a file system of its
own (most CSI drivers: cloud disks, Ceph RBD, Longhorn) reports the claim's own size and use. A volume that is a plain
directory on the node, as local-path (the default of k3s) and hostPath give, is not held to its size: the kubelet
reports the node's disk, which a claim of 1 GiB can fill beyond its size. When the size the kubelet reports is more than
one and a half times the claim's capacity, the message says so: `the kubelet measures the file system the volume is on,
19.5 GiB, not the 1.0 GiB of the claim: this storage does not hold a volume to its size (as local-path and hostPath do
not), so the figures are those of the node's disk`. The channels then still tell how full that disk is, which is what
will run out, but not how much of its claim the application has used.

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `namespace` | required | The namespace of the claim. |
| `claim` | required | The claim's name, as `kubectl get pvc` lists it. |
| `port` | 6443 | Port of the API server: 6443 for kubeadm, k3s and RKE2, often 443 for a managed cluster. |
| `verify_tls` | true | Check the API server's certificate against the authority in the credential, or the system store when the credential has none. Ignored when `tls_fingerprint` is set. |
| `tls_fingerprint` | none | Trust exactly the one certificate with this SHA-256 fingerprint, instead of checking its chain, dates and name. |

Suggested interval: 300 seconds. Credential: a `kubernetes` credential, inherited as the **Kubernetes credential** of the
sensor, its device or a group above it; see [the credential](kubernetes.md#the-credential).

## What it reads

Each poll makes these requests, all `GET`:

| Request | For |
| :--- | :--- |
| `/api/v1/namespaces/<namespace>/persistentvolumeclaims/<claim>` | `phase`, `capacity_bytes`, `api_ms` |
| `/api/v1/namespaces/<namespace>/events?fieldSelector=involvedObject.kind=PersistentVolumeClaim,involvedObject.name=<claim>`, only when the claim is pending | why it is pending |
| `/api/v1/namespaces/<namespace>/pods?fieldSelector=status.phase=Running` | `pods_mounting`, and the node to ask |
| `/api/v1/nodes/<node>/proxy/stats/summary`, only when a running pod mounts the claim | the space channels |

The kubelet's summary lists every pod of the node; on a node of a few hundred pods it is a few hundred kilobytes. The
sensor's interval is longer than the others' for that reason.

## Failures

| Message | Meaning |
| :--- | :--- |
| a refused connection (kind `unreachable`), a timeout (kind `timeout`), `TLS error: ...` (kind `protocol`) | As for [the cluster sensor](k8s-cluster.md#failures). |
| `the API server refused the token (HTTP 401): ...` (kind `auth_failed`) | Put a new token in the credential. |
| `the service account may not get persistentvolumeclaims data-db-0 in namespace shop (HTTP 403); ...` (kind `auth_failed`) | The role lacks a permission; the same for `list pods`. The message names it. |
| `space unknown: the service account may not get nodes/proxy of node-1 (HTTP 403); ...` (in the message, not a failure) | The role lacks `get` on `nodes/proxy`; the claim is still read. |
| `this sensor needs a kubernetes credential ...` (kind `config`) | Assign one. |

## Verification

Checked against answers recorded from a k3s cluster (Kubernetes 1.37.3, three nodes) by the read-only account of
[the Kubernetes page](kubernetes.md#the-service-account): a claim bound to a local-path volume and mounted by the pod of
a stateful set, with the running pods of the namespace and the kubelet summary of that pod's node; a claim whose storage
class does not exist, with its `ProvisioningFailed` event; and a claim that does not exist (404). A claim waiting for
its first pod, events, `nodes/proxy` and the claim refused (403), a kubelet that does not list the volume and no
running pod were tested with answers written from those. The same cluster live: the bound claim with its space, which
shows the local-path caveat (about 1.4 GiB used of the node's 19.5 GiB disk, for a claim of 1 GiB), the claim that cannot
be provisioned, and a claim that does not exist. **Not seen:** a CSI volume with a file system of its own (the case the
space is meant for), a lost claim, a raw block volume, a claim mounted by pods on several nodes.

## Testing

The unit tests are in `crates/probeward-sensors/tests/sensors_k8s_pvc.rs`, against the recordings in
`crates/probeward-sensors/fixtures/kubernetes`. The live tests in `crates/probeward-sensors/tests/k8s_objects_live.rs`
need the variables of the [Kubernetes area](../dev/live-tests.md#kubernetes) and the lab's claims; without the variables
they print one line and return.
