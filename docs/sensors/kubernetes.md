# Kubernetes

The Kubernetes sensors read a cluster through its API server, the same API `kubectl` uses, with the token of a service
account that may only read. Nothing is installed in the cluster: no agent, no exporter, no operator. The sensors never
create, change or delete anything, and the role below gives them no way to.

- [`k8s_cluster`](k8s-cluster.md): whether the API server is ready and which of its checks fail, its version, the days
  left on its certificate, nodes not ready or cordoned, pods pending or failed, and the share of the nodes' CPU and
  memory in use.
- [`k8s_node`](k8s-node.md): one node: ready, memory, disk and PID pressure, cordoned, pods against its capacity, and
  its CPU and memory in use.
- [`k8s_workload`](k8s-workload.md): one Deployment, StatefulSet or DaemonSet: replicas wanted, ready, available and
  updated, whether its rollout is complete, paused, under way or stalled, and why its pods are not ready.
- [`k8s_pod`](k8s-pod.md): the pods a label selector matches in a namespace: how many are ready, their restarts since
  the previous poll, crash loops, images that cannot be pulled, how a container last ended, CPU and memory.
- [`k8s_pvc`](k8s-pvc.md): a volume claim: bound, waiting or failing to be provisioned, and how full its volume is
  where the kubelet reports it (it needs `nodes/proxy`).
- [`k8s_cronjob`](k8s-cronjob.md): a cron job: whether its last run failed and why, the time since its last success,
  and whether it is suspended.

The sensors work with any conformant cluster: kubeadm, k3s, RKE2, and managed clusters whose API server the probe can
reach. One Probeward device stands for one cluster: its address is the API server's.

## The service account

Create a service account, a cluster role that can only read, and a binding between them. Save this as
`probeward-reader.yaml` and apply it with `kubectl apply -f probeward-reader.yaml`:

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: probeward
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: probeward-reader
  namespace: probeward
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: probeward-reader
rules:
  - apiGroups: [""]
    resources: [nodes, pods, namespaces, persistentvolumeclaims, persistentvolumes, events]
    verbs: [get, list, watch]
  - apiGroups: [""]
    resources: [nodes/proxy]
    verbs: [get]
  - apiGroups: [apps]
    resources: [deployments, statefulsets, daemonsets, replicasets]
    verbs: [get, list, watch]
  - apiGroups: [batch]
    resources: [jobs, cronjobs]
    verbs: [get, list, watch]
  - apiGroups: [metrics.k8s.io]
    resources: [nodes, pods]
    verbs: [get, list, watch]
  - nonResourceURLs: [/readyz, /readyz/*, /livez, /version]
    verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: probeward-reader
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: probeward-reader
subjects:
  - kind: ServiceAccount
    name: probeward-reader
    namespace: probeward
---
apiVersion: v1
kind: Secret
metadata:
  name: probeward-reader-token
  namespace: probeward
  annotations:
    kubernetes.io/service-account.name: probeward-reader
type: kubernetes.io/service-account-token
```

The role is the same for every Kubernetes sensor, so one account serves them all. It gives **no access to secrets or
config maps**, and nothing to write. `nodes/proxy` lets a sensor read a node's kubelet summary through the API server;
the role allows only `get` on it. The cluster sensor reads nodes, pods, the readiness checks, the version and the
metrics API; the rest of the role is for the workload sensors that read the same cluster.

The last object asks the cluster for a token that does not expire. Read it, and the cluster's certificate authority,
with:

```sh
kubectl -n probeward get secret probeward-reader-token -o jsonpath='{.data.token}' | base64 -d > token
kubectl -n probeward get secret probeward-reader-token -o jsonpath='{.data.ca\.crt}' | base64 -d > ca.crt
```

A token that expires, from `kubectl -n probeward create token probeward-reader --duration=8760h`, works too, but
the sensors fail with HTTP 401 the day it expires, and a new one has to be put in the credential before then. Delete
the secret, or the service account, to take the access away.

To check what the account may do: `kubectl auth can-i --list --as=system:serviceaccount:probeward:probeward-reader`.

## The credential

In Probeward create a credential of kind `kubernetes`:

| Field | What |
| :--- | :--- |
| `token` | The service account's token, the contents of `token` above. |
| `ca_certificate` | Optional. The cluster's certificate authority, the contents of `ca.crt` above (PEM). Without it the system's trust store on the probe host decides, which suits a managed cluster with a public certificate. |

Assign it as the **Kubernetes credential** of the device that stands for the cluster, or of a group above it. The token
is stored encrypted like every credential, is only ever sent in the `Authorization` header to the API server, and never
appears in parameters, messages, logs or exports. Give the credential an [allowed address range](../access-control.md)
of the API servers.

## Reaching the API server

The device's address is the API server's. Its port is 6443 for kubeadm, k3s and RKE2, and often 443 for a managed
cluster; each sensor has a `port` parameter. A cluster with several control plane nodes behind a load balancer or a
virtual address is best watched through that address, as `kubectl` does.

The API server's certificate must name what the sensor connects to: a host name stored on the device is used in the URL
and so for checking the certificate, and the connection goes to the device's address. kubeadm and k3s put the control
plane's addresses and the names `kubernetes`, `kubernetes.default` and the like in it; add others with
`--tls-san` (k3s) or `apiServer.certSANs` (kubeadm). Where that cannot be arranged, set `tls_fingerprint` on the sensor
to the certificate's SHA-256 fingerprint: the sensor then trusts exactly that certificate and nothing else.
`verify_tls: false` turns the check off altogether; the token is then sent to whoever answers, so only do that on a
network you control.

## Clusters without the metrics API

CPU and memory come from the metrics API (`metrics.k8s.io`), which metrics-server provides. k3s and most managed
clusters have it; kubeadm does not until it is installed. Without it those channels stay unknown and the message says
so, and the rest of the sensor works as before.

## Discovery

Discovery recognises a Kubernetes API server on port 6443 (one of the default ports) by asking it for `/version`
without a token. An API server answers with its version, or, where requests without a token are turned off (k3s and
most managed clusters), with the `Status` object it refuses them with; any other HTTPS server answers something else
and is left alone. Without a credential discovery proposes a TCP check and a certificate check for the port and says
that a credential would find more. Offer the `kubernetes` credential of [the service account](#the-service-account)
(Discovery, step Credentials) and discovery reads the cluster with it, and proposes:

- `k8s_cluster` once, for the whole cluster;
- `k8s_node` for each node. **A node that is not ready is listed but not selected**, so that a node being replaced does
  not page from the first poll; tick it in the results if you want it. A cordoned node that is ready is selected like
  the others;
- `k8s_workload` for each Deployment, StatefulSet and DaemonSet in the namespaces read, named `Deployment pwlab/web-ok`
  and so on. All of them are selected, those that are failing now too: a workload scaled to zero reads as a value, not
  a failure, and one that is failing is what you want to hear about.

**Which namespaces.** By default every namespace except `kube-system`, `kube-public` and `kube-node-lease`: what the
cluster runs for itself (the DNS, the ingress controller, metrics-server) is left out, as it is looked after by
whoever runs the cluster and is usually watched through the cluster sensor. To choose, type the namespaces in the
wizard's **Kubernetes namespaces** field (step Credentials, shown once a `kubernetes` credential is ticked), or give
`options.kubernetes_namespaces` when creating the job through the API; then exactly those are read, `kube-system`
included if you name it. At most 32 namespaces.

**How many.** One cluster gives at most 100 node sensors and 250 workload sensors. Beyond that the first ones by name
(namespace, kind and name for workloads) are proposed, and the check line in the results says how many were left out;
name the namespaces to choose which.

**The certificate.** Discovery reads the cluster with the certificate checked against the credential's authority, or,
without one, against the probe host's trust store, as the sensors do. When the credential holds no authority and the
certificate is not trusted (a cluster's own authority usually is not), discovery pins the certificate it saw: the
proposed sensors carry its fingerprint in `tls_fingerprint`, and the check line says so. Discovery trusts that
certificate because you asked it to look at this address; compare the fingerprint in the results with the cluster's if
the network between is not yours. A cluster renews its serving certificate by itself (k3s every year, kubeadm at each
upgrade), which a pin does not survive, so **put the authority in the credential**: the sensors then check the
certificate and nothing is pinned. When the credential has an authority and the certificate does not match it,
discovery reports that and proposes nothing for the cluster; it does not fall back to a pin.

The credential that worked is stored as the device's Kubernetes credential, and its token is never in the results, the
proposals or the logs. A token the server refuses, or a role that lacks a permission, gets the same message as the
sensors (`... may not list deployments.apps (HTTP 403) ...`), and the next credential offered is tried. A second run
proposes nothing new. An API server on another port (443 for many managed clusters) is found with
`options.kubernetes_port` and that port among `options.tcp_ports`; the proposed sensors then use it.

### Verification

Discovery was run against a real k3s cluster (Kubernetes 1.37, three nodes, one cordoned, metrics-server), whose API
server refuses requests without a token, with the read-only service account above: with the authority in the
credential (the cluster sensor, the three nodes, and in the test namespace the five deployments, the stateful set and
the daemon set, with nothing of `kube-system`), naming the test namespace and naming `kube-system`, without the
authority (the certificate was pinned), and with a made-up token (refused with HTTP 401). A few proposed sensors were
polled as proposed, with and without the pin. The recorded answers of that cluster, and lists of 130 nodes and 300
deployments made from them, test the rest without a cluster: an API server that answers `/version` without a token,
other servers on the port, a role without a permission, a node that is not ready, the bounds, and a second run.

Not seen: a managed cluster, an API server on port 443, and a cluster whose certificate the system trusts.
