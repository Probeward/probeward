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
