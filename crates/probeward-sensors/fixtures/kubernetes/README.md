# Kubernetes fixtures

Answers of a k3s cluster (Kubernetes v1.37.3+k3s1, three nodes on Debian 13: a control plane and two workers, one of
them cordoned) to a service account that has only the read-only role of the
[Kubernetes page](../../../../docs/sensors/kubernetes.md#the-service-account), recorded with `record.py` and scrubbed
by it. The metrics API is k3s's own metrics-server. Namespace `pwlab` holds the test workloads: a healthy deployment
of two replicas, one that cannot pull its image, one scaled to zero, one in a crash loop, one killed for memory, a
stateful set with a bound volume claim, a claim that stays pending, a daemon set, a cron job that succeeds and one
that fails, and a pod that cannot be scheduled.

Scrubbing (see the script): addresses are from 192.0.2.0/24, the same one for the same address throughout; the nodes'
names are `k8s-cp1`, `k8s-w1` and `k8s-w2`; object uids are made up; the machine, system and boot ids of the nodes
are zeroed and the provider id is generic; managed fields, the nodes' image lists, containers' environment
variables and the annotations k3s and flannel write about the host are dropped. Keys are sorted. Everything else
is what the server answered.

| File | Request | Notes |
| :--- | :--- | :--- |
| `readyz.txt`, `livez.txt` | `GET /readyz?verbose`, `GET /livez?verbose` | HTTP 200, every check passing. |
| `version.json` | `GET /version` | |
| `namespaces.json` | `GET /api/v1/namespaces?limit=500` | |
| `nodes.json` | `GET /api/v1/nodes?limit=500` | All three nodes ready; `k8s-w2` is cordoned (`spec.unschedulable`). |
| `pods-not-running.json`, `pods-not-running-pwlab.json` | `GET /api/v1/pods` and `/api/v1/namespaces/pwlab/pods`, both with `limit=500&fieldSelector=status.phase!=Running,status.phase!=Succeeded` | What the cluster sensor reads: two pods in `ImagePullBackOff` and one that cannot be scheduled (Pending), and a failed job pod. Every one of them is in `pwlab`, so the two answers are the same. |
| `pods-pwlab.json` | `GET /api/v1/namespaces/pwlab/pods?limit=500` | Every pod of the namespace, for the pod and workload sensors. |
| `node-metrics.json`, `pod-metrics-pwlab.json` | `GET /apis/metrics.k8s.io/v1beta1/nodes`, `.../namespaces/pwlab/pods` | |
| `deployments-pwlab.json`, `replicasets-pwlab.json`, `statefulsets-pwlab.json`, `daemonsets-pwlab.json` | `GET /apis/apps/v1/namespaces/pwlab/{kind}?limit=500` | For the workload sensors. |
| `jobs-pwlab.json`, `cronjobs-pwlab.json` | `GET /apis/batch/v1/namespaces/pwlab/{kind}?limit=500` | For the job sensors. |
| `pvcs-pwlab.json`, `pvs.json` | `GET /api/v1/namespaces/pwlab/persistentvolumeclaims?limit=500`, `GET /api/v1/persistentvolumes?limit=500` | For the volume sensors. |
| `events-pwlab.json` | `GET /api/v1/namespaces/pwlab/events?limit=500` | |
| `error-401.json` | `GET /api/v1/nodes?limit=500` with a token the server does not know | HTTP 401. |
| `error-403.json` | `GET /api/v1/secrets?limit=1` | HTTP 403: the read-only role does not give secrets. |
| `error-404-deployment.json` | `GET /apis/apps/v1/namespaces/pwlab/deployments/no-such-deployment` | HTTP 404 with a `Status`. |
| `error-404-api.txt` | `GET /apis/metrics.k8s.io/v1beta2/nodes` | HTTP 404 from an API the server does not serve: plain text, not a `Status`. A cluster without metrics-server answers `/apis/metrics.k8s.io/v1beta1/nodes` the same way. |
| `node.json`, `node-cordoned.json` | `GET /api/v1/nodes/k8s-w1`, `GET /api/v1/nodes/k8s-w2` | For the node sensor: a ready, schedulable node and the cordoned one. |
| `pods-on-node.json`, `pods-on-cordoned-node.json` | `GET /api/v1/pods?limit=500&fieldSelector=spec.nodeName=k8s-w1,status.phase!=Succeeded,status.phase!=Failed`, and the same for `k8s-w2` | The pods that hold a place on each node: six on `k8s-w1` (one of them pending on its image), five on `k8s-w2`. |
| `node-metrics-node.json` | `GET /apis/metrics.k8s.io/v1beta1/nodes/k8s-w1` | |
| `error-404-node.json` | `GET /api/v1/nodes/no-such-node` | HTTP 404 with a `Status`. |
| `deployment-web-ok.json`, `deployment-web-stalled.json`, `deployment-web-zero.json`, `deployment-crashy.json`, `statefulset-db.json`, `daemonset-node-agent.json` | `GET /apis/apps/v1/namespaces/pwlab/{kind}/{name}` | For the workload sensor: healthy, stalled (`ProgressDeadlineExceeded`), scaled to zero, in a crash loop; the stateful set and the daemon set, all ready. |
| `pods-web-stalled.json`, `pods-crashy.json` | `GET /api/v1/namespaces/pwlab/pods?limit=500&labelSelector=app=web-stalled`, and `app=crashy` | The pods the workload sensor names when replicas are not ready. |
| `error-404-statefulset.json` | `GET /apis/apps/v1/namespaces/pwlab/statefulsets/no-such-statefulset` | HTTP 404 with a `Status`. |
| `pods-app-<app>.json`, `pod-metrics-app-<app>.json` | `GET /api/v1/namespaces/pwlab/pods?limit=500&labelSelector=app%3D<app>`, `GET /apis/metrics.k8s.io/v1beta1/namespaces/pwlab/pods?labelSelector=app%3D<app>` | For the pod sensor, for `web-ok` (healthy, measured), `crashy` (crash loop, last terminated `Error`), `oomer` (crash loop, last terminated `OOMKilled`), `web-stalled` (`ImagePullBackOff`) and `no-such-app` (nothing matches). The metrics API has no figures for containers that do not stay up. |
| `pods-running-pwlab.json` | `GET /api/v1/namespaces/pwlab/pods?limit=500&fieldSelector=status.phase%3DRunning` | For the claim sensor: which running pod mounts a claim. |
| `pvc-data-db-0.json`, `pvc-orphan-claim.json`, `error-404-pvc.json` | `GET /api/v1/namespaces/pwlab/persistentvolumeclaims/<claim>` | A claim bound to a local-path volume, one whose storage class does not exist (Pending), and one that does not exist (HTTP 404). |
| `events-pvc-orphan-claim.json` | `GET /api/v1/namespaces/pwlab/events?limit=500&fieldSelector=involvedObject.kind%3DPersistentVolumeClaim%2CinvolvedObject.name%3Dorphan-claim` | The `ProvisioningFailed` warning of the pending claim. |
| `stats-summary-k8s-w2.json` | `GET /api/v1/nodes/k8s-w2/proxy/stats/summary` | The kubelet's summary of the node that runs `db-0`. The volume of `data-db-0` is a local-path directory, so its figures are those of the node's disk (19.5 GiB), not of the 1 GiB claim. |
| `cronjob-backup-ok.json`, `cronjob-backup-fail.json`, `error-404-cronjob.json` | `GET /apis/batch/v1/namespaces/pwlab/cronjobs/<name>` | A cron job that succeeds, one whose runs fail, and one that does not exist (HTTP 404). |
| `cronjob-jobs-pwlab.json` | `GET /apis/batch/v1/namespaces/pwlab/jobs?limit=500` | The same request as `jobs-pwlab.json`, recorded with the two cron jobs above so that the jobs' owners agree with them. |
| `version-anonymous.json` | `GET /version` without any token | HTTP 401: k3s turns anonymous requests off, and refuses them with a `Status`. What discovery recognises an API server by. |
| `deployments-all.json`, `statefulsets-all.json`, `daemonsets-all.json` | `GET /apis/apps/v1/{kind}?limit=500` | Every namespace, for discovery: the `pwlab` workloads and k3s's own in `kube-system` (coredns, traefik, metrics-server, local-path-provisioner and a service load balancer daemon set). |

Written by hand from the recordings, because the lab could not be put in that state without taking it apart:

| File | Made from | Change |
| :--- | :--- | :--- |
| `readyz-failing.txt` | `readyz.txt` | The `etcd` and `etcd-readiness` checks fail with `reason withheld` and the last line says `readyz check failed`, as an API server that lost etcd answers (with HTTP 500). |
| `nodes-one-not-ready.json` | `nodes.json` | `k8s-w1` stopped reporting: its conditions are `Unknown` with reason `NodeStatusUnknown` and the unreachable taints, as the node controller sets them. |
| `pods-not-running-none.json` | `pods-not-running.json` | No items: a cluster with nothing pending or failed. |

The node and workload tests change single fields of the recordings in code, and say so there: a node whose kubelet
stopped reporting or that is under disk pressure, a stalled deployment with one old replica still serving, a paused
deployment, a stateful set of three in the middle of an update, and a daemon set with the `OnDelete` strategy.

## Recording again

`record.py` needs only Python's standard library. It reads the cluster from the variables of the
[live tests](../../../../docs/dev/live-tests.md#kubernetes) and writes into a directory of its own; names that
would give the cluster away (node host names) are passed as `real=shown`:

```sh
python3 -I record.py /tmp/k8s-recording lab-cp1=k8s-cp1 lab-w1=k8s-w1 lab-w2=k8s-w2
```

`RECORD_ONLY=node.json,pods-on-node.json` records only the files named, so that new requests can be recorded without
changing the files the existing tests read.

It fails, and writes nothing more, if an address, a renamed name or the token is still in a file. Look at the
files before copying them here. Besides the lists, it records the single objects the pod, claim and cron job sensors
read, by the names the lab's workloads have (`app=web-ok`, `data-db-0`, `backup-ok` and the others above), and the
kubelet summary of every node named as `real=shown`, as `stats-summary-<shown>.json`. Copy only what a test needs: a
recording taken later holds other pod and job names, and the tests that use the older files name them.

### From the k3s cluster in a container

The single-node cluster that `tests/k8s_k3s.rs` runs against can be recorded from without a lab
([how to start it](../../../../docs/dev/live-tests.md#kubernetes-in-a-container)). Its node is already called `k8s-cp1`
and it is reached on 127.0.0.1, so nothing is renamed; `k8s-cp1=k8s-cp1` only asks for the node's kubelet summary:

```sh
../../tests/containers/k3s/cluster.sh start probeward-k3s-test-rec /tmp/k3s
. /tmp/k3s/env
python3 -I record.py /tmp/k8s-recording k8s-cp1=k8s-cp1
../../tests/containers/k3s/cluster.sh stop probeward-k3s-test-rec
```

Every request answers as it does in the lab, but the recording differs from the files here in ways a test may care
about: one node, both the ready and the cordoned one, so `node.json` is cordoned too; each cron job's run is started by
hand at once (`backup-ok-now`, `backup-fail-now`), so until the five-minute schedule fires the cron jobs have no
`lastScheduleTime`; and the web pods are busybox with a TCP readiness probe rather than nginx. The node's `kernelVersion`, which in a
container is that of the machine running Docker, is replaced with `6.12.0` when recording.
