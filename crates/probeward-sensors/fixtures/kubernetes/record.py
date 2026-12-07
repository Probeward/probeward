#!/usr/bin/env python3
"""Record the Kubernetes API answers the sensors read, scrubbed so they can be committed.

    PROBEWARD_TEST_K8S_URL=https://192.0.2.20:6443 PROBEWARD_TEST_K8S_TOKEN=... \\
    PROBEWARD_TEST_K8S_CA="$(cat ca.pem)" PROBEWARD_TEST_K8S_NAMESPACE=pwlab \\
    PROBEWARD_TEST_K8S_NODE=... PROBEWARD_TEST_K8S_CORDONED_NODE=... \\
      python3 -I record.py <output directory> [real-name=shown-name ...]

The cluster is described by the variables of the live tests; their values are read from the
environment and never written anywhere. Each `real-name=shown-name` replaces a name that would give
the cluster away (a node's host name) wherever it appears. `RECORD_ONLY=a.json,b.json` records
just those files, so that new ones can be added without changing the old. On top of that every
file is scrubbed:

- IPv4 addresses become addresses of 192.0.2.0/24, the same one for the same address in every file;
- object uids become made-up ones, the same for the same uid;
- the machine, system and boot ids of a node are zeroed and its provider id is generic;
- managed fields, the image list of a node, environment variables of containers and the annotations
  k3s and flannel write about the host are dropped;

and the script fails if a real address, a renamed name or the token is still present. It needs
nothing but Python's standard library. To record from the k3s cluster in a container that the
tests use, source the env file that `tests/containers/k3s/cluster.sh start` writes and run
`python3 -I record.py <output directory> k8s-cp1=k8s-cp1`.
"""
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request

NOT_RUNNING = "fieldSelector=status.phase%21%3DRunning%2Cstatus.phase%21%3DSucceeded"
NOT_FINISHED = "status.phase%21%3DSucceeded%2Cstatus.phase%21%3DFailed"


def requests(ns, node, cordoned):
    """(file, path, which token): what the sensors and discovery read, and the refusals they
    explain. The token is the good one, a made-up one (`bad`) or none at all (`none`). `node` is
    a ready, schedulable node and `cordoned` a cordoned one; their real names stay out of the file
    names."""
    return [
        ("readyz.txt", "/readyz?verbose", "good"),
        ("livez.txt", "/livez?verbose", "good"),
        ("version.json", "/version", "good"),
        ("namespaces.json", "/api/v1/namespaces?limit=500", "good"),
        ("nodes.json", "/api/v1/nodes?limit=500", "good"),
        ("pods-not-running.json", f"/api/v1/pods?limit=500&{NOT_RUNNING}", "good"),
        (f"pods-not-running-{ns}.json", f"/api/v1/namespaces/{ns}/pods?limit=500&{NOT_RUNNING}", "good"),
        (f"pods-{ns}.json", f"/api/v1/namespaces/{ns}/pods?limit=500", "good"),
        ("node-metrics.json", "/apis/metrics.k8s.io/v1beta1/nodes", "good"),
        (f"pod-metrics-{ns}.json", f"/apis/metrics.k8s.io/v1beta1/namespaces/{ns}/pods", "good"),
        (f"deployments-{ns}.json", f"/apis/apps/v1/namespaces/{ns}/deployments?limit=500", "good"),
        (f"replicasets-{ns}.json", f"/apis/apps/v1/namespaces/{ns}/replicasets?limit=500", "good"),
        (f"statefulsets-{ns}.json", f"/apis/apps/v1/namespaces/{ns}/statefulsets?limit=500", "good"),
        (f"daemonsets-{ns}.json", f"/apis/apps/v1/namespaces/{ns}/daemonsets?limit=500", "good"),
        (f"jobs-{ns}.json", f"/apis/batch/v1/namespaces/{ns}/jobs?limit=500", "good"),
        (f"cronjobs-{ns}.json", f"/apis/batch/v1/namespaces/{ns}/cronjobs?limit=500", "good"),
        (f"pvcs-{ns}.json", f"/api/v1/namespaces/{ns}/persistentvolumeclaims?limit=500", "good"),
        ("pvs.json", "/api/v1/persistentvolumes?limit=500", "good"),
        (f"events-{ns}.json", f"/api/v1/namespaces/{ns}/events?limit=500", "good"),
        ("error-401.json", "/api/v1/nodes?limit=500", "bad"),
        ("error-403.json", "/api/v1/secrets?limit=1", "good"),
        ("error-404-deployment.json", f"/apis/apps/v1/namespaces/{ns}/deployments/no-such-deployment", "good"),
        ("error-404-api.txt", "/apis/metrics.k8s.io/v1beta2/nodes", "good"),
        # The node sensor: one node, the pods bound to it that have not finished, its metrics.
        ("node.json", f"/api/v1/nodes/{node}", "good"),
        ("node-cordoned.json", f"/api/v1/nodes/{cordoned}", "good"),
        ("pods-on-node.json", f"/api/v1/pods?limit=500&fieldSelector=spec.nodeName%3D{node}%2C{NOT_FINISHED}", "good"),
        ("pods-on-cordoned-node.json",
         f"/api/v1/pods?limit=500&fieldSelector=spec.nodeName%3D{cordoned}%2C{NOT_FINISHED}", "good"),
        ("node-metrics-node.json", f"/apis/metrics.k8s.io/v1beta1/nodes/{node}", "good"),
        ("error-404-node.json", "/api/v1/nodes/no-such-node", "good"),
        # The workload sensor: one object each, and the pods of those that are not all ready.
        ("deployment-web-ok.json", f"/apis/apps/v1/namespaces/{ns}/deployments/web-ok", "good"),
        ("deployment-web-stalled.json", f"/apis/apps/v1/namespaces/{ns}/deployments/web-stalled", "good"),
        ("deployment-web-zero.json", f"/apis/apps/v1/namespaces/{ns}/deployments/web-zero", "good"),
        ("deployment-crashy.json", f"/apis/apps/v1/namespaces/{ns}/deployments/crashy", "good"),
        ("statefulset-db.json", f"/apis/apps/v1/namespaces/{ns}/statefulsets/db", "good"),
        ("daemonset-node-agent.json", f"/apis/apps/v1/namespaces/{ns}/daemonsets/node-agent", "good"),
        ("pods-web-stalled.json", f"/api/v1/namespaces/{ns}/pods?limit=500&labelSelector=app%3Dweb-stalled", "good"),
        ("pods-crashy.json", f"/api/v1/namespaces/{ns}/pods?limit=500&labelSelector=app%3Dcrashy", "good"),
        ("error-404-statefulset.json", f"/apis/apps/v1/namespaces/{ns}/statefulsets/no-such-statefulset", "good"),
        # Discovery: what the API server answers before any token, and the workloads of every
        # namespace.
        ("version-anonymous.json", "/version", "none"),
        ("deployments-all.json", "/apis/apps/v1/deployments?limit=500", "good"),
        ("statefulsets-all.json", "/apis/apps/v1/statefulsets?limit=500", "good"),
        ("daemonsets-all.json", "/apis/apps/v1/daemonsets?limit=500", "good"),
    ]


def object_requests(ns, renames):
    """The single objects of the lab's namespace that the pod, claim and cron job sensors read, by
    the names the lab gives them, and the kubelet summary of each renamed node."""
    out = []
    for app in ("web-ok", "crashy", "oomer", "web-stalled", "no-such-app"):
        selector = f"labelSelector=app%3D{app}"
        out.append((f"pods-app-{app}.json", f"/api/v1/namespaces/{ns}/pods?limit=500&{selector}", "good"))
        out.append((f"pod-metrics-app-{app}.json", f"/apis/metrics.k8s.io/v1beta1/namespaces/{ns}/pods?{selector}", "good"))
    out.append((f"pods-running-{ns}.json", f"/api/v1/namespaces/{ns}/pods?limit=500&fieldSelector=status.phase%3DRunning", "good"))
    for claim in ("data-db-0", "orphan-claim"):
        out.append((f"pvc-{claim}.json", f"/api/v1/namespaces/{ns}/persistentvolumeclaims/{claim}", "good"))
    out.append(("events-pvc-orphan-claim.json",
                f"/api/v1/namespaces/{ns}/events?limit=500&fieldSelector=involvedObject.kind%3DPersistentVolumeClaim%2CinvolvedObject.name%3Dorphan-claim",
                "good"))
    out.append(("error-404-pvc.json", f"/api/v1/namespaces/{ns}/persistentvolumeclaims/no-such-claim", "good"))
    for real, shown in renames:
        out.append((f"stats-summary-{shown}.json", f"/api/v1/nodes/{real}/proxy/stats/summary", "good"))
    for cron in ("backup-ok", "backup-fail"):
        out.append((f"cronjob-{cron}.json", f"/apis/batch/v1/namespaces/{ns}/cronjobs/{cron}", "good"))
    # The same list as jobs-<ns>.json, taken with the cron jobs above so that the owners' uids agree.
    out.append((f"cronjob-jobs-{ns}.json", f"/apis/batch/v1/namespaces/{ns}/jobs?limit=500", "good"))
    out.append(("error-404-cronjob.json", f"/apis/batch/v1/namespaces/{ns}/cronjobs/no-such-cronjob", "good"))
    return out


def fetch(base, path, token, context):
    headers = {"Accept": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + path, headers=headers)
    try:
        with urllib.request.urlopen(req, context=context, timeout=20) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
DROP_ANNOTATIONS = ("k3s.io/", "flannel.alpha.coreos.com/", "kubectl.kubernetes.io/last-applied-configuration",
                    "alpha.kubernetes.io/provided-node-ip", "volumes.kubernetes.io/controller-managed-attach-detach")


class Scrubber:
    def __init__(self, renames):
        self.renames = renames
        self.addresses = {}
        self.uids = {}

    def address(self, m):
        ip = m.group(1)
        if ip in ("0.0.0.0", "127.0.0.1") or ip.startswith("192.0.2.") or not all(int(p) < 256 for p in ip.split(".")):
            return ip
        if ip not in self.addresses:
            self.addresses[ip] = f"192.0.2.{len(self.addresses) + 10}"
        return self.addresses[ip]

    def uid(self, value):
        if value not in self.uids:
            self.uids[value] = f"00000000-0000-4000-8000-{len(self.uids) + 1:012x}"
        return self.uids[value]

    def text(self, s):
        for real, shown in self.renames:
            s = s.replace(real, shown)
        return IPV4.sub(self.address, s)

    def value(self, v, key=""):
        if isinstance(v, dict):
            out = {}
            for k, x in v.items():
                if k in ("managedFields", "env", "envFrom"):
                    continue
                if k == "annotations" and isinstance(x, dict):
                    x = {a: b for a, b in x.items() if not a.startswith(DROP_ANNOTATIONS)}
                if k == "images" and isinstance(x, list) and key == "status":
                    continue
                if k in ("machineID", "systemUUID", "bootID") and isinstance(x, str):
                    out[k] = "0" * 32
                    continue
                # In a k3s container this is the kernel of the machine running Docker, which says
                # something about whoever recorded; no sensor reads it.
                if k == "kernelVersion" and isinstance(x, str):
                    out[k] = "6.12.0"
                    continue
                if k == "providerID" and isinstance(x, str):
                    out[k] = "k3s://node"
                    continue
                if k == "uid" and isinstance(x, str):
                    out[k] = self.uid(x)
                    continue
                out[self.text(k)] = self.value(x, k)
            return out
        if isinstance(v, list):
            return [self.value(x, key) for x in v]
        if isinstance(v, str):
            return self.text(v)
        return v


def main():
    out_dir = sys.argv[1]
    renames = [tuple(a.split("=", 1)) for a in sys.argv[2:]]
    # Longer names first, so that a name that contains another is replaced whole.
    renames.sort(key=lambda r: -len(r[0]))
    base = os.environ["PROBEWARD_TEST_K8S_URL"].rstrip("/")
    token = os.environ["PROBEWARD_TEST_K8S_TOKEN"].strip()
    ns = os.environ.get("PROBEWARD_TEST_K8S_NAMESPACE", "default")
    node = os.environ["PROBEWARD_TEST_K8S_NODE"]
    cordoned = os.environ["PROBEWARD_TEST_K8S_CORDONED_NODE"]
    only = set(filter(None, os.environ.get("RECORD_ONLY", "").split(",")))
    ca = os.environ.get("PROBEWARD_TEST_K8S_CA", "").strip()
    context = ssl.create_default_context(cadata=ca) if ca else ssl.create_default_context()
    # The lab's certificate names the address the URL uses, so the name is checked as usual.
    scrub = Scrubber(renames)
    os.makedirs(out_dir, exist_ok=True)
    real_host = re.sub(r"^https?://", "", base).split(":")[0].split("/")[0]
    # A cluster in a container (tests/containers/k3s/cluster.sh) is reached on the loopback
    # address, which tells nothing, and its node already has the name shown, given as
    # `k8s-cp1=k8s-cp1` so that its kubelet summary is recorded.
    host_gives_away = "" if real_host in ("127.0.0.1", "localhost") else real_host
    renamed = [r for r, s in renames if r != s]
    for name, path, which in requests(ns, node, cordoned) + object_requests(ns, renames):
        if only and name not in only:
            continue
        sent = {"good": token, "bad": "not-a-valid-token", "none": None}[which]
        status, body = fetch(base, path, sent, context)
        if name.endswith(".json"):
            try:
                text = json.dumps(scrub.value(json.loads(body)), indent=2, sort_keys=True) + "\n"
            except ValueError:
                text = scrub.text(body.decode("utf-8", "replace"))
        else:
            text = scrub.text(body.decode("utf-8", "replace"))
        leaks = [w for w in [token, host_gives_away, *renamed, *scrub.addresses] if w and w in text]
        if leaks:
            sys.exit(f"{name}: something that gives the cluster away is still present")
        with open(os.path.join(out_dir, name), "w", encoding="utf-8") as f:
            f.write(text)
        print(f"{status} {name}")


if __name__ == "__main__":
    main()
