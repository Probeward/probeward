#!/bin/sh
# A single-node k3s cluster in a container, with the workloads of scenarios.yaml in the states the
# Kubernetes sensors are tested against. Used by tests/k8s_k3s.rs, and by hand to record fixtures
# with fixtures/kubernetes/record.py (docs/dev/live-tests.md, "Kubernetes in a container").
#
#   cluster.sh start <name> <dir>   start the cluster, create the read-only service account of
#                                   docs/sensors/kubernetes.md, apply scenarios.yaml, wait until
#                                   every scenario is in its state and cordon the node. Writes the
#                                   API server's URL, the account's token and the cluster's
#                                   authority into <dir> (url, token, ca.crt), and env, a file to
#                                   source that sets the PROBEWARD_TEST_K8S_* variables from them
#   cluster.sh stop <name>          remove the container and its volumes
#
# <name> must start with probeward-k3s-test-. PROBEWARD_TEST_K3S_CPUS limits the CPUs the
# cluster may use (default 2). k3s needs a privileged container.
set -eu

image="rancher/k3s:v1.37.3-k3s1@sha256:80bfd663457d6bab8f12c97a6023bd681ceca2a3e9de8279e995665a33a2b956"
node="k8s-cp1"
ns="pwlab"
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../../.." && pwd)

usage() {
    echo "usage: $0 start <name> <dir> | stop <name>" >&2
    exit 2
}

check_name() {
    case "$1" in
        probeward-k3s-test-?*) ;;
        *) echo "the container's name must start with probeward-k3s-test-" >&2; exit 2 ;;
    esac
}

kc() {
    docker exec "$name" kubectl "$@"
}

# kubectl with this script's standard input, for apply -f -.
kci() {
    docker exec -i "$name" kubectl "$@"
}

apply_scenarios() {
    kci apply -f - <"$here/scenarios.yaml"
}

# Print the state of the cluster, so that a scenario that never got there can be understood.
explain() {
    echo "--- pods" >&2
    kc get pods -A -o wide >&2 || true
    echo "--- events in $ns" >&2
    kc -n "$ns" get events --sort-by=.lastTimestamp >&2 || true
}

# wait_for <what> <seconds> <command...>: run the command until it succeeds.
wait_for() {
    what="$1"
    limit="$2"
    shift 2
    started=$(date +%s)
    until "$@" >/dev/null 2>&1; do
        if [ $(($(date +%s) - started)) -ge "$limit" ]; then
            echo "k3s: $what did not happen within ${limit} s" >&2
            explain
            exit 1
        fi
        sleep 1
    done
    echo "k3s: $what after $(($(date +%s) - started)) s" >&2
}

# jsonpath_is <expected> <kubectl get arguments...> <jsonpath>
jsonpath_is() {
    expected="$1"
    shift
    [ "$(kc "$@" 2>/dev/null)" = "$expected" ]
}

has_output() {
    [ -n "$("$@" 2>/dev/null)" ]
}

# The YAML of "The service account" on the Kubernetes page, so that the test uses exactly what
# the documentation tells people to apply.
documented_account() {
    awk '/^## The service account/ { s = 1 } s && /^```yaml/ { y = 1; next } y && /^```/ { exit } y' \
        "$repo/docs/sensors/kubernetes.md"
}

start() {
    out="$1"
    mkdir -p "$out"
    account=$(documented_account)
    if [ -z "$account" ]; then
        echo "no YAML found under \"The service account\" in docs/sensors/kubernetes.md" >&2
        exit 1
    fi

    # Only the API server is published, and only on the loopback address. Traefik and the service
    # load balancer are not needed; metrics-server and local-path stay, as in the lab. The kubelet
    # measures volumes every 10 s instead of every minute, so that the claim's figures come sooner.
    docker run -d --rm --privileged --name "$name" --hostname "$node" \
        --cpus "${PROBEWARD_TEST_K3S_CPUS:-2}" -p 127.0.0.1::6443 "$image" \
        server --node-name "$node" --disable traefik --disable servicelb --tls-san 127.0.0.1 \
        --kubelet-arg volume-stats-agg-period=10s >/dev/null
    port=$(docker port "$name" 6443/tcp | head -n 1 | sed 's/.*://')

    wait_for "the API server answered" 180 kc get --raw /readyz
    wait_for "the node is ready" 180 jsonpath_is True get node "$node" \
        -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}'

    echo "$account" | kci apply -f - >/dev/null
    # The namespace's default service account appears a moment after the namespace, and a bare
    # pod is refused until it does; applying again is harmless.
    wait_for "the scenarios were applied" 60 apply_scenarios
    for cron in backup-ok backup-fail; do
        kc -n "$ns" get job "$cron-now" >/dev/null 2>&1 ||
            kc -n "$ns" create job "$cron-now" --from="cronjob/$cron" >/dev/null
    done

    wait_for "web-ok is available" 240 jsonpath_is True -n "$ns" get deployment web-ok \
        -o 'jsonpath={.status.conditions[?(@.type=="Available")].status}'
    wait_for "web-stalled passed its deadline" 240 jsonpath_is ProgressDeadlineExceeded -n "$ns" \
        get deployment web-stalled -o 'jsonpath={.status.conditions[?(@.type=="Progressing")].reason}'
    wait_for "crashy failed once" 240 jsonpath_is Error -n "$ns" get pods -l app=crashy \
        -o 'jsonpath={.items[0].status.containerStatuses[0].lastState.terminated.reason}'
    wait_for "oomer was killed for memory" 240 jsonpath_is OOMKilled -n "$ns" get pods -l app=oomer \
        -o 'jsonpath={.items[0].status.containerStatuses[0].lastState.terminated.reason}'
    wait_for "db is ready" 240 jsonpath_is 1 -n "$ns" get statefulset db -o 'jsonpath={.status.readyReplicas}'
    wait_for "node-agent is ready" 240 jsonpath_is 1 -n "$ns" get daemonset node-agent \
        -o 'jsonpath={.status.numberReady}'
    wait_for "a run of backup-ok succeeded" 240 has_output kc -n "$ns" get jobs -l app=backup-ok \
        -o 'jsonpath={.items[*].status.conditions[?(@.type=="Complete")].status}'
    wait_for "a run of backup-fail failed" 240 has_output kc -n "$ns" get jobs -l app=backup-fail \
        -o 'jsonpath={.items[*].status.conditions[?(@.type=="Failed")].status}'
    wait_for "pending-pod is unschedulable" 60 jsonpath_is Unschedulable -n "$ns" get pod pending-pod \
        -o 'jsonpath={.status.conditions[?(@.type=="PodScheduled")].reason}'
    wait_for "orphan-claim failed to provision" 60 has_output kc -n "$ns" get events -o name \
        --field-selector involvedObject.name=orphan-claim,reason=ProvisioningFailed
    # metrics-server and the kubelet's volume figures need a scrape or two before they say anything.
    wait_for "the metrics API measured the node" 240 sh -c \
        "docker exec $name kubectl get --raw /apis/metrics.k8s.io/v1beta1/nodes | grep -q '\"usage\"'"
    wait_for "the metrics API measured web-ok" 240 sh -c \
        "docker exec $name kubectl get --raw '/apis/metrics.k8s.io/v1beta1/namespaces/$ns/pods?labelSelector=app%3Dweb-ok' | grep -q '\"usage\"'"
    wait_for "the kubelet measured data-db-0" 240 sh -c \
        "docker exec $name kubectl get --raw /api/v1/nodes/$node/proxy/stats/summary | grep -q '\"data-db-0\"'"
    wait_for "the account's token was issued" 60 has_output kc -n probeward get secret \
        probeward-reader-token -o 'jsonpath={.data.token}'

    # Cordoned last: a cordoned node keeps running the pods it already has.
    kc cordon "$node" >/dev/null

    old=$(umask)
    umask 077
    echo "https://127.0.0.1:$port" >"$out/url"
    kc -n probeward get secret probeward-reader-token -o 'jsonpath={.data.token}' | base64 -d >"$out/token"
    kc -n probeward get secret probeward-reader-token -o 'jsonpath={.data.ca\.crt}' | base64 -d >"$out/ca.crt"
    dir=$(cd "$out" && pwd)
    cat >"$out/env" <<EOF
export PROBEWARD_TEST_K8S_URL="\$(cat '$dir/url')"
export PROBEWARD_TEST_K8S_TOKEN="\$(cat '$dir/token')"
export PROBEWARD_TEST_K8S_CA="\$(cat '$dir/ca.crt')"
export PROBEWARD_TEST_K8S_NAMESPACE=$ns
export PROBEWARD_TEST_K8S_NODE=$node
export PROBEWARD_TEST_K8S_CORDONED_NODE=$node
EOF
    umask "$old"
    echo "k3s: $name is ready at https://127.0.0.1:$port; source $dir/env" >&2
}

[ $# -ge 2 ] || usage
command="$1"
name="$2"
check_name "$name"
case "$command" in
    start)
        [ $# -eq 3 ] || usage
        start "$3"
        ;;
    stop)
        docker rm -f -v "$name" >/dev/null 2>&1 || true
        ;;
    *) usage ;;
esac
