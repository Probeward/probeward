# Kubernetes cron job (`k8s_cronjob`)

Reports one CronJob: whether its last run succeeded or failed, and why it failed; how long ago it last succeeded; how
long ago it was last scheduled; how long the last run took; how many runs are under way; and whether it is suspended. It
needs a service account that can only read, described with the role on
[the Kubernetes page](kubernetes.md#the-service-account). Nothing is installed in the cluster, and the sensor changes
nothing in it.

## What it looks like

![The page of a k8s_cronjob sensor in the light theme](../../ui/e2e/screenshots/sensors/k8s_cronjob-sensor-light.png)

The page of a cron job sensor watching a lab cron job that runs every five minutes and succeeds. In the dark theme:
[the sensor's page](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_cronjob-sensor-dark.png).
The form for adding it, with its parameters filled in:
[light](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_cronjob-form-light.png), [dark](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/k8s_cronjob-form-dark.png).

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `last_run` | Last run: 0 Missing (no such cron job), 1 Succeeded, 2 Failed, 3 First run under way, 4 Not run yet | | Missing and Failed are down |
| `since_success_s` | Time since the last success; since the cron job was created when it has never succeeded | s | warning above 93 600 (26 hours), error above 180 000 (50 hours) |
| `since_schedule_s` | Time since it was last scheduled (`status.lastScheduleTime`); unknown before the first | s | none |
| `suspended` | 1 when `spec.suspend` is set, else 0 | | Suspended is a warning |
| `active` | Runs under way | | none |
| `last_duration_s` | How long the newest finished run took, from its start to its completion or failure | s | none |
| `api_ms` | Time the API server took to answer for the cron job | ms | warning above 3000 |

**Whether the last run failed** comes from the Jobs the cron job owns (by its uid, so jobs left by an earlier cron job
of the same name do not count). A job whose `Complete` condition is `True` succeeded; one whose `Failed` condition is
`True` failed, and the message gives that condition's reason and message
(`last run failed: backup-29943925, BackoffLimitExceeded: Job has reached the specified backoff limit, 2 min ago`).
The last run failed when the newest failed job finished after the last success; the last success is the later of the
cron job's own `status.lastSuccessfulTime` and the newest successful job, so a cron job that keeps no successful jobs
(`successfulJobsHistoryLimit: 0`) is still read right. A failed last run is Down. Kubernetes keeps the jobs as long as the
cron job's history limits say (by default three successful and one failed): a failure stays visible until a later run
succeeds.

**Time since the last success** is the channel to set limits on. The defaults (a warning after 26 hours, an error after
50) suit a job that runs daily; change them on the sensor for any other schedule, for example 15 and 30 minutes for a
job every five minutes, or eight days for a weekly one. A cron job that has never succeeded counts from when it was
created, so one that never works crosses the same limit as one that stopped working, and the message says it never
succeeded.

**Suspended** (`kubectl patch cronjob ... -p '{"spec":{"suspend":true}}'`) is a reading: the sensor is a warning, as no
run will start, and the message starts `backup is suspended`. A cron job that does not exist is Down
(`there is no cron job backup in namespace shop`), not a failed poll.

The message gives the schedule as the cron job has it, with its time zone when it names one, and what is running now.

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `namespace` | required | The namespace of the cron job. |
| `cronjob` | required | The cron job's name, as `kubectl get cronjobs` lists it. |
| `port` | 6443 | Port of the API server: 6443 for kubeadm, k3s and RKE2, often 443 for a managed cluster. |
| `verify_tls` | true | Check the API server's certificate against the authority in the credential, or the system store when the credential has none. Ignored when `tls_fingerprint` is set. |
| `tls_fingerprint` | none | Trust exactly the one certificate with this SHA-256 fingerprint, instead of checking its chain, dates and name. |

Suggested interval: 300 seconds. Credential: a `kubernetes` credential, inherited as the **Kubernetes credential** of the
sensor, its device or a group above it; see [the credential](kubernetes.md#the-credential).

## What it reads

Each poll makes two requests, both `GET`:

| Request | For |
| :--- | :--- |
| `/apis/batch/v1/namespaces/<namespace>/cronjobs/<cronjob>` | the schedule, `suspended`, `since_schedule_s`, the last success, `api_ms` |
| `/apis/batch/v1/namespaces/<namespace>/jobs` | the runs: which failed and why, `active`, `last_duration_s` |

Jobs carry no label that names their cron job, so the second request lists every job of the namespace, 500 at a time;
the sensor gives up beyond 20 000.

## Failures

| Message | Meaning |
| :--- | :--- |
| a refused connection (kind `unreachable`), a timeout (kind `timeout`), `TLS error: ...` (kind `protocol`) | As for [the cluster sensor](k8s-cluster.md#failures). |
| `the API server refused the token (HTTP 401): ...` (kind `auth_failed`) | Put a new token in the credential. |
| `the service account may not list jobs.batch in namespace shop (HTTP 403); ...` (kind `auth_failed`) | The role lacks a permission; the same for `get cronjobs.batch`. The message names it. |
| `this sensor needs a kubernetes credential ...` (kind `config`) | Assign one. |

## Verification

Checked against answers recorded from a k3s cluster (Kubernetes 1.37.3) by the read-only account of
[the Kubernetes page](kubernetes.md#the-service-account): a cron job every five minutes that succeeds, one that always
fails (its job reaches its back-off limit), the jobs of the namespace recorded with them, and a cron job that does not
exist (404). A suspended cron job and a run under way were tested with answers written from those, and the order of
successes and failures, a success remembered only by the cron job's status, and jobs of another owner with hand-made
objects. A refused token and a refused permission were tested with recorded or written refusals. The same cluster live:
the cron job that succeeds (a success within the last fifteen minutes), the one that fails, and one that does not exist.
**Not seen:** a cron job with a time zone, one whose jobs run longer than a poll interval, a job that failed by its
deadline (`DeadlineExceeded`), a namespace with more than 500 jobs.

## Testing

The unit tests are in `crates/probeward-sensors/tests/sensors_k8s_cronjob.rs`, against the recordings in
`crates/probeward-sensors/fixtures/kubernetes`. The live tests in `crates/probeward-sensors/tests/k8s_objects_live.rs`
need the variables of the [Kubernetes area](../dev/live-tests.md#kubernetes) and the lab's cron jobs; without the
variables they print one line and return.
