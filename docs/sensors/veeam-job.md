# Veeam backup job (`veeam_job`)

How the last run of one Veeam Backup & Replication job ended, how long ago that was, how long it took, how many runs
failed lately and whether a run is in progress. A job that has been failing quietly for a week, or that somebody
disabled and forgot, is what an administrator finds out about when a restore is needed.

The sensor reads the server's REST API (version 13.x) with a read-only account. It watches one job: add one sensor per
job that matters.

## What it looks like

![The page of a veeam_job sensor in the light theme](../../ui/e2e/screenshots/sensors/veeam_job-sensor-light.png)

The sensor's page after a few polls, reading one backup job of a Veeam Backup & Replication server. In the dark theme:
[the sensor's page](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/veeam_job-sensor-dark.png). The form for adding it, with its parameters filled in:
[light](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/veeam_job-form-light.png), [dark](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/veeam_job-form-dark.png).

## The account

Create or pick an account that Veeam knows (a Windows account of the backup server or of its domain, or a Veeam user)
and give it the **Veeam Backup Viewer** role in the Veeam console (Users and Roles). That role reads jobs and their
sessions and changes nothing. The sensor only reads; the one write it makes is the sign-in, which it undoes by signing
out at the end of every poll.

Store the account as a `login` credential (user name and password) and assign it to the sensor, its device or a group
above it, as the **login credential**. Write the user name as Veeam expects it at the console, for example
`DOMAIN\monitor` or `monitor`. The sensor fails with kind `config` when the credential is missing or is of another kind.

A **domain account needs a `userPrincipalName`**. Veeam 13's identity service looks the property up, and when the account
has none it fails with `Failed to get 'userPrincipalName' property` and refuses the sign-in as invalid credentials,
although the password is right. Set the UPN on the account in Active Directory, or use a local account of the backup
server. The Veeam Backup Viewer role is enough.

The REST API is part of the backup server and listens on **TCP 9419** over HTTPS. The probe host must reach that port.

## The lockout

Veeam locks an account after **three refused sign-ins, for 15 minutes**, and does so per Veeam account, so it also
locks out the person or the other tool that uses the same account. This sensor signs in on every poll: a wrong or
expired password counts towards the lockout at every poll. When a sign-in is refused the message says so and quotes
Veeam's text (`Too many attempts. Try again in 14 minutes.`). Fix the credential, or pause the sensor, before the
next poll; use an account of its own for monitoring.

## The licence

On Veeam Backup & Replication **Community Edition** the REST API signs in and answers `/api/v1/license`, but refuses
every read of jobs and sessions with `License restrictions apply.` (HTTP 400), whatever the account's role. The sensor
cannot work there. It then fails, with kind `protocol`, with a message that says that the licence does not allow the
read and, when the server's licence can be read, which edition it runs: `this server runs the Community edition`. A
licensed or evaluation edition is needed. The sensor reports a failure and no channel values, so it is not mistaken for
a healthy job.

## The certificate

Veeam installs a self-signed certificate for the REST service. Either pin it, which is the better choice, or turn the
check off:

- `tls_fingerprint`: the SHA-256 fingerprint of the one certificate to trust. `openssl s_client -connect HOST:9419
  </dev/null | openssl x509 -noout -fingerprint -sha256` prints it. A different certificate is refused, and the message
  shows the fingerprint it presented.
- `verify_tls: false`: accept any certificate. The sign-in password then travels to whoever answers, so use it only on
  a network you trust.

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `job` | required | The name of the job, as the Veeam console shows it. It is matched whole and without regard to case: the server's own filter also finds longer names, and the sensor ignores those. No job of that name, or two jobs of that name (case aside), is a failure that says so. |
| `lookback_hours` | 48 | How far back failed runs are counted, 1 to 720. |
| `port` | 9419 | REST API port. |
| `verify_tls` | true | Check the API certificate. |
| `tls_fingerprint` | none | Pin the API certificate. |
| `api_version` | `1.3-rev1` | The REST API version sent in the `x-api-version` header of every request. A server refuses a version it does not know; set the newest one it supports (the server's own API reference lists it). |

Credential: a `login` (user name and password). Suggested interval: 15 minutes. Each poll signs in, makes two reads and
signs out, so a short interval does not pile up sessions on the server.

## Where the figures come from

One poll makes these requests:

| Request | Used for |
| :--- | :--- |
| `POST /api/oauth2/token` | The sign-in. The user name and password go in the form body of this request and nowhere else; the answer's token is held in memory for the poll. |
| `GET /api/v1/jobs/states?nameFilter=...` | The job's status (running, inactive or disabled), the result of its last run and the time of it. |
| `GET /api/v1/sessions?jobIdFilter=...&createdAfterFilter=...` | The job's runs inside the look-back window, newest first (at most 200): which failed, when the last one ended and how long it took. |
| `POST /api/oauth2/logout` | Ends the session. A failure here is ignored. |

What that means in practice:

- **The result is the job's own account of its last run** (`Success`, `Warning`, `Failed`). When the job state has none,
  the result of the last finished session is used.
- **The age is the time since the end of the last run that finished** in the window. A job that last ran before the
  window is aged from the `lastRun` time the job state gives, and its duration is then unknown.
- **A run in progress does not hide the last finished run**: the result, age and duration still describe the last run
  that finished, and `running` says that another is under way.
- **A failed run is a finished session whose result is `Failed`.** Runs a person cancelled are not counted. Warnings
  are not failures. A job that runs more than 200 times inside the window has its oldest runs left out of the count.
- A date in the year 1, which Veeam can use for a job that never ran, is read as no date.

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `last_result` | Result of the last run | none | Success (1) is up, Warning (2) is a warning, Failed (0) is Down. Unknown when the job has never run. |
| `last_run_age_h` | Age of the last run | h | warning above 26, error above 50. Unknown when the job has never run. |
| `failed_runs` | Failed runs in the look-back window | none | warning above 0 |
| `last_duration_s` | Duration of the last run | s | none. Unknown when the last run is outside the window. |
| `running` | Run in progress | none | none. 1 while the job's status is running or a session has not stopped. |
| `api_ms` | API response time | ms | none. The sum over the poll's requests. |

The limits suit daily jobs: a run that is a little late is a warning (26 hours), a missed run is an error (50 hours).
Change them on the sensor for jobs that run weekly or several times a day.

## What it says

For a healthy job: `last run of "Nightly DC" succeeded 3.1 h ago, took 4 min; no failed run in 48 h`.

| Situation | Sensor state | Message |
| :--- | :--- | :--- |
| Last run succeeded | Up (until the age limits say otherwise) | `last run of "Nightly DC" succeeded 3.1 h ago, took 4 min; no failed run in 48 h` |
| Last run ended with a warning | Warning | `last run of "Nightly DC" finished with a warning 3.1 h ago, took 4 min (Veeam's reason); ...` |
| Last run failed | Down | `last run of "Nightly DC" failed 3.1 h ago, took 2 min (Veeam's reason); 1 failed run(s) in 48 h` |
| A run is in progress | as above | `"Nightly DC" is running; last run succeeded 3.1 h ago, ...` |
| The job is disabled | Warning | `"Nightly DC" is disabled; last run succeeded 30.0 h ago, ...` |
| The job has never run | Warning | `"Nightly DC" has never run; no failed run in 48 h` |

A **disabled job is a warning** and not Down: somebody switched it off, which is usually deliberate, so it should be
seen but should not page. If it stays disabled, the age of its last run crosses the limits and the sensor becomes an
error by itself. Pause or delete the sensor when the job is retired for good.

A job that **has never run** is also a warning: it may be new, and a job that is scheduled but not yet due is not
broken. It becomes a normal job after its first run.

The reason in brackets is the message Veeam records with the run, shortened to 160 characters. It is shown only for
runs that did not succeed.

## Failures

| Message | Kind | Meaning |
| :--- | :--- | :--- |
| `Veeam refused the sign-in: <Veeam's text>. Every poll with a wrong password counts towards Veeam's lockout ...` | `auth_failed` | The sign-in was refused, for example `The provided user credentials are invalid.` or `Too many attempts. Try again in 14 minutes.` The message never contains the user name or the password. See [the lockout](#the-lockout). |
| `Veeam denied the request (HTTP 403) ...: the account needs a role that can read jobs and sessions, such as Veeam Backup Viewer` | `auth_failed` | The account signed in but may not read jobs. |
| `the Veeam server does not support the api_version "x" this sensor sends: ...` | `protocol` | The server answered 400 `NotImplemented`: it does not know that API version. Veeam's own text is quoted. Set `api_version` to one the server supports. |
| `the licence of the Veeam server does not allow reading jobs and sessions through the REST API (this server runs the Community edition) ...` | `protocol` | See [the licence](#the-licence). |
| `the Veeam server refused the request (HTTP 400): ...` | `protocol` | Any other 400, with the server's text. |
| `the Veeam server has no job named "x"; jobs with a similar name: ...` | `protocol` | No job has exactly that name, or the account cannot see it. The similar names the server's filter found are listed. |
| `2 jobs are named "x" (case aside) ...` | `protocol` | The name is not unique. Rename one of the jobs. |
| Connection, timeout and certificate failures | `unreachable`, `timeout` | The server did not answer, or its certificate is not the one trusted. |

## Verification

The tests replay scripted answers that follow the documented shape of the REST API (`crates/probeward-sensors/fixtures/veeam`):
a succeeded, warned, failed, disabled, running and never-run job, a job whose last run is older than the look-back
window, an unknown and an ambiguous job name, a refused password, an unsupported API version, a refused role and a
certificate pin checked against a real local HTTPS server. The result of the run against a real Veeam Backup &
Replication server is recorded here when it has been made.
