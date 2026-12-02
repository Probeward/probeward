# Veeam fixtures

Scrubbed recordings of a Veeam Backup & Replication 13.2.0.193 server, read over its REST API with
`x-api-version: 1.3-rev1`. The sign-in, error and licence answers come from the Community Edition, the rest from the
same server under an evaluation licence (Enterprise Plus), read as an account with the Veeam Backup Viewer role.
Field order is the server's own, and the files are re-indented.

The server held two file backup jobs, each run once or more: **Nightly file share**, which succeeds, and **Archive
share**, whose share does not exist and which therefore fails. Scrubbing replaced the server's host name with
`backup.example.invalid` (and its short form with `BACKUP01`), the administrator account with
`example\backup-admin`, the two shares with `Projects` and `Finance`, and the two job names. Identifiers and times
are the server's. The tests that need a different case (a warning, a job that never ran, an ambiguous name) change a
field of a recording in the test, which says so; no file here is made up.

Two things the recordings show about the API. Veeam's `nameFilter` matches the whole job name, without regard to
case, and a part of a name finds nothing. `lastRun` of a job state is the start of its last or current run.

| File | Request | Notes |
| :--- | :--- | :--- |
| `token.json` | `POST /api/oauth2/token` | The sign-in answer, with the token values replaced. |
| `error-bad-credentials.json`, `error-locked-out.json` | the same | Refusals (HTTP 401): wrong credentials, and an account locked out after three of them. |
| `error-api-version.json` | the same | An API version the server does not know (HTTP 400, `NotImplemented`). |
| `error-license.json`, `license-community.json` | any job or session read, `GET /api/v1/license` | What a Community Edition server answers a read with (HTTP 400), and its licence. |
| `logout.json`, `error-token-after-logout.json`, `error-no-token.json` | `POST /api/oauth2/logout`; any read | The sign-out answer, and the refusals for a used-up token (numeric `errorCode`) and for no token. |
| `error-no-privilege.json` | any read | A refusal for lack of a role (HTTP 403). **Written by hand**: the Backup Viewer account could read everything the sensor asks for. |
| `states-all.json` | `GET /api/v1/jobs/states?limit=200` | Both jobs after one run each: `Stopped`, results `Failed` and `Success`, `lastRun` the start of the run, schedule text `<Not scheduled>`. |
| `states-filter.json` | `...?nameFilter=Nightly%20file%20share` | One job. The same filter in other case matched too (not kept). |
| `states-filter-part.json` | `...?nameFilter=Nightly` | A part of a name: an empty list. |
| `states-running.json` | the unfiltered list, just after a run started | The job is `Inactive` with `lastResult` `None` and the new run's start in `lastRun`. |
| `states-running2.json` | the same, during the run | The job is `Running`, `lastResult` still `None`. |
| `states-after.json` | the same, after the run | `Stopped` and `Success` again, with the new run's times. |
| `states-disabled.json` | the same, with the Archive share job disabled | Its status is still `Stopped`; only `nextRunPolicy` is `<Disabled>`. |
| `job-disabled.json` | `GET /api/v1/jobs/{id}` of the disabled job | `isDisabled` is true. |
| `job-enabled.json` | the same, as the job list shows an enabled job | `isDisabled` is false. Taken from `GET /api/v1/jobs`. |
| `sessions-good.json`, `sessions-bad.json` | `GET /api/v1/sessions?jobIdFilter=...&createdAfterFilter=...&orderColumn=CreationTime&orderAsc=false&limit=200` | The runs of the succeeding and the failing job, newest first. The failed run's message is Veeam's own. |
| `sessions-good-running.json`, `sessions-good-running2.json` | the same | The newest run `Starting`, then `Working`, with no end time and result `None`, above the finished runs. |
| `sessions-good-after.json` | the same, after the run | The newest run `Stopped` with its end time. |
| `sessions-badorder.json` | the same with `orderColumn=Nonsense` | A 400 `UnexpectedContent` that names the bad parameter. |
