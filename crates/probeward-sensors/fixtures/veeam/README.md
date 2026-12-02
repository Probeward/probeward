# Veeam fixtures

Answers of the Veeam Backup & Replication REST API (version 13.x, `x-api-version: 1.3-rev1`) for the `veeam_job`
tests. The sign-in, error and licence answers are scrubbed recordings of a real Veeam Backup & Replication 13.2 Community
Edition server. **The job state and session answers (`states-*`, `sessions-*`) are not recordings yet**: they are
written by hand from the shape the API documents, with invented names and identifiers, because that edition refuses
to read jobs. The tests on them prove that the sensor reads this shape, not that a server sends it.

Times are chosen so that the tests' clock zero, 2027-01-15T08:00:00Z, falls three hours after the last run of the job.
The job is called `Nightly DC` and its id is `00000000-0000-4000-8000-000000000001`.

| File | Request | Notes |
| :--- | :--- | :--- |
| `token.json` | `POST /api/oauth2/token` | The sign-in answer of a real server (13.2, Community Edition), with the token values replaced. |
| `error-bad-credentials.json`, `error-locked-out.json` | the same | Real refusals (HTTP 401): wrong credentials, and an account locked out after three of them. |
| `error-api-version.json` | the same | Real: an API version the server does not know (HTTP 400, `NotImplemented`), with the host replaced. |
| `error-license.json`, `license-community.json` | any job or session read, `GET /api/v1/license` | Real: what a Community Edition server answers a read with (HTTP 400), and its licence. |
| `logout.json`, `error-token-after-logout.json`, `error-no-token.json` | `POST /api/oauth2/logout`; any read | Real: the sign-out answer, and the refusals for a used-up token (numeric `errorCode`) and for no token. |
| `error-no-privilege.json` | any read | A refusal for lack of a role (HTTP 403); written by hand. |
| `states-success.json` | `GET /api/v1/jobs/states?nameFilter=Nightly%20DC` | The job, last result Success, and a second job whose name contains the first, as the server's substring filter returns. |
| `states-warning.json`, `states-failed.json` | the same | Last result Warning, Failed. |
| `states-running.json` | the same | Status `running`, with the previous result still in `lastResult`. |
| `states-disabled.json` | the same | Status `disabled`. |
| `states-never.json` | the same | `lastResult` `None` and no `lastRun`. |
| `states-old.json` | the same | A last run five days back, outside the 48 hour window. |
| `states-other-only.json`, `states-ambiguous.json` | the same | Only a longer name; two jobs whose names differ in case only. |
| `sessions-success.json` | `GET /api/v1/sessions?jobIdFilter=...` | Two successful runs. |
| `sessions-recovered.json` | the same | Two successful runs after one failed and one cancelled run. |
| `sessions-warning.json`, `sessions-failed.json` | the same | A newest run that ended with a warning, that failed. |
| `sessions-running.json` | the same | A run in state `Working` with no end time, after two finished ones. |
| `sessions-empty.json` | the same | No run in the window. |
