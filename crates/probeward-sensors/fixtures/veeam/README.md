# Veeam fixtures

Answers of the Veeam Backup & Replication REST API (version 13.x, `x-api-version: 1.3-rev1`) for the `veeam_job`
tests. **These are not recordings yet.** They are written by hand from the shape the API documents, with invented
names, identifiers and a placeholder token, and are replaced by scrubbed recordings of a real server once one has
been read. Until then the tests prove that the sensor reads this shape, not that a server sends it.

Times are chosen so that the tests' clock zero, 2027-01-15T08:00:00Z, falls three hours after the last run of the job.
The job is called `Nightly DC` and its id is `00000000-0000-4000-8000-000000000001`.

| File | Request | Notes |
| :--- | :--- | :--- |
| `token.json` | `POST /api/oauth2/token` | The sign-in answer, with placeholder tokens. |
| `error-bad-grant.json` | the same | An OAuth `invalid_grant` refusal (HTTP 400). |
| `error-api-version.json` | any | What a server that does not know the API version says (HTTP 400). |
| `error-no-privilege.json` | any read | A refusal for lack of a role (HTTP 403). |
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
