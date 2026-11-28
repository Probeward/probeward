# Probeward — rules for anyone (human or AI) working in this repository

Read `PRD.md` (what to build) and `docs/architecture.md` (how it is cut up) before changing code.

## Hard rules
- **No AI attribution, ever.** No `Co-Authored-By:` trailers, no "Generated with ..." lines, no mention
  of an AI assistant or model in commit messages, code comments, docs, PR text or anywhere else.
- Do not name competing commercial products anywhere in the repository. Say "the incumbent" or
  "their current tool". Open-source projects we interoperate with (Nagios, Prometheus, ...) may be named.
- Never push, never touch `main`, never rewrite history. Commit only on the branch you were given.
- Credential values never appear in logs, API responses, exports, events, payloads, test snapshots
  or fixtures. Fixtures are scrubbed of credentials, serial numbers and real addresses.
- No `unsafe`. No `unwrap`/`expect` on anything that depends on input or I/O outside tests.
- Do not weaken, skip, `#[ignore]` or delete a failing test to get green. Fix the cause or report it.

## Conventions
- Rust 2024, `cargo fmt`, `cargo clippy --all-targets -- -D warnings` clean.
- Time is injectable: engine and delivery logic never read the system clock directly.
- Protocol I/O sits behind traits so logic is testable with scripted results and no network.
- Database tests run against real PostgreSQL (`docker compose -f compose.dev.yml up -d`,
  `postgres://probeward:probeward@127.0.0.1:54329/probeward`), each test in its own freshly
  created database. Never mock the database. SQL uses runtime-checked `sqlx::query*` functions,
  not the compile-time macros, so the build needs no database.
- A change to alerting behaviour arrives with its scenario test. The acceptance table in PRD
  section 6 is the source of truth.
- English only, British spelling in user-facing text, plain sentences. No emojis.
- Comments say why, not what. No commented-out code, no TODOs without a reason.
- Commit messages: short imperative subject, body only when it adds something.
