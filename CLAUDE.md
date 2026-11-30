# Probeward: rules for working in this repository

Read `docs/architecture.md` before changing code.

- No AI attribution anywhere: commits, PRs, comments, docs.
- Never name competing commercial products; say "the incumbent" or "their current tool". Open-source
  projects we interoperate with may be named.
- Never push, never touch `main`, never rewrite history. Commit only on your branch.
- Credential values never appear in logs, API responses, exports, events, payloads or fixtures.
  Fixtures are scrubbed of credentials, serial numbers and real addresses.
- No `unsafe`. No `unwrap`/`expect` on input or I/O outside tests.
- Never weaken, skip, ignore or delete a failing test. Fix the cause or report it.
- A new sensor kind ships with its screenshots (`ui/e2e/sensor-shots.ts`) embedded in its docs page.
- A change to alerting behaviour comes with its scenario test; `docs/acceptance.md` is the source of truth.
- Engine and delivery logic take the time as input; protocol I/O sits behind traits.
- Database tests use real PostgreSQL (`just dev-up`, `postgres://probeward:probeward@127.0.0.1:54329/probeward`),
  a fresh database per test, never mocked. SQL uses runtime-checked `sqlx::query*`, not the macros.
- Never edit an applied migration; sqlx checks their checksums.
- Rust 2024, `cargo fmt`, `cargo clippy --all-targets -- -D warnings` clean. `just ci` runs everything.
- British English, plain sentences, no emojis. Comments say why. No commented-out code.
- Commit messages: short imperative subject, body only when it adds something.
