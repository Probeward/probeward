# Contributing to Probeward

Thank you for considering a contribution. Probeward is a small project with one maintainer, so the
most useful contributions are the ones that are easy to review: a focused change, a test that shows
it works, and a short explanation of why.

Before you start on something large, open an issue and describe what you want to change. It saves
you work if the idea does not fit where the project is going.

You do not have to write code to help. Device recordings (see [Fixtures](#fixtures-and-scrubbing)),
bug reports with the exact steps, corrections to the documentation and reports of what a sensor does
on hardware we do not have are all welcome.

## Licence of your contribution and the sign-off

Probeward is licensed under the GNU Affero General Public License, version 3 only (see
[`LICENSE`](LICENSE)), and every contribution is accepted under that licence. There is no
contributor licence agreement and no paid edition. The project uses the
[Developer Certificate of Origin](https://developercertificate.org/) (DCO) instead: by signing off a
commit you state that you wrote the change, or have the right to submit it, under the project's
licence. Because everyone who contributes keeps their copyright, the licence cannot be changed later
without their consent.

Sign off every commit with `-s`:

```sh
git commit -s -m "Add the foo sensor"
```

This adds a `Signed-off-by: Your Name <you@example.org>` line, using your real name and the address
from your Git configuration. If you forgot, `git commit --amend -s` fixes the last commit and
`git rebase --signoff main` fixes a branch.

## Build and test

You need a Rust toolchain (edition 2024, Rust 1.90 or later), Node 24 with pnpm, Docker, and
[`just`](https://just.systems). For `just deny`, install cargo-deny with
`cargo install cargo-deny --locked`.

```sh
just dev-up        # PostgreSQL 18 on port 54329, and Mailpit, for the tests
just ui-build      # the server embeds ui/dist when it builds, so build the UI first
just check         # cargo fmt --check, clippy with warnings as errors
just test          # all Rust tests except the capacity test
just ui-check      # UI type-check, lint and unit tests
just docs-check    # links between documents, forbidden words
just ci            # everything CI runs
just dev-down      # stop the development services and delete their data
```

To work on the UI, run the server and then `cd ui && pnpm dev`; the Vite server proxies `/api` to it.

In VS Code, the configuration **Full stack: database, core and UI** starts all of it with breakpoints on
both sides; see [docs/dev/vscode.md](docs/dev/vscode.md).

`just ci` is what the pull request is checked with. A change is ready for review when it passes.

## Rules for the code

These come from [`CLAUDE.md`](CLAUDE.md), which states them for everyone working in the repository.

- **Tests are not negotiable.** Do not weaken, skip, `#[ignore]` or delete a failing test to get a
  green build. Fix the cause, or say in the pull request that you could not and why.
- **Database tests run against real PostgreSQL**, started with `just dev-up`, each test in its own
  freshly created database. The database is never mocked. SQL uses the runtime-checked `sqlx::query*`
  functions, not the compile-time macros, so building needs no database.
- **A change to alerting behaviour comes with its scenario test.** The scenarios in
  [`docs/acceptance.md`](docs/acceptance.md) are the source of truth for what must happen when a sensor fails and recovers.
- **Time is injectable.** The engine and the delivery logic never read the system clock. They are
  given the time.
- **Protocol I/O sits behind traits**, so logic is tested with scripted results and no network. Where
  a real daemon or server can be started in a container, add a test against it as well.
- **Credentials never appear** in logs, API responses, exports, events, payloads, test snapshots or
  fixtures.
- No `unsafe`. No `unwrap` or `expect` on anything that depends on input or I/O, outside tests.
- `cargo fmt` and `cargo clippy --all-targets -- -D warnings` must be clean.
- Dependencies use rustls. OpenSSL is banned in `deny.toml`. Do not run `cargo update` in a change
  that is about something else, and run `just deny` when you add a dependency.
- No telemetry and no outbound connection the administrator did not configure.
- **Live tests** against real machines read their target from environment variables and skip with a
  clear message when the variables are unset. Addresses, user names and passwords of test machines never
  enter the repository: not its fixtures, its documents or its commit messages.
  The variables, by area, are listed in [docs/dev/live-tests.md](docs/dev/live-tests.md).
- **A change to who may see or do what** comes with API tests for every affected route, covering both
  the allowed and the refused case.
- **UI changes** also pass `pnpm build` in `ui/`, and the Playwright suite in `ui/e2e` for the pages
  they touch.

## Shared files

Several changes are often in flight at once, so keep edits to shared files small and additive.

- **Migrations.** Never edit a migration that exists. A new one takes the next free number in
  `crates/probeward-store/migrations/`.
- **Registries.** In the sensor kind registry, `crates/probeward-server/src/routes.rs`, `openapi.rs`, the
  `Credential` enum in `probeward-model`, and the UI's router and navigation, add entries at the end of the
  list and do not reorder or reformat what is there.
- **The API schema.** When the API changes, regenerate `ui/src/api/schema.d.ts` with `pnpm gen:api` in
  `ui/`.

## Writing and commits

- English only, British spelling in user-facing text, plain sentences, no emojis.
- Comments say why, not what. No commented-out code. A TODO needs a reason.
- Commit messages: a short imperative subject (`Add the foo sensor`), and a body only when it adds
  something. Keep commits small.
- Do not name other monitoring products in the repository. Say "the incumbent" or "their current
  tool". Open-source projects that Probeward works with (Nagios, Prometheus and so on) may be named.
  `just docs-check` looks for patterns listed in `packaging/forbidden-words.txt`. If you want it to
  catch more on your machine, add patterns to `packaging/forbidden-words.local.txt`, which Git
  ignores.
- Do not add attribution lines for tools that helped you write a change to commit messages,
  comments or documents.

## Adding a sensor

Every sensor has the same five parts. Look at a small existing one, for example `tcp_port`, and copy
its shape.

1. **The code**, in `crates/probeward-sensors/src/sensors/<kind>.rs`, with a `KindSpec` that gives
   the kind's name, the credential it needs, its parameters (a struct that derives
   `Deserialize`, `Serialize` and `JsonSchema`), a `validate` that returns a clear message for each
   bad value, an `identity` that stays the same for the same monitored thing across rediscovery,
   and a `build` that returns the `Sensor`. Register it at the end of the list in
   `crates/probeward-sensors/src/registry.rs`, without reordering what is there. Channel keys are
   part of the contract: history is stored under them, so they must never change once released.
2. **A template**, in `crates/probeward-sensors/templates/sensors/<kind>.yaml`, with the units, the
   suggested interval and the default limits. If discovery can recognise the device, add or extend a
   device template under `templates/devices/`.
3. **Tests**, with at least one success case and one failure case, against scripted protocol clients
   (`crates/probeward-sensors/src/testing.rs`) or recorded fixtures, and where it is possible
   against a real daemon in a container (see `crates/probeward-sensors/tests/common`). A failure
   case is a real failure: a refused connection, a wrong credential, a malformed answer, a timeout.
4. **Fixtures**, if the sensor reads what a device answers. See below.
5. **A documentation page**, `docs/sensors/<kind>.md`, and a row in `docs/sensors/README.md`: what
   it measures, the channels, the parameters and their limits, what it needs on the target, and
   what a failure means. State how it was verified, honestly: a recording of a real device, a real
   daemon in a container, or a response written from the documentation.

### Screenshots of a sensor

Every sensor kind has pictures of the real product monitoring a real target, in both themes, on its
documentation page: the "Add sensor" form filled in, and the sensor's page with its channels and chart.
They are made by the Playwright specs, not by hand, so they can be made again when the interface changes.

To add the pictures for a new kind, add one entry to the list in `ui/e2e/sensor-shots.ts`: the kind, the
target it needs and its parameters. Then run the command below and embed the light picture in
`docs/sensors/<kind>.md` under "What it looks like", linking the others as the existing pages do.
`docs/dev/sensor-screenshots.md` explains the targets, how the pictures are anonymised and what to
do for a target the e2e runtime does not have yet.

```sh
just dev-up
cd ui
pnpm e2e --project=runtime -g "sensor screenshots"
```

Kinds whose target is a local one (the web and TCP targets that the e2e runtime starts) are always
photographed. Kinds that need a lab machine are skipped, with the reason, unless it is described by
environment variables: for the Windows kinds, `PROBEWARD_TEST_WINRM_HOST`, `PROBEWARD_TEST_WINRM_USER` and
`PROBEWARD_TEST_WINRM_PASSWORD`, the same ones the live Rust tests use.
Look at every picture before committing it: none may show a real address, host name, domain or account.

A sensor that cannot be verified against something real may still be merged if its page says so in
those words, as the UPS sensor's page does.

## Fixtures and scrubbing

A fixture is a recording of what a real device or server answered, replayed by a test. It makes the
test about the real world and not about our assumptions, so recordings from hardware we do not own
are valuable, and you can contribute one without writing any code.

A fixture is **scrubbed** before it is committed. Scrubbing means that the file holds none of:

- credentials: community strings, passwords, keys, tokens, cookies, authentication headers;
- serial numbers, MAC addresses, licence keys and the SNMP engine ID;
- real host names, domain names, user names, e-mail addresses and locations;
- real IP addresses. Replace them with addresses from the documentation ranges
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

[`crates/probeward-sensors/fixtures/README.md`](crates/probeward-sensors/fixtures/README.md) says how
to record each kind and ships `scrub.py` for SNMP walks. The script only knows the patterns it
knows: read the result line by line before you commit it. If you are unsure whether something
identifies a person or a machine, replace it. Do not attach a raw recording to an issue or a pull
request; describe the device and offer to send a scrubbed one.

## Documentation

Documentation is a deliverable. Every user-visible feature has its page under `docs/`, and a change to
one updates that page. `just docs-check` must pass: it fails on a broken link between documents, on a link
to a heading that does not exist, and on the patterns in `packaging/forbidden-words.txt`.

The pages are also published as a site built with VitePress from `docs/`, with its own `docs/package.json`:

```sh
just docs-dev      # a local server with live reload
just docs-build    # build the site into docs/.vitepress/dist; fails on a dead link
```

A new page needs an entry in the sidebar in `docs/.vitepress/config.mts`. Link to files outside `docs/`
with a full GitHub URL, because the site cannot serve them.

## Pull requests

- Branch from `main`, keep the pull request to one topic, and fill in the template.
- Say what you ran. "I ran `just ci`" is the expected answer. If something could not be verified,
  say that too.
- Expect review comments. They are about the change, not about you.

## Security problems

Do not open a public issue for a vulnerability. See [`SECURITY.md`](SECURITY.md).

## Conduct

Everyone taking part is expected to follow the [code of conduct](CODE_OF_CONDUCT.md).
