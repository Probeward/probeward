# Security policy

## Reporting a vulnerability

Please report a suspected vulnerability privately. Do not open a public issue, pull request or
discussion for it.

1. **Preferred:** use GitHub's private vulnerability reporting. Open the repository's
   [Security tab](https://github.com/Probeward/probeward/security) and choose "Report a
   vulnerability", or go straight to
   <https://github.com/Probeward/probeward/security/advisories/new>.
2. **By e-mail:** `security@probeward.app`.

Please include what you found, the version (`probeward version`) and how you installed it, the
steps to reproduce it, and what you think an attacker gains. A proof of concept helps. Do not send
real credentials, a vault key or a database dump: they are never needed.

## What to expect

Probeward is maintained by one person, so the promises are modest and kept:

- You get an acknowledgement within **7 days**.
- You get a first assessment (accepted, needs more information, or not a vulnerability, with the
  reason) within **14 days**.
- A confirmed vulnerability is fixed in the order of its severity. A fix for a serious one is
  aimed at **30 days** from the report. If it will take longer, you are told why and when to expect
  it.
- We agree a disclosure date with you. The default is when a fixed release is available, and no
  later than **90 days** after the report.
- You are credited in the advisory and the changelog if you wish. Probeward cannot pay bounties.

## Supported versions

Security fixes go into the **latest release**. Probeward is not at 1.0 yet, and older releases are
not patched: upgrade to the latest. Database migrations only go forward, so take a backup first
([`docs/upgrade.md`](docs/upgrade.md)).

## In scope

- The `probeward` server and its web interface: authentication, sessions, two-factor login, roles,
  the API and API tokens, the push endpoint, the credential vault, the audit log, request handling.
- Anything that exposes a credential value, a vault key or a token that the documentation says
  is never exposed.
- The deb package, its maintainer scripts and the systemd unit: file permissions, the way the key is
  created, privilege handling.
- The Compose reference installation and the container image.
- Notification delivery: forged or replayed webhooks, request forgery through a configured URL.

## Out of scope

- Findings that need a trusted site administrator to act against their own installation. In this
  version administrators are trusted: they can create sensors that run programs from the script
  directory, and they can read what they configured.
- Weaknesses in a deployment that ignores the hardening advice in
  [`docs/security.md`](docs/security.md), for example a server exposed without TLS.
- The gaps already listed under "Known gaps" in [`docs/security.md`](docs/security.md), and
  advisories in dependencies that do not affect Probeward, which `cargo deny` tracks.
- Denial of service by sending large amounts of traffic, and findings that need physical access or a
  compromised host.
- Reports from automated scanners without a demonstrated impact.

## Verifying downloads

Each release publishes a `SHA256SUMS` file next to its artefacts, and `SHA256SUMS.cosign.bundle`, a
keyless cosign signature of that file made by the release workflow. How to verify it, and what that
does and does not prove, is in [`docs/releasing.md`](docs/releasing.md#verifying-a-download). The signing step has
not yet run on a real release; if a release has no bundle, treat it as unsigned.
