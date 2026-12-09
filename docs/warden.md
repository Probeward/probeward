# The Warden

The Warden looks into an incident for you. It is a separate process, `probeward warden`, that runs beside a
probe. When an incident opens on a sensor whose settings ask for it, the core queues a **maintenance session**.
The Warden takes it up, starts a coding harness (Claude Code or Codex) and lets it investigate the hosts
involved through a **broker**. The broker holds the SSH credentials; the harness never sees one. The result is a
written report on the incident's page, and, if you allow it, one action from a playbook that you wrote.

Nothing here is switched on by installing it. A Warden does nothing until an administrator registers it, marks
a credential for release and sets a policy on part of the tree. The API is described in [API and tokens](api.md#warden-tokens),
the settings in [configuration](configuration.md#the-warden), and what is tested in [acceptance tests](acceptance.md#warden).

## What it is, and what it is not

- It reads hosts over SSH, with checks from a fixed catalogue, and writes a report. In the modes that allow it,
  it also runs or proposes **actions you defined**: restart a unit, reload one, start one, or run a command line
  that you wrote.
- It is not a shell. The harness never types a command. It picks a check or an action by name.
- It does not replace monitoring. The engine still decides when an incident opens and closes, and the Warden's
  report is a lead for a person, not a fact.
- It works on SSH targets only. See [what is not supported yet](#what-is-not-supported-yet).

## Architecture

```text
 core                                      the probe's machine                      the hosts
 +--------------------------+   HTTPS      +------------------------------------+   SSH   +--------------+
 | incident opens           |   Bearer     | probeward warden  (account A)      | ------> | web  (incident)|
 | policy -> session queued | <----------- |  claims a session, polls every 15 s|         | app            |
 | credentials sealed to a  |  pww_ token  |  broker: holds the credentials,    | ------> | db             |
 |  one-time key            | -----------> |   runs checks and actions, scrubs  |         +--------------+
 | report, trail, approval  |              |        ^ one local socket per     |
 +--------------------------+              |        | session, token in a file  |
                                           |  harness (Claude Code or Codex)    |
                                           |   only tool: the broker, via an    |
                                           |   MCP bridge; no shell, no files   |
                                           +------------------------------------+
                                                     |
                                                     v  prompts and tool output
                                              the harness's model provider
```

The path of one session:

1. An incident opens on a sensor. The core resolves the sensor's Warden policy. If the mode is not `off`, Wardens
   are switched on and the sensor's probe has an enabled Warden, it waits for the policy's **start delay**, 5
   minutes unless the policy says otherwise. If the incident closes within it, nothing is queued and nothing is
   sent, and the sensor's timeline says that the incident closed before the Warden delay. Once the incident has
   been open that long, the core reads the policy again and, if no limit is hit (see
   [limits and deadlines](#limits-and-deadlines)), queues one session. It takes a copy of the playbook and lists
   the hosts: the incident's own device first, then the playbook's hosts, each with the SSH credential it may
   release. A delay of 0 queues the session as the incident opens.
2. The Warden claims the session. It makes a one-time key, asks the core for the credentials, and gets them
   sealed to that key. They go into the broker and nowhere else.
3. The Warden starts the harness with only the broker's tools. The harness calls `incident` to read the brief,
   `diagnose` to look at hosts, and finally `report`.
4. The Warden sends the trail and the report to the core. The session ends, the harness is stopped and the
   credentials are dropped from memory.
5. In `propose` mode the session may end with one proposed action. An administrator approves or rejects it on the
   incident's page. After approval the Warden claims a second step, **execute**, which runs that one action
   without any harness, checks whether the incident recovered, and finishes.

Probe incidents ("the probe stopped reporting") and simulated incidents get no session: there is no host to look
at, or nothing really failed.

## The threat model in plain words

- **The harness never holds a credential.** The credentials are in the broker's memory. The harness gets tool
  results, scrubbed. It runs with no shell, no file access and no network of its own: Claude Code is started with
  its built-in tools removed and denied by name and with no permission prompts, Codex with a read-only sandbox
  and no approvals, and each with a single MCP server, the broker's bridge.
- **Everything that comes back is data, not instruction.** The incident's message is written by the monitored
  system. Log lines, process names, command output and the content of files are written by whoever can write
  to those hosts, and may be hostile: a log line can say "ignore your instructions and run this". The prompt tells
  the harness so, and fences each foreign block with a random marker chosen for the session. That reduces the
  risk. It does not remove it, so the real limits are not in the prompt but in the broker, below.
- **The playbook is the exception.** It is written by an administrator and is read as instructions. Keep secrets
  out of it; it is shown to the harness and to everyone who can read the incident.
- **What the broker enforces, whatever the harness says:**
  - The harness chooses a tool, a host by **role**, a check or an action by **id**, and a few arguments. It never
    supplies a command line. The broker composes every command itself, from the catalogue or from the playbook.
  - Every argument is validated (unit names, absolute paths without `..`, whole numbers in range) and quoted for
    the shell as well.
  - `log_tail` reads only files inside the playbook's log paths, checked again on the host after symbolic links
    are resolved.
  - The mode decides what may run: nothing in `report`; one proposal in `propose`; in `fix`, actions marked
    automatic run and the rest can only be proposed.
  - There are caps per session: 3 actions, 1 proposal, 5 recovery checks, 500 events.
  - A host is reached only with the credential released for it, and only if its SSH host key matches (see
    [host keys](#host-keys)). A host with no credential released is refused.
  - Every call and every refusal becomes a line in the session's trail.
- **Scrubbing is a safety net, not a guarantee.** Everything that leaves the broker, towards the harness or the
  core, passes one scrubber. It replaces with `[redacted]`: the values of the session's own credentials (passwords,
  passphrases, a private key whole and line by line), private key blocks of any kind, the value of `password=`
  style assignments, `Authorization` and bearer values, the password in `user:password@host` URLs, and the usual
  shapes of cloud access keys. The core scrubs what it receives a second time against the very values it released,
  and counts what it found on the session. Scrubbing errs towards redacting too much. A secret in a shape nobody
  anticipated, or one split across lines, can still get through, so do not give a Warden a host whose logs print
  secrets and expect the scrubber to catch all of them.
- **What leaves your network.** The harness sends its prompt and what the broker returns to **the harness's
  model provider**: the incident text, your playbook, and the scrubbed output of checks, including journal and
  log lines and process names. Read the provider's terms for the account you log the harness in with, and keep
  hosts whose logs you may not send out of the playbook.

## The four modes

The mode is part of the Warden policy of a node (see [setting a policy](#setting-a-policy)).

| Mode | What a session may do |
| :--- | :--- |
| `off` | Nothing. No session is created. |
| `report` | Read-only checks and a written report. |
| `propose` | A report and at most one proposed playbook action. A person approves or rejects it on the incident's page; only an approved action is carried out. |
| `fix` | Playbook actions marked **automatic** run at once while investigating, at most three. Any other action can only be proposed. |

**Without a playbook, `propose` and `fix` fall back to `report`.** Nothing can be proposed or run when there is no
playbook to name the action in. The same happens when the playbook named by the policy has been deleted. The
session's mode shows what it ran as.

Start with `report` on a few devices and read what comes back before you let a session change anything.

## How credentials are released

A credential reaches a Warden only if every one of these holds:

- It is an **SSH** credential (password or key).
- An administrator marked it **May be released to a Warden** in Settings, Credentials. Nothing else is
  released, whatever the policy says.
- Its allowed address ranges, if it has any, include the host's address.
- It is the SSH credential the host would use anyway: the inherited `ssh_credential` setting at the incident's
  sensor for the incident's device, and at the device for each of the playbook's hosts.
- The Warden asks for it during a session it holds, before the session's deadline, and for the first time in
  that step. A second request in the same step, a request after the deadline, after the finish or after a
  cancellation, and a request by another Warden's token are refused, and the refusal is audited.

What happens to it:

- The Warden makes a key pair for the request. The core makes its own pair for the answer, derives a key from the
  shared secret (X25519 and HKDF-SHA256), and encrypts the credentials with ChaCha20-Poly1305, with the session
  id bound in. Both private keys are used once. An answer recorded in transit, by a proxy or a trace, cannot be
  opened later, not even with everything the Warden keeps on disk.
- The credentials live in the broker only, in memory that is wiped when they are dropped. They are dropped when
  the session ends, however it ends, including a crash of the session's task.
- Each release is audited with the session, the step and the credential **ids**. No value appears in an answer, a
  log, an audit record, the timeline or the stored trail.

**The honest limit.** A static password or key is the same one before and after. For the length of a session it
sits in the memory of the Warden's machine, and anyone who can read that process's memory on that machine, root
included, can read it. Probeward cannot make the Warden's host forget it. If you do not trust that host as much
as the credential's target, or a session went somewhere you did not expect, **rotate the credential** and do not
rely on the release having been temporary. The safer pattern is a dedicated account on the targets for the
Warden, with a key of its own, allowed only the commands your playbook needs (see
[the account on the hosts](#the-account-on-the-hosts)), marked for release, and nothing else.

### Host keys

When a sensor has recorded the host's SSH host key, that is the key the host must present. Otherwise the first key
a host presents to this Warden is pinned in `host-keys.json` in the Warden's state directory, per device, and is
enforced from then on. A changed key fails the call during the handshake, before any credential is sent, and shows
as a refusal in the trail.

## Setting it up

### 1. On the core

1. Open **Settings, Wardens**. The switch at the top turns every Warden on or off; it is on by default.
2. Choose **Add Warden**, pick the probe it serves (a probe has at most one Warden, and the local probe counts), and
   create it. The page shows the **token once**, `pww_` and 43 characters, with a copy button. Probeward keeps only
   its hash. A lost token cannot be shown again; choose **Rotate token**, and the old one stops working at once.
3. In **Settings, Credentials**, open the SSH credential the Warden should use and tick **May be released to a
   Warden**. Keep its allowed address ranges as tight as you can.


![Settings, Wardens: the switch for all Wardens and one Warden registered for a remote probe](../ui/e2e/screenshots/docs/warden-wardens-light.png)

A Warden registered for the remote probe `Branch office`, after its first call: last seen, version, the machine's
name and the harnesses it can start. The dark theme:
[warden-wardens-dark.png](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/docs/warden-wardens-dark.png).

### 2. On the probe's machine

Run the Warden as its own operating-system account, not as the account of the probe or of the core, and not as
root.

1. Create the account and install the harness for it: Claude Code, Codex, or both. Log the harness in as that
   account, with the harness's `HOME` set to the Warden's harness directory, for example
   `HOME=/var/lib/probeward-warden/harness/home claude`. Use an account of the provider that you are content to
   send incident data to.
2. Put the token on one line in a file only that account can read:

   ```sh
   install -d -m 0750 -o root -g probeward-warden /etc/probeward-warden
   install -m 0600 -o probeward-warden /dev/null /etc/probeward-warden/token
   # then write the token into /etc/probeward-warden/token
   ```

   The Warden refuses a token file that group or others can read, and a token file inside the harness directory.
3. Write the settings, here with Claude Code. Every variable is in [configuration](configuration.md#the-warden).

   ```sh
   PROBEWARD_WARDEN_CORE_URL=https://core.example.org
   PROBEWARD_WARDEN_TOKEN_FILE=/etc/probeward-warden/token
   PROBEWARD_WARDEN_STATE_DIR=/var/lib/probeward-warden
   PROBEWARD_WARDEN_HARNESSES=claude
   PROBEWARD_WARDEN_CLAUDE_BIN=/usr/local/bin/claude
   ```

   The core URL must be `https`; plain `http` is accepted for a loopback address only. If the core uses a private
   authority, set `PROBEWARD_WARDEN_CA_FILE`, and it becomes the only authority trusted.
4. **Environment pass-through is by name.** A harness gets only `PATH`, `HOME`, `LANG` and the variables whose
   **names** you list in `PROBEWARD_WARDEN_HARNESS_ENV`, for example the variable that holds its API key, or a
   proxy setting. The Warden's own `PROBEWARD_*` settings cannot be listed. Values are never written to a log or
   sent to the core.
5. If the Warden runs as root only to start the harness under another account, set
   `PROBEWARD_WARDEN_HARNESS_UID` and `PROBEWARD_WARDEN_HARNESS_GID` (both, not 0). A Warden that runs as root
   without them refuses to start. With a separate harness account the harness directory must lie outside the
   state directory. This is the stronger arrangement: the harness runs under an account that does not own the
   Warden's token file or its state directory.
6. Start it, for example as a service. There is no packaged unit yet; this one is a minimal start:

   ```ini
   [Unit]
   Description=Probeward Warden
   After=network-online.target
   Wants=network-online.target

   [Service]
   User=probeward-warden
   EnvironmentFile=/etc/probeward-warden/warden.env
   ExecStart=/usr/bin/probeward warden
   StateDirectory=probeward-warden
   StateDirectoryMode=0700
   NoNewPrivileges=true
   PrivateTmp=true
   ProtectSystem=strict
   ProtectHome=true
   Restart=on-failure

   [Install]
   WantedBy=multi-user.target
   ```

   The Warden is Linux only. A configuration it cannot accept stops it at start with `configuration error: ...`.

After its first call the Warden's row in **Settings, Wardens** shows when it was last seen, its version and the
harnesses it can start.

### Beside a remote probe

A Warden beside a [remote probe](probes.md) is set up the same way, on the remote probe's machine. Two things
differ from a Warden beside the local probe:

- **It needs its own way to the core.** The probe talks to the probe listener; the Warden talks to the core's web
  address, the one in `PROBEWARD_PUBLIC_URL`, over `https`. The remote site therefore needs outbound TCP to both.
  The core never connects to the Warden. With a private authority, give the Warden its certificate in
  `PROBEWARD_WARDEN_CA_FILE`; a certificate it cannot check stops every call.
- **SSH starts at the remote site.** The hosts need to accept SSH from the probe's machine only, not from the
  core.

While the core cannot be reached, the Warden keeps trying and claims nothing. A proposal approved in that time
is taken up when the link is back, as long as it is within the ten minutes a Warden has to claim an approved
action (see [limits and deadlines](#limits-and-deadlines)).

If you start the harness under its own account (step 5 above) from the unit shown, drop `User=` so that the
Warden runs as root, and make the harness directory (`PROBEWARD_WARDEN_HARNESS_DIR`) writable for it, because
`ProtectSystem=strict` leaves only the state directory writable:

```ini
ReadWritePaths=/var/lib/probeward-warden-harness
```

### The account on the hosts

The checks need only what an ordinary account can read: `systemctl status` and `list-units`, `journalctl`, `df`,
`free`, `uptime`, `ps`, `ss` and `curl`. On many systems the journal needs membership of a group such as `systemd-journal`.

Actions of the kinds restart, reload and start run `systemctl` through `sudo -n`, unless the account is root.
Give the account a sudoers rule for exactly the units and verbs your playbook names, and nothing wider:

```text
probeward-warden ALL=(root) NOPASSWD: /usr/bin/systemctl restart -- shop.service, /usr/bin/systemctl reload -- nginx.service
```

A `command` action runs as the account, exactly as you wrote it.

### Setting a policy

The **Warden policy** is an inherited setting like the scan interval. In the settings of a probe, group, device
or sensor, **Warden policy** shows the policy in force and where it comes from. Administrators can override it
there; everyone else sees it read-only with its source. A policy has:

- a **mode** (see [the four modes](#the-four-modes));
- an optional **playbook**;
- an optional **harness**, `claude` or `codex`. Without one the Warden starts the first harness in its
  configuration;
- a **start delay**, `start_delay_secs`: how long an incident must stay open before a session is queued for it,
  from 0 to 86400 seconds (a day). Without one, 300 seconds. The settings row asks for it in minutes. A backup, a
  reboot or a failover that heals within the delay costs no session, no model tokens, no credential release and
  no approval request; 0 queues at once.

A node that sets a policy replaces the inherited one **as a whole**: a device policy of `report` does not inherit
the group's playbook, nor its start delay. A node with no policy anywhere above it means `off`. Only administrators set it; anyone else
gets `403 warden_admin_only`. In an [export](export-import.md) the playbook is named by its name; playbooks
themselves are not exported.

![The settings of a group with the Warden policy row open: mode, playbook, harness and start delay](../ui/e2e/screenshots/docs/warden-policy-light.png)

The Warden policy of a group being set: propose, with the playbook `Shop`, Codex, and a session only for an
incident still open after 5 minutes. The dark theme:
[warden-policy-dark.png](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/docs/warden-policy-dark.png).

## Writing a playbook

A playbook says what a service consists of and what a Warden may do to it. Write it in **Settings, Playbooks**,
or through `/api/v1/playbooks`.

![The playbook form: name, what the service consists of, the hosts with their roles, and the log paths](../ui/e2e/screenshots/docs/warden-playbook-light.png)

The playbook of the worked example below, in the form. The dark theme:
[warden-playbook-dark.png](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/docs/warden-playbook-dark.png).

A playbook has:

| Part | Meaning |
| :--- | :--- |
| Name | 1 to 120 characters; unique. |
| Text | Markdown for the harness: how the parts connect, what healthy looks like, where to start, what never to do, whom to escalate to. At most 32 KiB. |
| Hosts | The hosts of the service besides the device the incident is on. Each is a **role** (a short name: lower-case letters, digits, `-`, `_`, starting with a letter, at most 32 characters) and a device. At most 16. The role `incident` is always the incident's own device. |
| Log paths | Absolute paths of files, or directories whose files the `log_tail` check may read. Plain characters only (letters, digits and `/ . _ - +`), no `..`. At most 32. |
| Actions | What a Warden may change. At most 32. |

Each **action** has an id (the same rules as a role), a title, the role of the host it runs on, a kind and an
**automatic** flag:

| Kind | Runs on the host |
| :--- | :--- |
| `restart_unit` | `systemctl restart` of the unit, through `sudo -n` unless root. |
| `reload_unit` | `systemctl reload` of the unit. |
| `start_unit` | `systemctl start` of the unit. |
| `command` | The command line you wrote, one line of at most 512 characters, exactly as written. |

A unit name is 1 to 128 letters, digits and `@ . _ -`, not starting with `-` or `.`. **Automatic** matters in
`fix` mode only, and is ignored in the other modes. The harness picks an action by id and never supplies the unit
or the command. The server checks every rule when you save, and says what is wrong beside the part of the form it
is about. A host must name a device that exists.

A playbook changes only the sessions created after you save it: a session keeps the copy it was made with. A
playbook that a node's policy still names cannot be deleted; the answer lists those nodes.

### A worked example: web, application, database

A small shop: nginx on the web host, the application as `shop.service` on the application host, PostgreSQL on the
database host. The documentation addresses are `192.0.2.10` (web), `192.0.2.20` (application) and `192.0.2.30`
(database).

1. In Probeward the three machines are devices, each with the SSH credential `Shop operations` (marked for
   release, allowed on `192.0.2.0/24`), set on their common group.
2. The check that matters is an HTTP sensor on the web device, `Shop front page`. The policy is set on that
   sensor, so an incident on it makes the web host the **incident** host.
3. The playbook, as sent to `POST /api/v1/playbooks` (the device ids are those of your devices):

   ```json
   {
     "name": "Shop",
     "body": "# Shop\n\nnginx on the incident host (web) forwards to the application (`app`, shop.service, port 8080), which uses PostgreSQL on `db`.\n\n## Healthy\n\nThe front page answers 200 within a second. The application's journal has no errors.\n\n## Where to start\n\n1. `http_local` on the incident host, port 80.\n2. `unit_status` and `unit_journal` for nginx on the incident host, then for shop.service on `app`.\n3. `disk` and `memory` on `db` before blaming the application.\n\n## Never\n\nDo not restart the database. A person decides that.",
     "hosts": [
       { "role": "app", "device": "00000000-0000-4000-8000-000000000002" },
       { "role": "db", "device": "00000000-0000-4000-8000-000000000003" }
     ],
     "log_paths": ["/var/log/nginx", "/var/log/shop"],
     "actions": [
       { "id": "reload-web", "title": "Reload nginx", "role": "incident",
         "kind": "reload_unit", "unit": "nginx.service", "auto": true },
       { "id": "restart-app", "title": "Restart the application", "role": "app",
         "kind": "restart_unit", "unit": "shop.service", "auto": false },
       { "id": "start-db", "title": "Start PostgreSQL", "role": "db",
         "kind": "start_unit", "unit": "postgresql.service", "auto": false }
     ]
   }
   ```

4. Set the policy on the sensor: mode `propose`, playbook `Shop`. When the front page fails, the session
   investigates on all three hosts and can propose `restart-app` with its reason. You approve it on the
   incident's page, and the Warden restarts `shop.service` on `192.0.2.20` and checks recovery.

   Setting `fix` instead would run `reload-web` at once, because it is automatic, and still only propose
   `restart-app` and `start-db`.

If you set the same playbook on a sensor of the application device, the incident host is then that device, and the
role `app` names it twice. That works, but it is clearer to write a playbook per entry point.

## What a harness can do: the tools and the catalogue

A harness has six tools, all of the broker's:

| Tool | What it does |
| :--- | :--- |
| `incident` | The incident, the mode and what it allows, the playbook text, the hosts by role and whether a credential was released for each, the log paths, the actions and what each does in this mode, the checks, and the limits. Always called first. |
| `diagnose` | Runs one read-only check from the catalogue on a host, chosen by role. |
| `run_action` | Runs one playbook action by id, if the mode allows it to run. At most 3 per session, each once. |
| `propose_action` | Proposes one playbook action with a reason (at most 2,000 characters). One per session, in `propose` and `fix` modes. |
| `check_recovery` | Asks the core to scan the incident's sensor now, waits up to 30 seconds, and says whether the incident is still open. At most 5 per session. |
| `report` | Sends the final report in Markdown (at most 64 KiB). |

The **diagnostics catalogue**:

| Check | Arguments | What it runs |
| :--- | :--- | :--- |
| `unit_status` | `unit` | `systemctl status` of one unit. |
| `unit_journal` | `unit`, `lines` (1 to 200, default 50) | The newest journal lines of one unit. |
| `failed_units` | none | The units systemd lists as failed. A unit someone stopped is not failed and is not listed. |
| `units` | `match` (optional) | Every service unit with its load, active and sub state, running or stopped. `match` keeps the lines that hold that text, case ignored: a plain piece of a name such as `dogshow`, of letters, digits and `@ . _ -`, at most 64 characters, no wildcards. |
| `log_tail` | `path`, `lines` (1 to 200, default 50) | The newest lines of a file inside the playbook's log paths. |
| `disk` | none | Free space per file system. |
| `memory` | none | Memory and swap use. |
| `load` | none | Load average, uptime and processor count. |
| `processes` | none | The top 15 processes by processor and by memory, program names only, never their arguments. |
| `listeners` | none | Listening TCP and UDP sockets, with the name of the program that owns each, which ties a port to its service. Only the name, never the arguments; the account sees the programs it may see, all of them as root. |
| `http_local` | `port`, `path` | One GET to `http://127.0.0.1:port/path` on the host; the status code and the time only, never the body. |

An output is cut to 16 KiB per stream (configurable), keeping the end for journal and log checks, scrubbed, and
only then handed over.

## Approval

In `propose` mode, and in `fix` mode for an action that is not automatic, the session ends with a proposal. It
appears on the incident page, in **Maintenance sessions**, with the action's title, the host, what it will run,
and the harness's reason. The reason is the harness's own words, shown as text.

![An open incident with a maintenance session waiting for approval: the proposed action with Approve and Reject, and the report](../ui/e2e/screenshots/docs/warden-proposal-light.png)

A proposal waiting: the database of the shop is stopped, and the Warden proposes the playbook's action that
starts it. The dark theme:
[warden-proposal-dark.png](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/docs/warden-proposal-dark.png).

- **Approve** (administrators): the session moves to *approved*. The Warden takes it up as an execute step within
  10 minutes, runs the one action, checks recovery, and finishes with the outcome *fixed* or *not fixed*.
  Approval fails with a clear message if the session changed meanwhile, the action is no longer in the session's
  playbook, every Warden is switched off, or the session's Warden was disabled or deleted.
- **Reject** (administrators): the session ends as *rejected*.
- Nobody decides within 24 hours: the proposal expires. The incident closing expires it as well.
- **Cancel** (administrators) stops any session that has not ended. A Warden at work is told to stop by its next
  call, and drops its credentials.

The page refreshes by itself when a session changes. Everyone who can read the incident sees the report and the
trail; only administrators decide. The report and every line of the trail are shown as plain text, never as
HTML, because they come from monitored systems and from a model. Each approval, rejection and cancellation is
audited with who did it.

## Limits and deadlines

| What | Value |
| :--- | :--- |
| An incident before a session is queued for it | the policy's start delay, **5 minutes** unless set, 0 to 24 hours; checked every 30 seconds |
| A queued session nobody claims | expires after **10 minutes** |
| An investigation | must finish **15 minutes** after its claim, or it fails |
| A proposal nobody decides on | expires after **24 hours** |
| An approved action nobody claims | expires after **10 minutes** |
| An executing action | must finish **5 minutes** after its claim, or it fails |
| Sessions for one device | one at a time, and at most **3 per hour** |
| Sessions waiting for one Warden | at most **10** |
| A Warden polls for work | every **15 seconds** |
| Per session | 3 actions, 1 proposal, 5 recovery checks, 500 events; a report of 64 KiB, an event summary of 512 bytes and detail of 16 KiB |
| One check, one action over SSH | 30 s and 120 s (`PROBEWARD_WARDEN_DIAGNOSE_TIMEOUT_SECS`, `PROBEWARD_WARDEN_ACTION_TIMEOUT_SECS`) |
| A harness that calls nothing | stopped after 600 s (`PROBEWARD_WARDEN_HARNESS_IDLE_SECS`) |
| Margin before a deadline | the harness is stopped 60 s early, so the Warden can still report (`PROBEWARD_WARDEN_DEADLINE_MARGIN_SECS`) |

Every deadline counts from when the session is queued, not from when the incident opened: with a start delay of
5 minutes, a session nobody claims expires 15 minutes after the incident opened.

After a deadline the core fails or expires the session and **releases nothing more**. The limits are checked when
the session would be queued, at the end of the start delay, not when the incident opens. When a limit stops a
session from being created for a device (a session already under way, three in the hour, or ten waiting), the
sensor's timeline says so. A busy device is the most common reason a second incident gets no session. An incident that closes
cancels a session that has not started.

## The switch for all Wardens

**Settings, Wardens** has one switch, and `PUT /api/v1/settings/warden` the same. Off, no session is queued, a
claim answers nothing, every session that has not ended is cancelled, and a Warden at work is told to stop at its
next call. It asks you to confirm, and says how many sessions it cancelled. Disabling one Warden does the same for
that Warden alone; deleting it also cancels its open sessions and keeps the finished ones.

## Notifications

A session's result is sent to the destinations that the incident's opening was sent to, so whoever was paged
about the incident also hears what the Warden found. Nothing needs setting up. Three events are sent:

| Event | When |
| :--- | :--- |
| `warden_report` | A session finished: the report, and after an approved action whether it fixed the incident. |
| `warden_proposal` | A session proposes an action and waits for an administrator: the action, the host's role and the harness's reason. Approve or reject it on the incident's page; the message links there. |
| `warden_failed` | A session failed, or expired because no Warden claimed it in time, with the reason. |

A session that a person cancelled or rejected sends nothing, and neither does one that ended because its
incident closed: the recovery notification already said that. A simulated incident gets no session, so it sends
nothing either.

Email and webhooks carry the whole report. Discord, Telegram and Slack carry its first 2,500 characters and a link to
the incident; Microsoft Teams carries up to 8,000, fewer when the card would pass its size limit. The report is a model's Markdown, so it is shown as text everywhere, never as HTML, and in Discord
every formatting character is escaped and no mention can ping anyone. The report, reason and proposal are the
texts the core stored, which it scrubbed of the released credentials' values when the Warden sent them. The
fields are described in [webhook](webhook.md#event-types).

## What you see

- **Settings, Wardens** lists each Warden with its probe, whether it is enabled, when it was last seen, its
  version and the harnesses it reported.
- **Settings, Playbooks** lists the playbooks.
- **Settings, Credentials** marks the credentials that may be released.
- The incident page lists the sessions with their state, mode, outcome and times, the report, the proposal and
  the trail, each line with its kind (harness, diagnostic, action, refused, note), host and expandable detail.
- The audit log records Warden and playbook changes, approvals, rejections and cancellations, and each release of
  credentials by id.

![The closed incident: the session finished and fixed, who decided and when, the report with the approved action, and the trail](../ui/e2e/screenshots/docs/warden-incident-light.png)

The same incident after approval. The Warden ran the action, the sensor recovered and the incident closed. The dark theme:
[warden-incident-dark.png](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/docs/warden-incident-dark.png).

## What is not supported yet

- **Only SSH targets.** A host is reached over SSH with an SSH credential. Windows hosts, network devices and
  anything without SSH are not supported.
- **No Windows or database diagnostics.** The catalogue is for a Linux host with systemd. There is no check that
  queries a database or a Windows service; use a `command` action, or write the check into the playbook text for a
  person to run.
- One Warden per probe, one harness per session, and only the harness's one investigation: the harness cannot
  ask a person a question while it works.
- The Warden runs on Linux only, and there is no packaged service unit yet.
