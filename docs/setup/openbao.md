# Credentials kept in OpenBao

A credential in Probeward can hold its value, encrypted in the built-in vault, or say where to read it: a secret
in [OpenBao](https://openbao.org), or another server with the same Vault HTTP API, through a KV version 2 mount.
Probeward then reads the value when it polls, keeps it in memory for a short while, and never writes it anywhere.
A rotation in OpenBao is picked up without touching Probeward, and the store's own audit log shows who read what.

This page sets up OpenBao for Probeward, connects the core and remote probes to it, and creates the first
credential. The built-in vault stays the default; nothing here is needed unless you want it.

## What to know first

- **OpenBao is a separate installation.** Probeward never installs, unseals, backs up or upgrades it. Run it on its
  own host: on the Probeward host it would sit inside the trust boundary it is meant to be outside of. Its
  [production hardening guide](https://openbao.org/docs/concepts/production-hardening/) applies.
- **Only KV version 2.** Probeward reads the latest version of a secret. KV version 1, dynamic secrets and other
  engines are not read.
- **What is stored in Probeward** is the reference: the mount, the path, which key of the secret fills which field,
  and plain settings such as an SNMPv3 security level. Secrets and account names must come from the store.
- **Who reads it.** The core reads the references of the sensors on its local probe and of notification
  destinations. A remote probe with OpenBao settings of its own reads its sensors' references itself, with its own
  identity, so the core never sees those secrets. A remote probe without them, or one older than this feature, is
  sent the value by the core, as with any other credential.
- **When the store cannot be read** (unreachable, sealed, the token refused, the secret deleted), the last value
  read is used for its lifetime (15 minutes by default). After that the sensor shows as *Unknown* with the
  reason, keeps its last health and pages nobody: an outage of the store is not an outage of your network. It
  polls as before at the first poll after the store answers.

## 1. A KV version 2 mount and the secrets

Use an existing KV version 2 mount, or make one for monitoring:

```sh
bao secrets enable -path=monitoring -version=2 kv
```

Put each credential's values in a secret. The key names are yours to choose; the credential says which key fills
which field.

```sh
bao kv put -mount=monitoring probeward/linux username=probeward password='a-long-random-password'
bao kv put -mount=monitoring probeward/core-switches community='a-long-random-community'
bao kv put -mount=monitoring site-a/snmp username=probeward auth=... priv=...
```

Values are text. Numbers and booleans are read as text; a list or an object is refused.

## 2. A policy for each reader

Give each reader only what it polls with. The core:

```hcl
# probeward-core.hcl
path "monitoring/data/probeward/*" {
  capabilities = ["read"]
}
```

A remote probe at site A, which reads its own secrets:

```hcl
# probeward-site-a.hcl
path "monitoring/data/site-a/*" {
  capabilities = ["read"]
}
```

```sh
bao policy write probeward-core probeward-core.hcl
bao policy write probeward-site-a probeward-site-a.hcl
```

Probeward needs `read` on `<mount>/data/<path>` and nothing else: not `list`, not the metadata, not
`sys/`. Leaving `site-a/*` out of the core's policy is what keeps those secrets away from the core.

## 3. A login for each reader

### AppRole (the usual choice)

```sh
bao auth enable approle
bao write auth/approle/role/probeward-core token_policies=probeward-core \
    token_ttl=1h token_max_ttl=24h secret_id_ttl=0
bao read -field=role_id auth/approle/role/probeward-core/role-id
bao write -f -field=secret_id auth/approle/role/probeward-core/secret-id
```

The role id is not secret; set it as `PROBEWARD_OPENBAO_ROLE_ID`. The secret id is. Put it in a file that only the
Probeward user can read:

```sh
sudo install -m 600 -o probeward -g probeward /dev/null /etc/probeward/openbao-secret-id
sudo tee /etc/probeward/openbao-secret-id > /dev/null   # paste the secret id, then Ctrl-D
```

Probeward refuses a secret id file that group or others can read. It reads the file at every login, so a new secret
id written there is used without a restart.

On the core the secret id can instead be a `secret` credential in the built-in vault: create one in Settings,
Credentials, and name it in `PROBEWARD_OPENBAO_SECRET_ID_CREDENTIAL`. A probe has no vault and always uses a file.

Repeat for each remote probe that reads its own secrets, with its own role and policy
(`probeward-site-a` above).

### TLS certificate

When a reader already has a certificate from your PKI, it can log in with it. OpenBao must be reached over HTTPS.

```sh
bao auth enable cert
bao write auth/cert/certs/probeward-site-a certificate=@site-a-ca.pem \
    allowed_common_names=probe-site-a.example.org token_policies=probeward-site-a token_ttl=1h
```

Set `PROBEWARD_OPENBAO_AUTH=cert`, the certificate and its unencrypted key in
`PROBEWARD_OPENBAO_CLIENT_CERT_FILE` and `PROBEWARD_OPENBAO_CLIENT_KEY_FILE` (the key file mode 0600), and
`PROBEWARD_OPENBAO_CERT_ROLE=probeward-site-a`.

### A token kept by OpenBao Agent

If OpenBao Agent already runs on the host and writes a token to a file sink, set
`PROBEWARD_OPENBAO_AUTH=token_file` and `PROBEWARD_OPENBAO_TOKEN_FILE` to that file. Probeward reads it again
whenever the store refuses the one it has, and leaves renewal to the agent.

Probeward renews the tokens it logs in for at two thirds of their lease and logs in again when renewal is refused
or the token nears its maximum lifetime. Revoking a token takes effect at the next read: Probeward logs in again
once and gives up if that fails too.

## 4. Settings

The core and remote probes read the same variables. On the core they go in the environment of the service
(`/etc/probeward/probeward.env` for the deb package, the `environment` of the compose file); on a Linux probe in
its unit's environment; on a Windows probe in `probe.conf`.

```sh
PROBEWARD_OPENBAO_ADDR=https://bao.example.org:8200
PROBEWARD_OPENBAO_CA_FILE=/etc/probeward/openbao-ca.pem        # if its certificate is from a private CA
PROBEWARD_OPENBAO_AUTH=approle
PROBEWARD_OPENBAO_ROLE_ID=7a1d2c3e-...
PROBEWARD_OPENBAO_SECRET_ID_FILE=/etc/probeward/openbao-secret-id
```

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `PROBEWARD_OPENBAO_ADDR` | unset (off) | The store's address. HTTPS, except `http://` to this machine (localhost) for trying it out. |
| `PROBEWARD_OPENBAO_CA_FILE` | system trust store | PEM file of the authority to trust for the store's certificate, instead of the system's. |
| `PROBEWARD_OPENBAO_NAMESPACE` | unset | An OpenBao namespace, sent with every request. |
| `PROBEWARD_OPENBAO_AUTH` | `approle` | `approle`, `cert` or `token_file`. |
| `PROBEWARD_OPENBAO_AUTH_MOUNT` | `approle` or `cert` | Where the auth method is mounted, if not at its default path. |
| `PROBEWARD_OPENBAO_ROLE_ID` | | AppRole role id. |
| `PROBEWARD_OPENBAO_SECRET_ID_FILE` | | File holding the AppRole secret id, mode 0600. |
| `PROBEWARD_OPENBAO_SECRET_ID_CREDENTIAL` | | Core only: name of a `secret` credential in the built-in vault holding the secret id. |
| `PROBEWARD_OPENBAO_CLIENT_CERT_FILE`, `_CLIENT_KEY_FILE` | | Certificate login: the certificate (PEM) and its unencrypted key (PEM, mode 0600). |
| `PROBEWARD_OPENBAO_CERT_ROLE` | unset | Certificate login: the role to log in as. Unset lets OpenBao pick by certificate. |
| `PROBEWARD_OPENBAO_TOKEN_FILE` | | `token_file`: the file the token is read from. |
| `PROBEWARD_OPENBAO_REFRESH_SECS` | `60` | A value read is used this long before it is read again (5 to 86400). The longest a rotation takes to reach a sensor, plus one poll. |
| `PROBEWARD_OPENBAO_LIFETIME_SECS` | `900` | How long the last value is used while the store cannot be read (at least the refresh time). |
| `PROBEWARD_OPENBAO_TIMEOUT_SECS` | `10` | Each request to the store (1 to 120). |

A setting that is wrong stops Probeward at start with a message naming it. Restart the core or the probe after
changing them. A probe announces that it reads the store itself only when `PROBEWARD_OPENBAO_ADDR` is set on it.

## 5. The credential

In Settings, Credentials, choose **Add credential**, the kind, and **Read from OpenBao**. Give the mount
(`monitoring`), the path (`probeward/linux`) and, for each field, the key of the secret that holds it
(`username`, `password`). Settings that are neither secret nor an account name, such as an SNMPv3 security level or
a Windows realm, can be given directly instead. Use the credential on groups, devices and sensors as any other.

![The Add credential dialog with Read from OpenBao chosen: mount, path and the key in the secret for the user name and the password](../../ui/e2e/screenshots/docs/openbao-credential-dialog-light.png)

Through the API:

```sh
curl -sS -X POST https://probeward.example.org/api/v1/credentials \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{
    "name": "Linux hosts",
    "reference": {
      "kind": "ssh_password", "store": "openbao",
      "mount": "monitoring", "path": "probeward/linux",
      "fields": {"username": "username", "password": "password"}
    }
  }'
```

![The credentials list: the OpenBao credential shows where it points and that the core has not read it yet](../../ui/e2e/screenshots/docs/openbao-credential-row-light.png)

The credential's row shows where it points and when the core last read it. A credential only remote probes read
shows "not read by the core yet": that is expected. Probeward does not try the reference when it is saved, because
the core may be the one reader that is not allowed to.

An existing credential can be moved to OpenBao with **Replace**: the value held in the vault is deleted when the
reference is saved. Export writes the reference under `external_store`, and never reads the store.

## 6. Check it

- Poll a sensor that uses the credential (**Scan now**) and look at its state. *Fresh* means the value was read
  and worked.
- *Unknown*, "its credential cannot be read from the external store", with a message naming the mount, the path and
  the reason: the most common ones are below.
- Rotate the value in OpenBao (`bao kv put ...`). Within the refresh time plus one interval the sensor polls with
  the new value.

| Message | Cause |
| :--- | :--- |
| `no secret there: ... HTTP 404` | Wrong mount or path, the mount is KV version 1, or the secret was never written. |
| `the latest version was deleted` (or `destroyed`) | Undelete it (`bao kv undelete -versions=N`) or write it again. |
| `the store refused: ... permission denied` | The reader's policy does not allow `read` on `<mount>/data/<path>`. |
| `the store refused: AppRole login` | Wrong role id or secret id, or the secret id expired or ran out of uses. |
| `the store redirected` | The address is a standby node. Point it at the active node or a load balancer: Probeward does not follow redirects with its token. |
| `the store cannot serve reads` | Sealed, or a standby that cannot serve. |
| `no store is configured here (PROBEWARD_OPENBAO_ADDR)` | The core, or the probe, has no OpenBao settings. |
| `the secret has no key "password"` | The key named in the credential is not in the secret. This one is not covered by the lifetime: the secret was read, it is just wrong. |

## Trying it out

For a first look, a development OpenBao next to Probeward on one machine. **Not for production**: development mode
keeps everything in memory, is unsealed with a root token, listens without TLS, and loses every secret on restart.

```yaml
# compose.openbao-try.yml: a trial only, never for real secrets
services:
  openbao:
    image: openbao/openbao:2.4.4
    environment:
      BAO_DEV_ROOT_TOKEN_ID: try-only
    ports:
      - "127.0.0.1:8200:8200"
```

```sh
docker compose -f compose.openbao-try.yml up -d
export BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=try-only
bao kv put -mount=secret probeward/linux username=probeward password=example
bao policy write probeward - <<'EOF'
path "secret/data/probeward/*" { capabilities = ["read"] }
EOF
bao auth enable approle
bao write auth/approle/role/probeward token_policies=probeward
bao read -field=role_id auth/approle/role/probeward/role-id
bao write -f -field=secret_id auth/approle/role/probeward/secret-id > /tmp/probeward-secret-id
chmod 600 /tmp/probeward-secret-id
```

Then start Probeward with `PROBEWARD_OPENBAO_ADDR=http://127.0.0.1:8200`, the role id and
`PROBEWARD_OPENBAO_SECRET_ID_FILE=/tmp/probeward-secret-id`, and create a credential pointing at mount `secret`,
path `probeward/linux`.

See also [security](../security.md#credentials-kept-in-openbao) and [configuration](../configuration.md).
