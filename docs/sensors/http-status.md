# HTTP status (`http_status`)

Requests a path from the device, follows a bounded number of redirects and checks the final status code
against the set you expect.

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `status_code` | Status code | none | none |
| `response_ms` | Response time | ms | warning above 2000, error above 10000 |
| `body_bytes` | Body size | B | none; only reported with `measure_body_size` |

`response_ms` adds up the time of every request in a redirect chain.

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `scheme` | `http` | `http` or `https`. |
| `port` | 80 for http, 443 for https | TCP port. |
| `path` | `/` | Path and query. It must start with `/` and contain no spaces or control characters; percent-encode them. |
| `method` | `GET` | `GET` or `HEAD`. |
| `expected_status` | `["200-399"]` | Codes that count as healthy: a code (`204`), a class (`2xx`) or an inclusive range (`200-399`). At least one entry. Any other status makes the sensor Down. |
| `max_redirects` | 5 | Redirects to follow before judging the status, 0 to 10. With 0 a redirect is judged as it is. |
| `verify_tls` | true | Check the server certificate against the system trust store. Turn it off only for internal certificate authorities the probe host does not trust. |
| `tls_fingerprint` | none | Trust exactly the certificate with this SHA-256 fingerprint (colon-separated or plain hex, either case) and no other (on a redirect to another host the pin is not used there), whatever its chain, dates or name say; `verify_tls` is then not needed. See [pinning a certificate](../certificate-pinning.md). |
| `measure_body_size` | false | Also report `body_bytes`. This reads the whole body. |

Suggested interval: 60 seconds. No credential.

## What the request looks like

The request goes to the device's address and port. If the device has a host name, it is used in the URL, so the
`Host` header and the TLS server name are right; the connection itself still goes to the stored address.
A redirect to the same host keeps connecting to that address; a redirect to another host is resolved
normally.

## On the target

A web server reachable from the probe host. For HTTPS with `verify_tls` on, a certificate the probe host
trusts and that matches the device's host name. The probe host's trust store is the one in the container
image (`ca-certificates`).

## Failures

| Message | Meaning |
| :--- | :--- |
| `HTTP N is not in the expected set [...]` | The server answered with an unexpected status. This is a successful poll that is Down, not a collection failure. |
| `no final response within N ms` (kind `timeout`) | No final response arrived inside the poll timeout, including redirects. |
| `cannot connect: ...` (kind `unreachable`) | Connection refused, no route or no DNS answer. |
| `TLS error: ...` (kind `protocol`) | The handshake or certificate check failed. The message names the cause and, for an untrusted certificate, shows the fingerprint the server presented. Pin it with `tls_fingerprint`, or look at `verify_tls` for an internal authority. A pin that does not match shows the presented and the pinned fingerprint. |
| `HTTP N without a usable Location header` (kind `protocol`) | A redirect with no valid target. |
