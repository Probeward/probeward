# TLS certificate expiry (`tls_cert`)

Completes a TLS handshake and reports the days until the server's certificate expires, and the earliest
expiry among all certificates the server sent. The certificate is read even when it is untrusted: this
sensor judges the dates, not the trust chain.

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `days_remaining` | Days until the certificate expires | days | warning below 21, error below 7 |
| `chain_days_remaining` | Days until the earliest expiry in the chain | days | warning below 21, error below 7 |

An expired certificate gives a negative value. A certificate that is not valid yet reports the days until
it becomes valid, negated.

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `port` | 443 | TCP port of the TLS service. |
| `server_name` | the device's host name, if it has one | Name to send as SNI. Must not be empty or contain spaces. |

Suggested interval: 3600 seconds. No credential.

## On the target

A service that speaks TLS directly on the port (not STARTTLS). If the server picks its certificate by
name, the device needs a host name or you must set `server_name`.

## Failures

| Message | Meaning |
| :--- | :--- |
| `TLS handshake with ... failed` (kind `protocol`) | The service does not speak TLS on that port, or refused the handshake. |
| a timeout (kind `timeout`) | The handshake did not finish inside the poll timeout. |
| `the server presented no certificate`, `the server's certificate could not be parsed` | The server answered oddly. |
| `certificate for ... expired N days ago`, `... is not valid for another N days`, `a certificate in the chain ... has expired` | A successful poll that is Down. Renew the certificate or fix the chain the server sends. |
