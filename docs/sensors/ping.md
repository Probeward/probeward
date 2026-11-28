# Ping (`ping`)

Sends several ICMP echo requests per poll and reports the round-trip time and the share of requests that
went unanswered. It is the default master check of a device: when it fails, the device's other sensors
are suppressed.

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `rtt_avg_ms` | Round-trip time (average) | ms | warning above 200, error above 1000 |
| `rtt_min_ms` | Round-trip time (minimum) | ms | none |
| `rtt_max_ms` | Round-trip time (maximum) | ms | none |
| `loss_pct` | Packet loss | % | warning above 20, error above 50 |

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `count` | 4 | Echo requests per poll, 1 to 20. |
| `spacing_ms` | 200 | Delay between requests, 0 to 5000. |
| `reply_timeout_ms` | 1000 | How long to wait for each reply, 10 to 10000. It is shortened when the poll timeout leaves less time. |
| `payload_size` | 56 | ICMP payload in bytes, 0 to 1400. |

Suggested interval: 60 seconds. No credential.

## On the target and the probe host

- The target must answer echo requests, and nothing in between may drop them.
- The probe host needs an ICMP socket. Probeward uses an unprivileged datagram socket, which Linux allows only
  for group ids inside `net.ipv4.ping_group_range`. The reference Compose file sets this for the
  container. On a host install, set it with `sysctl -w net.ipv4.ping_group_range="0 2147483647"` and
  persist it in `/etc/sysctl.d`, or give the binary raw sockets with `setcap cap_net_raw+ep`.

## Failures

| Message | Meaning |
| :--- | :--- |
| `100% packet loss: no reply from ... to N echo requests` (kind `timeout`) | Every request went unanswered: the device is down, unreachable, or filtering ICMP. Partial loss is not a failure; the `loss_pct` limits decide. |
| `cannot open an ICMP socket. Either allow unprivileged ping ...` (kind `unreachable`) | The probe cannot send ping at all. This is a problem on the Probeward side, see the ICMP sysctl in [install](../install.md#troubleshooting). |
| `cannot send to ...` (kind `unreachable`) | The probe has no route to the address. |
| `ICMP error from ...` (kind `protocol`) | The network answered with an ICMP error. |
