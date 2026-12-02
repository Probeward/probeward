# SNMP interface traffic (`snmp_interface`)

Reads one network interface over SNMP: traffic in and out in bits per second (64-bit counters where the
device has them), errors and discards per second, the operational status, and how often that status
changed in the last 15 minutes. Rates are unknown for the first poll and after a counter reset.

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `in_bps` | Traffic in | bit/s | none |
| `out_bps` | Traffic out | bit/s | none |
| `in_errors_ps` | Errors in | errors/s | warning above 1 |
| `out_errors_ps` | Errors out | errors/s | warning above 1 |
| `in_discards_ps` | Discards in | packets/s | warning above 10 |
| `out_discards_ps` | Discards out | packets/s | warning above 10 |
| `oper_status` | Operational status | none | value map below |
| `status_changes` | Status changes (15 min) | none | warning above 3 |

`oper_status` values: 1 Up (healthy), 2 Down (Down), 3 Testing, 4 Unknown and 5 Dormant (Warning),
6 Not present and 7 Lower layer down (Down). An interface whose administrative status is "down" (an
operator switched it off) is shown as "administratively down" and is not judged by its operational status.

## Flapping

`status_changes` is the number of operational status changes in the last 15 minutes. Each poll reads
`ifOperStatus` and `ifLastChange` together. A change of `ifOperStatus` since the previous poll counts one.
If `ifLastChange` moved but the status is the same as before, the interface went away and came back between
two polls, and that counts two. Counted changes age out after 15 minutes.

Nothing is counted on the first poll (the channel is unknown then), after a device restart (`sysUpTime` going
back), or when the sensor follows the interface to a new `ifIndex`; the history starts again from that poll.
A device that does not answer `ifLastChange` is counted from `ifOperStatus` alone, so a down-and-up between
two polls is then missed.

This is an ordinary limit, warning above 3, and can be changed per sensor like any other. A warning pages
only the destinations that opt in to warnings.

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `if_index` | required | `ifIndex` when the sensor was added, at least 1. |
| `if_name` | required | The interface's name (`ifName`, or `ifDescr` on devices without `ifXTable`). This is the identity that survives renumbering. Must not be empty. |
| `if_descr` | none | `ifDescr` when the sensor was added, used to recognise a rename. |
| `port` | 161 | UDP port of the SNMP agent. |

Suggested interval: 60 seconds. Credential: SNMP (`snmp_v2c` or `snmp_v3`). Discovery fills in the first
three parameters for every interface it finds.

## On the target

SNMP enabled, with a read-only community or v3 user that can read `IF-MIB` (`ifTable`, and `ifXTable` for
64-bit counters), reachable on UDP 161 from the probe host. Counters are read as 64-bit (`ifHCInOctets`,
`ifHCOutOctets`) when the device offers them, otherwise as 32-bit, which wrap quickly on fast links. Use a
short interval for 32-bit counters. `ifLastChange` (`IF-MIB`) and `sysUpTime` (`SNMPv2-MIB`) are read in the
same request, to count status changes.

## Identity and renumbering

Devices may renumber interfaces after a reboot. When the interface at `if_index` no longer carries
`if_name`, the sensor looks the name up and follows it to its new index (the poll message says so). If the
name is gone but `ifDescr` is unchanged, it records a rename and keeps going. Rates restart after a move.

## Failures

| Message | Meaning |
| :--- | :--- |
| `no SNMP answer` (kind `timeout`) | The device did not answer within the poll timeout. Check the address, the port, firewalls and the community or user. |
| `this sensor needs an SNMP credential and none is assigned to it or inherited` (kind `config`) | Assign an SNMP credential to the sensor or to a group above it. |
| `SNMPv3 authentication failed`, `the agent answers but ignores every SNMPv3 request ...` (kind `auth_failed`) | The v3 user name or one of the passwords is wrong. |
| `interface "..." cannot be found any more ...` (kind `protocol`) | The interface was renamed to something else, or removed. Review the sensor and pick the interface again. |
| `interface "..." is ambiguous: N interfaces (...) now carry that name` (kind `protocol`) | Several interfaces now share the name. Pick the right one again. |
