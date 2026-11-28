# SNMP memory (`snmp_memory`)

Reads physical memory use over SNMP. It prefers the UCD memory group (`memTotalReal`, `memAvailReal`), which
reads `/proc/meminfo` only. Where UCD is not offered it uses the Host Resources storage table (the row of type
`hrStorageRam`). Buffers and page cache are not counted as used where the device lets the sensor tell them
apart. The poll message says which source it used.

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `used_pct` | Memory used | % | warning above 85, error above 95 |
| `used_bytes` | Memory used | B | none |
| `total_bytes` | Memory installed | B | none |

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `port` | 161 | UDP port of the SNMP agent. |

Suggested interval: 60 seconds. Credential: SNMP.

## On the target

SNMP with a read-only community or v3 user that can read `UCD-SNMP-MIB` (memory group) or
`HOST-RESOURCES-MIB` (`hrStorageTable`).

## Failures

| Message | Meaning |
| :--- | :--- |
| `the device reports no usable physical memory (neither an hrStorageRam row nor the UCD memory group)` (kind `protocol`) | The device answers SNMP but does not expose its memory in either way, or reports zero. |
| `no SNMP answer`, `SNMPv3 authentication failed`, missing credential | As for [`snmp_interface`](snmp-interface.md#failures). |
