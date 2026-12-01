# Topology: proposing what sits behind what

When a switch dies, everything plugged into it fails too. A [dependency](first-alert.md) tells Probeward to page for
the switch and stay quiet about what is behind it. Setting one by hand for every device is tedious, so Probeward can
propose them. It reads what your switches and routers know about their neighbours over SNMP, works out which device
each device sits behind, and lists the result for you to review. **Nothing is applied by the scan.** When you accept a
proposal, the device gets an ordinary dependency on its parent's master check, the same one you could have added by
hand, and it is audited like any other change.

![The Topology page after a scan: the proposed parents, the evidence for each, and the devices that were not read](../ui/e2e/screenshots/docs/topology-light.png)

A scan of a test network with a core switch at the top. Each row says which device the device was found behind, on
which port, from which table, how far to trust it, and what dependency the device has now. The dark theme:
[topology-dark.png](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/docs/topology-dark.png).

## Using it

1. Open **Topology**.
2. Choose what to read: every device of the local probe, or one group and the groups under it.
3. Choose the top of the network, normally the core switch or router. If you do not, Probeward takes the device
   that sees the most other devices and says so on the page.
4. **Read topology.** Progress shows while the devices are read. The newest scan of each scope is kept, so the page
   shows the last result again after a reload or a restart of Probeward.
5. Review the table. **Accept** on a row, or tick rows and **Accept selected**. A row that cannot be accepted says why
   in place of the button.

Accepting adds the parent's master check to the device's dependencies. It never removes a dependency, so one that
you set by hand stays, and the row says "Set by hand, different" until the parent's check is among them. Accepting
the same proposal twice changes nothing.

The change goes through the same checks as adding a dependency in the device's page. You need to be able to change
the device and to read the parent's master check. A proposal is refused, with the reason on the page, when:

- the parent has no master check, because there is nothing for the device to wait for (set one on the parent first);
- it would make a circle of dependencies (the same check that refuses a circle everywhere);
- the device or the parent has gone since the scan.

A refusal does not stop the other rows of the same request.

## What is read

Each device that has an SNMP credential is read with bounded walks. A table the device does not have is normal and is
recorded as not offered, not as an error. At most 20,000 rows are kept from any one table; a table cut there is
reported on the page, since devices missing from it cannot be placed.

| What | Table | Used for |
| :--- | :--- | :--- |
| Names | `sysName`, IF-MIB `ifName`, `ifDescr`, `ifPhysAddress` | Naming ports as the other tables do, and the device's own MAC addresses |
| LLDP | LLDP-MIB `lldpRemTable`, `lldpRemManAddrTable`, `lldpLocPortTable` | The device on the other end of a cable, and the local port name |
| CDP | CISCO-CDP-MIB `cdpCacheTable` | The same, for devices that speak CDP |
| MAC table | BRIDGE-MIB `dot1dBasePortIfIndex` and `dot1dTpFdbPort`; Q-BRIDGE-MIB `dot1qTpFdbPort` where the first is empty | The port on which a device's MAC address was learned |
| ARP | IP-MIB `ipNetToPhysicalPhysAddress`, or the older `ipNetToMediaPhysAddress` where it is empty | Which MAC address belongs to a device's management address |

The OIDs are in the code: `crates/probeward-sensors/src/topology/collect.rs`. Everything read is treated as hostile
input: lengths are checked, odd chassis id types are ignored, and a row that does not parse is skipped.

## How the parent is chosen

The rules are a pure function of the tables, tested with hand-made ones (`crates/probeward-sensors/src/topology/infer.rs`).

1. **Whose MAC is whose.** A device's MAC addresses are those that any ARP table read lists for its management
   address, plus interface MACs that no other device also claims. A MAC that two devices claim (a router answering for
   addresses that are not its own, for instance) names neither of them.
2. **Which port leads to which device.** For each device that was read, the port on which it sees every other device.
   An LLDP or CDP neighbour, named by its management address, its chassis MAC or its system name, is the device at the
   other end of that cable and is preferred. Otherwise the port where the device's MAC address was learned is used,
   the most common one if there are several. Ports that are not cables (VLAN interfaces, bridges, loopbacks, tunnels)
   are ignored.
3. **The closest switch on the path.** Seen from the root, the parent of a device is the switch that has it on a port
   leading away from the root with the fewest devices behind it. A port that leads to many devices is an uplink, and
   a device seen only on a switch's port towards the root is not below that switch. A switch that cannot see the root
   cannot be a parent.
4. **A hop that could not be read.** If several devices are seen on one port of one switch and none of them is a
   neighbour of it, there is probably a switch in between that could not be read (no SNMP, or an unmanaged one). They
   all stay attached to the nearest switch that was read, and the evidence says so. It does not invent a device.
5. **No loops.** Neighbour data can contradict itself. If the parent links form a loop, one member is moved to its
   next best parent, or left without one, and the page says so.

The same data always gives the same answer.

### Confidence

| Confidence | Meaning |
| :--- | :--- |
| High | A neighbour protocol (LLDP or CDP) names the device at the other end of that port. |
| Medium | Only a MAC table says it, and it is the only device seen on that port. |
| Low | Only a MAC table says it, and several devices are seen on that port, so another switch may sit between. |

### Devices without a proposal

A device gets no proposal when it is the root, or when no device that was read saw it, or when it was seen only in
ways that do not place it below anything. The page lists each with the reason: for example that no ARP table lists its
address, so its MAC address is not known; that its MAC address is also claimed by another device; or that it was seen
only on the port towards the root.

## What the devices need

- An SNMP credential, set on the device or inherited. A device whose credential has allowed address ranges that do not
  include its address is not read, exactly as for polling.
- SNMP read access to the tables above. Many switches need LLDP switched on, which is often off by default; CDP is
  on by default on Cisco gear. A managed switch that offers neither is placed by the MAC tables of the others.
- For MAC-table evidence, an ARP table somewhere that lists the management address of each device, which a router
  or layer-3 switch usually has, and a device that has sent some traffic recently enough to be in the forwarding
  tables. A device the others have never heard from cannot be placed that way.
- A master check on each device that is to be a parent. Without one the proposal is shown but cannot be accepted.

Devices without a credential are listed as "not read: no SNMP credential". They can still be placed as children of
what was read.

## Limits and what is not covered

- **Remote probes are not covered yet.** A scan runs on the server, as [discovery](first-alert.md) does, with the
  server's SNMP client, so only devices of the local probe can be scanned and the devices must be reachable from the
  server. Asking for a scan of a remote probe is refused with that reason. Doing it on the probe that owns the devices
  needs a new job type in the [probe protocol](probe-protocol.md).
- **SNMP only.** SSH, WinRM, Redfish, vendor controllers and APIs are not read. Devices that offer neighbour data only
  through a vendor's own protocol, with LLDP and CDP off, are not placed from it.
- **Cisco per-VLAN MAC tables** (the `community@vlan` convention) are not read; a Cisco switch with a VLAN-aware bridge
  table is read through Q-BRIDGE where it offers one.
- **Wireless clients and virtual machines** appear as MAC addresses on a port. A device that is not in Probeward's
  tree is ignored: only devices you monitor are placed.
- **Only the closest hop is proposed.** Probeward does not model link aggregation or a device with two uplinks: where a
  device is seen on several ports of the same switch, the port with most of its addresses is taken.
- **Nothing is reapplied automatically.** If the network is recabled, run a scan again. A dependency that was accepted
  stays until you remove it.
- **SNMP v1** agents are not read.

## For scripts

The page uses the [API](api.md); the same calls are open to personal API tokens. `POST /api/v1/topology/scans` starts a
scan (give `probe_id` or `group_id`, and optionally `root_device_id`), `GET /api/v1/topology/scans/{id}` returns its
progress and, when it has finished, the proposals with the dependency state of each device, and `POST
/api/v1/topology/scans/{id}/accept` accepts `device_ids` or `all`. They are in the OpenAPI document under *topology*. The
caller needs to change the group or probe to start a scan, and to change each device and read each parent's master
check to accept. Starting a scan and each accepted dependency are in the audit log (`topology.scan`, `topology.accept`),
with the evidence; credentials are never stored with a scan or returned.
