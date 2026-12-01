# Dependencies and settling

When something upstream fails, everything behind it fails too. Probeward pages for the cause and keeps the rest
quiet. This page says exactly when it does that, and how a device is given time to come back after a recovery or
a restart. The tests are listed in [acceptance](acceptance.md).

## What a sensor depends on

A sensor depends on:

- its device's **master check** (the ping, or the first reachability sensor), automatically;
- the health-check sensors named as dependencies of its **device** (usually the upstream switch's ping);
- the health-check sensors named as dependencies of the **sensor** itself.

A dependency that is confirmed failing (its failure count is reached, and it is not paused or halted by a
window that stops polling) suppresses a sensor that is failing too: no incident, no page, and the timeline
records which check explains it. When the dependency recovers, the sensors behind it are polled again at once
and count their failures afresh, so a failure that remains pages after its own failure count.

## The cause window

A failing dependency explains a failure only if it had a good poll (the poll succeeded and the health was not
Down) no more than **15 minutes** before the dependant's failure began. The window is fixed.

- A router whose management address drops pings while traffic still flows through it has never had a good poll.
  It pages for itself, and it does not silence the servers behind it.
- A switch that has been down for days does not silence a server that starts failing now. The server pages
  after its own failure count, and its timeline says that the switch last answered more than the cause
  window before the failure began, or that it has never answered.
- A sensor that is already suppressed stays suppressed for as long as the same dependency keeps failing, so a
  long outage of a switch does not page everything behind it after 15 minutes. This also holds across a restart
  of Probeward and across the end of a maintenance window.
- A dependency that cannot explain a failure is not waited for either: the sensor does not hold back its page
  to verify it.

## Settling

Setting `settle_secs` on a probe, group, device or sensor (it is read at the device) gives a device a settling
time. The default is 0, which turns it off and leaves everything as described above.

A device **settles** for `settle_secs` after:

- its master check recovers from a confirmed failure;
- any check it depends on, directly or through other dependencies, recovers from a confirmed failure;
- one of its sensors reports a restart. A sensor reports one through the `restart_channel` of its template: the
  `restarted` channel of the SNMP uptime and Windows uptime sensors. A sample where that channel is above zero
  starts settling.

While a device settles, its sensors other than its master check do not open new incidents. Their failures are
still counted, recorded and shown, and the timeline says why no page went out, for example "settling: ping on
core-sw recovered 2 min ago". When settling ends, a sensor that is still confirmed failing opens its incident,
once. Then:

- the master check is never held, and neither is a sensor that reports restarts, so a restart is still
  reported;
- an incident that is already open is not affected, and neither is a recovery;
- a failure that ends while the device settles never pages;
- a new recovery or restart while settling extends it to the later end;
- a maintenance window, a pause, an acknowledgement and a simulated error keep their usual behaviour. A
  simulated error is never held. If settling ends inside a maintenance window, the failure pages after the
  window as described in [schedules and maintenance](schedules-and-maintenance.md);
- settling survives a restart of Probeward, and a device whose settling ended during the downtime opens what
  it held when Probeward is back.

The setting is in seconds, from 0 to 3600.
