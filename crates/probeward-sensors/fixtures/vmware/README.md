# VMware vSphere recordings

Answers of the vSphere Web Services API (`/sdk`) of an ESXi 8.0 Update 3 host (a single host, a
VMFS datastore, two virtual machines created for the purpose, one powered on and one off), recorded
with the same requests the sensors send. They are replayed by `tests/sensors_vmware.rs` and
`tests/discovery_vmware.rs`.

Scrubbed before they were committed: the host name (`esx1.example.test`), the names of the machines
(`app-vm`, `parked-vm`), the identifier and file system UUID of the datastore, the session and view
identifiers, the account (`monitor`), the client address (`192.0.2.1`) and the client name. Figures
(memory, space, uptime, CPU) are as recorded.

| File | Request |
| :--- | :--- |
| `service-content.xml` | `RetrieveServiceContent`, which needs no login |
| `login-ok.xml`, `login-refused.xml`, `logout.xml` | `Login` with the right and a wrong password, `Logout` |
| `view-*.xml` | `CreateContainerView` of every host, machine or datastore |
| `hosts-names.xml`, `vms-names.xml`, `datastores-names.xml` | `RetrievePropertiesEx` on a view, `name` only |
| `host.xml`, `vm-on.xml`, `vm-off.xml`, `datastore.xml` | `RetrievePropertiesEx` of one object with the properties the sensors read |
| `vm-missing.xml` | the same for an identifier that does not exist: a `ManagedObjectNotFound` fault |
| `vms-discovery.xml`, `datastores-discovery.xml` | what discovery lists |
| `perf-counters.xml` | the `perfCounter` property of the performance manager, **cut down** from about 175 KB to the ten counters the sensors and the tests use |
| `queryperf-on.xml`, `queryperf-off.xml`, `queryperf-bad-counter.xml` | `QueryPerf` of the 20 second samples for a machine that is on, one that is off (an empty answer) and a counter that does not exist (an `InvalidArgument` fault) |

The machine that is on has no network adapter, so the server returns no sample for the two network
counters. A case that needs a network rate, a disconnected host, an inaccessible datastore or a
datastore in maintenance mode edits a recording in the test and says so there.

A vCenter answers the same calls with the same shapes. The simulator `vcsim` stands in for it in
`tests/vmware_vcsim.rs`.
