# Fixtures

Recordings from real systems, which the tests replay so that a sensor is checked against what a
device really answered. Every file is scrubbed before it is committed: no credentials, serial
numbers, real host names, user names or addresses.

| Directory or file | What | Section |
| :--- | :--- | :--- |
| `*.walk`, `record-snmp.sh`, `scrub.py` | SNMP walks of net-snmp agents | [SNMP walks](#snmp-walks) |
| `snmprec/` | A hand-written device for the template tests | [SNMP walks](#snmp-walks) |
| `ssh/` | Output of the commands the SSH sensors run | [SSH command output](#ssh-command-output) |
| `winrm/` | Decrypted WS-Management responses | [WinRM responses](#winrm-responses) |
| `proxmox/` | Proxmox VE API answers | [its own README](proxmox/README.md) |
| `vmware/` | VMware vSphere API answers | [its own README](vmware/README.md) |
| `veeam/` | Veeam REST API answers, written by hand until a real server has been recorded | [its own README](veeam/README.md) |
| `kubernetes/` | Kubernetes API answers of a k3s cluster, and the script that records them | [its own README](kubernetes/README.md) |
| `docker/` | Docker Engine API answers: container inspection, statistics and the container list | [Docker answers](#docker-answers) |

## SNMP walks

`net-snmp-linux.walk` (read over v2c) and `net-snmp-linux-v3.walk` (read over SNMPv3
authPriv) are recordings of a net-snmp 5.9 agent on a Linux host. They hold the subtrees
the SNMP sensors and discovery read: system, interfaces, ifXTable, host resources
(system, storage, processor load), the UCD memory and CPU groups and the SNMP engine time.

Record a device you can reach:

    record-snmp.sh 192.0.2.1:161 raw.walk -v2c -c <community>
    record-snmp.sh 192.0.2.1:161 raw.walk -v3 -l authPriv -u <user> -a SHA -A <pass> -x AES -X <pass>

The script needs net-snmp's `snmpwalk`. The raw file never goes into the repository.
Scrub it, naming the real host name and the user name that appears in mount paths:

    python3 -I scrub.py raw.walk net-snmp-<device>.walk <real host name> <real user name>

`net-snmp-debian-container.walk` (v2c) and `net-snmp-rocky-container-v3.walk` (v3) come from net-snmp 5.9 agents in
LXC containers on a Proxmox VE host. A container lists a few pseudo mounts (for example
`/proc/sys/kernel/random/boot_id`) as fixed disks.

`snmprec/example-env.snmprec` is not a recording. It is a made-up environmental monitor under the
documentation enterprise number 32473, in snmpsim's format, for the device template tests.

`scrub.py` replaces the host name, contact and location, MAC addresses (with addresses from
the documentation range), IP address values and the SNMP engine ID, and refuses to write the
file if the host name, the user name or anything shaped like a MAC address is still in it.
Read the result before committing; the script only knows the patterns it knows.

`FakeSnmp::from_walk` in `src/testing.rs` replays a walk. Do not record with `-Ot`, which drops
the type of time ticks, and do not record from an agent that started less than a few minutes
ago: net-snmp serves no `hrProcessorLoad` rows for about a minute after it starts.

## SSH command output

`ssh/<environment>-df.txt` is the output of `env LC_ALL=C df -Pk` and
`ssh/<environment>-loadavg.txt` that of `cat /proc/loadavg` followed by the core count
(`getconf _NPROCESSORS_ONLN`), the two commands the SSH sensors run. Environments:

- `host`: a Linux workstation (btrfs subvolumes, a FUSE mount, tmpfs, EFI variables).
- `alpine`: an Alpine 3 container, whose `df` is BusyBox's and pads its columns differently.
- `debian`: a Debian stable container (GNU coreutils).
- `lxc-debian`, `lxc-alpine`, `lxc-rocky`: Debian 13, Alpine 3.24 and Rocky Linux 10 LXC containers, with `-df`, `-df-inodes`,
  `-loadavg`, `-meminfo`, `-ps` (the process sensor's command; Alpine's shows the BusyBox fallback), `-systemd-nginx` and
  `-systemd-missing` (`systemctl show` of a running and an absent unit). Alpine has no systemd: `lxc-alpine-systemd-nginx.stderr`
  is what the shell said, with exit status 127.

Record another one:

    docker run --rm <image> sh -c 'env LC_ALL=C df -Pk' > ssh/<name>-df.txt
    docker run --rm <image> sh -c "cat /proc/loadavg; getconf _NPROCESSORS_ONLN 2>/dev/null || grep -c '^processor' /proc/cpuinfo" > ssh/<name>-loadavg.txt

Then check the mount points for user names and for volume labels that identify a person or
a machine, and replace them.

## WinRM responses

`winrm/*.xml` are decrypted WS-Management responses from a Windows 11 machine, one file per
query the Windows sensors and discovery send: an `EnumerateResponse` with the WMI objects,
or the SOAP fault Windows returns (`fault-*.xml`: an unknown class, an unknown namespace, a
WQL syntax error). `cpu-raw-1.xml` and `cpu-raw-2.xml` are the processor counters read a
minute apart, so the CPU sensor's two-poll average can be checked against real numbers.
`services-auto.xml` lists every automatic service with its state and delayed-start flag
(seven of them stopped, the usual mix on a desktop), `services-role.xml` is discovery's
role-service query on the same workstation, and `printers-shared.xml` its shared-printer
query, which found none.
The `perf-*.xml` and `wql-*.xml` files come from a Windows Server 2022 domain controller and feed the
`win_perf` and `win_wql` tests: `perf-disk-raw-1.xml` and `perf-disk-raw-2.xml` are the raw physical
disk counters three seconds apart (for the rate and percentage), `perf-memory.xml` a formatted class of one
instance, `perf-processor-instances.xml` the instances of the processor class, `perf-no-instance.xml` a
query for an instance that does not exist (an empty answer), and `wql-disks.xml`, `wql-services.xml` and
`wql-storage-disk.xml` the rows of volumes, three services and the storage namespace's disk. The property
names are spelt as the target returned them (`DiskReadBytesPersec`), not as the queries asked.
`net-raw-1.xml` and `net-raw-2.xml`, `disk-logical-raw-1.xml` and `-2.xml`, `disk-physical-raw-1.xml` and `-2.xml` are
the network adapter and disk counters of a Windows Server 2022 domain controller read about seven seconds apart,
and `net-adapters.xml` and `net-instances.xml` discovery's two adapter queries on it. That machine's virtual Intel
adapter leaves its byte counters at zero, so the traffic tests that need bytes use counters written in the test.
The host name, domain and addresses never appear in them: the queries select only counter properties and names.
`file-folder.xml`, `file-one.xml`, `file-none.xml` and `directory-one.xml` come from a Windows Server 2022
domain controller: the four files of a lab folder (written now, one day, seven days and thirty days
before, 1000 bytes each), one of them by name, the listing of an empty folder, and the directory
instance of the lab folder. `process-list.xml` is `Win32_Process` (without command lines, which can
hold secrets) and `process-perf-1.xml` and `process-perf-2.xml` are `Win32_PerfRawData_PerfProc_Process`
read five seconds apart, for the process sensor. The name of a vendor agent process was replaced.
`iis-services.xml`, `iis-web-1.xml` and `-2.xml` (two readings eight seconds apart), `iis-pools.xml`, `sql-service.xml`,
`sql-batch-1.xml` and `-2.xml`, `sql-locks-1.xml` and `-2.xml`, `sql-general.xml`, `sql-buffer.xml`,
`sql-databases.xml` and `ad-replication.xml` come from a Windows Server 2022 domain controller that runs IIS 10 and a
default SQL Server 2022 instance, for the `win_iis`, `win_sqlserver` and `win_ad_replication` tests. The server was idle, so
the SQL Server rates are zero. `ad-replication.xml` is `MSAD_ReplNeighbor` of a healthy controller with one partner;
the domain and the partner's name were replaced by `corp.example` and `DC2`. Its dates are the controller's wall clock
labelled UTC, which is how the directory service writes them (see the sensor's page).
The `hyperv-*.xml` files come from a Windows Server 2022 Hyper-V host (itself a virtual machine, with the role running
nested) that runs one small Linux guest, for the `win_hyperv_host`, `win_hyperv_vm` and `win_hyperv_storage` tests. The
files without `-off` were recorded with the guest running and those with it turned off (`hyperv-systems-off.xml`,
`hyperv-heartbeat-off.xml`, `hyperv-memory-off.xml`, `hyperv-memory-counters-off.xml`, `hyperv-vp-off-1.xml`,
`hyperv-logical-disks-off.xml`: the last five are empty or the host's own rows, which is what Hyper-V answers for a machine
that is off). `hyperv-lp-1.xml` and `-2.xml` and `hyperv-vp-1.xml` and `-2.xml` are the hypervisor's processor counters
read about thirteen seconds apart. The host's and the guest's names, their identifiers and the folders of the disk were replaced
(`HV-HOST`, `app-guest`, `C:\VMs\Disks`).
`FakeWinrm` in `src/testing.rs` replays them by matching the WQL.

Record one with the live test, which logs in, decrypts the answer and prints it:

    PROBEWARD_TEST_WINRM_HOST=192.0.2.1 PROBEWARD_TEST_WINRM_USER=<user> \
      PROBEWARD_TEST_WINRM_PASSWORD=<pass> PROBEWARD_TEST_WQL='SELECT ... FROM ...' \
      cargo test -p probeward-sensors --test winrm_live record_raw -- --nocapture

The printed text never goes into the repository as it is. Before committing, replace the
machine name (`CSName`, `SystemName`, `__SERVER`), user and account names, SIDs, serial
numbers (`SerialNumber`, `VolumeSerialNumber`), product keys, addresses, the `MessageID`
and `RelatesTo` identifiers (with zeros) and any path that contains a user name. The
recordings here use `WIN-HOST` as the machine name and addresses from the documentation
range. Read the file before committing; event and service descriptions can hold names too.

## Docker answers

`docker/` holds answers of the Docker Engine API (version 1.45, Docker 26.1 on Debian 13) for four containers: one
running under a CPU and a memory limit, one running with a passing health check, one running with a failing one, and
one that exited after its restart policy had restarted it twice. `inspect-*.json` is `GET /containers/{name}/json`
and `stats-*.json` is `GET /containers/{name}/stats?stream=false` (the stopped container's answer is the empty one the
daemon gives). `list.json` is `GET /containers/json?all=true`. Each answer is cut to the fields the sensor reads, so no
image digest, environment, mount, address or container id of the lab is in them, and the containers carry neutral
names. To record one, run the live test against a daemon (`PROBEWARD_TEST_DOCKER_*`, see
[its page](../../../docs/sensors/docker-container.md#testing)) or fetch the paths with `curl` and a client certificate,
then cut and rename as above.
