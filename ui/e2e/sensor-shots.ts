/**
 * The sensor kinds that are photographed for their documentation page, one entry each.
 *
 * Adding the pictures for a new sensor kind means adding an entry here and nothing else:
 * 91-sensor-screenshots.spec.ts creates the sensor on the named target, waits for it to have
 * polled, and writes `screenshots/sensors/<kind>-form-<theme>.png` (the "Add sensor" form
 * filled in) and `screenshots/sensors/<kind>-sensor-<theme>.png` (its page, with channels and
 * chart). Then embed the light picture in the kind's `docs/sensors/<page>.md`; scripts/docs-check.py
 * checks that the link resolves.
 *
 * A target is where the sensor looks. `none` is a target the e2e runtime starts itself (the web
 * and TCP targets in harness.ts), so those cases always run. The others are lab machines described
 * by environment variables; a case whose target is not configured is skipped with the reason.
 * Targets are defined in sensor-targets.ts; a new kind of lab machine is one more entry there.
 */
import type { Page } from '@playwright/test'
import { sendIpfix, sendSflow } from './flow-feed'
import {
  IF_ADMIN_STATUS,
  IF_DESCR,
  IF_INDEX,
  IF_OPER_STATUS,
  LINK_DOWN,
  LINK_UP,
  sendSyslog,
  sendTrap,
  type TrapValue,
} from './receiver-feed'
import {
  AWS_NAMESPACE,
  iotParams,
  netemParams,
  netsvcParams,
  webParams,
  type LocalTargets,
} from './sensor-targets'

export type TargetName =
  | 'none'
  | 'winrm'
  | 'hyperv'
  | 'vsphere'
  | 'aws'
  | 'veeam'
  | 'postgres'
  | 'mysql'
  | 'mssql'
  | 'netsvc'
  | 'mailsvc'
  | 'snmpsim_nas'
  | 'snmpsim_printer'
  | 'snmpsim_env'
  | 'snmp_example'
  | 'sshscript'
  | 'dockersvc'
  | 'k8s'
  | 'websvc'
  | 'iot'
  | 'netem_ping'
  | 'netem_trace'
  | 'netem_ports'
  | 'netem_qos'

/** An ordinary sensor a derived sensor reads, made on the case's device before the case runs. */
export interface SourceSensor {
  /** The key the case's `params` and `fill` find its id under. */
  key: string
  kind: string
  name: string
  /** A source that is meant to be failing: it never has a good poll to wait for. */
  down?: boolean
  params: (local: LocalTargets) => Record<string, unknown>
}

export interface SensorShot {
  /** The sensor kind key, as `GET /api/v1/sensor-kinds` lists it. */
  kind: string
  target: TargetName
  /** The sensor's name; the kind's display name when left out. */
  name?: string
  /** Sensors this one reads (a combined sensor, a business process), made first. */
  sources?: SourceSensor[]
  /** The parameters, built from the ports the runtime picked for the local targets and the ids of the sources by key. */
  params: (local: LocalTargets, sources: Record<string, string>) => Record<string, unknown>
  /** Environment variables the case needs besides its target's; it is skipped without them. */
  needs?: string[]
  /**
   * Sends the sensor something to see, once it has polled (a receiver sensor watches a device only
   * from its first poll on, so there is nothing for it to show before then).
   */
  feed?: (local: LocalTargets) => Promise<void>
  /**
   * Fills the open "Add sensor" form through the interface, for a kind whose parameters are
   * chosen with pickers and cannot be typed field by field.
   */
  fill?: (page: Page, sources: Record<string, string>) => Promise<void>
  /** Open the first entry the sensor's page lists, for entries that keep their detail behind one. */
  openEvent?: boolean
}

const noParams = () => ({})

/** The sources of the two derived kinds: ordinary sensors on the e2e runtime's own targets. */
const DEVICE = 'Web server'
const webSource: SourceSensor = {
  key: 'web',
  kind: 'http_status',
  name: 'Web front',
  params: (t) => ({ scheme: 'http', port: t.httpPort, path: '/' }),
}
const sqlSource: SourceSensor = {
  key: 'sql',
  kind: 'tcp_port',
  name: 'SQL port',
  params: (t) => ({ port: t.tcpPort }),
}
// Port 9 (discard) is closed on any ordinary machine: one source that is down, so the picture
// shows the process doing what it is for.
const closedSource: SourceSensor = {
  key: 'backup',
  kind: 'tcp_port',
  name: 'Backup port',
  down: true,
  params: () => ({ port: 9 }),
}

async function pick(page: Page, label: string, search: string, id: string) {
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel(label).fill(search)
  await dialog.getByTestId(`pick-${id}`).click()
}

export const SENSOR_SHOTS: SensorShot[] = [
  // Local targets: the e2e runtime's own web and TCP targets.
  {
    kind: 'http_status',
    target: 'none',
    params: (t) => ({ scheme: 'http', port: t.httpPort, path: '/' }),
  },
  {
    kind: 'http_content',
    target: 'none',
    params: (t) => ({ scheme: 'http', port: t.httpPort, path: '/', must_contain: 'ok' }),
  },
  { kind: 'tcp_port', target: 'none', params: (t) => ({ port: t.tcpPort }) },

  // Derived sensors read ordinary sensors, which they are shown watching here.
  {
    kind: 'business_process',
    target: 'none',
    name: 'Online shop',
    sources: [webSource, sqlSource, closedSource],
    params: (_t, s) => ({
      sources: [s.web, s.sql, s.backup],
      down_when: { states: ['down'], at_least: 2 },
      warning_when: { states: ['warning', 'down'], at_least: 1 },
      unknown_as: 'warning',
    }),
    fill: async (page, s) => {
      for (const [key, name] of [
        ['web', 'Web front'],
        ['sql', 'SQL port'],
        ['backup', 'Backup port'],
      ] as const)
        await pick(page, 'Add a sensor to the process', name, s[key]!)
      await page.getByRole('dialog').getByTestId('down-rule').locator('input').fill('2')
    },
  },
  {
    kind: 'combined',
    target: 'none',
    name: 'Total response time',
    sources: [webSource, sqlSource],
    params: (_t, s) => ({
      channels: [
        {
          key: 'total_ms',
          name: 'Total time',
          unit: 'ms',
          function: 'sum',
          inputs: [
            { sensor: s.web, channel: 'response_ms' },
            { sensor: s.sql, channel: 'connect_ms' },
          ],
        },
        {
          key: 'slowest_ms',
          name: 'Slowest',
          unit: 'ms',
          function: 'max',
          inputs: [
            { sensor: s.web, channel: 'response_ms' },
            { sensor: s.sql, channel: 'connect_ms' },
          ],
        },
      ],
    }),
    fill: async (page, s) => {
      const dialog = page.getByRole('dialog')
      const label = 'Add an input to channel 1'
      // The sensor's own Name comes first; the channel's is the second.
      await dialog
        .getByLabel(/^Name(?: \*)?$/)
        .nth(1)
        .fill('Total time')
      await dialog.getByLabel('Key', { exact: true }).first().fill('total_ms')
      await dialog.getByLabel('Unit').first().fill('ms')
      await pick(page, label, 'Web front', s.web!)
      await dialog
        .getByLabel(`Channel of ${DEVICE} / Web front`)
        .selectOption({ label: 'Response time (ms)' })
      await pick(page, label, 'SQL port', s.sql!)
      await dialog
        .getByLabel(`Channel of ${DEVICE} / SQL port`)
        .selectOption({ label: 'Connect time (ms)' })
    },
  },

  // The receivers: the runtime server listens, and the spec sends it traps and syslog lines from
  // the loopback address, which is the address of the device the sensors watch.
  {
    kind: 'snmp_trap',
    target: 'none',
    params: () => ({
      window_secs: 600,
      trap_oids: [LINK_DOWN, LINK_UP],
      varbinds: [{ oid: IF_OPER_STATUS }],
      state_on_match: 'warning',
    }),
    feed: async (t) => {
      const port = (n: number, descr: string, oper: number): [string, TrapValue][] => [
        [`${IF_INDEX}.${n}`, { int: n }],
        [`${IF_DESCR}.${n}`, { text: descr }],
        [`${IF_ADMIN_STATUS}.${n}`, { int: 1 }],
        [`${IF_OPER_STATUS}.${n}`, { int: oper }],
      ]
      await sendTrap(t.trapPort, { oid: LINK_DOWN, varbinds: port(2, 'GigabitEthernet0/2', 2) }, 1)
      await sendTrap(t.trapPort, { oid: LINK_UP, varbinds: port(2, 'GigabitEthernet0/2', 1) }, 2)
      await sendTrap(t.trapPort, { oid: LINK_DOWN, varbinds: port(7, 'GigabitEthernet0/7', 2) }, 3)
      // Not one the sensor asked for: coldStart.
      await sendTrap(t.trapPort, { oid: '1.3.6.1.6.3.1.1.5.1' }, 4)
    },
  },
  {
    kind: 'syslog',
    target: 'none',
    params: () => ({
      window_secs: 600,
      facilities: ['auth', 'authpriv'],
      severity_at_least: 'warning',
      pattern: 'Failed password|authentication failure',
      state_on_match: 'warning',
    }),
    feed: async (t) => {
      await sendSyslog(t.syslogPort, [
        '<35>Nov 30 10:15:02 gateway sshd[2211]: Failed password for invalid user admin from 198.51.100.7 port 51234 ssh2',
        '<38>Nov 30 10:15:09 gateway sshd[2214]: Accepted publickey for deploy from 203.0.113.20 port 40122 ssh2',
        '<35>Nov 30 10:15:31 gateway sshd[2216]: Failed password for root from 198.51.100.7 port 51310 ssh2',
        '<36>1 2026-11-30T10:16:04+00:00 gateway login 2230 - - authentication failure; user=operator rhost=203.0.113.44',
        '<30>Nov 30 10:16:10 gateway dhcpd[311]: DHCPACK on 192.0.2.77 to 02:00:00:00:00:01',
      ])
    },
  },

  // The flow collectors: the runtime server listens, and the spec sends it made-up traffic of the
  // documentation address ranges from the loopback address, which is the device's address, for
  // about half a minute (intervals are five seconds here, a minute in production).
  {
    kind: 'netflow',
    target: 'none',
    params: () => ({ window_secs: 60, top_n: 5 }),
    feed: (t) => sendIpfix(t.flowPort, 30),
    openEvent: true,
  },
  {
    kind: 'sflow',
    target: 'none',
    params: () => ({ window_secs: 60, interface: 3, top_n: 5 }),
    feed: (t) => sendSflow(t.sflowPort, 30),
    openEvent: true,
  },

  // A Windows Server over WinRM.
  { kind: 'win_cpu', target: 'winrm', params: () => ({ per_core: true }) },
  { kind: 'win_memory', target: 'winrm', params: noParams },
  { kind: 'win_disk', target: 'winrm', params: () => ({ volume: 'C:' }) },
  { kind: 'win_service', target: 'winrm', params: () => ({ name: 'Netlogon' }) },
  {
    kind: 'win_services',
    target: 'winrm',
    // A lab machine has an automatic service stopped now and then; tolerating a few keeps the
    // picture healthy without hiding what the sensor counts.
    params: () => ({ max_not_running: 3 }),
  },
  {
    kind: 'win_eventlog',
    target: 'winrm',
    params: () => ({ log: 'System', levels: ['error', 'warning'] }),
  },
  { kind: 'win_uptime', target: 'winrm', params: noParams },
  { kind: 'win_update_age', target: 'winrm', params: noParams },
  {
    kind: 'win_perf',
    target: 'winrm',
    params: () => ({
      class: 'Win32_PerfRawData_PerfOS_Memory',
      counters: [
        { key: 'available', property: 'AvailableMBytes', name: 'Available memory', unit: 'MB' },
        {
          key: 'page_faults',
          property: 'PageFaultsPersec',
          mode: 'rate',
          name: 'Page faults',
          unit: '/s',
        },
      ],
    }),
  },
  {
    kind: 'win_wql',
    target: 'winrm',
    params: () => ({
      query: 'SELECT DeviceID,FreeSpace,Size FROM Win32_LogicalDisk',
      key_property: 'DeviceID',
      key_value: 'C:',
      channels: [
        { key: 'free', property: 'FreeSpace', name: 'Free space', unit: 'B' },
        { key: 'size', property: 'Size', name: 'Size', unit: 'B' },
      ],
    }),
  },
  {
    kind: 'win_net',
    target: 'winrm',
    // The lab server's one adapter; Windows lists it under this name on most virtual machines.
    params: () => ({ adapter: 'Intel(R) PRO/1000 MT Network Connection' }),
  },
  { kind: 'win_disk_io', target: 'winrm', params: () => ({ disk: 'C:' }) },
  {
    kind: 'win_process',
    target: 'winrm',
    params: () => ({ match_by: 'name', pattern: 'lsass.exe' }),
  },
  {
    kind: 'win_file',
    target: 'winrm',
    // A folder the lab server keeps with a week of nightly backups.
    params: () => ({ item: 'folder', path: 'C:\\Backups', filter: '*.bak' }),
  },
  // The roles the lab server plays: IIS, a default SQL Server instance and a domain controller.
  { kind: 'win_iis', target: 'winrm', params: noParams },
  {
    kind: 'win_sqlserver',
    target: 'winrm',
    params: () => ({ databases: ['master', 'msdb', 'tempdb'] }),
  },
  { kind: 'win_ad_replication', target: 'winrm', params: noParams },

  // A Hyper-V host running a small guest. The machine is named by the environment, so nothing
  // of the lab is written here.
  { kind: 'win_hyperv_host', target: 'hyperv', params: noParams },
  {
    kind: 'win_hyperv_vm',
    target: 'hyperv',
    params: () => ({ vm: process.env.PROBEWARD_TEST_HYPERV_VM }),
    needs: ['PROBEWARD_TEST_HYPERV_VM'],
  },
  { kind: 'win_hyperv_storage', target: 'hyperv', params: noParams },

  // An ESXi host, reached through the vSphere API. The machine and the datastore are named by
  // the environment, so nothing of the lab is written here.
  { kind: 'vmware_host', target: 'vsphere', params: noParams },
  {
    kind: 'vmware_vm',
    target: 'vsphere',
    params: () => ({ vm: process.env.PROBEWARD_TEST_VSPHERE_VM }),
    needs: ['PROBEWARD_TEST_VSPHERE_VM'],
  },
  {
    kind: 'vmware_datastore',
    target: 'vsphere',
    params: () => ({ datastore: process.env.PROBEWARD_TEST_VSPHERE_DATASTORE ?? 'datastore1' }),
  },

  // A Veeam Backup & Replication server. The job is named by the environment.
  {
    kind: 'veeam_job',
    target: 'veeam',
    params: () => ({ job: process.env.PROBEWARD_TEST_VEEAM_JOB }),
    needs: ['PROBEWARD_TEST_VEEAM_JOB'],
  },

  // A CloudWatch-compatible endpoint (AWS Emulator). The target seeds its own metrics.
  {
    kind: 'aws_cloudwatch',
    target: 'aws',
    params: () => ({
      region: process.env.PROBEWARD_TEST_AWS_REGION,
      endpoint: process.env.PROBEWARD_TEST_AWS_ENDPOINT,
      look_back_minutes: 60,
      queries: [
        {
          key: 'requests',
          name: 'Requests',
          namespace: AWS_NAMESPACE,
          metric_name: 'Requests',
          dimensions: [{ name: 'Service', value: 'web' }],
          stat: 'Sum',
          period_secs: 300,
          unit: 'Count',
        },
        {
          key: 'latency',
          name: 'Latency',
          namespace: AWS_NAMESPACE,
          metric_name: 'Latency',
          dimensions: [{ name: 'Service', value: 'web' }],
          stat: 'Average',
          period_secs: 300,
          unit: 'Milliseconds',
        },
        {
          key: 'idle',
          name: 'Nothing reported',
          namespace: AWS_NAMESPACE,
          metric_name: 'Idle',
          dimensions: [{ name: 'Service', value: 'web' }],
          stat: 'Sum',
          period_secs: 300,
        },
      ],
    }),
  },

  // Database servers. The queries read a count that does not name the machine.
  {
    kind: 'postgres_query',
    target: 'postgres',
    params: () => ({
      query:
        "SELECT count(*) AS connections FROM pg_stat_activity WHERE backend_type = 'client backend'",
      value_name: 'Client connections',
      max_rows: 10,
    }),
  },
  {
    kind: 'mysql_query',
    target: 'mysql',
    params: () => ({
      query: 'SELECT COUNT(*) AS connections FROM information_schema.processlist',
      value_name: 'Connections',
      max_rows: 10,
    }),
  },
  {
    kind: 'mssql_query',
    target: 'mssql',
    params: () => ({
      query: 'SELECT COUNT(*) AS sessions FROM sys.dm_exec_sessions WHERE is_user_process = 1',
      value_name: 'User sessions',
      max_rows: 10,
    }),
  },

  // The lab's protocol services: a directory, RADIUS, NTP, DHCP and SIP on one machine.
  { kind: 'ldap', target: 'netsvc', params: () => netsvcParams('ldap') },
  { kind: 'radius', target: 'netsvc', params: () => netsvcParams('radius') },
  { kind: 'ntp', target: 'netsvc', params: () => netsvcParams('ntp') },
  { kind: 'dhcp', target: 'netsvc', params: () => netsvcParams('dhcp') },
  { kind: 'sip', target: 'netsvc', params: () => netsvcParams('sip') },

  // The lab's mail and file transfer server. Its certificate comes from a lab authority the
  // system does not trust, so the checks that use TLS turn verification off for the picture.
  {
    kind: 'smtp',
    target: 'mailsvc',
    params: () => ({ port: 587, security: 'starttls', authenticate: true, verify_tls: false }),
  },
  {
    kind: 'imap',
    target: 'mailsvc',
    params: () => ({
      security: 'tls',
      authenticate: true,
      mailbox: 'INBOX',
      verify_tls: false,
    }),
  },
  {
    kind: 'pop3',
    target: 'mailsvc',
    params: () => ({
      security: 'tls',
      authenticate: true,
      count_messages: true,
      verify_tls: false,
    }),
  },
  {
    kind: 'mail_roundtrip',
    target: 'mailsvc',
    params: () => ({
      address: process.env.PROBEWARD_TEST_MAIL_ADDRESS ?? '',
      poll_interval_ms: 500,
      verify_tls: false,
    }),
  },
  {
    kind: 'ftp',
    target: 'mailsvc',
    params: () => ({ security: 'starttls', verify_tls: false, item: 'folder', path: 'files' }),
  },
  { kind: 'sftp', target: 'mailsvc', params: () => ({ item: 'folder', path: 'files' }) },

  // Vendor SNMP sensors, against recordings replayed by the lab's SNMP simulator. A router with a
  // service policy has no recording, so an agent started here serves one written for the purpose.
  { kind: 'snmp_hardware', target: 'snmpsim_nas', params: () => ({ vendor: 'synology' }) },
  { kind: 'snmp_printer', target: 'snmpsim_printer', params: () => ({}) },
  { kind: 'snmp_environment', target: 'snmpsim_env', params: () => ({}) },
  {
    kind: 'snmp_cisco_qos',
    target: 'snmp_example',
    params: () => ({ interface: 'GigabitEthernet0/1', direction: 'output', class: 'VOICE' }),
  },

  // A program on a lab server, run over SSH, and a container on a lab Docker host, read over TLS
  // with a client certificate. Both are described by the variables of the live tests.
  {
    kind: 'ssh_script',
    target: 'sshscript',
    params: () => ({
      command: process.env.PROBEWARD_TEST_SSH_SCRIPT_COMMAND ?? '',
      args: ['native'],
      output: 'native_json',
      host_key: process.env.PROBEWARD_TEST_SSH_SCRIPT_HOST_KEY ?? '',
    }),
  },
  {
    kind: 'docker_container',
    target: 'dockersvc',
    params: () => ({ container: process.env.PROBEWARD_TEST_DOCKER_SHOT ?? '' }),
    needs: ['PROBEWARD_TEST_DOCKER_SHOT'],
  },
  {
    kind: 'k8s_cluster',
    target: 'k8s',
    params: () => ({ namespace: process.env.PROBEWARD_TEST_K8S_NAMESPACE ?? '' }),
    needs: ['PROBEWARD_TEST_K8S_NAMESPACE'],
  },
  // The cordoned node, so that the picture shows the warning its limit gives.
  {
    kind: 'k8s_node',
    target: 'k8s',
    params: () => ({ node: process.env.PROBEWARD_TEST_K8S_CORDONED_NODE ?? '' }),
    needs: ['PROBEWARD_TEST_K8S_CORDONED_NODE'],
  },
  // The lab's deployment whose image does not exist: a stalled rollout and the pods' reasons.
  {
    kind: 'k8s_workload',
    target: 'k8s',
    params: () => ({
      namespace: process.env.PROBEWARD_TEST_K8S_NAMESPACE ?? '',
      kind: 'deployment',
      name: 'web-stalled',
    }),
    needs: ['PROBEWARD_TEST_K8S_NAMESPACE'],
  },
  // The lab's workloads by the names live-tests.md gives them: a crash loop, a claim on local-path,
  // and a cron job that succeeds.
  {
    kind: 'k8s_pod',
    target: 'k8s',
    name: 'Worker pods',
    params: () => ({
      namespace: process.env.PROBEWARD_TEST_K8S_NAMESPACE ?? '',
      selector: 'app=crashy',
    }),
    needs: ['PROBEWARD_TEST_K8S_NAMESPACE'],
  },
  {
    kind: 'k8s_pvc',
    target: 'k8s',
    name: 'Database volume',
    params: () => ({
      namespace: process.env.PROBEWARD_TEST_K8S_NAMESPACE ?? '',
      claim: 'data-db-0',
    }),
    needs: ['PROBEWARD_TEST_K8S_NAMESPACE'],
  },
  {
    kind: 'k8s_cronjob',
    target: 'k8s',
    name: 'Backup job',
    params: () => ({
      namespace: process.env.PROBEWARD_TEST_K8S_NAMESPACE ?? '',
      cronjob: 'backup-ok',
    }),
    needs: ['PROBEWARD_TEST_K8S_NAMESPACE'],
  },

  // The lab's industrial protocol targets on one machine: an MQTT broker, a Modbus TCP device and
  // an OPC UA server.
  { kind: 'mqtt_broker', target: 'iot', params: () => iotParams('mqtt_broker') },
  {
    kind: 'mqtt_topic',
    target: 'iot',
    params: () => iotParams('mqtt_topic'),
    needs: ['PROBEWARD_TEST_MQTT_TOPIC'],
  },
  {
    kind: 'modbus',
    target: 'iot',
    params: () => iotParams('modbus'),
    needs: ['PROBEWARD_TEST_MODBUS_HOST'],
  },
  {
    kind: 'opcua',
    target: 'iot',
    params: () => iotParams('opcua'),
    needs: ['PROBEWARD_TEST_OPCUA_HOST'],
  },

  // The lab's web server: a page with assets, and an identity server whose sign-in flow is walked.
  // The names of the realm, the client and the host come from the environment.
  {
    kind: 'http_page_load',
    target: 'websvc',
    params: () => webParams('http_page_load'),
  },
  {
    kind: 'http_transaction',
    target: 'websvc',
    params: () => webParams('http_transaction'),
  },

  // The lab's impairment target: one machine with an address per impairment. Each kind looks at
  // the address that shows it best.
  { kind: 'ping', target: 'netem_ping', params: () => netemParams('ping') },
  { kind: 'traceroute', target: 'netem_trace', params: () => netemParams('traceroute') },
  { kind: 'tcp_port_range', target: 'netem_ports', params: () => netemParams('tcp_port_range') },
  { kind: 'qos', target: 'netem_qos', params: () => netemParams('qos') },
]
