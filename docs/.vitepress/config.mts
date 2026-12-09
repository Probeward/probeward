import { copyFileSync } from 'node:fs'
import { join } from 'node:path'
import { defineConfig } from 'vitepress'

// The JSON Schemas sit beside the pages that link to them, and the site serves them at the same place.
const schemas = ['export-import.schema.json', 'webhook-payload.schema.json']

// The site is served under this path. GitHub Pages serves a project site under /<repository>/; a
// custom domain serves it under /. See docs/releasing.md, "The documentation site".
const base = process.env.DOCS_BASE ?? '/probeward/'

const repo = 'https://github.com/Probeward/probeward'

const sensor = (text: string, file: string) => ({ text, link: `/sensors/${file}` })

export default defineConfig({
  title: 'Probeward',
  description: 'Open-source, agentless monitoring for networks, servers and cloud services.',
  lang: 'en-GB',
  base,
  cleanUrls: false,
  lastUpdated: false,
  head: [['link', { rel: 'icon', type: 'image/svg+xml', href: `${base}favicon.svg` }]],
  buildEnd(site) {
    for (const file of schemas) copyFileSync(join(site.srcDir, file), join(site.outDir, file))
  },
  markdown: {
    // The pages are written for GitHub too, and inline code such as `{{ $index }}` must stay text
    // rather than become a Vue expression.
    config(md) {
      const render = md.renderer.rules.code_inline!
      md.renderer.rules.code_inline = (tokens, idx, options, env, self) =>
        render(tokens, idx, options, env, self).replace(/^<code/, '<code v-pre')
    },
  },
  themeConfig: {
    logo: '/favicon.svg',
    search: { provider: 'local' },
    outline: { level: [2, 3], label: 'On this page' },
    socialLinks: [{ icon: 'github', link: repo }],
    editLink: { pattern: `${repo}/edit/main/docs/:path`, text: 'Edit this page' },
    footer: { message: 'AGPL-3.0-only' },
    nav: [
      { text: 'Install', link: '/install' },
      { text: 'Sensors', link: '/sensors/README' },
      { text: 'Changelog', link: `${repo}/blob/main/CHANGELOG.md` },
    ],
    sidebar: [
      {
        text: 'Getting started',
        items: [
          { text: 'Introduction', link: '/' },
          { text: 'Install', link: '/install' },
          { text: 'Your first alert', link: '/first-alert' },
          { text: 'Topology and dependencies', link: '/topology' },
          { text: 'Configuration', link: '/configuration' },
          { text: 'The overview', link: '/overview' },
        ],
      },
      {
        text: 'Monitoring',
        items: [
          { text: 'Sensors', link: '/sensors/README' },
          {
            text: 'Setting up the targets',
            items: [
              { text: 'SNMP', link: '/setup/snmp' },
              { text: 'Linux over SSH', link: '/setup/linux-ssh' },
              { text: 'Windows over WinRM', link: '/setup/windows-winrm' },
              { text: 'Windows over native WMI', link: '/setup/windows-wmi' },
              { text: 'OpenBao credentials', link: '/setup/openbao' },
            ],
          },
          {
            text: 'Basics',
            collapsed: true,
            items: [
              sensor('Ping', 'ping'),
              sensor('TCP port', 'tcp-port'),
              sensor('TCP port range', 'tcp-port-range'),
              sensor('Traceroute', 'traceroute'),
              sensor('QoS', 'qos'),
              sensor('DNS', 'dns'),
              sensor('HTTP status', 'http-status'),
              sensor('HTTP content', 'http-content'),
              sensor('HTTP transaction', 'http-transaction'),
              sensor('Full page load', 'http-page-load'),
              sensor('TLS certificate', 'tls-cert'),
            ],
          },
          {
            text: 'Mail and file transfer',
            collapsed: true,
            items: [
              sensor('SMTP', 'smtp'),
              sensor('IMAP', 'imap'),
              sensor('POP3', 'pop3'),
              sensor('Mail round trip', 'mail-roundtrip'),
              sensor('FTP and FTPS', 'ftp'),
              sensor('SFTP', 'sftp'),
            ],
          },
          {
            text: 'Network services',
            collapsed: true,
            items: [
              sensor('LDAP', 'ldap'),
              sensor('RADIUS', 'radius'),
              sensor('NTP', 'ntp'),
              sensor('DHCP', 'dhcp'),
              sensor('SIP', 'sip'),
            ],
          },
          {
            text: 'Industrial protocols',
            collapsed: true,
            items: [
              sensor('MQTT broker', 'mqtt-broker'),
              sensor('MQTT topic', 'mqtt-topic'),
              sensor('Modbus TCP', 'modbus'),
              sensor('OPC UA', 'opcua'),
            ],
          },
          {
            text: 'SNMP',
            collapsed: true,
            items: [
              sensor('Interface', 'snmp-interface'),
              sensor('CPU', 'snmp-cpu'),
              sensor('Memory', 'snmp-memory'),
              sensor('Disk', 'snmp-disk'),
              sensor('Uptime', 'snmp-uptime'),
              sensor('UPS', 'snmp-ups'),
              sensor('Hardware health', 'snmp-hardware'),
              sensor('Cisco QoS class', 'snmp-cisco-qos'),
              sensor('Printer', 'snmp-printer'),
              sensor('Temperature and humidity', 'snmp-environment'),
              sensor('Custom OID', 'snmp-custom-oid'),
              sensor('Custom table', 'snmp-custom-table'),
            ],
          },
          {
            text: 'Linux over SSH',
            collapsed: true,
            items: [
              sensor('Load', 'ssh-load'),
              sensor('Memory', 'ssh-memory'),
              sensor('Disk', 'ssh-disk'),
              sensor('Inodes', 'ssh-inodes'),
              sensor('systemd unit', 'ssh-systemd'),
              sensor('Process', 'ssh-process'),
            ],
          },
          {
            text: 'Windows',
            collapsed: true,
            items: [
              sensor('CPU', 'win-cpu'),
              sensor('Memory', 'win-memory'),
              sensor('Disk', 'win-disk'),
              sensor('Disk activity', 'win-disk-io'),
              sensor('Network adapter', 'win-net'),
              sensor('One service', 'win-service'),
              sensor('Automatic services', 'win-services'),
              sensor('Event log', 'win-eventlog'),
              sensor('Uptime', 'win-uptime'),
              sensor('Update age', 'win-update-age'),
              sensor('Performance counters', 'win-perf'),
              sensor('WQL query', 'win-wql'),
              sensor('Processes', 'win-process'),
              sensor('File or folder', 'win-file'),
              sensor('IIS', 'win-iis'),
              sensor('SQL Server', 'win-sqlserver'),
              sensor('AD replication', 'win-ad-replication'),
            ],
          },
          {
            text: 'Databases',
            collapsed: true,
            items: [
              sensor('PostgreSQL query', 'postgres-query'),
              sensor('MySQL and MariaDB query', 'mysql-query'),
              sensor('SQL Server query', 'mssql-query'),
              sensor('Oracle query (design note)', 'oracle-query'),
            ],
          },
          {
            text: 'Proxmox VE',
            collapsed: true,
            items: [
              sensor('Node, guest and storage', 'proxmox'),
              sensor('Backups', 'proxmox-backup'),
              sensor('Cluster', 'proxmox-cluster'),
            ],
          },
          {
            text: 'Docker',
            collapsed: true,
            items: [sensor('Container', 'docker-container')],
          },
          {
            text: 'Kubernetes',
            collapsed: true,
            items: [
              sensor('Overview and service account', 'kubernetes'),
              sensor('Cluster', 'k8s-cluster'),
              sensor('Node', 'k8s-node'),
              sensor('Workload', 'k8s-workload'),
              sensor('Pods', 'k8s-pod'),
              sensor('Volume claim', 'k8s-pvc'),
              sensor('Cron job', 'k8s-cronjob'),
            ],
          },
          {
            text: 'AWS CloudWatch',
            collapsed: true,
            items: [sensor('CloudWatch metrics', 'aws-cloudwatch')],
          },
          {
            text: 'VMware vSphere',
            collapsed: true,
            items: [
              sensor('Overview and account', 'vmware'),
              sensor('Host', 'vmware-host'),
              sensor('Virtual machine', 'vmware-vm'),
              sensor('Datastore', 'vmware-datastore'),
            ],
          },
          {
            text: 'Hardware and your own checks',
            collapsed: true,
            items: [
              sensor('Redfish', 'redfish'),
              sensor('Script', 'script'),
              sensor('SSH script', 'ssh-script'),
              sensor('Nagios plugin', 'nagios-plugin'),
              sensor('Prometheus', 'prometheus'),
              sensor('REST (JSON)', 'rest-json'),
              sensor('HTTP push', 'http-push'),
            ],
          },
          {
            text: 'Traps and syslog',
            collapsed: true,
            items: [
              { text: 'How receivers work', link: '/receivers' },
              sensor('SNMP traps', 'snmp-trap'),
              sensor('Syslog', 'syslog'),
            ],
          },
          {
            text: 'Traffic flows',
            collapsed: true,
            items: [
              { text: 'How flow collectors work', link: '/architecture#flow-collectors' },
              sensor('NetFlow and IPFIX', 'netflow'),
              sensor('sFlow', 'sflow'),
            ],
          },
          { text: 'Device templates', link: '/templates' },
          { text: 'Scripts and plugins', link: '/scripts' },
        ],
      },
      {
        text: 'Alerting',
        items: [
          { text: 'Schedules and maintenance', link: '/schedules-and-maintenance' },
          { text: 'Dependencies and settling', link: '/dependencies-and-settling' },
          { text: 'Anomaly detection', link: '/anomaly-detection' },
          { text: 'Webhook', link: '/webhook' },
          { text: 'Acceptance tests', link: '/acceptance' },
        ],
      },
      {
        text: 'Remote probes',
        items: [
          { text: 'Remote probes', link: '/probes' },
          { text: 'Windows probes', link: '/probes-windows' },
          { text: 'Probe protocol', link: '/probe-protocol' },
          { text: 'The Warden', link: '/warden' },
        ],
      },
      {
        text: 'Access',
        items: [
          { text: 'Single sign-on', link: '/sso' },
          { text: 'Access control', link: '/access-control' },
          { text: 'API and tokens', link: '/api' },
        ],
      },
      {
        text: 'Operations',
        items: [
          { text: 'Security', link: '/security' },
          { text: 'Backup and restore', link: '/backup-restore' },
          { text: 'Upgrade', link: '/upgrade' },
          { text: 'Storage', link: '/storage' },
          { text: 'Capacity', link: '/capacity' },
          { text: 'Telemetry export', link: '/telemetry' },
          { text: 'Export and import', link: '/export-import' },
          { text: 'LibreNMS import', link: '/librenms-import' },
          { text: 'MIB import', link: '/mib-import' },
          { text: 'Certificate pinning', link: '/certificate-pinning' },
        ],
      },
      {
        text: 'Development',
        collapsed: true,
        items: [
          { text: 'Architecture', link: '/architecture' },
          { text: 'Contributing', link: `${repo}/blob/main/CONTRIBUTING.md` },
          { text: 'VS Code', link: '/dev/vscode' },
          { text: 'Building the Windows probe', link: '/dev/windows-build' },
          { text: 'Live tests', link: '/dev/live-tests' },
          { text: 'Declaring access on a route', link: '/dev/route-access' },
          { text: 'Releasing', link: '/releasing' },
          { text: 'The LibreNMS licence', link: '/dev/librenms-licence' },
        ],
      },
    ],
  },
})
