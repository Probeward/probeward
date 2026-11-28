#!/usr/bin/env node
// Populates a development server with a small estate and with the runtime-written data the UI
// shows (status, scan history, incidents, deliveries, timeline, a discovery job). Until the
// monitoring runtime is attached nothing else writes those rows. Configuration goes through the
// API; runtime data goes in with SQL.
//
//   node dev/seed.mjs --api http://127.0.0.1:18080 --db postgres://probeward:probeward@127.0.0.1:54329/ui_dev
//   node dev/seed.mjs ... --bulk 10000      adds a group with that many sensors, for scroll tests
//   node dev/seed.mjs ... --status-only     re-rolls statuses only (used by the e2e live test)
import { execFileSync } from 'node:child_process'

const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 ? process.argv[i + 1] : fallback
}
const flag = (name) => process.argv.includes(`--${name}`)

const API = arg('api', 'http://127.0.0.1:8080')
const DB = arg('db', process.env.PROBEWARD_DATABASE_URL)
const USER = arg('user', 'admin')
const PASSWORD = arg('password', 'correct horse battery staple')
const BULK = Number(arg('bulk', '0'))
if (!DB) throw new Error('give --db or set PROBEWARD_DATABASE_URL')

let cookie = ''
async function call(method, path, body) {
  const res = await fetch(API + path, {
    method,
    headers: {
      'content-type': 'application/json',
      'x-probeward-csrf': '1',
      ...(cookie ? { cookie } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const set = res.headers.get('set-cookie')
  if (set) cookie = set.split(';')[0]
  const text = await res.text()
  const json = text ? JSON.parse(text) : null
  if (!res.ok) throw new Error(`${method} ${path} -> ${res.status} ${text}`)
  return json
}

function sql(text) {
  return execFileSync('psql', [DB, '-v', 'ON_ERROR_STOP=1', '-q', '-t', '-A', '-f', '-'], {
    env: { ...process.env, PGOPTIONS: '-c client_min_messages=warning' },
    input: text,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  }).trim()
}

const q = (s) => `'${String(s).replaceAll("'", "''")}'`

async function login() {
  const { needed } = await call('GET', '/api/v1/setup')
  if (needed) await call('POST', '/api/v1/setup', { username: USER, password: PASSWORD })
  else await call('POST', '/api/v1/auth/login', { username: USER, password: PASSWORD })
}

// What each state means for sensor_status. Health, freshness and handling stay separate.
const STATES = {
  up: { health: 'up', freshness: 'fresh' },
  warning: { health: 'warning', freshness: 'fresh' },
  down: { health: 'down', freshness: 'fresh', incident: 'down' },
  failure: {
    health: 'up',
    freshness: 'collection_failure',
    reason: 'SNMP authentication failed: the community was rejected',
    failures: 3,
    incident: 'collection_failure',
  },
  unknown: { health: null, freshness: 'unknown', reason: 'never polled' },
  paused: { health: 'up', freshness: 'fresh', paused: true },
  suppressed: { health: 'down', freshness: 'fresh', suppressed: true },
  simulated: { health: 'down', freshness: 'fresh', simulated: true, incident: 'down' },
  ack: { health: 'down', freshness: 'fresh', acknowledged: true, incident: 'down' },
}

const ESTATE = [
  {
    group: 'Servers',
    devices: [
      {
        name: 'web-01',
        address: '192.0.2.10',
        protocol: 'ssh',
        sensors: [
          ['ping', 'Ping', {}, 'up'],
          ['tcp_port', 'HTTPS port', { port: 443 }, 'up'],
          ['http_status', 'Website', { scheme: 'https', path: '/' }, 'warning'],
          ['tls_cert', 'TLS certificate', { port: 443 }, 'up'],
          ['ssh_disk', 'Disk /', { mount: '/' }, 'warning'],
          ['ssh_load', 'Load', {}, 'up'],
        ],
      },
      {
        name: 'db-01',
        address: '192.0.2.11',
        protocol: 'ssh',
        sensors: [
          ['ping', 'Ping', {}, 'up'],
          ['tcp_port', 'PostgreSQL', { port: 5432 }, 'down'],
          ['ssh_disk', 'Disk /var', { mount: '/var' }, 'ack'],
          ['ssh_load', 'Load', {}, 'failure'],
        ],
      },
    ],
  },
  {
    group: 'Network',
    devices: [
      {
        name: 'sw-core-01',
        address: '192.0.2.2',
        protocol: 'snmp',
        sensors: [
          ['ping', 'Ping', {}, 'down'],
          ['snmp_cpu', 'CPU', {}, 'suppressed'],
          ['snmp_memory', 'Memory', {}, 'suppressed'],
          ['snmp_uptime', 'Uptime', {}, 'suppressed'],
          ['snmp_interface', 'Gi1/0/1', { if_index: 1, if_name: 'Gi1/0/1' }, 'suppressed'],
        ],
      },
      {
        name: 'fw-01',
        address: '192.0.2.1',
        protocol: 'icmp',
        sensors: [
          ['ping', 'Ping', {}, 'up'],
          ['tcp_port', 'Admin port', { port: 8443 }, 'simulated'],
        ],
      },
      {
        name: 'printer-01',
        address: '192.0.2.50',
        protocol: 'snmp',
        sensors: [
          ['ping', 'Ping', {}, 'paused'],
          ['snmp_uptime', 'Uptime', {}, 'unknown'],
        ],
      },
    ],
  },
]

// Typical readings per channel key: [base, spread].
const READING = {
  rtt_avg_ms: [4, 3],
  loss_pct: [0, 0],
  connect_ms: [12, 8],
  status_code: [200, 0],
  response_ms: [180, 120],
  days_remaining: [60, 0],
  cpu_pct: [35, 20],
  memory_pct: [58, 6],
  uptime_secs: [1_900_000, 0],
  free_bytes: [42_000_000_000, 5_000_000_000],
  in_errors_ps: [0, 0],
  out_errors_ps: [0, 0],
  used_pct: [72, 3],
  load1: [0.8, 0.5],
  load5: [0.7, 0.3],
  load15: [0.6, 0.2],
  in_bps: [3_000_000, 2_000_000],
  out_bps: [1_000_000, 800_000],
}

async function seedConfiguration() {
  const kinds = await call('GET', '/api/v1/sensor-kinds')
  const kindByName = new Map(kinds.map((k) => [k.kind, k]))
  const existing = await call('GET', '/api/v1/tree')
  const probe = existing.probes[0]
  if (existing.devices.length > 0) return { tree: existing, kindByName }

  const snmp = await call('POST', '/api/v1/credentials', {
    name: 'Read-only SNMP',
    credential: { kind: 'snmp_v2c', community: 'public-seed' },
  })
  const ssh = await call('POST', '/api/v1/credentials', {
    name: 'Monitoring SSH user',
    credential: { kind: 'ssh_password', username: 'monitor', password: 'seed-password-not-real' },
  })
  const hook = await call('POST', '/api/v1/credentials', {
    name: 'On-call webhook URL',
    credential: { kind: 'secret', value: 'https://hooks.example.org/seed-token' },
  })
  const webhook = await call('POST', '/api/v1/destinations', {
    name: 'On-call webhook',
    kind: 'webhook',
    config: {},
    credential_id: hook.id,
  })
  await call('POST', '/api/v1/destinations', {
    name: 'Ops mailbox',
    kind: 'email',
    config: { to: ['ops@example.org'] },
  })

  const servers = ESTATE[0].group
  for (const g of ESTATE) {
    const group = await call('POST', '/api/v1/groups', {
      name: g.group,
      parent: { type: 'probe', id: probe.id },
      settings:
        g.group === servers
          ? { interval_secs: 120, ssh_credential: ssh.id }
          : { snmp_credential: snmp.id },
    })
    for (const d of g.devices) {
      const device = await call('POST', '/api/v1/devices', {
        name: d.name,
        address: d.address,
        protocol: d.protocol,
        parent: { type: 'group', id: group.id },
      })
      for (const [kind, name, params] of d.sensors) {
        await call('POST', '/api/v1/sensors', { device_id: device.id, kind, name, params })
      }
    }
  }
  // Notify the webhook from the probe down, so every device inherits it.
  const p = await call('GET', `/api/v1/probes/${probe.id}`)
  await call('PATCH', `/api/v1/nodes/probe/${probe.id}/settings`, {
    settings: { notify: [{ destination: webhook.id }], repeat_interval_secs: 1800 },
    version: p.probe.version,
  })
  return { tree: await call('GET', '/api/v1/tree'), kindByName }
}

function stateOf(deviceName, sensorName) {
  for (const g of ESTATE)
    for (const d of g.devices)
      if (d.name === deviceName) for (const s of d.sensors) if (s[1] === sensorName) return s[3]
  return 'up'
}

function statusSql(tree, kindByName, rollSeed) {
  const deviceName = new Map(tree.devices.map((d) => [d.id, d.name]))
  const rows = []
  const history = []
  const incidents = []
  for (const s of tree.sensors) {
    const dev = deviceName.get(s.device_id)
    const st = STATES[stateOf(dev, s.name)] ?? STATES.up
    if (st.freshness === 'unknown') continue
    const kind = kindByName.get(s.kind)
    const vals = kind.channels.map((c) => {
      const [base, spread] = READING[c.key] ?? [1, 0]
      const bumped =
        st.health === 'warning' && c.default_limits?.warn_max
          ? c.default_limits.warn_max * 1.1
          : st.health === 'down' && c.default_limits?.error_max
            ? c.default_limits.error_max * 1.2
            : base
      return {
        key: c.key,
        value: Number((bumped + ((rollSeed + s.name.length) % 7) * spread * 0.1).toFixed(2)),
      }
    })
    const failed = st.freshness === 'collection_failure'
    const last = failed ? "now() - interval '9 minutes'" : "now() - interval '40 seconds'"
    const incident = st.incident ? `'${crypto.randomUUID()}'` : 'NULL'
    rows.push(
      `(${q(s.id)}, ${st.health ? q(st.health) : 'NULL'}, ${q(st.freshness)}, ${st.reason ? q(st.reason) : 'NULL'}, ${Boolean(st.acknowledged)}, ${Boolean(st.paused)}, ${Boolean(st.suppressed)}, ${Boolean(st.simulated)}, ${q(JSON.stringify(vals))}::jsonb, now() - interval '${failed ? 9 : 0} minutes' - interval '40 seconds', ${failed ? "now() - interval '40 seconds'" : last}, ${st.failures ?? 0}, ${st.reason ? q(st.reason) : 'NULL'}, ${incident}, 0, now())`,
    )
    history.push({
      id: s.id,
      health: st.health,
      keys: kind.channels.map((c) => c.key),
      vals: vals.map((v) => v.value),
    })
    if (st.incident)
      incidents.push({ sensor: s, kind: st.incident, st, name: s.name, device: s.device_id, dev })
  }
  return { rows, history, incidents }
}

function seedRuntimeData(tree, kindByName) {
  const { rows, history, incidents } = statusSql(tree, kindByName, 1)
  const deviceOf = new Map(tree.devices.map((d) => [d.id, d]))
  const probe = tree.probes[0].id
  let text = `
BEGIN;
DELETE FROM notification_events;
DELETE FROM sensor_status;
DELETE FROM incidents;
DELETE FROM timeline;
INSERT INTO sensor_status (sensor_id, health, freshness, freshness_reason, acknowledged, paused, suppressed, simulated,
  last_values, last_good_at, last_poll_at, consecutive_failures, message, open_incident_id, missed_intervals, updated_at)
VALUES ${rows.join(',\n')};
`
  // Incidents get the id the status row names.
  text += `
INSERT INTO incidents (id, sensor_id, device_id, probe_id, severity, summary, opened_at, acknowledged_at, ack_note, simulated, facts)
SELECT st.open_incident_id, st.sensor_id, s.device_id, ${q(probe)},
       CASE WHEN st.freshness = 'collection_failure' THEN 'collection_failure' ELSE 'down' END,
       s.name || ' on ' || d.name || CASE WHEN st.freshness = 'collection_failure' THEN ' cannot be read' ELSE ' is down' END,
       now() - interval '37 minutes',
       CASE WHEN st.acknowledged THEN now() - interval '20 minutes' END,
       CASE WHEN st.acknowledged THEN 'Disk replacement booked for tonight' END,
       st.simulated,
       jsonb_build_object('trigger', jsonb_build_object('type', 'error_limit', 'channel', 'value', 'limit', 95),
                          'last_good', jsonb_build_object('age_secs', 2220, 'sample', jsonb_build_object('channels', st.last_values)),
                          'dependency_path', jsonb_build_array(), 'suppressed', jsonb_build_array())
FROM sensor_status st JOIN sensors s ON s.id = st.sensor_id JOIN devices d ON d.id = s.device_id
WHERE st.open_incident_id IS NOT NULL;
`
  // Closed incidents for the "recently closed" list.
  const closedFor = tree.sensors.slice(0, 3)
  for (const [i, s] of closedFor.entries()) {
    text += `INSERT INTO incidents (id, sensor_id, device_id, probe_id, severity, summary, opened_at, closed_at, facts)
VALUES (${q(crypto.randomUUID())}, ${q(s.id)}, ${q(s.device_id)}, ${q(probe)}, 'down', ${q(`${s.name} was down`)},
        now() - interval '${3 + i} hours', now() - interval '${2 + i} hours 40 minutes', '{}');\n`
  }
  // Deliveries: delivered, retrying, exhausted, and a destination to send to.
  text += `
INSERT INTO notification_events (id, event_type, incident_id, payload, created_at)
SELECT gen_random_uuid(), 'opened', i.id, '{}', i.opened_at FROM incidents i WHERE i.closed_at IS NULL;
INSERT INTO notification_deliveries (event_id, destination_id, status, attempts, next_attempt_at, last_attempt_at, last_error, delivered_at, created_at)
SELECT e.id, (SELECT id FROM notification_destinations WHERE kind = 'webhook' LIMIT 1),
       (ARRAY['delivered', 'retrying', 'exhausted'])[1 + (row_number() OVER ())::int % 3],
       3, now() + interval '4 minutes', now() - interval '1 minute',
       CASE WHEN (row_number() OVER ())::int % 3 <> 1 THEN 'connection refused (os error 111)' END,
       CASE WHEN (row_number() OVER ())::int % 3 = 1 THEN now() - interval '30 minutes' END,
       e.created_at
FROM notification_events e;
UPDATE notification_deliveries SET next_attempt_at = NULL WHERE status IN ('delivered', 'exhausted');
`
  // Timeline.
  for (const inc of incidents) {
    text += `INSERT INTO timeline (at, kind, probe_id, device_id, sensor_id, summary, actor_name, detail)
VALUES (now() - interval '37 minutes', ${inc.st.simulated ? "'simulation'" : "'state_change'"}, ${q(probe)}, ${q(inc.device)}, ${q(inc.sensor.id)},
        ${q(`${inc.name} on ${inc.dev}: up -> ${inc.kind === 'down' ? 'down' : 'collection failure'}`)}, 'system', ${inc.st.simulated ? `'{"simulated": true}'` : `'{}'`});\n`
  }
  text += `
INSERT INTO timeline (at, kind, probe_id, device_id, sensor_id, summary, actor_name)
SELECT now() - interval '36 minutes', 'suppression', ${q(probe)}, s.device_id, s.id,
       s.name || ' suppressed: master check Ping on ' || d.name || ' is down', 'system'
FROM sensor_status st JOIN sensors s ON s.id = st.sensor_id JOIN devices d ON d.id = s.device_id WHERE st.suppressed;
INSERT INTO timeline (at, kind, probe_id, summary, actor_name) VALUES
  (now() - interval '2 days', 'discovery', ${q(probe)}, 'Discovery of 192.0.2.0/24 found 5 devices', 'admin'),
  (now() - interval '25 minutes', 'control_action', ${q(probe)}, 'admin acknowledged Disk /var', 'admin'),
  (now() - interval '10 minutes', 'delivery', ${q(probe)}, 'Delivery to On-call webhook failed: connection refused', 'system');
COMMIT;
`
  // Scan history: one week, once a minute, with an outage and gaps.
  const days = []
  for (let d = -8; d <= 1; d++) days.push(d)
  text += days
    .map(
      (d) => `DO $$ DECLARE day date := (now() at time zone 'utc')::date + (${d}); BEGIN
  EXECUTE format('CREATE TABLE IF NOT EXISTS %I PARTITION OF scans FOR VALUES FROM (%L) TO (%L)', 'scans_p' || to_char(day, 'YYYYMMDD'), day, day + 1);
END $$;`,
    )
    .join('\n')
  for (const h of history) {
    const keys = `ARRAY[${h.keys.map(q).join(',')}]`
    text += `
INSERT INTO channel_sets (keys) VALUES (${keys}) ON CONFLICT (keys) DO NOTHING;
INSERT INTO scans (sensor_id, ts, outcome, health, duration_ms, channel_set, vals)
SELECT ${q(h.id)}, t, CASE WHEN f THEN 1 ELSE 0 END, CASE WHEN f THEN NULL ELSE ${h.health === 'down' ? "CASE WHEN t > now() - interval '37 minutes' THEN 2 ELSE 0 END" : h.health === 'warning' ? '1' : '0'} END,
       20 + (random() * 40)::int, (SELECT id FROM channel_sets WHERE keys = ${keys}),
       ARRAY[${h.vals.map((v, i) => `${v}::float8 * (1 + 0.3 * sin(extract(epoch FROM t) / ${900 + i * 300}.0) + 0.05 * (random() - 0.5))`).join(',')}]
FROM (SELECT t, (random() < 0.01) AS f FROM generate_series(date_trunc('minute', now()) - interval '7 days', date_trunc('minute', now()), interval '1 minute') AS t
      WHERE NOT (t BETWEEN now() - interval '3 days 5 hours' AND now() - interval '3 days 4 hours')) x
ON CONFLICT DO NOTHING;`
  }
  sql(text)
  return { incidents: incidents.length, deviceOf }
}

function seedDiscovery(tree) {
  const probe = tree.probes[0].id
  sql(`
DELETE FROM discovery_jobs;
INSERT INTO discovery_jobs (id, probe_id, ranges, status, created_at, started_at, finished_at, addresses_total, addresses_scanned, addresses_responded)
VALUES ('00000000-0000-7000-8000-0000000000d1', ${q(probe)}, ARRAY['192.0.2.0/28'], 'finished', now() - interval '2 hours', now() - interval '2 hours', now() - interval '119 minutes', 14, 14, 3);
INSERT INTO discovery_results (job_id, address, responded, fingerprint, proposal, updated_at) VALUES
('00000000-0000-7000-8000-0000000000d1', '192.0.2.10', true,
 '{"checks":[{"check":"icmp","ok":true,"detail":"echo reply in 0.4 ms"},{"check":"tcp:22","ok":true,"detail":"open"},{"check":"snmp:v2c","ok":false,"detail":"no response: the community may be wrong","failure":"timeout"},{"check":"ssh","ok":true,"detail":"Linux 6.8"}],"ssh":{"uname":"Linux 6.8.0-45-generic"}}',
 '{"device":{"name":"web-01","protocol":"ssh","template_id":"linux-ssh"},"sensors":[{"discovery_key":"ping","kind":"ping","name":"Ping"},{"discovery_key":"load","kind":"ssh_load","name":"Load"},{"discovery_key":"mount:/","kind":"ssh_disk","name":"Disk /","params":{"mount":"/"}},{"discovery_key":"mount:/srv","kind":"ssh_disk","name":"Disk /srv","params":{"mount":"/srv"}}],"master_check":"ping"}', now()),
('00000000-0000-7000-8000-0000000000d1', '192.0.2.4', true,
 '{"checks":[{"check":"icmp","ok":true,"detail":"echo reply in 1.2 ms"},{"check":"snmp:v2c","ok":true,"detail":"sysName sw-edge-04"}],"snmp":{"sys_name":"sw-edge-04","sys_descr":"Edge switch, 24 ports"}}',
 '{"device":{"name":"sw-edge-04","protocol":"snmp","template_id":"generic-switch"},"sensors":[{"discovery_key":"ping","kind":"ping","name":"Ping"},{"discovery_key":"cpu","kind":"snmp_cpu","name":"CPU"},{"discovery_key":"uptime","kind":"snmp_uptime","name":"Uptime"}],"master_check":"ping"}', now()),
('00000000-0000-7000-8000-0000000000d1', '192.0.2.9', true,
 '{"checks":[{"check":"icmp","ok":true,"detail":"echo reply in 0.9 ms"},{"check":"snmp:v2c","ok":false,"detail":"authentication failed","failure":"auth_failed"},{"check":"ssh","ok":false,"detail":"connection refused","failure":"unreachable"}]}',
 '{"device":{"name":"192.0.2.9","protocol":"icmp"},"sensors":[{"discovery_key":"ping","kind":"ping","name":"Ping"}],"master_check":"ping"}', now()),
('00000000-0000-7000-8000-0000000000d1', '192.0.2.3', false, '{"checks":[{"check":"icmp","ok":false,"detail":"no echo reply","failure":"timeout"}]}', '{}', now());
`)
}

function seedBulk(tree, n) {
  const probe = tree.probes[0].id
  sql(`
DO $$
DECLARE g uuid := gen_random_uuid(); d uuid; s uuid; i int; j int; st text; devices int := ${Math.max(1, Math.floor(n / 10))};
BEGIN
  INSERT INTO groups (id, probe_id, name, position) VALUES (g, ${q(probe)}, 'Bulk estate', 9);
  FOR i IN 1..devices LOOP
    d := gen_random_uuid();
    INSERT INTO devices (id, probe_id, group_id, name, address, protocol, position)
      VALUES (d, ${q(probe)}, g, 'bulk-' || lpad(i::text, 4, '0'), ('10.' || (i / 250) || '.' || (i % 250 + 1) || '.1')::inet, 'snmp', i);
    FOR j IN 1..10 LOOP
      s := gen_random_uuid();
      INSERT INTO sensors (id, device_id, kind, name, params, position)
        VALUES (s, d, CASE WHEN j = 1 THEN 'ping' ELSE 'tcp_port' END, CASE WHEN j = 1 THEN 'Ping' ELSE 'Port ' || (1000 + j) END,
                CASE WHEN j = 1 THEN '{}'::jsonb ELSE jsonb_build_object('port', 1000 + j) END, j);
      st := (ARRAY['up','up','up','up','up','up','up','up','warning','down'])[1 + (i * 7 + j * 3) % 10];
      INSERT INTO sensor_status (sensor_id, health, freshness, last_values, last_good_at, last_poll_at, updated_at)
        VALUES (s, st, 'fresh', CASE WHEN j = 1 THEN '[{"key":"rtt_avg_ms","value":4.2},{"key":"loss_pct","value":0}]'::jsonb ELSE '[{"key":"connect_ms","value":11}]'::jsonb END,
                now() - interval '30 seconds', now() - interval '30 seconds', now());
    END LOOP;
  END LOOP;
END $$;`)
}

async function main() {
  await login()
  if (flag('status-only')) {
    const tree = await call('GET', '/api/v1/tree')
    const kinds = await call('GET', '/api/v1/sensor-kinds')
    seedRuntimeData(tree, new Map(kinds.map((k) => [k.kind, k])))
    return
  }
  const { tree, kindByName } = await seedConfiguration()
  const r = seedRuntimeData(tree, kindByName)
  seedDiscovery(tree)
  if (BULK > 0) seedBulk(tree, BULK)
  // A configuration change publishes tree_changed, which makes open pages reload the tree.
  const g = await call('GET', `/api/v1/probes/${tree.probes[0].id}`)
  await call('PATCH', `/api/v1/probes/${tree.probes[0].id}`, {
    version: g.probe.version,
    position: g.probe.position,
  })
  console.log(
    `seeded: ${tree.sensors.length} sensors, ${r.incidents} open incidents${BULK ? `, ${BULK} bulk sensors` : ''}`,
  )
}

main().catch((e) => {
  console.error(e)
  process.exit(1)
})
