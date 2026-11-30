/**
 * Sends NetFlow (IPFIX) and sFlow datagrams to the flow collectors of the e2e runtime server, for
 * the pictures of the `netflow` and `sflow` sensors. Everything is sent from the loopback address,
 * which is the address of the device the sensors watch, to the unprivileged ports the harness
 * gave the collectors. The traffic is made up from the documentation address ranges; nothing here
 * names a lab machine.
 */
import { send } from './receiver-feed'

interface Talker {
  src: string
  dst: string
  /** IP protocol number. */
  proto: number
  dport: number
  /** Bytes per second, about. */
  rate: number
}

const TALKERS: Talker[] = [
  { src: '192.0.2.10', dst: '198.51.100.20', proto: 6, dport: 443, rate: 900_000 },
  { src: '192.0.2.11', dst: '198.51.100.20', proto: 6, dport: 443, rate: 400_000 },
  { src: '192.0.2.12', dst: '198.51.100.25', proto: 6, dport: 22, rate: 150_000 },
  { src: '192.0.2.13', dst: '198.51.100.30', proto: 6, dport: 80, rate: 120_000 },
  { src: '192.0.2.10', dst: '203.0.113.53', proto: 17, dport: 53, rate: 20_000 },
  { src: '192.0.2.14', dst: '203.0.113.123', proto: 17, dport: 123, rate: 4_000 },
  { src: '192.0.2.15', dst: '192.0.2.1', proto: 1, dport: 0, rate: 6_000 },
]

const ip = (a: string) => Buffer.from(a.split('.').map(Number))
const u16 = (n: number) => {
  const b = Buffer.alloc(2)
  b.writeUInt16BE(n)
  return b
}
const u32 = (n: number) => {
  const b = Buffer.alloc(4)
  b.writeUInt32BE(n >>> 0)
  return b
}
const u64 = (n: number) => {
  const b = Buffer.alloc(8)
  b.writeBigUInt64BE(BigInt(n))
  return b
}

/** What a talker sends in one round: its rate, moved a little so the charts are not flat. */
function bytesOf(t: Talker, round: number): number {
  return Math.round(t.rate * (1 + 0.25 * Math.sin(round / 2 + t.dport)))
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

/** IPFIX: a template and one data set with a record for each talker, once a second. */
export async function sendIpfix(port: number, rounds: number): Promise<void> {
  const fields: [number, number][] = [
    [8, 4], // sourceIPv4Address
    [12, 4], // destinationIPv4Address
    [7, 2], // sourceTransportPort
    [11, 2], // destinationTransportPort
    [4, 1], // protocolIdentifier
    [1, 8], // octetDeltaCount
    [2, 8], // packetDeltaCount
    [10, 4], // ingressInterface
    [14, 4], // egressInterface
  ]
  const template = Buffer.concat([
    u16(256),
    u16(fields.length),
    ...fields.map(([id, len]) => Buffer.concat([u16(id), u16(len)])),
  ])
  const templateSet = Buffer.concat([u16(2), u16(4 + template.length), template])
  for (let round = 0; round < rounds; round++) {
    const records = TALKERS.map((t) => {
      const bytes = bytesOf(t, round)
      return Buffer.concat([
        ip(t.src),
        ip(t.dst),
        u16(40000 + round),
        u16(t.dport),
        Buffer.from([t.proto]),
        u64(bytes),
        u64(Math.max(1, Math.round(bytes / 900))),
        u32(3),
        u32(4),
      ])
    })
    const data = Buffer.concat(records)
    const dataSet = Buffer.concat([u16(256), u16(4 + data.length), data])
    const body = Buffer.concat([templateSet, dataSet])
    const message = Buffer.concat([
      u16(10),
      u16(16 + body.length),
      u32(Math.floor(Date.now() / 1000)),
      u32(round),
      u32(1),
      body,
    ])
    await send(port, message)
    await sleep(1000)
  }
}

/** An sFlow flow sample for one sampled packet of a talker. */
function flowSample(t: Talker, rate: number, seq: number, frame: number): Buffer {
  const l4 = Buffer.concat([u16(40000 + (seq % 2000)), u16(t.dport), Buffer.alloc(16)])
  const header = Buffer.concat([
    Buffer.alloc(12),
    Buffer.from([0x08, 0x00]),
    Buffer.from([0x45, 0, 0, 100, 0, 1, 0, 0, 64, t.proto, 0, 0]),
    ip(t.src),
    ip(t.dst),
    l4,
  ])
  const raw = Buffer.concat([u32(1), u32(frame), u32(0), u32(header.length), header])
  const record = Buffer.concat([u32(1), u32(raw.length), raw])
  const body = Buffer.concat([
    u32(seq),
    u32(3),
    u32(rate),
    u32(seq * rate),
    u32(0),
    u32(3), // input interface
    u32(4), // output interface
    u32(1),
    record,
  ])
  return Buffer.concat([u32(1), u32(body.length), body])
}

/** An sFlow counter sample for interface 3, with the octets it counted so far. */
function counterSample(seq: number, inOctets: number, outOctets: number): Buffer {
  const counters = Buffer.concat([
    u32(3),
    u32(6),
    u64(1_000_000_000),
    u32(1),
    u32(3),
    u64(inOctets),
    Buffer.alloc(24),
    u64(outOctets),
    Buffer.alloc(24),
  ])
  const record = Buffer.concat([u32(1), u32(counters.length), counters])
  const body = Buffer.concat([u32(seq), u32(3), u32(1), record])
  return Buffer.concat([u32(2), u32(body.length), body])
}

/** sFlow: samples of one packet in 100, and a counter sample, once a second. */
export async function sendSflow(port: number, rounds: number): Promise<void> {
  const rate = 100
  let seq = 0
  let datagram = 0
  let inOctets = 5_000_000_000
  let outOctets = 2_000_000_000
  for (let round = 0; round < rounds; round++) {
    const samples: Buffer[] = []
    let carried = 0
    for (const t of TALKERS) {
      const bytes = bytesOf(t, round)
      carried += bytes
      const frame = t.proto === 6 && t.dport === 443 ? 1400 : 600
      const n = Math.max(1, Math.round(bytes / (rate * frame)))
      for (let i = 0; i < n; i++) samples.push(flowSample(t, rate, ++seq, frame))
    }
    inOctets += carried
    outOctets += Math.round(carried / 3)
    samples.push(counterSample(++seq, inOctets, outOctets))
    // A datagram holds a handful of samples.
    for (let i = 0; i < samples.length; i += 8) {
      const chunk = samples.slice(i, i + 8)
      const head = Buffer.concat([
        u32(5),
        u32(1),
        ip('192.0.2.254'),
        u32(0),
        u32(++datagram),
        u32(Date.now() % 1_000_000),
        u32(chunk.length),
      ])
      await send(port, Buffer.concat([head, ...chunk]))
    }
    await sleep(1000)
  }
}
