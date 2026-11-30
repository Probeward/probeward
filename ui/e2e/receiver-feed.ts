/**
 * Sends SNMP traps and syslog messages to the receivers of the e2e runtime server, for the
 * pictures of the `snmp_trap` and `syslog` sensors. Everything is sent from the loopback address,
 * which is the address of the device the sensors watch, to the unprivileged ports the harness
 * gave the receivers. Nothing here names a lab machine: the addresses inside the messages are in
 * the documentation ranges.
 */
import { createSocket } from 'node:dgram'

export function send(port: number, data: Buffer): Promise<void> {
  return new Promise((ok, fail) => {
    const s = createSocket('udp4')
    s.send(data, port, '127.0.0.1', (e) => {
      s.close()
      if (e) fail(e)
      else ok()
    })
  })
}

export async function sendSyslog(port: number, lines: string[]): Promise<void> {
  for (const l of lines) {
    await send(port, Buffer.from(l))
    // Datagrams from one socket per message arrive in order on the loopback, but a short pause
    // keeps the order of the list in the picture certain.
    await new Promise((r) => setTimeout(r, 40))
  }
}

// BER, just enough for an SNMPv2c trap.
function tlv(tag: number, body: Buffer): Buffer {
  const len =
    body.length < 128 ? Buffer.from([body.length]) : Buffer.from([0x81, body.length & 0xff])
  return Buffer.concat([Buffer.from([tag]), len, body])
}

function int(n: number): Buffer {
  const bytes: number[] = []
  let v = n
  do {
    bytes.unshift(v & 0xff)
    v = Math.floor(v / 256)
  } while (v > 0)
  if (bytes[0]! & 0x80) bytes.unshift(0)
  return tlv(0x02, Buffer.from(bytes))
}

function oid(dotted: string): Buffer {
  const a = dotted.split('.').map(Number)
  const body = [a[0]! * 40 + a[1]!]
  for (const n of a.slice(2)) {
    const chunk = [n & 0x7f]
    for (let v = n >> 7; v > 0; v >>= 7) chunk.unshift((v & 0x7f) | 0x80)
    body.push(...chunk)
  }
  return tlv(0x06, Buffer.from(body))
}

export type TrapValue = { int: number } | { text: string } | { oid: string }

function value(v: TrapValue): Buffer {
  if ('int' in v) return int(v.int)
  if ('text' in v) return tlv(0x04, Buffer.from(v.text))
  return oid(v.oid)
}

export interface Trap {
  /** snmpTrapOID.0 */
  oid: string
  varbinds?: [string, TrapValue][]
}

export async function sendTrap(port: number, trap: Trap, requestId = 1): Promise<void> {
  const binding = (o: string, v: Buffer) => tlv(0x30, Buffer.concat([oid(o), v]))
  const bindings = [
    binding('1.3.6.1.2.1.1.3.0', tlv(0x43, Buffer.from([0x00, 0x98, 0x96, 0x80]))),
    binding('1.3.6.1.6.3.1.1.4.1.0', oid(trap.oid)),
    ...(trap.varbinds ?? []).map(([o, v]) => binding(o, value(v))),
  ]
  const pdu = tlv(
    0xa7,
    Buffer.concat([int(requestId), int(0), int(0), tlv(0x30, Buffer.concat(bindings))]),
  )
  // The community is a word the receiver reads and discards.
  const message = tlv(0x30, Buffer.concat([int(1), tlv(0x04, Buffer.from('public')), pdu]))
  await send(port, message)
  await new Promise((r) => setTimeout(r, 40))
}

/** The standard trap OIDs the pictures use. */
export const LINK_DOWN = '1.3.6.1.6.3.1.1.5.3'
export const LINK_UP = '1.3.6.1.6.3.1.1.5.4'
export const IF_INDEX = '1.3.6.1.2.1.2.2.1.1'
export const IF_ADMIN_STATUS = '1.3.6.1.2.1.2.2.1.7'
export const IF_OPER_STATUS = '1.3.6.1.2.1.2.2.1.8'
export const IF_DESCR = '1.3.6.1.2.1.2.2.1.2'
