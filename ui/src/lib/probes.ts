import type { ProbeConnection } from '@/api/types'
import type { Level } from './status'

/**
 * How a remote probe's connection is shown. A probe that is not reporting leaves its sensors
 * unknown, not down, so the badge uses the same level. The local probe has no badge.
 */
export function connectionView(c: ProbeConnection): { level: Level; label: string } | null {
  switch (c) {
    // A probe shown only as the path to a branch: its connection is not the caller's business.
    case 'hidden':
    case 'local':
      return null
    case 'connected':
      return { level: 'up', label: 'Connected' }
    case 'disconnected':
      return { level: 'unknown', label: 'Not reporting' }
    case 'not_paired':
      return { level: 'unknown', label: 'Waiting to pair' }
    case 'refused':
      return { level: 'failure', label: 'Refused' }
    case 'revoked':
      return { level: 'failure', label: 'Revoked' }
  }
}

const RELEASES = 'https://github.com/Probeward/probeward/releases'

/**
 * Where the probe installer of this core's own version is: a probe should start out as the
 * version of the core it pairs with. A build of the main branch (0.3.0-dev.412) is published as
 * the rolling `edge` release, anything else under its tag.
 */
export function probeInstallerUrl(coreVersion: string): string {
  return /-dev\.\d+$/.test(coreVersion)
    ? `${RELEASES}/download/edge/install-probe.sh`
    : `${RELEASES}/download/v${coreVersion}/install-probe.sh`
}

/**
 * The command that installs a Linux probe and pairs it. The listener's address is a guess: the
 * host this page was opened at and the default port, which the dialog says beside it.
 */
export function linuxInstallCommand(coreVersion: string, host: string, token: string): string {
  // An IPv6 address needs its brackets before a port.
  const address = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host
  return [
    `curl -fsSL ${probeInstallerUrl(coreVersion)} \\`,
    `  | sudo sh -s -- --core ${address}:8443 --token ${token}`,
  ].join('\n')
}
