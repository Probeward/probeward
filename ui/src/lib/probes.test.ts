import { describe, expect, it } from 'vitest'
import { connectionView, linuxInstallCommand, probeInstallerUrl } from './probes'

describe('connectionView', () => {
  it('shows nothing for the local probe', () => {
    expect(connectionView('local')).toBeNull()
  })

  it('shows a lost probe as unknown, never down', () => {
    expect(connectionView('disconnected')).toEqual({ level: 'unknown', label: 'Not reporting' })
    expect(connectionView('not_paired')?.level).toBe('unknown')
  })

  it('marks refusal and revocation as a failure', () => {
    expect(connectionView('refused')?.level).toBe('failure')
    expect(connectionView('revoked')?.label).toBe('Revoked')
    expect(connectionView('connected')?.level).toBe('up')
  })
})

describe('the probe installer command', () => {
  it('takes the installer of the release the core runs', () => {
    expect(probeInstallerUrl('0.3.0')).toBe(
      'https://github.com/Probeward/probeward/releases/download/v0.3.0/install-probe.sh',
    )
    expect(probeInstallerUrl('0.3.0-rc.1')).toContain('/download/v0.3.0-rc.1/')
  })

  it('takes the edge installer for a build of the main branch', () => {
    expect(probeInstallerUrl('0.3.0-dev.412')).toBe(
      'https://github.com/Probeward/probeward/releases/download/edge/install-probe.sh',
    )
  })

  it('names the listener on the host the page was opened at, and the token', () => {
    const command = linuxInstallCommand('0.3.0', 'monitor.example.org', 'PWP1-abc-def')
    expect(command).toContain('--core monitor.example.org:8443 --token PWP1-abc-def')
    expect(command).toContain('| sudo sh -s --')
  })

  it('puts an IPv6 address in brackets once', () => {
    expect(linuxInstallCommand('0.3.0', '2001:db8::1', 't')).toContain('--core [2001:db8::1]:8443')
    expect(linuxInstallCommand('0.3.0', '[2001:db8::1]', 't')).toContain(
      '--core [2001:db8::1]:8443',
    )
  })
})
