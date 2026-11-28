import { describe, expect, it } from 'vitest'
import type { Grant } from '@/api/types'
import { grantSourceText, grantTarget, tokenReach, viaText } from './grants'
import { ssoErrorMessage, startUrl } from './sso'

const grant = (over: Partial<Grant> = {}): Grant =>
  ({
    id: 'g1',
    user_id: 'u1',
    node: { kind: 'group', id: 'oslo' },
    node_name: 'Oslo',
    role: 'operator',
    source: 'manual',
    ...over,
  }) as Grant

describe('grants', () => {
  it('links a grant to its node, but not the root', () => {
    expect(grantTarget(grant())).toEqual({ name: 'group', params: { id: 'oslo' } })
    expect(grantTarget(grant({ node: { kind: 'root', id: null } }))).toBeNull()
  })

  it('says where a grant came from', () => {
    expect(grantSourceText(grant())).toMatch(/administrator/)
    expect(grantSourceText(grant({ source: 'oidc', oidc_group: 'noc' }))).toMatch(/group noc/)
    expect(grantSourceText(grant({ source: 'global' }))).toMatch(/global role/)
  })

  it('tells inherited grants from ones given on the node', () => {
    expect(viaText({ grant: grant(), inherited: true })).toBe('inherited from Oslo')
    expect(viaText({ grant: grant({ node: { kind: 'root', id: null } }), inherited: true })).toBe(
      'inherited from the whole tree',
    )
    expect(viaText({ grant: grant(), inherited: false })).toBe('granted here')
  })

  it('describes where a token works without naming nodes the viewer cannot see', () => {
    const names = (_kind: string, id: string) => (id === 'oslo' ? 'Oslo' : null)
    expect(tokenReach({ scope: { kind: 'all' } }, names)).toBe('everything its owner can reach')
    expect(tokenReach({ scope: { kind: 'group', id: 'oslo' }, actions: ['read'] }, names)).toBe(
      'Oslo and below, only see',
    )
    expect(tokenReach({ scope: { kind: 'device', id: 'x' } }, names)).toBe(
      'a device you cannot see and below',
    )
    expect(tokenReach({ scope: { kind: 'gone' } }, names)).toMatch(/deleted/)
  })
})

describe('single sign-on on the login page', () => {
  it('carries the page to return to', () => {
    expect(startUrl('/api/v1/auth/oidc/start', null)).toBe('/api/v1/auth/oidc/start')
    expect(startUrl('/api/v1/auth/oidc/start', '/device/1?x=1')).toBe(
      '/api/v1/auth/oidc/start?next=%2Fdevice%2F1%3Fx%3D1',
    )
  })

  it('turns refusal codes into sentences and keeps token detail for the audit log', () => {
    expect(ssoErrorMessage('provider_unavailable')).toMatch(/break-glass/)
    expect(ssoErrorMessage('not_provisioned')).toMatch(/no Probeward account/)
    expect(ssoErrorMessage('bad_signature')).toMatch(/audit record/)
    expect(ssoErrorMessage('<script>')).not.toContain('<script>')
  })
})
