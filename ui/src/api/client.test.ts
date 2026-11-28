import { afterEach, describe, expect, it, vi } from 'vitest'
import { api, ApiError, buildQuery, fillPath, setUnauthenticatedHandler } from './client'

function respond(status: number, body?: unknown) {
  const fn = vi.fn(
    async () => new Response(body === undefined ? null : JSON.stringify(body), { status }),
  )
  vi.stubGlobal('fetch', fn)
  return fn
}

afterEach(() => {
  vi.unstubAllGlobals()
  setUnauthenticatedHandler(null)
})

describe('request building', () => {
  it('fills and escapes path parameters', () => {
    expect(fillPath('/api/v1/nodes/{kind}/{id}', { kind: 'group', id: 'a b' })).toBe(
      '/api/v1/nodes/group/a%20b',
    )
    expect(() => fillPath('/api/v1/x/{id}', {})).toThrow(/id/)
  })
  it('builds a query string and leaves out empty values', () => {
    expect(buildQuery({ a: 1, b: undefined, c: '', d: null, e: 'x y', f: false })).toBe(
      '?a=1&e=x+y&f=false',
    )
    expect(buildQuery(undefined)).toBe('')
  })
})

describe('api calls', () => {
  it('sends the cookie, and no CSRF header on a GET', async () => {
    const fetch = respond(200, { revision: 1 })
    await api.get('/api/v1/tree')
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe('/api/v1/tree')
    expect(init.credentials).toBe('include')
    expect((init.headers as Record<string, string>)['X-Probeward-CSRF']).toBeUndefined()
  })

  it('sends the CSRF header on every call that is not a GET', async () => {
    const fetch = respond(200, {})
    await api.post('/api/v1/auth/logout', undefined)
    await api.patch('/api/v1/settings', { raw_retention_days: 10 })
    await api.delete('/api/v1/dependencies/{id}', { path: { id: 'd' } })
    await api.put(
      '/api/v1/devices/{id}/master-check',
      { version: 1, sensor_id: null },
      { path: { id: 'd' } },
    )
    for (const call of fetch.mock.calls as unknown as [string, RequestInit][]) {
      expect((call[1].headers as Record<string, string>)['X-Probeward-CSRF']).toBe('1')
    }
    const patch = fetch.mock.calls[1] as unknown as [string, RequestInit]
    expect(patch[1].body).toBe(JSON.stringify({ raw_retention_days: 10 }))
    expect((patch[1].headers as Record<string, string>)['Content-Type']).toBe('application/json')
  })

  it('returns undefined for an empty success', async () => {
    respond(204)
    await expect(
      api.delete('/api/v1/credentials/{id}', { path: { id: 'c' } }),
    ).resolves.toBeUndefined()
  })
})

describe('error mapping', () => {
  it('turns the error body into a typed error', async () => {
    respond(400, {
      error: {
        code: 'validation_failed',
        message: '2 fields are invalid',
        fields: [
          { field: 'name', message: 'must not be empty' },
          { field: 'params.port', message: 'must be at most 65535' },
        ],
      },
    })
    const err = await api
      .post('/api/v1/groups', { name: '', parent: { type: 'probe', id: 'p' } })
      .catch((e) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect(err.status).toBe(400)
    expect(err.code).toBe('validation_failed')
    expect(err.fieldMessage('params.port')).toBe('must be at most 65535')
    expect(err.fieldMessage('nope')).toBeUndefined()
  })

  it('says a version conflict means someone else changed it', async () => {
    respond(409, { error: { code: 'version_conflict', message: 'stale', current_version: 7 } })
    const err = await api
      .patch('/api/v1/groups/{id}', { version: 1, name: 'x' }, { path: { id: 'g' } })
      .catch((e) => e)
    expect(err.isVersionConflict).toBe(true)
    expect(err.message).toMatch(/changed by someone else/i)
    expect(err.message).toMatch(/reload/i)
    expect(err.detail.current_version).toBe(7)
  })

  it('keeps the cycle of a dependency error', async () => {
    respond(422, {
      error: {
        code: 'dependency_cycle',
        message: 'that would create a cycle',
        cycle: ['a', 'b', 'a'],
      },
    })
    const err = await api
      .post('/api/v1/dependencies', { dependent: { type: 'sensor', id: 'a' }, health_check: 'b' })
      .catch((e) => e)
    expect(err.detail.cycle).toEqual(['a', 'b', 'a'])
    expect(err.message).toBe('that would create a cycle')
  })

  it('gives a clear message when the runtime is not attached', async () => {
    respond(503, {
      error: { code: 'runtime_unavailable', message: 'the monitoring runtime is not running' },
    })
    const err = await api
      .post('/api/v1/sensors/{id}/scan-now', undefined, { path: { id: 's' } })
      .catch((e) => e)
    expect(err.isRuntimeUnavailable).toBe(true)
    expect(err.message).toMatch(/runtime is not running/)
    expect(err.message).toMatch(/control is unavailable/)
  })

  it('explains a 403 even without a body', async () => {
    respond(403)
    const err = await api.get('/api/v1/audit').catch((e) => e)
    expect(err.isForbidden).toBe(true)
    expect(err.message).toMatch(/role/)
  })

  it('reports an unreachable server', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => Promise.reject(new TypeError('Failed to fetch'))),
    )
    const err = await api.get('/api/v1/tree').catch((e) => e)
    expect(err.status).toBe(0)
    expect(err.code).toBe('network')
    expect(err.message).toMatch(/could not be reached/)
  })

  it('survives an error body that is not JSON', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('<html>bad gateway</html>', { status: 502 })),
    )
    const err = await api.get('/api/v1/tree').catch((e) => e)
    expect(err.status).toBe(502)
    expect(err.message).toMatch(/502/)
  })
})

describe('401 handling', () => {
  it('sends the user to log in, remembering where they were', async () => {
    const handler = vi.fn()
    setUnauthenticatedHandler(handler)
    respond(401, { error: { code: 'unauthenticated', message: 'log in first' } })
    window.history.pushState({}, '', '/devices/abc?tab=x')
    await api.get('/api/v1/tree').catch(() => undefined)
    expect(handler).toHaveBeenCalledWith('/devices/abc?tab=x')
  })

  it('does not redirect for the login call itself', async () => {
    const handler = vi.fn()
    setUnauthenticatedHandler(handler)
    respond(401, { error: { code: 'unauthenticated', message: 'wrong username or password' } })
    const err = await api
      .post('/api/v1/auth/login', { username: 'a', password: 'b' })
      .catch((e) => e)
    expect(handler).not.toHaveBeenCalled()
    expect(err.isUnauthenticated).toBe(true)
  })
})
