/**
 * The one fetch wrapper. Calls are typed from the generated OpenAPI description: the path
 * picks the operation, and the request body and success body come from its schema.
 *
 * - The session cookie travels with every call (`credentials: 'include'`).
 * - Every call that is not a GET carries `X-Probeward-CSRF`.
 * - Error bodies `{ error: { code, message, fields } }` become an {@link ApiError}.
 * - A 401 on anything but the login calls tells the router to go to the login page.
 */
import type { paths } from './schema'

type Method = 'get' | 'post' | 'put' | 'patch' | 'delete'

type Op<P extends keyof paths, M extends Method> = paths[P] extends { [K in M]: infer O }
  ? O
  : never

type SuccessBody<O> = O extends { responses: infer R }
  ? {
      [K in keyof R]: K extends 200 | 201 | 202 | 204
        ? R[K] extends { content: { 'application/json': infer B } }
          ? B
          : void
        : never
    }[keyof R]
  : never

type RequestBody<O> = O extends { requestBody: { content: { 'application/json': infer B } } }
  ? B
  : undefined

export type Response<P extends keyof paths, M extends Method> = SuccessBody<Op<P, M>>
export type Body<P extends keyof paths, M extends Method> = RequestBody<Op<P, M>>

type Primitive = string | number | boolean | undefined | null
export interface CallOptions {
  /** Values for `{name}` placeholders in the path. */
  path?: Record<string, string>
  query?: Record<string, Primitive>
  signal?: AbortSignal
}

export interface FieldError {
  field: string
  message: string
}

export interface ErrorDetail {
  code: string
  message: string
  fields?: FieldError[]
  current_version?: number
  cycle?: string[]
  usage?: { object_type: string; object_id?: string | null; name: string; field: string }[]
  retry_after_secs?: number
}

/** A failed API call, with the server's error body when there was one. */
export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly fields: FieldError[]
  readonly detail: ErrorDetail | null

  constructor(status: number, detail: ErrorDetail | null, fallback?: string) {
    super(ApiError.describe(status, detail, fallback))
    this.name = 'ApiError'
    this.status = status
    this.detail = detail
    this.code = detail?.code ?? (status === 0 ? 'network' : `http_${status}`)
    this.fields = detail?.fields ?? []
  }

  private static describe(status: number, detail: ErrorDetail | null, fallback?: string): string {
    if (detail?.code === 'version_conflict') {
      return 'This was changed by someone else. Reload and try again.'
    }
    if (detail?.code === 'runtime_unavailable') {
      return (
        'The monitoring runtime is not running, so this control is unavailable. ' +
        (detail.message || '')
      ).trim()
    }
    if (detail?.message) return detail.message
    if (status === 0) return 'The server could not be reached.'
    if (status === 403) return 'Your role does not allow this.'
    return fallback ?? `The request failed (HTTP ${status}).`
  }

  get isVersionConflict(): boolean {
    return this.status === 409 && this.code === 'version_conflict'
  }
  get isUnauthenticated(): boolean {
    return this.status === 401
  }
  get isForbidden(): boolean {
    return this.status === 403
  }
  get isRuntimeUnavailable(): boolean {
    return this.status === 503
  }
  get isNotFound(): boolean {
    return this.status === 404
  }

  /** The message for one form field, if the server named it. */
  fieldMessage(field: string): string | undefined {
    return this.fields.find((f) => f.field === field)?.message
  }
}

type UnauthenticatedHandler = (target: string) => void
let onUnauthenticated: UnauthenticatedHandler | null = null

/** The router registers this so a 401 anywhere sends the user to the login page. */
export function setUnauthenticatedHandler(fn: UnauthenticatedHandler | null): void {
  onUnauthenticated = fn
}

const NO_REDIRECT = ['/api/v1/auth/login', '/api/v1/auth/session', '/api/v1/setup']

export function fillPath(template: string, params: Record<string, string> | undefined): string {
  return template.replace(/\{(\w+)\}/g, (_, name: string) => {
    const v = params?.[name]
    if (v === undefined) throw new Error(`missing path parameter ${name} for ${template}`)
    return encodeURIComponent(v)
  })
}

export function buildQuery(query: Record<string, Primitive> | undefined): string {
  if (!query) return ''
  const sp = new URLSearchParams()
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined || v === null || v === '') continue
    sp.set(k, String(v))
  }
  const s = sp.toString()
  return s ? `?${s}` : ''
}

async function parseError(res: globalThis.Response): Promise<ErrorDetail | null> {
  try {
    const body = (await res.json()) as { error?: ErrorDetail }
    return body.error ?? null
  } catch {
    return null
  }
}

export async function call<P extends keyof paths, M extends Method>(
  method: M,
  template: P,
  body?: Body<P, M>,
  opts: CallOptions = {},
): Promise<Response<P, M>> {
  const url = fillPath(template as string, opts.path) + buildQuery(opts.query)
  const headers: Record<string, string> = { Accept: 'application/json' }
  const init: RequestInit = {
    method: method.toUpperCase(),
    credentials: 'include',
    headers,
    signal: opts.signal,
  }
  if (method !== 'get') {
    headers['X-Probeward-CSRF'] = '1'
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json'
      init.body = JSON.stringify(body)
    }
  }
  let res: globalThis.Response
  try {
    res = await fetch(url, init)
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') throw e
    throw new ApiError(0, null)
  }
  if (!res.ok) {
    const detail = await parseError(res)
    const err = new ApiError(res.status, detail)
    if (res.status === 401 && !NO_REDIRECT.includes(template as string)) {
      onUnauthenticated?.(currentTarget())
    }
    throw err
  }
  if (res.status === 204) return undefined as Response<P, M>
  const text = await res.text()
  return (text ? JSON.parse(text) : undefined) as Response<P, M>
}

function currentTarget(): string {
  return window.location.pathname + window.location.search
}

type NoBody<M extends Method, P extends keyof paths> = Body<P, M> extends undefined ? true : false

export const api = {
  get<P extends keyof paths>(path: P, opts?: CallOptions) {
    return call('get', path, undefined as Body<P, 'get'>, opts)
  },
  post<P extends keyof paths>(
    path: P,
    ...args: NoBody<'post', P> extends true
      ? [body?: undefined, opts?: CallOptions]
      : [body: Body<P, 'post'>, opts?: CallOptions]
  ) {
    return call('post', path, args[0] as Body<P, 'post'>, args[1])
  },
  put<P extends keyof paths>(path: P, body: Body<P, 'put'>, opts?: CallOptions) {
    return call('put', path, body, opts)
  },
  patch<P extends keyof paths>(path: P, body: Body<P, 'patch'>, opts?: CallOptions) {
    return call('patch', path, body, opts)
  },
  delete<P extends keyof paths>(path: P, opts?: CallOptions) {
    return call('delete', path, undefined as Body<P, 'delete'>, opts)
  },
}
