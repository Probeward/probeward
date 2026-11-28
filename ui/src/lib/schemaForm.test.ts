import { describe, expect, it } from 'vitest'
import { buildParams, fieldsFromSchema, initialValues } from './schemaForm'

const tcp = {
  type: 'object',
  properties: { port: { type: 'integer', minimum: 1, maximum: 65535 } },
  required: ['port'],
}
const http = {
  type: 'object',
  properties: {
    credential: {
      type: 'string',
      format: 'uuid',
      description: 'A secret credential sent as a bearer token.',
    },
    expected_status: { type: 'array', items: { type: 'integer', minimum: 100, maximum: 599 } },
    path: { type: 'string', default: '/' },
    port: { type: 'integer', minimum: 1, maximum: 65535 },
    scheme: { type: 'string', enum: ['http', 'https'], default: 'https' },
    verify_tls: { type: 'boolean', default: true },
  },
  required: [],
}
const httpReal = {
  type: 'object',
  properties: {
    expected_status: { type: 'array', items: { type: 'string' }, default: ['2xx', '3xx'] },
  },
  required: [],
}

describe('fieldsFromSchema', () => {
  it('makes a required integer field with its bounds', () => {
    expect(fieldsFromSchema(tcp)).toEqual([
      expect.objectContaining({
        key: 'port',
        kind: 'integer',
        required: true,
        min: 1,
        max: 65535,
        label: 'Port',
      }),
    ])
  })

  it('maps each property type to a field kind', () => {
    const kinds = Object.fromEntries(fieldsFromSchema(http).map((f) => [f.key, f.kind]))
    expect(kinds).toEqual({
      credential: 'uuid',
      expected_status: 'integers',
      path: 'text',
      port: 'integer',
      scheme: 'select',
      verify_tls: 'boolean',
    })
  })

  it('reads a list of strings, such as status classes, as text and leaves its default out', () => {
    const fields = fieldsFromSchema(httpReal)
    expect(fields[0]!.kind).toBe('strings')
    const values = initialValues(fields)
    expect(values.expected_status).toBe('2xx, 3xx')
    expect(buildParams(fields, values)).toEqual({ params: {}, errors: {} })
    expect(buildParams(fields, { expected_status: '200, 301-302' }).params).toEqual({
      expected_status: ['200', '301-302'],
    })
  })

  it('reads the schema the server publishes: optional types and shared enums', () => {
    const fields = fieldsFromSchema({
      $defs: { Scheme: { enum: ['http', 'https'], type: 'string' } },
      type: 'object',
      properties: {
        port: { default: null, type: ['integer', 'null'], minimum: 0, maximum: 65535 },
        scheme: { $ref: '#/$defs/Scheme', default: 'http' },
      },
    })
    const port = fields.find((f) => f.key === 'port')!
    const scheme = fields.find((f) => f.key === 'scheme')!
    expect(port.kind).toBe('integer')
    expect(scheme).toEqual(
      expect.objectContaining({ kind: 'select', options: ['http', 'https'], default: 'http' }),
    )
    expect(buildParams(fields, { port: '8080', scheme: 'http' }).params).toEqual({ port: 8080 })
  })

  it('keeps enum options and defaults', () => {
    const scheme = fieldsFromSchema(http).find((f) => f.key === 'scheme')!
    expect(scheme.options).toEqual(['http', 'https'])
    expect(scheme.default).toBe('https')
  })

  it('puts required fields first and humanises names', () => {
    const f = fieldsFromSchema({
      type: 'object',
      properties: { b_field: { type: 'string' }, a_key: { type: 'string' } },
      required: ['a_key'],
    })
    expect(f.map((x) => x.key)).toEqual(['a_key', 'b_field'])
    expect(f[1]!.label).toBe('B field')
  })

  it('copes with a kind that has no parameters', () => {
    expect(fieldsFromSchema({ type: 'object', properties: {}, required: [] })).toEqual([])
    expect(fieldsFromSchema(undefined)).toEqual([])
  })
})

describe('initialValues and buildParams', () => {
  const fields = fieldsFromSchema(http)

  it('starts from the schema defaults', () => {
    expect(initialValues(fields)).toMatchObject({
      path: '/',
      scheme: 'https',
      verify_tls: true,
      port: '',
      credential: '',
    })
  })

  it('starts from the current parameters when editing', () => {
    const v = initialValues(fields, { port: 8443, expected_status: [200, 301], verify_tls: false })
    expect(v).toMatchObject({ port: '8443', expected_status: '200, 301', verify_tls: false })
  })

  it('leaves out fields at their default so the sensor default applies', () => {
    const { params, errors } = buildParams(fields, initialValues(fields))
    expect(params).toEqual({})
    expect(errors).toEqual({})
  })

  it('includes what the user changed, as the right types', () => {
    const v = initialValues(fields)
    v.port = '8443'
    v.scheme = 'http'
    v.verify_tls = false
    v.expected_status = '200, 204'
    v.path = '/health'
    const { params, errors } = buildParams(fields, v)
    expect(errors).toEqual({})
    expect(params).toEqual({
      port: 8443,
      scheme: 'http',
      verify_tls: false,
      expected_status: [200, 204],
      path: '/health',
    })
  })

  it('requires required fields', () => {
    const f = fieldsFromSchema(tcp)
    expect(buildParams(f, initialValues(f)).errors).toEqual({ port: 'This field is required.' })
  })

  it('checks numbers and their range', () => {
    const f = fieldsFromSchema(tcp)
    expect(buildParams(f, { port: 'abc' }).errors.port).toMatch(/whole number/)
    expect(buildParams(f, { port: '1.5' }).errors.port).toMatch(/whole number/)
    expect(buildParams(f, { port: '0' }).errors.port).toMatch(/at least 1/)
    expect(buildParams(f, { port: '70000' }).errors.port).toMatch(/at most 65535/)
    expect(buildParams(f, { port: '443' })).toEqual({ params: { port: 443 }, errors: {} })
  })

  it('checks a list of numbers', () => {
    const f = fieldsFromSchema(http)
    const v = initialValues(f)
    v.expected_status = '200, abc'
    expect(buildParams(f, v).errors.expected_status).toMatch(/whole numbers/)
  })
})
