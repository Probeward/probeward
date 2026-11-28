import { describe, expect, it } from 'vitest'
import { powershellQuote, pushExamples, shellQuote, tokenExample } from './pushExamples'

const URL = 'https://mon.example.org/api/v1/push/pwp_abc-DEF_123'

describe('push examples', () => {
  it('quotes values for each shell', () => {
    expect(shellQuote("it's")).toBe(`'it'\\''s'`)
    expect(powershellQuote("it's")).toBe("'it''s'")
  })

  it('has a curl JSON, a curl query and a PowerShell example, each with the URL', () => {
    const ex = pushExamples(URL)
    expect(ex.map((e) => e.id)).toEqual(['curl-json', 'curl-get', 'powershell'])
    for (const e of ex) expect(e.text).toContain(URL)
    expect(ex[0]!.text).toContain('-X POST')
    expect(ex[1]!.text).toContain('-G')
    expect(ex[2]!.text).toContain('Invoke-RestMethod')
  })

  it('shows a token example that sends the bearer header', () => {
    const t = tokenExample('https://mon.example.org', 'pwt_secret')
    expect(t).toContain("'Authorization: Bearer pwt_secret'")
    expect(t).toContain('https://mon.example.org/api/v1/tree')
  })
})
