/** The commands shown once with a push sensor's URL. Pure, so they can be tested. */

export interface PushExample {
  id: string
  title: string
  note: string
  text: string
}

/** Single-quote a value for a POSIX shell. */
export function shellQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`
}

/** Single-quote a value for PowerShell, where a quote is doubled. */
export function powershellQuote(s: string): string {
  return `'${s.replace(/'/g, "''")}'`
}

export function pushExamples(url: string): PushExample[] {
  return [
    {
      id: 'curl-json',
      title: 'curl: JSON report',
      note: 'Status is ok, warning or down. Every member is optional; each value becomes a channel.',
      text: `curl -fsS -X POST -H 'Content-Type: application/json' \\\n  -d '{"status":"ok","message":"backup finished","values":{"duration_s":42.5,"size_mb":1280}}' \\\n  ${shellQuote(url)}`,
    },
    {
      id: 'curl-get',
      title: 'curl: the simplest cron job',
      note: 'A GET with query parameters. Every parameter except status and message is a numeric value.',
      text: `curl -fsS -G ${shellQuote(url)} \\\n  --data-urlencode 'status=ok' --data-urlencode 'message=backup finished' \\\n  --data-urlencode 'duration_s=42.5'`,
    },
    {
      id: 'powershell',
      title: 'PowerShell',
      note: 'Works in Windows PowerShell 5.1 and in PowerShell 7.',
      text: `$body = @{ status = 'ok'; message = 'backup finished'; values = @{ duration_s = 42.5 } } | ConvertTo-Json\nInvoke-RestMethod -Method Post -Uri ${powershellQuote(url)} \`\n  -ContentType 'application/json' -Body $body`,
    },
  ]
}

/** One example for an API token, shown once next to the token. */
export function tokenExample(origin: string, token: string): string {
  return `curl -fsS -H ${shellQuote(`Authorization: Bearer ${token}`)} \\\n  ${shellQuote(`${origin}/api/v1/tree`)}`
}
