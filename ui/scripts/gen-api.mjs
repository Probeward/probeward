// Regenerates src/api/schema.d.ts from the OpenAPI document the server prints.
import { execFileSync } from 'node:child_process'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const ui = resolve(import.meta.dirname, '..')
const root = resolve(ui, '..')
const doc = execFileSync('cargo', ['run', '-q', '-p', 'probeward-server', '--', 'openapi'], {
  cwd: root,
  encoding: 'utf8',
  maxBuffer: 64 * 1024 * 1024,
})
const dir = mkdtempSync(join(tmpdir(), 'probeward-openapi-'))
try {
  const file = join(dir, 'openapi.json')
  writeFileSync(file, doc)
  execFileSync('pnpm', ['exec', 'openapi-typescript', file, '-o', 'src/api/schema.d.ts'], {
    cwd: ui,
    stdio: 'inherit',
  })
  execFileSync('pnpm', ['exec', 'prettier', '--write', 'src/api/schema.d.ts'], {
    cwd: ui,
    stdio: 'inherit',
  })
} finally {
  rmSync(dir, { recursive: true, force: true })
}
