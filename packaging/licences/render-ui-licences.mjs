// Turn the output of `pnpm licenses list --prod --json` into plain text for the licence file:
// the packages under each licence, then the licence texts the packages carry, each text once with
// the packages that carry it. Run it in the UI build, where node_modules is installed.
// Usage: node render-ui-licences.mjs ui-licences.json
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'

const path = process.argv[2]
if (!path) {
  console.error('usage: render-ui-licences.mjs ui-licences.json')
  process.exit(2)
}

const byLicence = JSON.parse(readFileSync(path, 'utf8'))
const out = []
out.push('THIRD-PARTY LICENCES: WEB UI')
out.push('============================')
out.push('')
out.push('The web interface embedded in the binary bundles the production dependencies below, each')
out.push('under the licence shown. The list comes from pnpm and the UI lock file; the texts that')
out.push('follow are the licence files the packages carry.')
out.push('')

const texts = new Map() // licence file text -> Set of "name version"
const noText = []

for (const licence of Object.keys(byLicence).sort()) {
  const packages = byLicence[licence]
  out.push(`${licence}: ${packages.length} package(s)`)
  const lines = []
  for (const p of packages) {
    const versions = [...(p.versions ?? [])].sort().join(', ')
    const author = p.author ? `, ${p.author}` : ''
    lines.push(`  ${p.name} ${versions}${author}`)
    let found = false
    for (const dir of p.paths ?? []) {
      let entries = []
      try {
        entries = readdirSync(dir)
      } catch {
        continue
      }
      for (const name of entries.sort()) {
        if (!/^(licen[cs]e|copying|notice)(\.|$|-)/i.test(name)) continue
        let text
        try {
          text = readFileSync(join(dir, name), 'utf8').trim()
        } catch {
          continue
        }
        if (!text) continue
        if (!texts.has(text)) texts.set(text, new Set())
        texts.get(text).add(`${p.name} ${versions}`)
        found = true
      }
    }
    if (!found) noText.push(`${p.name} ${versions} (${licence})`)
  }
  lines.sort()
  out.push(...lines)
  out.push('')
}

out.push('Licence texts of the web interface packages')
out.push('-------------------------------------------')
for (const [text, users] of [...texts.entries()].sort((a, b) => [...a[1]][0].localeCompare([...b[1]][0]))) {
  out.push('')
  out.push('================================================================================')
  out.push('Used by:')
  for (const u of [...users].sort()) out.push(`  ${u}`)
  out.push('')
  out.push(text)
}
if (noText.length > 0) {
  out.push('')
  out.push('Packages that carry no licence file; their licence is the one named above:')
  for (const n of noText.sort()) out.push(`  ${n}`)
}

process.stdout.write(out.join('\n') + '\n')
