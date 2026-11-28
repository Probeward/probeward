import { describe, expect, it } from 'vitest'
import { actionsFor } from './nodeActions'
import {
  exportQuery,
  historyLossLine,
  readChosen,
  showValue,
  summaryLine,
  type Plan,
} from './configFiles'

function plan(over: Partial<Plan> = {}): Plan {
  return {
    plan_id: 'x',
    revision: 1,
    applicable: true,
    options: { prune: false, clone: false },
    summary: {
      sensor: { created: 2, changed: 1, moved: 0, renamed: 0, removed: 0, unchanged: 5 },
      group: { created: 1, changed: 0, moved: 0, renamed: 1, removed: 0, unchanged: 0 },
    },
    items: [],
    requirements: [],
    blocked: [],
    left_alone: {},
    history_loss: { sensors: 0, scans: 0, incidents: 0 },
    notes: [],
    ...over,
  }
}

describe('configFiles', () => {
  it('builds export links for each scope and layout', () => {
    expect(exportQuery('tree', null, 'directory')).toBe(
      '/api/v1/config/export?scope=tree&layout=directory&format=tar',
    )
    expect(exportQuery('group', 'g1', 'single')).toBe(
      '/api/v1/config/export?scope=group&layout=single&format=yaml&id=g1',
    )
  })

  it('reads yaml files from a folder choice and skips the rest', async () => {
    const file = (rel: string, text: string) => {
      const f = new File([text], rel.split('/').pop() ?? rel)
      Object.defineProperty(f, 'webkitRelativePath', { value: rel })
      return f
    }
    const r = await readChosen([
      file('cfg/probeward.yaml', 'a: 1'),
      file('cfg/sites/x/site.yaml', 'b: 2'),
      file('cfg/README.md', 'text'),
      file('cfg/.git/config', 'x'),
    ])
    expect(Object.keys(r.files).sort()).toEqual(['probeward.yaml', 'sites/x/site.yaml'])
    expect(r.skipped).toEqual(['README.md: not a YAML file'])
    expect(r.files['probeward.yaml']).toBe('a: 1')
  })

  it('says what a plan does in one line', () => {
    expect(summaryLine(plan())).toBe('3 created, 1 changed, 1 renamed')
    expect(summaryLine(plan({ summary: {} }))).toBe('Nothing to change')
  })

  it('says what history is lost', () => {
    expect(historyLossLine(plan())).toBeNull()
    expect(historyLossLine(plan({ history_loss: { sensors: 2, scans: 1200, incidents: 1 } }))).toBe(
      'The history of 2 sensors is deleted with them: 1,200 stored scan results and 1 incident.',
    )
  })

  it('shows values as a person would read them', () => {
    expect(showValue(undefined)).toBe('not set')
    expect(showValue('a')).toBe('"a"')
    expect(showValue(30)).toBe('30')
    expect(showValue([1, 2])).toBe('[1,2]')
  })

  it('offers export and import to administrators only', () => {
    const here = ['read', 'control', 'configure', 'manage'] as const
    const group = { kind: 'group', paused: false, actions: here } as const
    const root = { operator: ['read', 'configure'], admin: ['read', 'administer'] } as const
    const ids = (role: 'operator' | 'admin') => actionsFor(group, here, root[role]).map((a) => a.id)
    expect(ids('operator')).not.toContain('export')
    expect(ids('admin')).toContain('export')
    expect(ids('admin')).toContain('import')
    // A branch admin manages the branch, but files are the whole tree's.
    expect(actionsFor(group, here, []).map((a) => a.id)).not.toContain('export')
    expect(
      actionsFor({ kind: 'device', paused: false, actions: here }, here, root.admin).map(
        (a) => a.id,
      ),
    ).not.toContain('import')
  })
})
