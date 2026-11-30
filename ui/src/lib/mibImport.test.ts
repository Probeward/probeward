import { describe, expect, it } from 'vitest'
import type { MibColumn, MibScalar, MibTable } from '@/api/types'
import {
  MAX_MIB_BYTES,
  buildSelections,
  choiceProblem,
  describeSelection,
  emptyChoice,
  filterScalars,
  filterTables,
  formatBytes,
  formatUnit,
  matchesQuery,
  objectKey,
  page,
  sizeProblem,
  textColumns,
  type TableChoice,
} from './mibImport'

function scalar(name: string, over: Partial<MibScalar> = {}): MibScalar {
  return {
    module: 'EXAMPLE-MIB',
    name,
    oid: '1.3.6.1.4.1.99999.1.1',
    class: 'gauge',
    description: '',
    unit: null,
    scale: 1,
    states: [],
    ...over,
  }
}

function column(name: string, cls = 'gauge', description = ''): MibColumn {
  return {
    name,
    oid: '1.3.6.1.4.1.99999.1.10.1.2',
    class: cls,
    description,
    unit: null,
    scale: 1,
    states: [],
  }
}

function table(over: Partial<MibTable> = {}): MibTable {
  return {
    module: 'EXAMPLE-MIB',
    name: 'exProbeTable',
    row: 'exProbeEntry',
    oid: '1.3.6.1.4.1.99999.1.10',
    description: 'The probes.',
    index: ['exProbeIndex'],
    columns: [
      column('exProbeName', 'text'),
      column('exProbeValue'),
      column('exProbeState', 'state'),
    ],
    name_column: 'exProbeName',
    ...over,
  }
}

describe('formatUnit', () => {
  it('writes the scale and the unit', () => {
    expect(formatUnit('°C', 0.1)).toBe('0.1 x raw, °C')
    expect(formatUnit(null, 0.001)).toBe('0.001 x raw')
  })
  it('leaves an unscaled value to its unit', () => {
    expect(formatUnit('percent', 1)).toBe('percent')
    expect(formatUnit(undefined, 1)).toBe('')
    expect(formatUnit('  ', 1)).toBe('')
  })
})

describe('size', () => {
  it('formats bytes', () => {
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(2500)).toBe('2.5 kB')
    expect(formatBytes(48_000)).toBe('48 kB')
    expect(formatBytes(12_000_000)).toBe('12.0 MB')
  })
  it('refuses a total over the limit and says by how much it is', () => {
    expect(sizeProblem([MAX_MIB_BYTES / 2, MAX_MIB_BYTES / 2])).toBeNull()
    const p = sizeProblem([MAX_MIB_BYTES, 1])
    expect(p).toContain('12.0 MB')
    expect(p).toContain('limit')
  })
})

describe('filtering', () => {
  it('matches every word in any field, ignoring case', () => {
    expect(matchesQuery('', 'a')).toBe(true)
    expect(matchesQuery('INTAKE temp', 'exTemperature', 'The temperature of the intake')).toBe(true)
    expect(matchesQuery('fan temp', 'exTemperature', 'The intake')).toBe(false)
  })
  it('filters scalars by name or description', () => {
    const list = [scalar('exHumidity', { description: 'Relative humidity' }), scalar('exModel')]
    expect(filterScalars(list, 'humid').map((s) => s.name)).toEqual(['exHumidity'])
    expect(filterScalars(list, 'model').map((s) => s.name)).toEqual(['exModel'])
    expect(filterScalars(list, '')).toHaveLength(2)
  })
  it('filters tables by the text of their columns too', () => {
    const other = table({
      name: 'exFanTable',
      description: 'The fans.',
      columns: [column('exFanRpm', 'gauge', 'Speed')],
    })
    expect(filterTables([table(), other], 'rpm').map((t) => t.name)).toEqual(['exFanTable'])
    expect(filterTables([table(), other], 'probes').map((t) => t.name)).toEqual(['exProbeTable'])
  })
})

describe('page', () => {
  it('shows a slice and counts what is left', () => {
    const items = Array.from({ length: 450 }, (_, i) => i)
    expect(page(items, 200)).toEqual({ visible: items.slice(0, 200), hidden: 250 })
    expect(page(items, 600).hidden).toBe(0)
    expect(page([], 200)).toEqual({ visible: [], hidden: 0 })
  })
})

describe('table choices', () => {
  it('defaults the name column to the suggestion, or the first text column', () => {
    expect(emptyChoice(table()).nameColumn).toBe('exProbeName')
    expect(emptyChoice(table({ name_column: null })).nameColumn).toBe('exProbeName')
    expect(emptyChoice(table({ name_column: null, columns: [column('a')] })).nameColumn).toBe('')
    expect(textColumns(table()).map((c) => c.name)).toEqual(['exProbeName'])
  })

  const base = (over: Partial<TableChoice>): TableChoice => ({
    columns: ['exProbeValue'],
    mode: 'index',
    index: '',
    name: '',
    nameColumn: 'exProbeName',
    ...over,
  })

  it('has no complaint about a table nothing is chosen from', () => {
    expect(choiceProblem(base({ columns: [] }))).toBeNull()
  })
  it('needs a row index of dotted numbers', () => {
    expect(choiceProblem(base({}))).toContain('row index')
    expect(choiceProblem(base({ index: 'eth0' }))).toContain('numbers')
    expect(choiceProblem(base({ index: '1.4' }))).toBeNull()
    expect(choiceProblem(base({ index: ' 3 ' }))).toBeNull()
  })
  it('needs a row name in name mode', () => {
    expect(choiceProblem(base({ mode: 'name' }))).toContain('name')
    expect(choiceProblem(base({ mode: 'name', name: 'eth0' }))).toBeNull()
  })
})

describe('buildSelections', () => {
  const catalogue = {
    scalars: [
      scalar('exHumidity'),
      scalar('exModel'),
      scalar('exHumidity', { module: 'OTHER-MIB' }),
    ],
    tables: [table()],
  }

  it('lists the chosen scalars with their module, in catalogue order', () => {
    const chosen = new Set([
      objectKey('OTHER-MIB', 'exHumidity'),
      objectKey('EXAMPLE-MIB', 'exModel'),
    ])
    expect(buildSelections(catalogue, chosen, {})).toEqual([
      { type: 'scalar', name: 'exModel', module: 'EXAMPLE-MIB' },
      { type: 'scalar', name: 'exHumidity', module: 'OTHER-MIB' },
    ])
  })

  it('builds a table selection by index, with the columns in the table order', () => {
    const t = catalogue.tables[0]!
    const choice: TableChoice = {
      ...emptyChoice(t),
      columns: ['exProbeState', 'exProbeValue'],
      index: ' 3 ',
    }
    expect(
      buildSelections(catalogue, new Set(), { [objectKey(t.module, t.name)]: choice }),
    ).toEqual([
      {
        type: 'table',
        table: 'exProbeTable',
        module: 'EXAMPLE-MIB',
        columns: ['exProbeValue', 'exProbeState'],
        row: { by: 'index', index: '3' },
      },
    ])
  })

  it('builds a table selection by name with the name column', () => {
    const t = catalogue.tables[0]!
    const choice: TableChoice = {
      ...emptyChoice(t),
      columns: ['exProbeValue'],
      mode: 'name',
      name: ' eth0 ',
    }
    const [sel] = buildSelections(catalogue, new Set(), { [objectKey(t.module, t.name)]: choice })
    expect(sel).toMatchObject({ row: { by: 'name', name: 'eth0', name_column: 'exProbeName' } })
  })

  it('leaves out a table with no column chosen', () => {
    const t = catalogue.tables[0]!
    expect(
      buildSelections(catalogue, new Set(), { [objectKey(t.module, t.name)]: emptyChoice(t) }),
    ).toEqual([])
  })

  it('describes a selection for an error message', () => {
    expect(describeSelection({ type: 'scalar', name: 'exModel' })).toBe('exModel')
    expect(
      describeSelection({
        type: 'table',
        table: 'exProbeTable',
        columns: [],
        row: { by: 'name', name: 'eth0' },
      }),
    ).toBe('exProbeTable, row "eth0"')
    expect(
      describeSelection({
        type: 'table',
        table: 'exProbeTable',
        columns: [],
        row: { by: 'index', index: '1.4' },
      }),
    ).toBe('exProbeTable, row 1.4')
  })
})
