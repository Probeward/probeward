/**
 * ECharts draws on a canvas and cannot read CSS variables, and the design tokens are OKLCH,
 * which its colour parser does not understand. A 1x1 canvas converts any CSS colour to sRGB.
 */
let ctx: CanvasRenderingContext2D | null = null

export function resolveColour(cssColour: string): string {
  if (!ctx) {
    const c = document.createElement('canvas')
    c.width = c.height = 1
    ctx = c.getContext('2d', { willReadFrequently: true })
  }
  if (!ctx) return '#888888'
  ctx.clearRect(0, 0, 1, 1)
  ctx.fillStyle = '#000'
  ctx.fillStyle = cssColour
  ctx.fillRect(0, 0, 1, 1)
  const [r, g, b, a] = ctx.getImageData(0, 0, 1, 1).data
  const hex = (n: number | undefined) => (n ?? 0).toString(16).padStart(2, '0')
  const rgb = `#${hex(r)}${hex(g)}${hex(b)}`
  return a === 255 || a === undefined ? rgb : `rgba(${r}, ${g}, ${b}, ${(a / 255).toFixed(3)})`
}

/** The value of a CSS custom property on the root element, resolved to sRGB. */
export function tokenColour(token: string): string {
  const raw = getComputedStyle(document.documentElement).getPropertyValue(token).trim()
  if (!raw) return '#888888'
  // Tokens can alias other tokens; a throwaway element resolves the whole chain.
  const probe = document.createElement('span')
  probe.style.color = `var(${token})`
  probe.style.display = 'none'
  document.body.appendChild(probe)
  const computed = getComputedStyle(probe).color
  probe.remove()
  return resolveColour(computed || raw)
}

export interface ChartPalette {
  line: string
  band: string
  /** The usual range of an anomaly-watched channel. */
  usual: string
  grid: string
  text: string
  warn: string
  error: string
  failure: string
  tooltipBg: string
  tooltipBorder: string
}

export function readPalette(): ChartPalette {
  const line = tokenColour('--chart-1')
  return {
    line,
    band: line,
    usual: tokenColour('--info'),
    grid: tokenColour('--border'),
    text: tokenColour('--muted-foreground'),
    warn: tokenColour('--status-warning'),
    error: tokenColour('--status-down'),
    failure: tokenColour('--status-failure'),
    tooltipBg: tokenColour('--popover'),
    tooltipBorder: tokenColour('--border'),
  }
}
