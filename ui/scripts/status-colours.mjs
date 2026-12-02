// Checks the monitoring status colours in src/assets/tokens.css, for both themes: contrast
// against the page and of label ink on each fill (WCAG 2), and how far apart the states stay
// for people with a colour-vision deficiency. Run with `node scripts/status-colours.mjs`.
//
// Deficiencies are simulated with the matrices of Machado, Oliveira and Fernandes (2009) at
// full severity, applied in linear sRGB. Differences are Euclidean distances in OKLab, times
// 100: under about 5 two flat colours are hard to tell apart, above about 10 they are clearly
// different. The patterns on the overview remain the guarantee; this shows how much colour
// alone carries.
import { readFileSync } from 'node:fs'

const STATES = ['down', 'failure', 'warning', 'anomaly', 'unknown', 'paused', 'up']
const KEY = ['down', 'failure', 'warning', 'anomaly']
const CVD = {
  protanopia: [
    [0.152286, 1.052583, -0.204868],
    [0.114503, 0.786281, 0.099216],
    [-0.003882, -0.048116, 1.051998],
  ],
  deuteranopia: [
    [0.367322, 0.860646, -0.227968],
    [0.280085, 0.672501, 0.047413],
    [-0.01182, 0.04294, 0.968881],
  ],
  tritanopia: [
    [1.255528, -0.076749, -0.178779],
    [-0.078411, 0.930809, 0.147602],
    [0.004733, 0.691367, 0.3039],
  ],
}

function block(css, selector) {
  const start = css.indexOf(`${selector} {`)
  if (start < 0) throw new Error(`no ${selector} block in tokens.css`)
  const body = css.slice(start, css.indexOf('\n}', start))
  const vars = {}
  for (const m of body.matchAll(/--([\w-]+):\s*([^;]+);/g)) vars[m[1]] = m[2].trim()
  return vars
}

function resolve(vars, name) {
  const v = vars[name]
  if (v === undefined) throw new Error(`--${name} is not defined`)
  const ref = /^var\(--([\w-]+)\)$/.exec(v)
  if (ref) return resolve(vars, ref[1])
  const m = /^oklch\(([\d.]+) ([\d.]+) ([\d.]+)\)$/.exec(v)
  if (!m) throw new Error(`--${name} is not a plain oklch colour: ${v}`)
  return m.slice(1).map(Number)
}

function oklchToLinear([L, C, h]) {
  const a = C * Math.cos((h * Math.PI) / 180)
  const b = C * Math.sin((h * Math.PI) / 180)
  const l = (L + 0.3963377774 * a + 0.2158037573 * b) ** 3
  const m = (L - 0.1055613458 * a - 0.0638541728 * b) ** 3
  const s = (L - 0.0894841775 * a - 1.291485548 * b) ** 3
  const rgb = [
    4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
    -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
    -0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s,
  ]
  return rgb.map((x) => Math.min(1, Math.max(0, x)))
}

function linearToOklab([r, g, b]) {
  const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b)
  const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b)
  const s = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b)
  return [
    0.2104542553 * l + 0.793617785 * m - 0.0040720468 * s,
    1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s,
    0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s,
  ]
}

// color-mix(in oklch, a, b t): lightness and chroma straight, hue the shorter way round.
function mixOklch(a, b, t) {
  let dh = b[2] - a[2]
  if (dh > 180) dh -= 360
  if (dh < -180) dh += 360
  return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + dh * t]
}

const luminance = ([r, g, b]) => 0.2126 * r + 0.7152 * g + 0.0722 * b
function contrast(a, b) {
  const [x, y] = [luminance(a), luminance(b)]
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05)
}
const encode = (x) => (x <= 0.0031308 ? 12.92 * x : 1.055 * x ** (1 / 2.4) - 0.055)
const decode = (x) => (x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4)
// A Tailwind tint such as bg-status-down/15 over the page, composited as the browser does.
const tint = (c, bg, alpha) =>
  c.map((x, i) => decode(encode(x) * alpha + encode(bg[i]) * (1 - alpha)))
const simulate = (c, m) =>
  m.map((row) => Math.min(1, Math.max(0, row[0] * c[0] + row[1] * c[1] + row[2] * c[2])))
const distance = (a, b) => {
  const [p, q] = [linearToOklab(a), linearToOklab(b)]
  return 100 * Math.hypot(p[0] - q[0], p[1] - q[1], p[2] - q[2])
}
const f = (x) => x.toFixed(2).padStart(6)

const css = readFileSync(new URL('../src/assets/tokens.css', import.meta.url), 'utf8')
const light = block(css, ':root')
const themes = { light, dark: { ...light, ...block(css, '.dark') } }

let worst = Infinity
for (const [theme, vars] of Object.entries(themes)) {
  const bg = oklchToLinear(resolve(vars, 'background'))
  const fg = oklchToLinear(resolve(vars, 'foreground'))
  const fgOklch = resolve(vars, 'foreground')
  console.log(`\n${theme} theme`)
  console.log('  state     on page  edge   fg ink  bg ink  text on /15 tint')
  const colours = {}
  for (const s of STATES) {
    const o = resolve(vars, `status-${s}`)
    const c = oklchToLinear(o)
    colours[s] = c
    const edge = oklchToLinear(mixOklch(o, fgOklch, 0.45))
    const onTint = contrast(c, tint(c, bg, 0.15))
    console.log(
      `  ${s.padEnd(8)} ${f(contrast(c, bg))} ${f(contrast(edge, bg))} ${f(contrast(c, fg))} ${f(contrast(c, bg))} ${f(onTint)}`,
    )
  }
  console.log('  distance between states (OKLab x 100)')
  for (const [name, m] of [['normal vision', null], ...Object.entries(CVD)]) {
    const seen = Object.fromEntries(
      STATES.map((s) => [s, m ? simulate(colours[s], m) : colours[s]]),
    )
    const pairs = []
    for (let i = 0; i < STATES.length; i++)
      for (let j = i + 1; j < STATES.length; j++)
        pairs.push([distance(seen[STATES[i]], seen[STATES[j]]), STATES[i], STATES[j]])
    pairs.sort((a, b) => a[0] - b[0])
    const key = pairs.filter(([, a, b]) => KEY.includes(a) && KEY.includes(b))
    for (const [d] of key) worst = Math.min(worst, d)
    const keyText = key.map(([d, a, b]) => `${a}/${b} ${d.toFixed(1)}`).join(', ')
    const [d, a, b] = pairs[0]
    console.log(`  ${name.padEnd(14)} ${keyText}; closest of all: ${a}/${b} ${d.toFixed(1)}`)
  }
}
console.log(`\nSmallest difference among down, failure and warning: ${worst.toFixed(1)}`)
