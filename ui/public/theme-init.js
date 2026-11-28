// Runs before the app so the first paint already has the right theme and density.
// Keep the storage keys in step with src/stores/theme.ts.
;(function () {
  var root = document.documentElement
  var theme = null
  var density = null
  try {
    theme = localStorage.getItem('probeward.theme')
    density = localStorage.getItem('probeward.density')
  } catch {
    /* storage can be blocked; fall back to the system setting */
  }
  var dark =
    theme === 'dark' ||
    (theme !== 'light' &&
      window.matchMedia &&
      window.matchMedia('(prefers-color-scheme: dark)').matches)
  // First visit with no stored choice and no preference signal: dark is the designed theme.
  if (
    theme !== 'light' &&
    theme !== 'dark' &&
    !(window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches)
  ) {
    dark = true
  }
  root.classList.toggle('dark', dark)
  root.style.colorScheme = dark ? 'dark' : 'light'
  if (density === 'compact') root.setAttribute('data-density', 'compact')
})()
