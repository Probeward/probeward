# UI design notes

The look is fixed by `src/assets/tokens.css`. Use the tokens; do not introduce new colours.

- **Dark is the designed theme**, light is derived. A toggle in the header switches the `dark`
  class on `<html>`; the choice is remembered, and the first visit follows the system setting.
- **Palette.** Warm near-black neutrals with one amber accent (`--primary`). Amber is for the
  primary action and the current selection only. Everything else is neutral.
- **Status colours are separate from the accent** (`--status-*`): up green, warning yellow,
  down red, collection failure violet, unknown grey, paused blue, simulated a lighter violet.
  Anomaly is orange (`--status-anomaly`): a warning that never pages. It shows a sensor that is
  up but outside its learnt usual range as "Warning" in orange with an "anomaly" marker; a limit
  warning or worse keeps its own colour and gets the marker added.
  In roll-ups it is a level of its own, "Anomaly", with the trend glyph: it ranks below a limit
  warning (it never pages) and above unknown, and has its own count chip, tree filter and sunburst
  fill (stripes the opposite way from warning).
  Down has its own red, apart from the softer `--destructive` used for buttons.
  Status is never carried by colour alone: every status has its own glyph and a text label.
- **Type.** Instrument Sans for text; JetBrains Mono for labels, counts, keys, addresses,
  values and timestamps. Section labels use `.font-label` (small, uppercase, wide-tracked).
  Base size 13.5px, tight tracking, 5px corner radius.
- **Shell.** A 232px sidebar (collapsible to 52px) on its own surface (`--sidebar`), a 45px
  header (`--header`) with breadcrumb on the left and theme toggle, alarm count and search on
  the right, content on `--background`, cards on `--card` with a 1px `--border`.
- **Density.** Rows read `--row-height`; `data-density="compact"` on `<html>` tightens the tree.
- Fonts and every other asset are self-hosted: the core serves the UI under a
  `default-src 'self'` content security policy.
- Focus is always visible. Motion respects `prefers-reduced-motion`.
