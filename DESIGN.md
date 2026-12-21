# SOP-Hub design rules

Read this before you change `frontend/src/styles.css`, the pages in `frontend/src/` or `extension/popup.html`. It is short on purpose. If a change needs something this file does not cover, add the rule here first, then build it.

## Reference

**Scribe** (scribe.com, the step-by-step guide maker). SOP-Hub does the same job: capture a workflow, get numbered steps with screenshots, share or export them. Values below come from scribe.com (read 2026-12-20): white page, light gray panels `#f4f5f7`, black text and black pill buttons, 14px card corners.

- A guide reads like a document: title, short description, then numbered steps.
- Each step is a numbered blue circle, a bold title, a sentence, and a wide screenshot.
- Black pills for the main action, white pills for the rest. Blue marks the current place, links and step numbers.

What we change on purpose:

- The reference font (ABC Diatype) is not free to bundle. We use Inter if it is installed, else the system font.
- We add a dark theme that follows the system setting.
- The main color is the blue of our own icon, not the reference's indigo.
- No logo, artwork, main color or wording from the reference.

## Colors

Defined at the top of `styles.css`. The extension popup repeats the ones it needs.

| Name | Light | Dark | Use |
|---|---|---|---|
| `--bg` / `--panel` | `#ffffff` | `#0f1016` / `#1a1c25` | Page / cards. |
| `--side`, `--soft` | `#f4f5f7` | `#14151d`, `#22242f` | Sidebar, chat box, quiet hover, code. |
| `--border` | `#e3e5ea` | `#2d303d` | Card lines. |
| `--control` | `#8a90a0` | `#6f7588` | Input lines (3:1). |
| `--text` / `--muted` | `#0b0c12` / `#5b6170` | `#f1f2f6` / `#a3a9b8` | Text / hints. |
| `--accent` / `--accent-soft` | `#1f62b8` / `#e6effb` | `#8fb8f5` / `#1b2c47` | Links, step numbers, current page and folder, share link bar. |
| `--cta` / `--cta-ink` | `#000000` / `#ffffff` | `#ffffff` / `#0b0c12` | Main buttons. |
| `--good`, `--bad`, `--warn` | `#0f6b3a`, `#b3261e`, `#8a5200` | `#7fdca2`, `#ff8f86`, `#f0c060` | Published, errors, warnings. |

## Fonts

- Page title 28px bold, shared guide title 34px. Step titles 16 to 18px, semibold. Body 15px, hints 13px.

## Spacing and shape

- Cards and steps 14px corners, screenshots and bars 10px, inputs and nav links 8px, buttons and tags full pills.
- Only screenshots have a shadow.
- Guide editor and settings are one 720px column. Shared guides are 760px.
- Below 760px the sidebar becomes a top bar and folders go above the list. No page scrolls sideways.

## Panels

- Guide row: title, status tag and date on the left; folder picker and quiet Delete on the right.
- Step (editor and shared guide use the same `.step`): number, words, then the screenshot at full width. In the editor a row of quiet tools sits between words and screenshot.
- Title, description and step text in the editor look like plain text until you hover or focus them.

## Tables

- There are none. Lists use `.guide-list-item` rows.

## Forms and buttons

- `.btn` black pill: one per area (New guide, Publish, Save, Sign in). `.btn secondary` white pill. `.btn quiet` gray text for step tools, exports and Delete; `.danger` turns red on hover.
- Every field has a label, or an `aria-label` when it looks like plain text.
- Keyboard focus is a 2px outline in `--accent`.

## Tags

- `.badge` gray for draft and redacted, `.badge published` green.

## Words in the UI

- Sentence case. Name the action: "Publish", "Add step", "Export PDF".

## Do not

- Do not put a screenshot beside its text again; steps read top to bottom.
- Do not use blue for buttons. It marks where you are and what is a link.
- Do not write color values in the pages; use the names above.
- Do not restyle exports from here. PDF and HTML exports have their own templates and branding settings.
- Do not load fonts or scripts from other sites.
