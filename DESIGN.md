# WCleaner website design: Sunrise

This is the design of the website in [`website/`](website). The desktop app has its own theme in [`apps/desktop/src/precision.rs`](apps/desktop/src/precision.rs). The website borrows the app's surface colors, so screenshots sit on the page without a visible seam.

## The idea

A sun rises behind the app window, drawn only in fine dots. It appears twice: behind the headline and around the closing download section. Everything between is quiet, so the product does the talking.

- **One loud thing.** The halftone is the only decoration. Do not add other gradients, glows, patterns or illustrations.
- **Show the product working.** Use a real screenshot, a working example or the real shortcuts before a picture of an idea.
- **Orange means action.** In the page itself, orange marks the main button, a selected state, a lit key, a tool icon or the cursor on the changelog chart.
- **Say it plainly.** Headlines are short sentences with a full stop. Do not promise speed gains, scores or numbers we cannot show.

## Color

Values are custom properties at the top of [`site.css`](website/site.css). The dark set is written twice there, once for the system setting and once for the theme button. Change both.

| Role | Property | Light | Dark |
| --- | --- | --- | --- |
| Page | `--background` | `#F5F7FA` | `#101115` |
| Panels and the bar | `--panel` | `#EDF1F6` | `#17181E` |
| Surface on a panel | `--raised` | `#FFFFFF` | `#1B1C23` |
| Hover, badges, keys | `--hover` | `#E8EDF4` | `#272930` |
| Borders and dividers | `--line` | `#DCE2EB` | `#303139` |
| Control borders | `--input` | `#C7CFDC` | `#43454F` |
| Text | `--text` | `#0F172A` | `#F4F4F7` |
| Secondary text | `--muted` | `#475569` | `#B6B7C2` |
| Action | `--primary` | `#A83906` | `#FF7845` |
| Text on action | `--on-primary` | `#FFFFFF` | `#101115` |
| Focus ring | `--ring` | `#A83906` | `#FF9869` |

Light mode uses a dark rust instead of the bright orange, because white text on the bright orange is too faint. Keep body text at a contrast of 4.5:1 or more in both themes.

The hero has one exception to the action color: its main button is solid text color (`.button.solid`), because an orange button disappears in front of the sunrise.

## Type

Geist everywhere, from the same variable font file the app ships. No second typeface.

| Use | Desktop | Phone | Weight | Letter spacing |
| --- | --- | --- | --- | --- |
| Hero headline | 96 px (72 px on tablets) | 56 px | 600 | -0.045em |
| Download headline | 64 px | 42 px | 600 | -0.045em |
| Section title | 44 px | 33 px | 600 | -0.035em |
| Hero text | 18 px | 17 px | 500 | 0 |
| Body | 16 px | 16 px | 400 | 0 |
| Interface and small text | 13 to 15 px | 13 to 15 px | 400 or 500 | 0 |

Section titles come in two parts: a statement in the text color, then one supporting sentence below it in the secondary color. Use tabular figures for sizes and counts.

## The sunrise

[`design/sunrise.py`](design/sunrise.py) draws the artwork. Change the script and run it again instead of editing the pictures.

```sh
pip install numpy pillow
python design/sunrise.py            # every picture
python design/sunrise.py hero dark  # one picture
```

- Dots sit on a straight grid, 4 px apart. Dot size carries the tone.
- Faint gray dots cover the whole picture, so the texture never stops at an edge.
- The horizon is part of a circle with a radius of 896 px, or 430 px on phones. It is brightest at the horizon and fades upwards.
- Pictures are twice their display size. **Show them at exactly their CSS size**, because stretching or shrinking the grid causes stripes. That is why there is a separate picture for each layout. The one exception is above 2560 px, where the picture grows to fill the screen.
- The picture fades into the page through a mask, with no hard edge.
- Behind the hero text, a soft oval of the page color calms the dots. Keep text off the bright part of the sun.

| File in `website/assets/` | Size on the page | Used for |
| --- | --- | --- |
| `sunrise-hero-*` | 1536 × 960 | Hero, 761 to 1536 px |
| `sunrise-hero-wide-*` | 2560 × 960 | Hero, 1537 px and wider |
| `sunrise-hero-phone-*` | 768 × 820 | Hero, up to 760 px |
| `sunrise-end-*` | 2560 × 680 | Download section, 761 px and wider |
| `sunrise-end-phone-*` | 768 × 600 | Download section, up to 760 px |

## Layout

- Content is at most 1200 px wide, with 24 px at each side (20 px on phones).
- Sections are 168 px apart on desktop and 112 px on phones.
- Breakpoints: 1537 px for wide screens, 1100 px for tablets, 900 px where the links in the bar go away, and 760 px for phones.
- Corners: 8 px for buttons, 12 px for a surface inside a panel, 14 px for the bar and the app window, 18 to 20 px for large panels.
- Prefer 1 px lines to shadows. Only the app window casts one.

The page runs in this order: hero and app window, example cleanup, keyboard, tools, changelog, questions, download, footer.

## Components

- **Bar.** Sticks 12 px from the top. Translucent panel color with a blur.
- **Buttons.** `primary`, `solid`, `outline` and `ghost`. 40 px high, or 32 px with `small`. Main buttons on phones are 48 px high.
- **App window.** The Junk Files page with the storage chart, one picture per theme. On phones it is cropped to the file list, so it stays readable. Take new screenshots at 1440 × 900 with made-up files, never someone's real ones. Replace both themes together and update the surface colors if the app's have changed.
- **Example cleanup.** Follows the app's real order: choose, approve, apply, restore. Approving never applies, and changing the selection cancels an approval. Keep it true to the app.
- **Keyboard.** Lists only shortcuts that exist in the app. Hovering, focusing or pressing one lights its keys.
- **Tools.** Four groups of three. An icon, a name and one sentence about what you can do.
- **Changelog chart.** The chart from [Bklit's changelog](https://bklit.com/changelog), running Bklit's own drawing code (MIT) in [`changelog-chart.js`](website/changelog-chart.js) without React. The height is the pace of updates, each dot is one update, and dust hangs where the line has yet to go. It sits straight on the page, with no card around it. Moving the mouse across it, dragging on a touch screen or pressing the arrow keys chooses the update shown below it. It reads the list in `index.html`, oldest first, so add new updates to the end of that list and change the count in the section title. List only changes people can notice, each with its real merge or release time in UTC.
- **Questions.** Native `details` elements, one open at a time. The same text is in the structured data in the page head, so change both.
- **Icons.** [Lucide](https://lucide.dev), 16 px with a 2 px stroke, kept as symbols at the top of `index.html`.

## Motion

Short and only in response to the visitor: 150 ms for color, up to 250 ms for a change of state. The changelog chart is the one exception: its line draws itself when it is first seen, and its dust drifts while it is on screen. All of it is off when the system asks for reduced motion.

## Accessibility and loading

- The page follows the system theme. The button in the bar overrides it and the choice is remembered.
- All content is readable without JavaScript. The changelog shows as a list, and the theme button is hidden. The example needs JavaScript to respond.
- Everything interactive works by keyboard with a visible focus ring. The drawn keyboard is hidden from screen readers, which get the shortcut list instead. The changelog chart is a slider that reads out the date and title of each update.
- No build step, frameworks, trackers or outside requests. Each visitor loads only the sunrise pictures for their theme and screen size.

## Changing the site

Edit the files in `website/` and preview them from the repository root:

```sh
python -m http.server
# then open http://localhost:8000/website/
```

- Check both themes at 390, 820, 1440 and 2560 px.
- New or changed pictures need their SHA-256 in [`scripts/check_source_control_chars.py`](scripts/check_source_control_chars.py).
- After a release, update the version in the download section, the structured data and the release notes, and add the release to the changelog list.
- Merging to `main` puts the site live through [`website.yml`](.github/workflows/website.yml).
