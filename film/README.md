# WCleaner launch film · Keep control

[Watch the MP4](../site/assets/wcleaner-launch.mp4) · [English captions](../site/assets/wcleaner-launch.en.vtt)

24 seconds, 1920 × 1080, 60 fps, limited-range Rec.709, H.264, stereo AAC. No speech. The story is designed to read on mute. The film illustrates a workflow; it is **not a recording of the Windows app**. Orbit Editor, its paths and sizes are synthetic and match the website demo. No machine scan, uninstall or restoration was performed.

## Rebuild

Run from the repository root with Python 3.14 and FFmpeg (including libx264 and AAC) on PATH. Tested with FFmpeg 9.1. The renderer refuses to overwrite an existing output. Render a new file, check it and then replace the web copy.

```powershell
py -m venv film/.venv
film/.venv/Scripts/python -m pip install -r film/requirements.txt
film/.venv/Scripts/python film/render.py proof.mp4 --width 960 --start 12 --end 15
film/.venv/Scripts/python film/render.py master.mp4
ffmpeg -ss 5.70 -i master.mp4 -frames:v 1 -vf scale=1280:720 poster.webp
ffmpeg -i master.mp4 -vf "fps=30,scale=1280:720:flags=lanczos" -c:v libx264 -preset fast -threads 6 -crf 18 -g 60 -c:a copy -movflags +faststart web.mp4
```

The website uses the smaller 720p30 `wcleaner-web.mp4` for inline playback and offers the full 1080p60 `wcleaner-launch.mp4` for download. `wcleaner-poster.webp` is the paused preview.

`render.py` draws procedural sprites, the animated cleanup preview and pixel transfers. `score.py` synthesizes the original 120 BPM electronic score, percussion, UI clicks and transitions directly into a temporary stereo WAV. The score, effects, visuals and paths are editable and deterministic. No downloads are made during rendering. Keep the captions, displayed duration and website metadata in sync with timeline edits.

## Edit and review

- 0–6 s: the app breaks apart. Four possible leftovers remain. WCleaner scans across them.
- 6–14 s: a setup log joins the selection. The shared library stays out. Review shows three selected items.
- 14–19 s: backup and selective file recovery. Only `setup.log` returns, not the uninstalled app.
- 19–24 s: the pixel bin gives way to the stationary WCleaner signature.

Directed with Cinetic Studio v3. The proxy tempo review identified a long static result at 12.7–13.8 s. The revised cut reflows the three selected rows and highlights their total. The quieter beat on the protected file is intentional. To repeat the optional review with Cinetic Studio installed:

```powershell
$s = "$HOME/.agents/skills/cinetic-studio/scripts"
film/.venv/Scripts/python "$s/tempo.py" master.mp4 --tail 1.25
py "$s/review.py" master.mp4 --web --launch --edit film/edit.json --strict-cadence --seconds 24 --size 1920x1080 --fps 60 --max-peak -1 --out review
```

## Sources and credits

- WCleaner [brand and original pixel artwork](../site/assets/), original score, sound design and animation: this project. No third-party music, recordings or footage.
- Space Grotesk variable Latin font: [SIL Open Font License](../site/assets/space-grotesk-LICENSE.txt).
- Workflow references: [leftover review](../docs/help/leftover-review.md), [backup verification](../docs/help/backup-verification.md), [selective restore](../docs/help/selective-restore.md) and the [interactive demo](../site/index.html). The film enlarges and restages its controls, adds file icons and visualizes data transfer rather than depicting vendor UI.
