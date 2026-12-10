# @malsa-dev/visual-guard

**Zero-dependency 1:1 native-pixel visual QC slicer and coding-agent guardrail hooks** for Claude Code, Codex, and Antigravity.

Stops AI coding agents from silently inspecting downscaled thumbnails and reporting *"UI looks clean, no overflow"* when text is actually clipping by 4 px.

## Why this exists

Multimodal file-reading tools (`read_file`, `Read`) silently downscale images whose long edge exceeds ~960-1024 px before the vision encoder sees them. A `1080x2400` phone screenshot or `1920x1080` desktop capture shrinks to ~40% scale, blurring away 3-8 px text clipping, border/bevel collisions, badge overlaps, and micro-artifacts. Worse, agents often shortcut video QC with `ffmpeg -vf scale=480:-1` or `tile=4x4` contact sheets and declare victory without inspecting every region.

`@malsa-dev/visual-guard` fixes this mechanically:

1. **Zero-dependency 1:1 PNG tile slicer** (`visual-guard slice`) — Built-in pure Node.js PNG decoder/cropper/encoder (8-bit & 16-bit RGB/RGBA/Grayscale/Palette, preserving `sRGB`/`gAMA`/`iCCP`/`PLTE`/`tRNS`). Zero resampling, zero blur, default `<= 900x900` tiles with `140 px` overlap so no glyph or border seam is ever cut in half. Automatically falls back to isolated Python Pillow (`python -I`) or `ffmpeg` for JPEG/WebP/GIF/BMP/interlaced PNG, and commits tiles atomically via staging + rename so symlinks cannot be followed outside `--out`.
2. **Lossless 1:1 video frame extraction** (`visual-guard frames`) — Extracts native-resolution PNG frames (`--ref`, `--box`, `--every`, `--tile`) with zero downscaling and enforces `minVideoShortSide` so low-resolution proxies cannot be laundered as native QC frames.
3. **Cryptographic manifest & coverage verification** (`visual-guard.manifest.json` + `visual-guard verify`) — Tracks source SHA-256 and every tile's SHA-256 so stale slices after a re-capture are detected immediately.
4. **Coding-agent guardrail hooks** (`PreToolUse` / `PostToolUse` / `Stop`) — Works with Claude Code, Codex, and Antigravity:
   - **PreToolUse**: Blocks reading oversized un-sliced images (`> maxSide`), contact sheets (`contact_sheet`, `montage`, `grid`, `360p`/`480p`), 720p previews beside 1080p masters, session-tainted downscaled proxy outputs, and QC downscale/contact-sheet commands (`ffmpeg`, ImageMagick, `vips`, `sips`, `cwebp`, Pillow/`ImageOps`/NumPy/`skimage`, matplotlib `thumbnail`, tkinter `PhotoImage` `subsample`, `sharp`/`jimp`, canvas `drawImage`, PowerShell `System.Drawing`), while allowing legitimate delivery builds (app icons, favicons, README GIFs, web posters, and `>= minVideoShortSide` delivery encodes verified against actual input aspect ratios when no QC context is present).
     Commands are followed through task runners (npm/pnpm/yarn/bun scripts, workspaces and `exec`, `lerna`, `turbo`, `nx`, `just`, `make` prerequisites, `node_modules/.bin` shims that point at project scripts), local scripts and their imports (including files run without a script extension, stdin redirects, `$(cat file)` payloads, `source`d shell scripts, compiled `.pyc` files, and code loaded with `exec`/`runpy`/`eval`/`importlib` loaders or decoded from `zlib`/`base64` payloads), and PDF builders that embed images larger than `maxSide` (Pillow, reportlab, PyMuPDF, fpdf, img2pdf, ImageMagick, Chrome `--print-to-pdf` of a wrapper page). PDFs and documents that embed only small images, and charts plotted from data, are allowed. Reading a PDF is blocked when it embeds an image larger than `maxSide` (image XObjects, inline images, or images inside Form XObjects); text-only PDFs are allowed at any page count, and a PDF that cannot be fully scanned within the stream, size, and time limits is denied with the limit that was hit. Commands whose payload cannot be inspected (an `-EncodedCommand` built at run time, code assembled at run time next to image-loading code, or a task-runner graph past the inspection limits) are denied as `uninspectable-command`.
   - **PostToolUse**: Records verified 1:1 tile reads (verifying tile SHA-256 integrity), auto-links generated manifests to the session ledger (including `cd` + piped commands), and taints downscaled outputs generated from oversized inputs in the session, including outputs written to the temp directory. It also records which oversized images a command could read, so a later `Read` of a smaller copy written during that command is blocked wherever it was saved. For commands that read existing media the copy may have any shape, images embedded in a PDF count as copies, and files the command left unchanged (or whose change time predates it) are excluded. Background and detached jobs (`run_in_background`, a trailing `&`, `nohup`, `Start-Job`, `Start-Process` without a plain `-Wait`, `start /b`, Windows creation flags, detached spawns, `CreateProcess`/`ShellExecute` calls, `os.spawn*`, WMI or `Process.Start`, `setsid`, `screen -dm`, `tmux new -d`, process substitutions, scheduled tasks) keep the record open for the rest of the session, unless the job is a built-in static server or watcher, or its code, including the app a web server runs, neither writes files, works on images nor starts programs or threads. Scripts run through `source <(...)`, `eval "$(cat ...)"`, `Invoke-Expression (Get-Content ...)`, `powershell -File`, `find -exec` and `xargs` are followed. Python imports under another name (`from PIL.Image import open as load`) are resolved, and config and data files the scripts read (`qc.json`, YAML, TOML, INI, `.env`, text, CSV, any file they open by name, build from literal parts or match with a glob, also gzip, zip, zstd, SQLite and Parquet files and UTF-16 text) are scanned for the images they name, including images outside the workspace, and a data file that cannot be opened blocks what an image-reading command wrote; what a hook call cannot scan in time is scanned when an output is read. Browser captures of a local HTML/SVG page that shows an oversized image (after resolving `<base href>` and character references, or when its script builds an image URL) are treated as downscales, while `playwright test` runs count as plain captures only when every spec they run, and the local modules it imports, provably opens web pages. The pre-command snapshot lists every image name before it sizes any, and image dimensions are cached per session, so these checks stay fast in folders with thousands of images; images a command could not size in time, and folders the snapshot could not finish listing, are sized when one of its outputs is read (names like the output's first), and that read is denied until every image is sized or the original turns up.
   - **Stop**: Blocks final sign-off if the agent claims visual QC passed or embeds media while missing even 1 tile, if a registered manifest was deleted/emptied/corrupted before completion, or if the source image changed after slicing.
     After a media read was blocked, the session can only end on a reply that reports the inspection as blocked or still pending, or on strictly non-visual engineering statements; visual remarks, concessive sign-offs ("couldn't open it, but the layout looks fine"), and bare approvals ("Ship it.", "Good to merge.", "Ready to deploy.") or any clause that approves a merge, release or deploy keep the 1:1 checks enforced. Each clause of a compound sentence is checked on its own, so a pending note in one clause does not excuse a visual claim in another.

## Install

```bash
npm install -g @malsa-dev/visual-guard
# or run directly
npx @malsa-dev/visual-guard doctor
```

Requires Node.js `>= 20`. Standard PNG slicing requires **zero external binaries**. JPEG/WebP fallback uses Python Pillow or `ffmpeg`; video frame extraction uses `ffmpeg` + `ffprobe`.

## Quick Start

```bash
# 1. Inspect dimensions & see whether 1:1 slicing is needed
visual-guard inspect screenshot.png

# 2. Slice into 1:1 native-pixel tiles (<= 900x900, 140px overlap)
visual-guard slice screenshot.png --out ./qc-tiles

# 3. Extract 1:1 native video frames (optional --tile for >900px frames)
visual-guard frames clip.mp4 --out ./qc-frames --ref start.png --every 4 --tile

# 4. Dry-run PreToolUse guardrail rules
visual-guard check --read screenshot.png
visual-guard check --command "ffmpeg -i clip.mp4 -vf scale=480:-1 qc_480p.mp4"

# 5. Print hook configuration for Claude Code, Codex, and Antigravity
visual-guard init --harness all

# 6. Print built-in SKILL.md for your agent's skills directory
visual-guard skill
```

## Hook Protocol Support

`visual-guard hook` auto-detects the harness from stdin JSON (or accepts `--harness claude|codex|antigravity`):

| Harness | PreToolUse deny | Stop gate block |
| :--- | :--- | :--- |
| Claude Code | `stderr` + exit code `2` | `stderr` + exit code `2` |
| Codex | `hookSpecificOutput.permissionDecision = "deny"` | `{ "decision": "block", "reason": "..." }` |
| Antigravity | `{ "decision": "deny", "reason": "..." }` | `{ "decision": "continue", "reason": "..." }` |

## Configuration

Inspect or customize limits globally (or opt into stricter project rules with `--allow-project-config`):

```bash
visual-guard config show
visual-guard config set --max-side 960 --tile-max-side 900 --overlap 140
visual-guard config set --scope "screenshots/**,renders/**,qc/**"
```

See [examples/visual-guard.config.json](./examples/visual-guard.config.json) for all options. Project-level configs passed via `--allow-project-config` are strictly tightening-only: they cannot disable guards or raise `maxSide` above the user's global policy.

## License

MIT — see [LICENSE](./LICENSE).
