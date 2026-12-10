---
name: visual-guard
description: Perform 1:1 native-pixel visual QC on UI screenshots, generated images, renders, and video clips using lossless tile slicing instead of downscaled thumbnails.
when_to_use: Inspect any UI screenshot, mobile screen, web layout, generated image, or video cut before signing off or showing it to the user.
---

# 1:1 Native-Pixel Visual QC (`visual-guard`)

Multimodal file-reading tools (`read_file`, `Read`) silently downscale images whose long edge exceeds ~960-1024 px. A `1080x2400` phone screenshot or `1920x1080` desktop capture shrinks to ~40% scale before the vision encoder ever sees it, hiding 3-8 px text clipping, bevel/border collisions, overlapping badges, and micro-artifacts.

Never read an oversized image whole and claim it passed visual QC.

## Mandatory Procedure

1. **Check dimensions & slice at 1:1 native pixels**
   ```bash
   visual-guard inspect <screenshot-or-dir>
   visual-guard slice <screenshot-or-dir> --out <tiles-dir>
   ```
   - Every tile is cropped at exact 1:1 native resolution (zero resampling, default `<= 900x900` with `140 px` horizontal/vertical overlap so no glyph or border seam lands on a cut edge).
   - For video cuts, extract native-resolution frames without downscaling:
     ```bash
     visual-guard frames <clip.mp4> --out <frames-dir> --ref <start.png> --tile
     ```

2. **Inspect every tile in small batches (never skip tiles)**
   - Open every generated tile in `visual-guard.manifest.json` (3-4 tiles at a time, never a shrunk contact sheet).
   - Re-check tiles a second time specifically for border/edge clipping and style drift.
   - If a file read returns empty or errors, it does not count as inspected.

3. **UI / App / Web Checklist (every tile)**
   - **Zero border/bevel intrusion (0 px)**: No text, numbers, or icons touching or spilling past the inner content box of buttons, tabs, cards, modals, or frames.
   - **Max-length stress headroom**: Long labels and large numeric values keep comfortable right/bottom margin.
   - **Zero overlaps, clipping, or stale overlays**: Notification dots, close buttons, scrollbars, ads, and system status/navigation bars never collide with content; dismissed popups leave zero residue.
   - **Contrast & encoding**: No low-contrast unreadable text, raw i18n keys, placeholders, or garbled characters.

4. **Generated Image / Video Checklist (every frame)**
   - **Style & color consistency**: Line weight, shading, texture, and palette match the approved reference from frame 0 through the final frame.
   - **Anatomy & hands**: Natural joint angles, consistent head/limb proportions, intact hands and fingers.
   - **Props & text**: Held objects stay solid and physically coherent; zero unintended garbled text or watermarks.
   - **Real motion (video)**: Subject and camera move naturally without frozen limbs, sliding feet, or ping-pong loops.

5. **Fix before sign-off & clean up**
   - For UI/code or still renders, fix any defect, re-capture, **re-slice**, and inspect the new 1:1 tiles before reporting completion.
   - Verify coverage with `visual-guard verify <tiles-dir>` and clean up temporary tile directories after sign-off.
