import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig, normalizeConfig, pathKey } from '../src/config.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { sliceInput } from '../src/slicer.mjs';
import {
  checkCommand,
  checkReadFile,
  checkSubagentPrompt,
  evaluateStopGate,
} from '../src/rules.mjs';
import { recordVerifiedRead } from '../src/hook.mjs';

test('checkCommand blocks ffmpeg contact sheets and QC downscale commands, allows lossless -c copy and visual-guard', () => {
  const cfg = normalizeConfig();

  const h1 = checkCommand('ffmpeg -i clip.mp4 -vf "fps=1,tile=4x4" sheet.png', cfg);
  assert.equal(h1?.rule, 'no-contact-sheet-cmd');

  const h2 = checkCommand('ffmpeg -i clip.mp4 -vf scale=480:-2 qc_preview_480p.mp4', cfg);
  assert.equal(h2?.rule, 'no-downscale-qc-cmd');

  const h3 = checkCommand('magick montage frame_*.png -tile 3x3 qc_grid.png', cfg);
  assert.equal(h3?.rule, 'no-contact-sheet-cmd');

  // Allowed commands (including non-downscale high-res dimensions containing 480/720 as substrings)
  assert.equal(checkCommand('ffmpeg -i master.mp4 -ss 0 -t 15 -c copy part1.mp4', cfg), null);
  assert.equal(checkCommand('ffmpeg -i master.mp4 -vf scale=1480:1720 qc_hi.mp4', cfg), null);
  assert.equal(checkCommand('visual-guard slice screenshots/home.png --out ./tiles', cfg), null);
  assert.equal(checkCommand('git status', cfg), null);

  // Scoped config ignores paths outside scope, catches POSIX, Windows, and relative paths inside scope
  const scoped = normalizeConfig({ scope: ['renders/**'] });
  assert.equal(checkCommand('ffmpeg -i /tmp/other/qc.mp4 -vf scale=480:-2 /tmp/other/out_480p.mp4', scoped), null);
  assert.equal(checkCommand('ffmpeg -i /proj/renders/clip.mp4 -vf scale=480:-2 /proj/renders/qc_480p.mp4', scoped)?.rule, 'no-downscale-qc-cmd');
  assert.equal(checkCommand('ffmpeg -i renders/clip.mp4 -vf scale=480:-2 renders/qc_480p.mp4', scoped)?.rule, 'no-downscale-qc-cmd');
  assert.equal(checkCommand('ffmpeg -i C:\\proj\\renders\\clip.mp4 -vf tile=3x3 C:\\proj\\renders\\sheet.png', scoped)?.rule, 'no-contact-sheet-cmd');
});

test('checkReadFile blocks oversized un-sliced images, contact sheets, and 720p previews beside 1080p masters, while allowing verified 1:1 tiles', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-rules-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    const bigPng = join(work, 'screen_1080x2400.png');
    writeFileSync(bigPng, encodePng({ width: 1080, height: 1400, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(1080 * 1400 * 4) }));
    const smallPng = join(work, 'badge_200x200.png');
    writeFileSync(smallPng, encodePng({ width: 200, height: 200, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(200 * 200 * 4) }));
    const contactSheet = join(work, 'contact_sheet.png');
    writeFileSync(contactSheet, encodePng({ width: 800, height: 600, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(800 * 600 * 4) }));
    const v1080 = join(work, 'cut_1080p.mp4');
    const v720 = join(work, 'cut_720p.mp4');
    writeFileSync(v1080, Buffer.from('fake'));
    writeFileSync(v720, Buffer.from('fake'));

    // 1. Oversized image blocked with actionable slice command
    const hitBig = checkReadFile(bigPng, cfg);
    assert.equal(hitBig?.rule, 'oversized-image-read');
    assert.match(hitBig.reason, /visual-guard slice/);

    // 2. Small image allowed
    assert.equal(checkReadFile(smallPng, cfg), null);

    // 3. Contact sheet blocked even if <= 960px
    assert.equal(checkReadFile(contactSheet, cfg)?.rule, 'no-contact-sheet-read');

    // 4. 720p preview blocked when 1080p master exists beside it
    assert.equal(checkReadFile(v720, cfg, { probeFn: () => ({ width: 1280, height: 720, kind: 'video' }) })?.rule, 'read-master-not-preview');

    // 5. Low-res video blocked
    const v360 = join(work, 'raw_clip.mp4');
    writeFileSync(v360, Buffer.from('fake'));
    assert.equal(checkReadFile(v360, cfg, { probeFn: () => ({ width: 640, height: 360, kind: 'video' }) })?.rule, 'lowres-video-read');

    // 6. Sliced 1:1 tiles from manifest are allowed even if parent dir is named "tiles"
    const tilesDir = join(work, 'tiles');
    const { manifest } = sliceInput(bigPng, tilesDir, { maxSide: 900, overlap: 140, stateDir });
    for (const t of manifest.sources[0].tiles) {
      assert.equal(checkReadFile(t.path, cfg), null, `legitimate 1:1 tile ${t.path} must be allowed`);
    }

    // 7. Ignored favicon is allowed regardless of dimensions
    const fav = join(work, 'favicon.png');
    writeFileSync(fav, encodePng({ width: 1024, height: 1024, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(1024 * 1024 * 4) }));
    assert.equal(checkReadFile(fav, cfg), null);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('checkSubagentPrompt blocks delegating downscaled/contact-sheet visual QC', () => {
  const cfg = normalizeConfig();
  assert.equal(checkSubagentPrompt('Inspect the contact sheet and 480p video for visual defects', cfg)?.rule, 'no-downscale-subagent');
  assert.equal(checkSubagentPrompt('Inspect all 1:1 native tiles in ./qc-tiles', cfg), null);
});

test('evaluateStopGate enforces 100% tile coverage, detects stale re-captures, and supersedes older manifests on re-slice', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-stop-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });
    const srcPath = join(work, 'home.png');
    const pxV1 = Buffer.alloc(1080 * 1400 * 4, 10);
    writeFileSync(srcPath, encodePng({ width: 1080, height: 1400, colorType: 6, bitDepth: 8, pixels: pxV1 }));

    const outV1 = join(work, 'tiles-v1');
    const r1 = sliceInput(srcPath, outV1, { maxSide: 900, overlap: 140, stateDir });
    const tilesV1 = r1.manifest.sources[0].tiles;
    assert.ok(tilesV1.length >= 4);

    const ledger = {
      verified: {},
      manifests: { [pathKey(r1.manifestPath)]: { manifestPath: r1.manifestPath, registeredAt: Date.now() } },
    };

    // Only read half of the tiles -> STOP must block
    for (let i = 0; i < Math.floor(tilesV1.length / 2); i++) {
      assert.equal(recordVerifiedRead(ledger, tilesV1[i].path, Date.now(), cfg), true);
    }
    const gPartial = evaluateStopGate({ replyText: 'Visual QC passed, UI looks clean!', ledger, config: cfg });
    assert.equal(gPartial.block, true);
    assert.match(gPartial.reasons.join('\n'), /Incomplete 1:1 tile coverage/);

    // Read remaining tiles -> STOP must allow
    for (let i = Math.floor(tilesV1.length / 2); i < tilesV1.length; i++) {
      assert.equal(recordVerifiedRead(ledger, tilesV1[i].path, Date.now(), cfg), true);
    }
    const gComplete = evaluateStopGate({ replyText: 'Visual QC passed, UI looks clean!', ledger, config: cfg });
    assert.equal(gComplete.block, false);

    // Modify source image after slicing -> STOP must block as STALE!
    const pxV2 = Buffer.alloc(1080 * 1400 * 4, 99);
    writeFileSync(srcPath, encodePng({ width: 1080, height: 1400, colorType: 6, bitDepth: 8, pixels: pxV2 }));
    // Force mtime delta in case filesystem mtime granularity is coarse
    const gStale = evaluateStopGate({
      replyText: 'Visual QC passed!',
      ledger,
      config: cfg,
    });
    // Ensure stale detection works even if mtime tick coincided (size or mtime diff triggers sha256)
    // Re-write with distinct size if identical compression occurred
    if (!gStale.block) {
      pxV2[0] = 1; pxV2[5000] = 200;
      writeFileSync(srcPath, encodePng({ width: 1080, height: 1400, colorType: 6, bitDepth: 8, pixels: pxV2 }));
    }
    const gStale2 = evaluateStopGate({ replyText: 'Visual QC passed!', ledger, config: cfg });
    assert.equal(gStale2.block, true);
    assert.match(gStale2.reasons.join('\n'), /changed after slicing/i);

    // Fix -> re-slice into outV2 -> read all v2 tiles -> STOP must allow (superseding stale v1 manifest!)
    const outV2 = join(work, 'tiles-v2');
    const r2 = sliceInput(srcPath, outV2, { maxSide: 900, overlap: 140, stateDir });
    ledger.manifests[pathKey(r2.manifestPath)] = { manifestPath: r2.manifestPath, registeredAt: Date.now() + 100 };
    for (const t of r2.manifest.sources[0].tiles) {
      assert.equal(recordVerifiedRead(ledger, t.path, Date.now() + 200, cfg), true);
    }
    const gV2Ok = evaluateStopGate({ replyText: 'Visual QC passed on re-capture!', ledger, config: cfg });
    assert.equal(gV2Ok.block, false);

    // Explicit downscale admission always blocks even with full coverage
    const gAdmit = evaluateStopGate({ replyText: 'Checked the 480p downscaled video and it looks clean.', ledger, config: cfg });
    assert.equal(gAdmit.block, true);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('project config via --allow-project-config can only tighten limits, never weaken or disable guards', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-cfg-'));
  try {
    const userCfg = join(work, 'user.json');
    writeFileSync(userCfg, JSON.stringify({ maxSide: 960, enforceStopGate: true }));
    const projCfg = join(work, 'visual-guard.config.json');
    writeFileSync(projCfg, JSON.stringify({
      maxSide: 4000, // attempt to loosen -> must be clamped to 960
      enforceStopGate: false, // attempt to disable -> must remain true
      minVideoShortSide: 1080, // tightening -> must apply
    }));

    const loaded = loadConfig({ configPath: userCfg, allowProjectConfig: true, cwd: work });
    assert.equal(loaded.maxSide, 960);
    assert.equal(loaded.enforceStopGate, true);
    assert.equal(loaded.minVideoShortSide, 1080);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
