import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { axisSpans, detectBackends, planTiles, sliceInput } from '../src/slicer.mjs';
import { extractVideoFrames } from '../src/video-frames.mjs';
import { decodePng, encodePng } from '../src/png-codec.mjs';
import { probeImage } from '../src/image-probe.mjs';

test('axisSpans satisfies full coverage, <=limit width, and >=overlap invariants', () => {
  for (const [total, limit, overlap] of [
    [400, 900, 140],
    [900, 900, 140],
    [901, 900, 140],
    [1080, 900, 140],
    [2400, 900, 140],
    [3840, 900, 140],
    [2160, 800, 0],
  ]) {
    const spans = axisSpans(total, limit, overlap);
    assert.equal(spans[0][0], 0);
    assert.equal(spans[spans.length - 1][1], total);
    for (let i = 0; i < spans.length; i++) {
      const [s, e] = spans[i];
      assert.ok(e - s <= limit, `span ${s}..${e} exceeded limit ${limit}`);
      assert.ok(e > s);
      if (i > 0) {
        const prevEnd = spans[i - 1][1];
        assert.ok(prevEnd - s >= overlap, `overlap ${prevEnd - s} < ${overlap}`);
      }
    }
  }
  assert.throws(() => axisSpans(1000, 900, 900), /overlap/);
  assert.throws(() => axisSpans(1000, 32, 10), /max-side/);
});

test('sliceInput produces bit-exact 1:1 PNG tiles for a 1080x2400 screenshot with zero external deps', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-slice-'));
  try {
    const w = 1080;
    const h = 2400;
    const pixels = Buffer.allocUnsafe(w * h * 4);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        const off = (y * w + x) * 4;
        pixels[off] = x & 0xff;
        pixels[off + 1] = y & 0xff;
        pixels[off + 2] = ((x >> 3) ^ (y >> 3)) & 0xff;
        pixels[off + 3] = 255;
      }
    }
    const srcPath = join(work, 'phone_screen.png');
    writeFileSync(srcPath, encodePng({ width: w, height: h, colorType: 6, bitDepth: 8, pixels }));

    const outDir = join(work, 'tiles');
    const stateDir = join(work, 'state');
    const { manifestPath, manifest } = sliceInput(srcPath, outDir, { maxSide: 900, overlap: 140, stateDir });

    assert.ok(existsSync(manifestPath));
    assert.equal(manifest.sources.length, 1);
    const src = manifest.sources[0];
    assert.equal(src.backend, 'native-png');
    assert.equal(src.width, 1080);
    assert.equal(src.height, 2400);
    assert.equal(src.needsSlicing, true);
    assert.equal(src.tiles.length, planTiles(1080, 2400, { maxSide: 900, overlap: 140 }).length);

    // Reassemble from tiles and assert 100% pixel identity against original buffer
    const covered = new Uint8Array(w * h);
    for (const tile of src.tiles) {
      assert.ok(tile.width <= 900 && tile.height <= 900);
      const dec = decodePng(readFileSync(tile.path));
      assert.equal(dec.width, tile.width);
      assert.equal(dec.height, tile.height);
      for (let ty = 0; ty < tile.height; ty++) {
        const srcRowStart = ((tile.y0 + ty) * w + tile.x0) * 4;
        const dstRowStart = ty * tile.width * 4;
        assert.ok(
          dec.pixels.subarray(dstRowStart, dstRowStart + tile.width * 4).equals(
            pixels.subarray(srcRowStart, srcRowStart + tile.width * 4),
          ),
          `tile ${tile.index} row ${ty} pixel mismatch`,
        );
        for (let tx = 0; tx < tile.width; tx++) {
          covered[(tile.y0 + ty) * w + (tile.x0 + tx)] = 1;
        }
      }
    }
    assert.equal(covered.indexOf(0), -1, 'every single pixel of 1080x2400 must be covered');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('sliceInput on a directory skips its own --out subdir and handles same-stem collisions', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-dir-'));
  try {
    const tiny = encodePng({ width: 200, height: 200, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(200 * 200 * 4) });
    writeFileSync(join(work, 'screen a.png'), tiny);
    writeFileSync(join(work, 'screen_a.png'), tiny);
    const outDir = join(work, 'tiles');
    const stateDir = join(work, 'state');

    const r1 = sliceInput(work, outDir, { maxSide: 900, overlap: 140, stateDir });
    assert.equal(r1.manifest.sources.length, 2);
    const tilePaths = new Set(r1.manifest.sources.flatMap((s) => s.tiles.map((t) => t.path)));
    assert.equal(tilePaths.size, 2, 'disambiguated stems must not overwrite each other');

    // Re-running on same dir should not pick up generated tiles inside outDir
    const r2 = sliceInput(work, outDir, { maxSide: 900, overlap: 140, stateDir });
    assert.equal(r2.manifest.sources.length, 2);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('video frames extraction produces exact 1:1 PNG frames + optional ref and tiles when ffmpeg is available', (t) => {
  const backends = detectBackends();
  if (!backends.ffmpeg || !backends.ffprobe) {
    t.skip('ffmpeg/ffprobe not installed');
    return;
  }

  const work = mkdtempSync(join(tmpdir(), 'vg-vid-'));
  try {
    const vidPath = join(work, 'sample_1080p.mp4');
    execFileSync(
      'ffmpeg',
      [
        '-y', '-v', 'error',
        '-f', 'lavfi', '-i', 'testsrc2=size=1280x720:rate=10',
        '-t', '0.5',
        '-c:v', 'libx264', '-pix_fmt', 'yuv420p',
        vidPath,
      ],
      { timeout: 30_000, windowsHide: true },
    );

    const refPath = join(work, 'start_ref.png');
    writeFileSync(refPath, encodePng({ width: 400, height: 400, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(400 * 400 * 4) }));

    // 1. Native frames with --box crop (zero resize)
    const outBox = join(work, 'frames-box');
    const stateDir = join(work, 'state');
    const rBox = extractVideoFrames(vidPath, outBox, { count: 3, box: [100, 50, 740, 530], refPath, stateDir });
    assert.equal(rBox.manifest.sources[0].frameCountExtracted, 3);
    assert.equal(rBox.manifest.sources[0].tiles.length, 4); // 1 ref + 3 frames
    const firstFrame = rBox.manifest.sources[0].tiles.find((x) => x.index === 1);
    const fp = probeImage(firstFrame.path);
    assert.equal(fp.width, 640);
    assert.equal(fp.height, 480);

    // 2. Native frames tiled into <=900px 1:1 tiles
    const outTiled = join(work, 'frames-tiled');
    const rTiled = extractVideoFrames(vidPath, outTiled, { count: 2, tile: true, maxSide: 900, overlap: 140, stateDir });
    // 1280x720 with maxSide=900 -> 2x1 = 2 tiles per frame -> 4 tiles total
    assert.equal(rTiled.manifest.totalTiles, 4);
    for (const tile of rTiled.manifest.sources[0].tiles) {
      assert.ok(tile.width <= 900 && tile.height <= 900);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
