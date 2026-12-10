import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readdirSync, renameSync, rmdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, extname, join } from 'node:path';
import {
  DEFAULT_CONFIG,
  MANIFEST_FILENAME,
  assertSafeOutputDir,
  assertSafeOutputFileTarget,
  atomicWriteJson,
  isNetworkUncPath,
  isUnsafeNetworkPath,
  normPath,
  pathKey,
  readManifestIfPresent,
  registerManifest,
  safeDeleteOwnedOutputFile,
  safeExistsSync,
} from './config.mjs';
import { buildSafeExecEnv, probeImage, probeVideo, sha256File } from './image-probe.mjs';
import { axisSpans, sliceImageFile } from './slicer.mjs';

function escapeFfmpegPatternLiteral(str) {
  return String(str).replace(/%/g, '%%');
}

function sanitizeVideoStem(filePath, disambiguate = false) {
  const raw = basename(filePath, extname(filePath)).replace(/[^A-Za-z0-9._-]+/g, '_') || 'video';
  if (!disambiguate) return raw;
  const shortHash = createHash('sha1').update(pathKey(filePath)).digest('hex').slice(0, 6);
  return `${raw}_${shortHash}`;
}

function collectSourceOwnedPaths(src, absOut) {
  const out = [];
  if (!src || typeof src !== 'object') return out;
  for (const t of Array.isArray(src.tiles) ? src.tiles : []) {
    if (t && typeof t.path === 'string' && !isNetworkUncPath(t.path)) out.push(normPath(t.path));
    if (t && typeof t.frameSource === 'string' && !/[\\/]/.test(t.frameSource) && !t.frameSource.includes('..')) {
      out.push(normPath(join(absOut, '_raw_frames', t.frameSource)));
    }
  }
  for (const rp of Array.isArray(src.rawFramePaths) ? src.rawFramePaths : []) {
    if (typeof rp === 'string' && !isNetworkUncPath(rp)) out.push(normPath(rp));
  }
  return out;
}

/**
 * Extract 1:1 native-resolution video frames as lossless PNGs with zero downscaling.
 * - Uses `-fps_mode vfr` (compatible with FFmpeg 5.1 through 9.x where `-vsync` was removed).
 * - Uses `format=rgb24,crop=...` so odd-sized `--box` coordinates never silently truncate on YUV420p.
 * - Stages ALL outputs (frames, ref image/tiles, and frame tiles) in an isolated temp dir before touching
 *   `outDir`, so failed reruns never delete prior verified outputs and unrelated user PNGs are never touched.
 * - Merges cleanly with existing manifest sources in the same `--out` directory (both `frames` and `slice`).
 */
export function extractVideoFrames(videoPath, outDir, opts = {}) {
  const {
    startSec = 0,
    durationSec = null,
    count = null,
    every = 1,
    box = null,
    refPath = null,
    tile = 'auto',
    maxSide = 900,
    overlap = 140,
    minVideoShortSide = DEFAULT_CONFIG.minVideoShortSide,
    stateDir,
    ffmpegBin = 'ffmpeg',
    ffprobeBin = 'ffprobe',
  } = opts;

  if (isUnsafeNetworkPath(videoPath)) throw new Error(`Refusing to extract frames from network/device path: ${videoPath}`);
  const absVideo = normPath(videoPath);
  const absOut = assertSafeOutputDir(outDir);
  if (!safeExistsSync(absVideo)) throw new Error(`Video not found: ${absVideo}`);

  // Validate numeric args and optional --ref eagerly BEFORE touching outDir
  if (!Number.isFinite(Number(startSec)) || Number(startSec) < 0) {
    throw new Error(`--start must be a finite number >= 0 (got ${startSec})`);
  }
  if (durationSec != null && (!Number.isFinite(Number(durationSec)) || Number(durationSec) <= 0)) {
    throw new Error(`--duration must be a finite number > 0 (got ${durationSec})`);
  }
  if (count != null && (!Number.isInteger(Number(count)) || Number(count) < 1)) {
    throw new Error(`--count must be an integer >= 1 (got ${count})`);
  }
  const step = Number(every);
  if (!Number.isInteger(step) || step < 1) {
    throw new Error(`--every must be an integer >= 1 (got ${every})`);
  }
  axisSpans(100, maxSide, overlap);

  let absRef = null;
  let refInfo = null;
  if (refPath) {
    if (isUnsafeNetworkPath(refPath)) throw new Error(`Refusing to read reference from network/device path: ${refPath}`);
    absRef = normPath(refPath);
    if (!safeExistsSync(absRef)) throw new Error(`Reference image not found: ${absRef}`);
    refInfo = probeImage(absRef);
    if (!refInfo) throw new Error(`Unsupported or unreadable reference image: ${absRef}`);
  }

  const meta = probeVideo(absVideo, { ffprobeBin });
  if (!meta) throw new Error(`Cannot probe video (ensure ffprobe is installed): ${absVideo}`);

  const minVidShort = Number(minVideoShortSide) || 0;
  const videoShortSide = Math.min(meta.width, meta.height);
  if (minVidShort > 0 && videoShortSide < minVidShort) {
    throw new Error(
      `Refusing to extract QC frames from low-resolution video "${basename(absVideo)}" (${meta.width}x${meta.height}, short edge ${videoShortSide}px < minVideoShortSide ${minVidShort}px). Extract frames from the native full-resolution video instead.`,
    );
  }

  let cropW = meta.width;
  let cropH = meta.height;
  const vfParts = [];
  if (step > 1) {
    vfParts.push(`select=not(mod(n\\,${step}))`);
  }
  if (box) {
    const [x0, y0, x1, y1] = box.map(Math.trunc);
    if (x0 < 0 || y0 < 0 || x1 <= x0 || y1 <= y0 || x1 > meta.width || y1 > meta.height) {
      throw new Error(`Invalid --box (${x0},${y0},${x1},${y1}) for video ${meta.width}x${meta.height}`);
    }
    cropW = x1 - x0;
    cropH = y1 - y0;
    // Convert to rgb24 BEFORE crop so odd coordinates/dimensions are exact 1:1 pixels even on YUV420p
    vfParts.push(`format=rgb24,crop=${cropW}:${cropH}:${x0}:${y0}`);
  }

  const shouldTile = tile === 'auto' ? Math.max(cropW, cropH) > maxSide : Boolean(tile);

  // Inspect existing manifest so we preserve other live sources and ONLY track files owned by THIS source
  const existingManifest = readManifestIfPresent(absOut);
  const existingSources = Array.isArray(existingManifest?.data?.sources)
    ? existingManifest.data.sources.filter(
        (s) => s && typeof s === 'object' && typeof s.path === 'string' && !isNetworkUncPath(s.path),
      )
    : [];
  const videoKey = pathKey(absVideo);
  let prevSameSource = null;
  const preservedSources = [];
  const staleOwnedPaths = [];

  for (const s of existingSources) {
    if (pathKey(s.path) === videoKey) {
      prevSameSource = s;
      staleOwnedPaths.push(...collectSourceOwnedPaths(s, absOut));
    } else if (safeExistsSync(s.path)) {
      preservedSources.push(s);
    } else {
      staleOwnedPaths.push(...collectSourceOwnedPaths(s, absOut));
    }
  }

  const rawStemLower = sanitizeVideoStem(absVideo, false).toLowerCase();
  const hasStemCollision = preservedSources.some((s) => sanitizeVideoStem(s.path, false).toLowerCase() === rawStemLower);
  const stem = sanitizeVideoStem(absVideo, hasStemCollision);

  mkdirSync(absOut, { recursive: true });
  const stageDir = normPath(join(absOut, `_stage_${process.pid}_${randomBytes(6).toString('hex')}`));
  const stageFramesDir = normPath(join(stageDir, 'frames'));
  const stageOutDir = normPath(join(stageDir, 'out'));
  const stageRawDir = normPath(join(stageDir, 'raw'));
  mkdirSync(stageDir);
  mkdirSync(stageFramesDir);
  mkdirSync(stageOutDir);

  try {
    const args = ['-y', '-v', 'error'];
    if (Number(startSec) > 0) args.push('-ss', String(Number(startSec)));
    args.push('-i', absVideo);
    if (durationSec != null) args.push('-t', String(Number(durationSec)));
    if (vfParts.length > 0) args.push('-vf', vfParts.join(','));
    if (step > 1) args.push('-fps_mode', 'vfr');
    if (count != null) args.push('-frames:v', String(Math.trunc(Number(count))));

    // Escape literal `%` in directory path and stem so ffmpeg only expands `%04d`
    const escapedDir = escapeFfmpegPatternLiteral(stageFramesDir);
    const escapedStem = escapeFfmpegPatternLiteral(stem);
    args.push(join(escapedDir, `${escapedStem}__f%04d.png`));

    execFileSync(ffmpegBin, args, { timeout: 180_000, windowsHide: true, cwd: tmpdir(), env: buildSafeExecEnv() });

    const stagedFiles = readdirSync(stageFramesDir)
      .filter((n) => n.startsWith(`${stem}__f`) && n.endsWith('.png'))
      .sort()
      .map((n) => normPath(join(stageFramesDir, n)));

    if (stagedFiles.length === 0) {
      throw new Error(`No frames were extracted from ${absVideo}`);
    }

    // Verify exact 1:1 dimensions on EVERY extracted frame in BOTH tiled and untiled modes
    for (const frameFile of stagedFiles) {
      const fInfo = probeImage(frameFile);
      if (!fInfo || fInfo.width !== cropW || fInfo.height !== cropH) {
        throw new Error(
          `Extracted frame dimension mismatch for ${basename(frameFile)}: expected ${cropW}x${cropH}, got ${fInfo?.width}x${fInfo?.height}`,
        );
      }
    }

    // Stage ALL tiles and optional reference files inside stageOutDir BEFORE mutating absOut!
    const stagedMoves = []; // { from, to }
    const tiles = [];
    const rawFramePaths = [];
    let idx = 1;

    if (absRef && refInfo) {
      if (Math.max(refInfo.width, refInfo.height) > maxSide) {
        // Auto-slice oversized reference image into <=maxSide 1:1 tiles inside stageOutDir
        const refSliced = sliceImageFile(absRef, stageOutDir, { maxSide, overlap, disambiguateStem: true });
        for (const rt of refSliced.tiles) {
          const finalRefTile = normPath(join(absOut, `${stem}__ref_${basename(rt.path)}`));
          stagedMoves.push({ from: rt.path, to: finalRefTile });
          tiles.push({ ...rt, path: finalRefTile, index: idx++, kind: 'ref', refSource: basename(absRef) });
        }
      } else {
        const refFileName = `${stem}__ref_000${extname(absRef).toLowerCase() || '.png'}`;
        const stagedRef = normPath(join(stageOutDir, refFileName));
        const finalRef = normPath(join(absOut, refFileName));
        copyFileSync(absRef, stagedRef);
        stagedMoves.push({ from: stagedRef, to: finalRef });
        tiles.push({
          index: 0,
          kind: 'ref',
          x0: 0,
          y0: 0,
          x1: refInfo.width,
          y1: refInfo.height,
          width: refInfo.width,
          height: refInfo.height,
          path: finalRef,
          sha256: sha256File(stagedRef),
        });
      }
    }

    if (shouldTile) {
      mkdirSync(stageRawDir, { recursive: true });
      const finalRawDir = normPath(join(absOut, '_raw_frames'));
      for (const staged of stagedFiles) {
        const rawName = basename(staged);
        const stagedRaw = normPath(join(stageRawDir, rawName));
        const finalRaw = normPath(join(finalRawDir, rawName));
        renameSync(staged, stagedRaw);
        const sliced = sliceImageFile(stagedRaw, stageOutDir, { maxSide, overlap });
        stagedMoves.push({ from: stagedRaw, to: finalRaw, ensureDir: finalRawDir });
        rawFramePaths.push(finalRaw);
        for (const t of sliced.tiles) {
          const finalTile = normPath(join(absOut, basename(t.path)));
          stagedMoves.push({ from: t.path, to: finalTile });
          tiles.push({ ...t, path: finalTile, index: idx++, frameSource: rawName });
        }
      }
    } else {
      for (const staged of stagedFiles) {
        const finalFrame = normPath(join(absOut, basename(staged)));
        stagedMoves.push({ from: staged, to: finalFrame });
        tiles.push({
          index: idx++,
          x0: box ? Math.trunc(box[0]) : 0,
          y0: box ? Math.trunc(box[1]) : 0,
          x1: box ? Math.trunc(box[2]) : cropW,
          y1: box ? Math.trunc(box[3]) : cropH,
          width: cropW,
          height: cropH,
          path: finalFrame,
          sha256: sha256File(staged),
        });
      }
    }

    // All extraction, slicing, and verification succeeded — commit staged outputs to absOut
    for (const mv of stagedMoves) {
      if (mv.ensureDir) {
        assertSafeOutputDir(mv.ensureDir, absOut);
        mkdirSync(mv.ensureDir, { recursive: true });
      }
      assertSafeOutputFileTarget(mv.to);
      renameSync(mv.from, mv.to);
    }

    const prevTs = prevSameSource ? (Date.parse(prevSameSource.slicedAt || '') || 0) : 0;
    const nowMs = Math.max(Date.now(), prevTs + 1);

    const newSource = {
      sourceKind: 'video',
      path: absVideo,
      format: meta.format,
      width: meta.width,
      height: meta.height,
      duration: meta.duration,
      fps: meta.fps,
      size: meta.size,
      mtimeMs: meta.mtimeMs,
      sha256: sha256File(absVideo),
      slicedAt: new Date(nowMs).toISOString(),
      tileMaxSide: maxSide,
      tileOverlap: overlap,
      cropWidth: cropW,
      cropHeight: cropH,
      ...(box ? { box: box.map(Math.trunc) } : {}),
      frameCountExtracted: stagedFiles.length,
      tiled: shouldTile,
      rawFramePaths,
      tiles,
    };

    const mergedSources = [...preservedSources, newSource];
    const activeOwnedKeys = new Set();
    for (const s of mergedSources) {
      for (const p of collectSourceOwnedPaths(s, absOut)) activeOwnedKeys.add(pathKey(p));
    }

    // Remove ONLY manifest-tracked generated files strictly inside absOut / absOut/_raw_frames.
    // Unrelated user files (e.g. `clip__final.png`) and any path outside absOut are NEVER deleted.
    for (const oldPath of staleOwnedPaths) {
      if (!activeOwnedKeys.has(pathKey(oldPath))) {
        safeDeleteOwnedOutputFile(oldPath, absOut);
      }
    }
    const rawDirPath = normPath(join(absOut, '_raw_frames'));
    if (safeExistsSync(rawDirPath)) {
      try {
        assertSafeOutputDir(rawDirPath, absOut);
        if (readdirSync(rawDirPath).length === 0) rmdirSync(rawDirPath);
      } catch { /* ignore */ }
    }

    const totalTiles = mergedSources.reduce((acc, s) => acc + (Array.isArray(s.tiles) ? s.tiles.length : 0), 0);
    const hasVideo = mergedSources.some((s) => s.sourceKind === 'video' || typeof s.frameCountExtracted === 'number');
    const hasImage = mergedSources.some((s) => !(s.sourceKind === 'video' || typeof s.frameCountExtracted === 'number'));
    const kind = hasVideo && hasImage ? 'mixed' : (hasVideo ? 'video-frames' : 'image-tiles');

    const manifest = {
      schemaVersion: 1,
      kind,
      createdAt: new Date(nowMs).toISOString(),
      maxSide,
      overlap,
      outDir: absOut,
      totalTiles,
      sources: mergedSources,
    };

    const manifestPath = normPath(join(absOut, MANIFEST_FILENAME));
    atomicWriteJson(manifestPath, manifest);
    registerManifest(manifestPath, manifest, stateDir);

    return { manifestPath, manifest, extractedSource: newSource };
  } finally {
    try { rmSync(stageDir, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}
