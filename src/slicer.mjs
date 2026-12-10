import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, extname, join, resolve } from 'node:path';
import {
  MANIFEST_FILENAME,
  assertSafeOutputDir,
  assertSafeOutputFileTarget,
  atomicWriteBuffer,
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
import { IMAGE_EXT_RE, buildSafeExecEnv, probeImage, sha256File } from './image-probe.mjs';
import { cropDecodedPng, decodePng, encodePng } from './png-codec.mjs';

const CONTACT_SHEET_SLICE_BLOCK_RE =
  /(?:^|[_.-])(?:360p|480p|540p|contact[_-]?sheet|(?:contact|qc|thumb|thumbs|thumbnail|frame|frames|preview)[_-]?sheet|sheet_?\d+|montage|(?:thumb|thumbs|thumbnail|frame|frames|contact|qc|preview|video)[_-]?grid|grid[_-]?(?:sheet|qc|preview|thumb|thumbs|frames|\d+x\d+)|qc[_-]?small|lowres|downscale)(?:$|[._-])/i;

export const MAX_TILES_PER_IMAGE = 4096;

/**
 * Compute 1D inclusive-exclusive [start, end) spans covering [0, total) with exact native pixels.
 * Guarantees:
 *   - Every pixel in [0, total) is covered by at least one span.
 *   - No span exceeds `limit`.
 *   - Adjacent spans overlap by at least `overlap` pixels (when total > limit).
 */
export function axisSpans(total, limit = 900, overlap = 140, { maxSpans = MAX_TILES_PER_IMAGE } = {}) {
  const tRaw = Number(total);
  const limRaw = Number(limit);
  const ovRaw = Number(overlap);
  if (!Number.isFinite(tRaw) || Math.trunc(tRaw) <= 0) {
    throw new Error(`Invalid axis length: ${total}`);
  }
  if (!Number.isFinite(limRaw) || Math.trunc(limRaw) < 64) {
    throw new Error(`--max-side must be a finite integer >= 64 (got ${limit})`);
  }
  const t = Math.trunc(tRaw);
  const lim = Math.trunc(limRaw);
  if (!Number.isFinite(ovRaw) || Math.trunc(ovRaw) < 0 || Math.trunc(ovRaw) >= lim) {
    throw new Error(`--overlap must satisfy 0 <= overlap < max-side (got ${overlap} vs ${limit})`);
  }
  const ov = Math.trunc(ovRaw);

  if (t <= lim) return [[0, t]];
  const step = lim - ov;
  // O(1) pre-allocation cap check prevents V8 OOM on adversarial dimensions like 1e9 with overlap=limit-1
  const estimatedCount = Math.ceil((t - lim) / step) + 1;
  if (!Number.isFinite(estimatedCount) || estimatedCount > maxSpans) {
    throw new Error(
      `Planned axis span count (${estimatedCount}) exceeds safety cap (${maxSpans}). Increase --max-side or decrease --overlap.`,
    );
  }
  const spans = [];
  let pos = 0;
  while (true) {
    const end = Math.min(t, pos + lim);
    if (end === t) {
      const start = Math.max(0, t - lim);
      if (spans.length === 0 || spans[spans.length - 1][0] !== start || spans[spans.length - 1][1] !== end) {
        spans.push([start, end]);
      }
      break;
    }
    spans.push([pos, end]);
    pos += step;
  }
  return spans;
}

export function planTiles(width, height, { maxSide = 900, overlap = 140, maxTiles = MAX_TILES_PER_IMAGE } = {}) {
  const xs = axisSpans(width, maxSide, overlap, { maxSpans: maxTiles });
  const ys = axisSpans(height, maxSide, overlap, { maxSpans: maxTiles });
  if (xs.length * ys.length > maxTiles) {
    throw new Error(
      `Planned tile count (${xs.length * ys.length}) exceeds safety cap (${maxTiles}). Increase --max-side or decrease --overlap.`,
    );
  }
  const tiles = [];
  let index = 1;
  for (const [y0, y1] of ys) {
    for (const [x0, x1] of xs) {
      tiles.push({ index, x0, y0, x1, y1, width: x1 - x0, height: y1 - y0 });
      index++;
    }
  }
  return tiles;
}

function sanitizeStem(filePath, disambiguate = false) {
  const raw = basename(filePath, extname(filePath)).replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '') || 'image';
  if (!disambiguate) return raw;
  const shortHash = createHash('sha1').update(pathKey(filePath)).digest('hex').slice(0, 6);
  return `${raw}_${shortHash}`;
}

function hasBinary(cmd, args = ['-version']) {
  try {
    execFileSync(cmd, args, {
      stdio: 'ignore',
      timeout: 4000,
      windowsHide: true,
      cwd: tmpdir(),
      env: buildSafeExecEnv(),
    });
    return true;
  } catch {
    return false;
  }
}

export function detectBackends() {
  const ffmpeg = hasBinary('ffmpeg', ['-version']);
  const ffprobe = hasBinary('ffprobe', ['-version']);
  const pyEnv = buildSafeExecEnv({ isolatePython: true });
  let pythonPil = null;
  for (const py of process.platform === 'win32' ? ['python', 'py', 'python3'] : ['python3', 'python']) {
    try {
      // `-I` (isolated mode) + safe tmpdir cwd prevents importing planted `./PIL.py` or `./json.py` from the repo
      const args = py === 'py' ? ['-3', '-I', '-c', 'import PIL'] : ['-I', '-c', 'import PIL'];
      execFileSync(py, args, { stdio: 'ignore', timeout: 4000, windowsHide: true, cwd: tmpdir(), env: pyEnv });
      pythonPil = py;
      break;
    } catch { /* try next */ }
  }
  return { nativePng: true, ffmpeg, ffprobe, pythonPil };
}

function sliceViaFfmpeg(srcPath, tileSpecs, outDir, stem) {
  assertSafeOutputDir(outDir);
  const stageDir = normPath(join(outDir, `_stage_ff_${process.pid}_${randomBytes(6).toString('hex')}`));
  mkdirSync(stageDir);
  const execEnv = buildSafeExecEnv();
  try {
    const stagedItems = [];
    for (const spec of tileSpecs) {
      const name = `${stem}__t${String(spec.index).padStart(2, '0')}_${spec.x0}_${spec.y0}_${spec.x1}_${spec.y1}.png`;
      const stagedPath = normPath(join(stageDir, name));
      const dst = normPath(join(outDir, name));
      assertSafeOutputFileTarget(dst);
      execFileSync(
        'ffmpeg',
        [
          '-y',
          '-v', 'error',
          '-i', srcPath,
          '-vf', `format=rgb24,crop=${spec.width}:${spec.height}:${spec.x0}:${spec.y0}`,
          '-frames:v', '1',
          stagedPath,
        ],
        { timeout: 30_000, windowsHide: true, cwd: tmpdir(), env: execEnv },
      );
      const probed = probeImage(stagedPath);
      if (!probed || probed.width !== spec.width || probed.height !== spec.height) {
        throw new Error(`ffmpeg tile dimension mismatch for ${name}: expected ${spec.width}x${spec.height}, got ${probed?.width}x${probed?.height}`);
      }
      stagedItems.push({ spec, stagedPath, dst, sha256: sha256File(stagedPath) });
    }
    const written = [];
    for (const item of stagedItems) {
      // Atomic rename replaces any planted file symlink at `dst` without touching its target
      renameSync(item.stagedPath, item.dst);
      written.push({ ...item.spec, path: item.dst, sha256: item.sha256 });
    }
    return written;
  } finally {
    try { rmSync(stageDir, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}

function sliceViaPythonPil(pyBin, srcPath, tileSpecs, outDir, stem, expectedW, expectedH) {
  assertSafeOutputDir(outDir);
  const stageDir = normPath(join(outDir, `_stage_pil_${process.pid}_${randomBytes(6).toString('hex')}`));
  mkdirSync(stageDir);
  try {
    // Pass tile specs via stdin to avoid OS command-line length limits (ENAMETOOLONG on large images).
    // Write ONLY into an exclusive stage directory using O_CREAT|O_EXCL, then atomically rename into outDir,
    // and execute Python in `-I` isolated mode from tmpdir() so local PIL.py/json.py are never imported.
    const pyCode = [
      'import json, os, sys',
      'from PIL import Image, ImageOps',
      'payload = json.loads(sys.stdin.read())',
      'src = payload["src"]',
      'stage_dir = payload["stageDir"]',
      'stem = payload["stem"]',
      'specs = payload["specs"]',
      'exp_w = payload["expectedW"]',
      'exp_h = payload["expectedH"]',
      'Image.MAX_IMAGE_PIXELS = max(Image.MAX_IMAGE_PIXELS or 0, min(exp_w * exp_h + 1, 500_000_000))',
      'PNG_MODES = ("1", "L", "LA", "P", "RGB", "RGBA", "I", "I;16", "I;16B", "I;16L")',
      'flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)',
      'with Image.open(src) as im:',
      '    im = ImageOps.exif_transpose(im)',
      '    if im.size != (exp_w, exp_h):',
      '        raise ValueError(f"EXIF/orientation dimension mismatch: probed {exp_w}x{exp_h}, decoded {im.size[0]}x{im.size[1]}")',
      '    if im.mode not in PNG_MODES:',
      '        im = im.convert("RGBA" if "A" in im.mode else "RGB")',
      '    for s in specs:',
      '        if s["x1"] > im.width or s["y1"] > im.height:',
      '            raise ValueError(f"Tile out of image bounds: {s} vs {im.size}")',
      '        tile = im.crop((s["x0"], s["y0"], s["x1"], s["y1"]))',
      '        name = f"{stem}__t{s[\'index\']:02d}_{s[\'x0\']}_{s[\'y0\']}_{s[\'x1\']}_{s[\'y1\']}.png"',
      '        dst = os.path.join(stage_dir, name)',
      '        fd = os.open(dst, flags, 0o600)',
      '        with os.fdopen(fd, "wb") as fp:',
      '            tile.save(fp, "PNG")',
    ].join('\n');

    const prefixArgs = pyBin === 'py' ? ['-3', '-I', '-c', pyCode] : ['-I', '-c', pyCode];
    execFileSync(pyBin, prefixArgs, {
      input: JSON.stringify({ src: srcPath, stageDir, stem, specs: tileSpecs, expectedW, expectedH }),
      encoding: 'utf8',
      timeout: 60_000,
      windowsHide: true,
      cwd: tmpdir(),
      env: buildSafeExecEnv({ isolatePython: true }),
    });

    const stagedItems = [];
    for (const spec of tileSpecs) {
      const name = `${stem}__t${String(spec.index).padStart(2, '0')}_${spec.x0}_${spec.y0}_${spec.x1}_${spec.y1}.png`;
      const stagedPath = normPath(join(stageDir, name));
      const dst = normPath(join(outDir, name));
      assertSafeOutputFileTarget(dst);
      const probed = probeImage(stagedPath);
      if (!probed || probed.width !== spec.width || probed.height !== spec.height) {
        throw new Error(`Pillow tile dimension mismatch for ${name}: expected ${spec.width}x${spec.height}, got ${probed?.width}x${probed?.height}`);
      }
      stagedItems.push({ spec, stagedPath, dst, sha256: sha256File(stagedPath) });
    }

    const written = [];
    for (const item of stagedItems) {
      renameSync(item.stagedPath, item.dst);
      written.push({ ...item.spec, path: item.dst, sha256: item.sha256 });
    }
    return written;
  } finally {
    try { rmSync(stageDir, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}

export function sliceImageFile(
  srcPath,
  outDir,
  { maxSide = 900, overlap = 140, disambiguateStem = false, backends, getBackends } = {},
) {
  const absSrc = normPath(srcPath);
  const absOut = assertSafeOutputDir(outDir, dirname(absSrc));
  if (!safeExistsSync(absSrc)) throw new Error(`Source image not found: ${absSrc}`);

  const info = probeImage(absSrc);
  if (!info) throw new Error(`Unsupported or unreadable image: ${absSrc}`);

  mkdirSync(absOut, { recursive: true });
  const tileSpecs = planTiles(info.width, info.height, { maxSide, overlap });
  const stem = sanitizeStem(absSrc, disambiguateStem);
  const srcSha256 = sha256File(absSrc);
  let backendUsed = 'native-png';
  let tiles = null;

  // Fast, zero-dependency path for standard non-EXIF-rotated PNGs within in-memory pixel cap
  const rawPixels = (info.rawWidth || info.width) * (info.rawHeight || info.height);
  if (info.format === 'png' && (info.orientation ?? 1) === 1 && rawPixels <= 100_000_000) {
    const rawBuf = readFileSync(absSrc);
    const decoded = decodePng(rawBuf);
    if (decoded.supported) {
      tiles = [];
      for (const spec of tileSpecs) {
        const cropped = cropDecodedPng(decoded, spec.x0, spec.y0, spec.x1, spec.y1);
        const pngBuf = encodePng(cropped);
        const name = `${stem}__t${String(spec.index).padStart(2, '0')}_${spec.x0}_${spec.y0}_${spec.x1}_${spec.y1}.png`;
        const dst = normPath(join(absOut, name));
        // Atomic write via O_EXCL temp file + renameSync so planted symlinks at dst are never followed
        atomicWriteBuffer(dst, pngBuf);
        tiles.push({
          ...spec,
          path: dst,
          sha256: createHash('sha256').update(pngBuf).digest('hex'),
        });
      }
    }
  }

  // Fallback for JPEG/WebP/GIF/BMP, EXIF-rotated PNGs, or interlaced/sub-8-bit/huge PNGs
  if (!tiles) {
    const avail = backends || (typeof getBackends === 'function' ? getBackends() : detectBackends());
    if (avail.pythonPil) {
      backendUsed = `python-pil (${avail.pythonPil})`;
      tiles = sliceViaPythonPil(avail.pythonPil, absSrc, tileSpecs, absOut, stem, info.width, info.height);
    } else if (avail.ffmpeg) {
      backendUsed = 'ffmpeg';
      tiles = sliceViaFfmpeg(absSrc, tileSpecs, absOut, stem);
    } else {
      throw new Error(
        `Cannot slice ${info.format.toUpperCase()} image "${basename(absSrc)}" without ffmpeg or Python Pillow installed. Standard 8/16-bit PNGs work with zero dependencies.`,
      );
    }
  }

  return {
    sourceKind: 'image',
    path: absSrc,
    format: info.format,
    width: info.width,
    height: info.height,
    size: info.size,
    mtimeMs: info.mtimeMs,
    sha256: srcSha256,
    slicedAt: new Date().toISOString(),
    tileMaxSide: maxSide,
    tileOverlap: overlap,
    needsSlicing: Math.max(info.width, info.height) > maxSide,
    backend: backendUsed,
    tiles,
  };
}

export function sliceInput(inputPath, outDir, { maxSide = 900, overlap = 140, stateDir, allowContactSheet = false } = {}) {
  if (isUnsafeNetworkPath(inputPath)) throw new Error(`Refusing to slice network/device path: ${inputPath}`);
  const absIn = normPath(inputPath);
  if (!safeExistsSync(absIn)) throw new Error(`Input path does not exist: ${absIn}`);

  // Validate numeric args eagerly before touching disk
  axisSpans(100, maxSide, overlap);

  const st = statSync(absIn);
  const anchorDir = st.isDirectory() ? absIn : resolve(absIn, '..');
  const absOut = assertSafeOutputDir(outDir || join(anchorDir, '.visual-guard-tiles'), anchorDir);
  const outKey = pathKey(absOut);

  let files = [];
  if (st.isDirectory()) {
    for (const entry of readdirSync(absIn, { withFileTypes: true })) {
      if (!entry.isFile()) continue;
      if (!IMAGE_EXT_RE.test(entry.name)) continue;
      if (entry.name === MANIFEST_FILENAME) continue;
      if (!allowContactSheet && CONTACT_SHEET_SLICE_BLOCK_RE.test(entry.name)) continue;
      const full = normPath(join(absIn, entry.name));
      if (pathKey(full).startsWith(outKey + (process.platform === 'win32' ? '\\' : '/'))) continue;
      files.push(full);
    }
    files.sort();
  } else {
    if (!allowContactSheet && CONTACT_SHEET_SLICE_BLOCK_RE.test(basename(absIn))) {
      throw new Error(
        `Refusing to slice downscaled/contact-sheet file "${basename(absIn)}". Slice the original full-resolution image instead.`,
      );
    }
    files = [absIn];
  }

  if (files.length === 0) {
    throw new Error(`No supported images found at: ${absIn}`);
  }

  // Merge with any existing manifest (image-tiles, video-frames, or mixed) in the same output directory
  // so slicing multiple images or mixing `slice` + `frames` into the same `--out` preserves all live sources.
  const existingManifest = readManifestIfPresent(absOut);
  const existingSources = Array.isArray(existingManifest?.data?.sources)
    ? existingManifest.data.sources.filter(
        (s) => s && typeof s === 'object' && typeof s.path === 'string' && !isUnsafeNetworkPath(s.path),
      )
    : [];

  const incomingKeys = new Set(files.map((f) => pathKey(f)));
  const prevByKey = new Map();
  const preservedSources = [];
  const staleOwnedPaths = [];

  const collectSourcePaths = (src) => {
    const out = [];
    for (const t of Array.isArray(src.tiles) ? src.tiles : []) {
      if (t && typeof t.path === 'string' && !isNetworkUncPath(t.path)) out.push(t.path);
      if (t && typeof t.frameSource === 'string' && !/[\\/]/.test(t.frameSource) && !t.frameSource.includes('..')) {
        out.push(normPath(join(absOut, '_raw_frames', t.frameSource)));
      }
    }
    for (const rp of Array.isArray(src.rawFramePaths) ? src.rawFramePaths : []) {
      if (typeof rp === 'string' && !isNetworkUncPath(rp)) out.push(rp);
    }
    return out;
  };

  for (const s of existingSources) {
    const sk = pathKey(s.path);
    if (incomingKeys.has(sk)) {
      prevByKey.set(sk, s);
      staleOwnedPaths.push(...collectSourcePaths(s));
    } else if (safeExistsSync(s.path)) {
      preservedSources.push(s);
    } else {
      // Source file was deleted from disk: prune dead entry so fresh slices in the same --out are never deadlocked
      staleOwnedPaths.push(...collectSourcePaths(s));
    }
  }

  // Disambiguate stems across both incoming files AND preserved sources from prior slices in the same outDir
  const stemCounts = new Map();
  for (const s of preservedSources) {
    const k = sanitizeStem(s.path, false).toLowerCase();
    stemCounts.set(k, (stemCounts.get(k) || 0) + 1);
  }
  for (const f of files) {
    const k = sanitizeStem(f, false).toLowerCase();
    stemCounts.set(k, (stemCounts.get(k) || 0) + 1);
  }

  // Lazy-detect external backends only if a file cannot be handled by the zero-dep native PNG slicer
  let cachedBackends = null;
  const getBackends = () => {
    if (!cachedBackends) cachedBackends = detectBackends();
    return cachedBackends;
  };
  const newSources = [];
  for (const f of files) {
    const dup = (stemCounts.get(sanitizeStem(f, false).toLowerCase()) || 0) > 1;
    const res = sliceImageFile(f, absOut, { maxSide, overlap, disambiguateStem: dup, getBackends });
    const prev = prevByKey.get(pathKey(f));
    const prevTs = prev ? (Date.parse(prev.slicedAt || '') || 0) : 0;
    const curTs = Date.parse(res.slicedAt) || Date.now();
    if (curTs <= prevTs) {
      res.slicedAt = new Date(prevTs + 1).toISOString();
    }
    newSources.push(res);
  }

  const mergedSources = [...preservedSources, ...newSources];
  const activeOwnedKeys = new Set();
  for (const s of mergedSources) {
    for (const p of collectSourcePaths(s)) activeOwnedKeys.add(pathKey(p));
  }
  for (const oldPath of staleOwnedPaths) {
    if (!activeOwnedKeys.has(pathKey(oldPath))) {
      safeDeleteOwnedOutputFile(oldPath, absOut);
    }
  }

  const totalTiles = mergedSources.reduce((acc, s) => acc + (Array.isArray(s.tiles) ? s.tiles.length : 0), 0);
  const hasVideo = mergedSources.some((s) => s.sourceKind === 'video' || typeof s.frameCountExtracted === 'number');
  const hasImage = mergedSources.some((s) => !(s.sourceKind === 'video' || typeof s.frameCountExtracted === 'number'));
  const kind = hasVideo && hasImage ? 'mixed' : (hasVideo ? 'video-frames' : 'image-tiles');

  const manifest = {
    schemaVersion: 1,
    kind,
    createdAt: new Date().toISOString(),
    maxSide,
    overlap,
    outDir: absOut,
    totalTiles,
    sources: mergedSources,
  };

  const manifestPath = normPath(join(absOut, MANIFEST_FILENAME));
  atomicWriteJson(manifestPath, manifest);
  registerManifest(manifestPath, manifest, stateDir);

  return { manifestPath, manifest, slicedSources: newSources };
}
