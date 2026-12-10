import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { closeSync, openSync, readSync, statSync } from 'node:fs';
import { constants as zlibConstants, inflateSync } from 'node:zlib';
import { tmpdir } from 'node:os';
import { delimiter, extname } from 'node:path';
import { isUnsafeNetworkPath, safeExistsSync } from './config.mjs';

export function buildSafeExecEnv({ isolatePython = false } = {}) {
  const env = { ...process.env };
  env.NoDefaultCurrentDirectoryInExePath = '1';
  const pathKeyName = Object.keys(env).find((k) => k.toLowerCase() === 'path') || 'PATH';
  if (typeof env[pathKeyName] === 'string') {
    env[pathKeyName] = env[pathKeyName]
      .split(delimiter)
      .filter((entry) => {
        const t = entry.trim().replace(/^"+|"+$/g, '');
        return t !== '' && t !== '.';
      })
      .join(delimiter);
  }
  if (isolatePython) {
    for (const k of Object.keys(env)) {
      if (/^(?:PYTHONPATH|PYTHONSTARTUP|PYTHONHOME|PYTHONINSPECT|PYTHONUSERBASE)$/i.test(k)) {
        delete env[k];
      }
    }
    env.PYTHONNOUSERSITE = '1';
    env.PYTHONSAFEPATH = '1';
  }
  return env;
}

export const IMAGE_EXT_RE = /\.(png|jpe?g|webp|gif|bmp)$/i;
export const VIDEO_EXT_RE = /\.(mp4|mov|mkv|webm|avi|m4v)$/i;
export const PDF_EXT_RE = /\.pdf$/i;
export const MEDIA_EXT_RE = /\.(png|jpe?g|webp|gif|bmp|mp4|mov|mkv|webm|avi|m4v)$/i;

function readRangeBytes(fd, fileSize, start, maxBytes) {
  if (start >= fileSize || maxBytes <= 0) return Buffer.alloc(0);
  const len = Math.min(fileSize - start, maxBytes);
  const buf = Buffer.allocUnsafe(len);
  let offset = 0;
  while (offset < len) {
    const n = readSync(fd, buf, offset, len - offset, start + offset);
    if (n <= 0) break;
    offset += n;
  }
  return offset === len ? buf : buf.subarray(0, offset);
}

function readHeaderBytes(filePath, maxBytes) {
  const fd = openSync(filePath, 'r');
  try {
    const st = statSync(filePath);
    return readRangeBytes(fd, st.size, 0, maxBytes);
  } finally {
    closeSync(fd);
  }
}

/**
 * Parse EXIF orientation (1..8) from either a JPEG `Exif\0\0` payload or a raw TIFF block
 * (as stored in WebP `EXIF` and PNG `eXIf` chunks). Supports both SHORT (type 3) and LONG (type 4).
 */
export function parseExifOrientation(buf, start, end) {
  if (end - start < 8) return 1;
  let tiff = start;
  if (
    end - start >= 14 &&
    buf[start] === 0x45 &&
    buf[start + 1] === 0x78 &&
    buf[start + 2] === 0x69 &&
    buf[start + 3] === 0x66 &&
    buf[start + 4] === 0x00 &&
    buf[start + 5] === 0x00
  ) {
    tiff = start + 6;
  }

  const littleEndian = buf[tiff] === 0x49 && buf[tiff + 1] === 0x49;
  const bigEndian = buf[tiff] === 0x4d && buf[tiff + 1] === 0x4d;
  if (!littleEndian && !bigEndian) return 1;

  const u16 = (off) => (littleEndian ? buf.readUInt16LE(off) : buf.readUInt16BE(off));
  const u32 = (off) => (littleEndian ? buf.readUInt32LE(off) : buf.readUInt32BE(off));

  if (tiff + 8 > end || u16(tiff + 2) !== 42) return 1;
  const ifd0Offset = u32(tiff + 4);
  const ifd0 = tiff + ifd0Offset;
  if (ifd0 < tiff || ifd0 + 2 > end) return 1;

  const entryCount = u16(ifd0);
  const maxEntries = Math.min(entryCount, 512);
  for (let i = 0; i < maxEntries; i++) {
    const entry = ifd0 + 2 + i * 12;
    if (entry + 12 > end) break;
    const tag = u16(entry);
    if (tag === 0x0112) {
      const type = u16(entry + 2);
      const count = u32(entry + 4);
      if (count < 1) return 1;
      let val = 1;
      if (type === 3) val = u16(entry + 8); // SHORT
      else if (type === 4) val = u32(entry + 8); // LONG
      else if (type === 1) val = buf[entry + 8]; // BYTE
      else val = u16(entry + 8);
      return val >= 1 && val <= 8 ? val : 1;
    }
  }
  return 1;
}

export function parsePngHeader(buf) {
  if (buf.length < 29) return null;
  if (
    buf[0] !== 0x89 || buf[1] !== 0x50 || buf[2] !== 0x4e || buf[3] !== 0x47 ||
    buf[4] !== 0x0d || buf[5] !== 0x0a || buf[6] !== 0x1a || buf[7] !== 0x0a
  ) {
    return null;
  }
  const chunkLen = buf.readUInt32BE(8);
  if (chunkLen !== 13 || buf.toString('ascii', 12, 16) !== 'IHDR') return null;
  const rawWidth = buf.readUInt32BE(16);
  const rawHeight = buf.readUInt32BE(20);
  if (rawWidth === 0 || rawHeight === 0) return null;

  // Walk visible chunks inside buffer to detect duplicate IHDR spoofing and eXIf orientation
  let orientation = 1;
  let offset = 8 + 12 + chunkLen;
  while (offset + 12 <= buf.length) {
    const len = buf.readUInt32BE(offset);
    const type = buf.toString('ascii', offset + 4, offset + 8);
    const dataStart = offset + 8;
    const dataEnd = dataStart + len;
    if (type === 'IHDR') {
      // Duplicate IHDR is malformed / spoofing -> reject
      return null;
    }
    if (type === 'eXIf' && dataEnd <= buf.length) {
      orientation = parseExifOrientation(buf, dataStart, dataEnd);
    }
    if (type === 'IEND') break;
    if (dataEnd + 4 > buf.length) break;
    offset = dataEnd + 4;
  }

  const swapped = orientation >= 5 && orientation <= 8;
  return {
    format: 'png',
    kind: 'image',
    width: swapped ? rawHeight : rawWidth,
    height: swapped ? rawWidth : rawHeight,
    rawWidth,
    rawHeight,
    orientation,
    bitDepth: buf[24],
    colorType: buf[25],
    interlaceMethod: buf[28],
  };
}

/** Fast O(chunks) PNG chunk-header jump scan on disk to check trailing eXIf & duplicate IHDR. */
function scanPngDiskChunks(filePath, parsed) {
  const fd = openSync(filePath, 'r');
  try {
    const st = statSync(filePath);
    const hdr = Buffer.allocUnsafe(8);
    let offset = 8 + 25; // skip signature + first IHDR (12+13)
    let chunks = 0;
    while (offset + 12 <= st.size && chunks < 20_000) {
      chunks++;
      if (readSync(fd, hdr, 0, 8, offset) < 8) break;
      const len = hdr.readUInt32BE(0);
      const type = hdr.toString('ascii', 4, 8);
      if (type === 'IHDR') return null; // duplicate IHDR -> reject
      if (type === 'eXIf' && len > 0 && len <= 2 * 1024 * 1024) {
        const exifBuf = readRangeBytes(fd, st.size, offset + 8, len);
        const ori = parseExifOrientation(exifBuf, 0, exifBuf.length);
        if (ori !== parsed.orientation) {
          const swapped = ori >= 5 && ori <= 8;
          parsed.orientation = ori;
          parsed.width = swapped ? parsed.rawHeight : parsed.rawWidth;
          parsed.height = swapped ? parsed.rawWidth : parsed.rawHeight;
        }
      }
      if (type === 'IEND') break;
      const next = offset + 12 + len;
      if (next <= offset) break;
      offset = next;
    }
    return parsed;
  } finally {
    closeSync(fd);
  }
}

export function parseJpegHeader(buf) {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) return null;
  let i = 2;
  let orientation = 1;
  while (i < buf.length - 1) {
    if (buf[i] !== 0xff) {
      i++;
      continue;
    }
    while (i < buf.length && buf[i] === 0xff) i++;
    if (i >= buf.length) break;
    const marker = buf[i];
    i++;

    if (marker === 0xd9 || marker === 0xda) break; // EOI or SOS
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue; // standalone

    if (i + 2 > buf.length) break;
    const segLen = buf.readUInt16BE(i);
    if (segLen < 2) break;
    const segEnd = Math.min(buf.length, i + segLen);

    if (marker === 0xe1 && orientation === 1) {
      orientation = parseExifOrientation(buf, i + 2, segEnd);
    }

    const isSof =
      (marker >= 0xc0 && marker <= 0xc3) ||
      (marker >= 0xc5 && marker <= 0xc7) ||
      (marker >= 0xc9 && marker <= 0xcb) ||
      (marker >= 0xcd && marker <= 0xcf);
    if (isSof) {
      if (i + 7 > buf.length) return null;
      const rawHeight = buf.readUInt16BE(i + 3);
      const rawWidth = buf.readUInt16BE(i + 5);
      if (rawWidth === 0 || rawHeight === 0) return null;
      const swapped = orientation >= 5 && orientation <= 8;
      return {
        format: 'jpeg',
        kind: 'image',
        width: swapped ? rawHeight : rawWidth,
        height: swapped ? rawWidth : rawHeight,
        rawWidth,
        rawHeight,
        orientation,
      };
    }
    i += segLen;
  }
  return null;
}

export function parseWebpHeader(buf) {
  if (buf.length < 30) return null;
  if (buf.toString('ascii', 0, 4) !== 'RIFF' || buf.toString('ascii', 8, 12) !== 'WEBP') return null;
  const chunk = buf.toString('ascii', 12, 16);

  if (chunk === 'VP8 ') {
    if (buf[23] !== 0x9d || buf[24] !== 0x01 || buf[25] !== 0x2a) return null;
    const width = buf.readUInt16LE(26) & 0x3fff;
    const height = buf.readUInt16LE(28) & 0x3fff;
    if (!width || !height) return null;
    return { format: 'webp', kind: 'image', width, height, rawWidth: width, rawHeight: height, orientation: 1 };
  }

  if (chunk === 'VP8L') {
    if (buf.length < 25 || buf[20] !== 0x2f) return null;
    const bits = buf.readUInt32LE(21);
    const width = (bits & 0x3fff) + 1;
    const height = ((bits >> 14) & 0x3fff) + 1;
    return { format: 'webp', kind: 'image', width, height, rawWidth: width, rawHeight: height, orientation: 1 };
  }

  if (chunk === 'VP8X') {
    if (buf.length < 30) return null;
    const flags = buf[20];
    const hasExif = Boolean(flags & 0x08);
    const rawWidth = 1 + (buf[24] | (buf[25] << 8) | (buf[26] << 16));
    const rawHeight = 1 + (buf[27] | (buf[28] << 8) | (buf[29] << 16));
    let orientation = 1;

    // Scan RIFF chunks inside buffer for EXIF chunk
    let offset = 12;
    while (offset + 8 <= buf.length) {
      const fourcc = buf.toString('ascii', offset, offset + 4);
      const size = buf.readUInt32LE(offset + 4);
      const dataStart = offset + 8;
      const dataEnd = dataStart + size;
      if (fourcc === 'EXIF' && dataEnd <= buf.length) {
        orientation = parseExifOrientation(buf, dataStart, dataEnd);
        break;
      }
      const padded = size + (size & 1);
      const next = dataStart + padded;
      if (next <= offset || next > buf.length) break;
      offset = next;
    }

    const swapped = orientation >= 5 && orientation <= 8;
    return {
      format: 'webp',
      kind: 'image',
      width: swapped ? rawHeight : rawWidth,
      height: swapped ? rawWidth : rawHeight,
      rawWidth,
      rawHeight,
      orientation,
      hasExifChunk: hasExif,
    };
  }

  return null;
}

/** Fast O(chunks) WebP RIFF chunk-header jump scan on disk to locate trailing EXIF chunk. */
function scanWebpDiskExif(filePath, parsed) {
  const fd = openSync(filePath, 'r');
  try {
    const st = statSync(filePath);
    const hdr = Buffer.allocUnsafe(8);
    let offset = 12;
    let chunks = 0;
    while (offset + 8 <= st.size && chunks < 2048) {
      chunks++;
      if (readSync(fd, hdr, 0, 8, offset) < 8) break;
      const fourcc = hdr.toString('ascii', 0, 4);
      const size = hdr.readUInt32LE(4);
      if (fourcc === 'EXIF' && size > 0 && size <= 2 * 1024 * 1024) {
        const exifBuf = readRangeBytes(fd, st.size, offset + 8, size);
        const ori = parseExifOrientation(exifBuf, 0, exifBuf.length);
        const swapped = ori >= 5 && ori <= 8;
        parsed.orientation = ori;
        parsed.width = swapped ? parsed.rawHeight : parsed.rawWidth;
        parsed.height = swapped ? parsed.rawWidth : parsed.rawHeight;
        break;
      }
      const padded = size + (size & 1);
      const next = offset + 8 + padded;
      if (next <= offset) break;
      offset = next;
    }
    return parsed;
  } finally {
    closeSync(fd);
  }
}

export function parseGifHeader(buf) {
  if (buf.length < 10) return null;
  const sig = buf.toString('ascii', 0, 6);
  if (sig !== 'GIF87a' && sig !== 'GIF89a') return null;
  const width = buf.readUInt16LE(6);
  const height = buf.readUInt16LE(8);
  if (!width || !height) return null;
  return { format: 'gif', kind: 'image', width, height, rawWidth: width, rawHeight: height, orientation: 1 };
}

export function parseBmpHeader(buf) {
  if (buf.length < 26 || buf[0] !== 0x42 || buf[1] !== 0x4d) return null;
  const dibSize = buf.readUInt32LE(14);
  let width = 0;
  let height = 0;
  if (dibSize === 12) {
    width = buf.readUInt16LE(18);
    height = buf.readUInt16LE(20);
  } else if (dibSize >= 40) {
    width = Math.abs(buf.readInt32LE(18));
    height = Math.abs(buf.readInt32LE(22));
  }
  if (!width || !height) return null;
  return { format: 'bmp', kind: 'image', width, height, rawWidth: width, rawHeight: height, orientation: 1 };
}

export function parseImageBuffer(buf) {
  return (
    parsePngHeader(buf) ||
    parseJpegHeader(buf) ||
    parseWebpHeader(buf) ||
    parseGifHeader(buf) ||
    parseBmpHeader(buf)
  );
}

/** Fast O(segments) JPEG marker jump scan on disk so >256 KiB APPn metadata never hides SOF/EXIF. */
function scanJpegDiskSegments(filePath) {
  const fd = openSync(filePath, 'r');
  try {
    const st = statSync(filePath);
    if (st.size < 4) return null;
    const sig = Buffer.allocUnsafe(2);
    if (readSync(fd, sig, 0, 2, 0) < 2 || sig[0] !== 0xff || sig[1] !== 0xd8) return null;

    const small = Buffer.allocUnsafe(16);
    let offset = 2;
    let orientation = 1;
    let segments = 0;

    while (offset < st.size - 1 && segments < 100_000) {
      segments++;
      // Scan for 0xFF marker prefix (skip any non-0xFF padding bytes in chunks)
      const nRead = readSync(fd, small, 0, Math.min(small.length, st.size - offset), offset);
      if (nRead < 2) break;
      let k = 0;
      while (k < nRead && small[k] !== 0xff) k++;
      if (k === nRead) {
        offset += nRead;
        continue;
      }
      offset += k;

      // Consume repeated 0xFF fill bytes
      while (offset < st.size) {
        const b = Buffer.allocUnsafe(1);
        if (readSync(fd, b, 0, 1, offset) < 1) return null;
        offset++;
        if (b[0] !== 0xff) {
          const marker = b[0];
          if (marker === 0xd9 || marker === 0xda) return null; // EOI or SOS before SOF
          if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) break; // standalone
          if (offset + 2 > st.size) return null;
          const lenBuf = Buffer.allocUnsafe(2);
          if (readSync(fd, lenBuf, 0, 2, offset) < 2) return null;
          const segLen = lenBuf.readUInt16BE(0);
          if (segLen < 2) return null;

          if (marker === 0xe1 && orientation === 1 && segLen <= 2 * 1024 * 1024) {
            const payload = readRangeBytes(fd, st.size, offset + 2, segLen - 2);
            orientation = parseExifOrientation(payload, 0, payload.length);
          }

          const isSof =
            (marker >= 0xc0 && marker <= 0xc3) ||
            (marker >= 0xc5 && marker <= 0xc7) ||
            (marker >= 0xc9 && marker <= 0xcb) ||
            (marker >= 0xcd && marker <= 0xcf);
          if (isSof) {
            if (offset + 7 > st.size) return null;
            const sofBuf = readRangeBytes(fd, st.size, offset, 7);
            if (sofBuf.length < 7) return null;
            const rawHeight = sofBuf.readUInt16BE(3);
            const rawWidth = sofBuf.readUInt16BE(5);
            if (rawWidth === 0 || rawHeight === 0) return null;
            const swapped = orientation >= 5 && orientation <= 8;
            return {
              format: 'jpeg',
              kind: 'image',
              width: swapped ? rawHeight : rawWidth,
              height: swapped ? rawWidth : rawHeight,
              rawWidth,
              rawHeight,
              orientation,
            };
          }

          offset += segLen;
          break;
        }
      }
    }
    return null;
  } finally {
    closeSync(fd);
  }
}

export function probeImage(filePath) {
  if (!filePath || isUnsafeNetworkPath(filePath) || !safeExistsSync(filePath)) return null;
  try {
    const st = statSync(filePath);
    if (!st.isFile()) return null;
    // Fast path: 256 KiB covers virtually all headers
    const buf = readHeaderBytes(filePath, 262_144);
    let parsed = parseImageBuffer(buf);
    if (!parsed && buf.length >= 2 && st.size > buf.length && buf[0] === 0xff && buf[1] === 0xd8) {
      parsed = scanJpegDiskSegments(filePath);
    }
    if (!parsed) return null;

    // Fast chunk-header jump scans for files larger than header buffer (e.g. trailing EXIF or duplicate IHDR)
    if (parsed.format === 'png' && st.size > buf.length) {
      parsed = scanPngDiskChunks(filePath, parsed);
      if (!parsed) return null;
    } else if (parsed.format === 'webp' && parsed.hasExifChunk && parsed.orientation === 1 && st.size > buf.length) {
      parsed = scanWebpDiskExif(filePath, parsed);
    }
    delete parsed.hasExifChunk;

    return {
      ...parsed,
      size: st.size,
      mtimeMs: st.mtimeMs,
    };
  } catch {
    return null;
  }
}

/**
 * Dimensions from the first 4 KiB of an image (JPEG: a marker walk to the frame header), without the structure checks
 * of `probeImage`. Several times cheaper, for ranking many files by pixel size; null for unknown formats.
 */
export function probeImageDims(filePath) {
  if (!filePath || isUnsafeNetworkPath(filePath)) return null;
  try {
    const buf = readHeaderBytes(filePath, 4096);
    const parsed = parseImageBuffer(buf);
    if (parsed) return parsed;
    return buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xd8 ? scanJpegDiskSegments(filePath) : null;
  } catch {
    return null;
  }
}

function parseFrameRate(raw) {
  if (!raw || typeof raw !== 'string') return 0;
  const [n, d] = raw.split('/').map(Number);
  if (!Number.isFinite(n) || !Number.isFinite(d) || d === 0) return 0;
  return n / d;
}

export function parseFfprobeJson(jsonStr) {
  const data = typeof jsonStr === 'string' ? JSON.parse(jsonStr) : jsonStr;
  const st = (data.streams || []).find((s) => s.codec_type === 'video') || data.streams?.[0];
  if (!st || !st.width || !st.height) return null;

  let rotation = 0;
  if (st.tags?.rotate) {
    rotation = Number(st.tags.rotate) || 0;
  } else if (Array.isArray(st.side_data_list)) {
    const dm = st.side_data_list.find((d) => typeof d.rotation === 'number' || typeof d.rotation === 'string');
    if (dm) rotation = Number(dm.rotation) || 0;
  }
  const normRot = ((Math.round(rotation) % 360) + 360) % 360;
  const swapped = normRot === 90 || normRot === 270;

  const rawWidth = Number(st.width);
  const rawHeight = Number(st.height);
  const duration = Number(data.format?.duration ?? st.duration ?? 0);
  const fps = parseFrameRate(st.avg_frame_rate) || parseFrameRate(st.r_frame_rate);
  const nbFramesRaw = Number(st.nb_frames);
  const nbFrames = Number.isFinite(nbFramesRaw) && nbFramesRaw > 0
    ? nbFramesRaw
    : (duration > 0 && fps > 0 ? Math.round(duration * fps) : 0);

  return {
    format: data.format?.format_name || 'video',
    kind: 'video',
    width: swapped ? rawHeight : rawWidth,
    height: swapped ? rawWidth : rawHeight,
    rawWidth,
    rawHeight,
    rotation: normRot,
    duration: Number.isFinite(duration) ? duration : 0,
    fps,
    nbFrames,
  };
}

export function probeVideo(filePath, { ffprobeBin = 'ffprobe', timeoutMs = 5000 } = {}) {
  if (!filePath || isUnsafeNetworkPath(filePath) || !safeExistsSync(filePath)) return null;
  try {
    const st = statSync(filePath);
    if (!st.isFile()) return null;
    const out = execFileSync(
      ffprobeBin,
      [
        '-v', 'error',
        '-select_streams', 'v:0',
        '-show_entries', 'stream=codec_type,width,height,r_frame_rate,avg_frame_rate,nb_frames,duration,side_data_list:stream_tags=rotate:format=duration,format_name',
        '-of', 'json',
        filePath,
      ],
      { encoding: 'utf8', timeout: timeoutMs, windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'], cwd: tmpdir(), env: buildSafeExecEnv() },
    );
    const parsed = parseFfprobeJson(out);
    if (!parsed) return null;
    return {
      ...parsed,
      size: st.size,
      mtimeMs: st.mtimeMs,
    };
  } catch {
    return null;
  }
}

export function probeMedia(filePath, opts = {}) {
  if (!filePath || isUnsafeNetworkPath(filePath) || !safeExistsSync(filePath)) return null;
  const ext = extname(filePath).toLowerCase();
  if (VIDEO_EXT_RE.test(ext)) return probeVideo(filePath, opts);
  const img = probeImage(filePath);
  if (img) return img;
  if (IMAGE_EXT_RE.test(ext)) return null;
  return probeVideo(filePath, opts);
}

const PDF_SCAN_CHUNK_BYTES = 2 * 1024 * 1024;
// Overlap between scan chunks; also the longest object dictionary (comments included) that is parsed
const PDF_SCAN_OVERLAP_BYTES = 64 * 1024;
const MAX_PDF_SCAN_BYTES = 128 * 1024 * 1024;
const MAX_PDF_DICT_BYTES = PDF_SCAN_OVERLAP_BYTES;
const MAX_PDF_IMAGE_DICTS = 4096;

// Content-stream decoding is bounded by decoded bytes, expansion ratio, and time; the stream count cap only guards
// against pathological files (a 900-page text PDF has about 900 content streams).
const MAX_PDF_STREAMS = 16384;
const MAX_PDF_STREAM_RAW_BYTES = 32 * 1024 * 1024;
const MAX_PDF_INFLATE_TOTAL_BYTES = 96 * 1024 * 1024;
const MAX_PDF_STREAM_RATIO = 1000;
const PDF_RATIO_CHECK_MIN_BYTES = 8 * 1024 * 1024;
const MAX_PDF_STREAM_SCAN_MS = 400;
const MAX_PDF_DICT_SCAN_MS = 1500;

const PDF_TRUNCATION_REASONS = {
  'file-size': 'the file is larger than the 128 MiB scan limit',
  'stream-count': `it has more than ${MAX_PDF_STREAMS} streams`,
  'stream-size': 'a stream is larger than the 32 MiB per-stream limit',
  'decoded-size': 'its decompressed streams exceed the 96 MiB limit',
  'expansion-ratio': 'a stream decompresses more than 1000x (decompression bomb)',
  'time-budget': 'scanning it took longer than the time budget',
  'unsupported-filter': 'a content stream uses an encoding that cannot be inspected (LZW, RunLength, or a predictor)',
  'unparsed-dict': 'a stream dictionary could not be parsed',
};

/** Human-readable reason a PDF could not be fully scanned (for fail-closed messages). */
export function describePdfScanTruncation(reason) {
  return PDF_TRUNCATION_REASONS[reason] || 'it could not be fully scanned';
}

function decodeAsciiHex(buf) {
  const hex = buf.toString('latin1').replace(/>[\s\S]*$/, '').replace(/[^0-9A-Fa-f]/g, '');
  return Buffer.from(hex.length % 2 ? `${hex}0` : hex, 'hex');
}

function decodeAscii85(buf, maxOut) {
  const src = buf.toString('latin1').replace(/^\s*<~/, '').replace(/~>[\s\S]*$/, '').replace(/\s+/g, '');
  // Never more than 4 output bytes per input character (`z` is 4 zero bytes); past `maxOut` the stream counts as too large
  const out = Buffer.allocUnsafe(Math.min(src.length * 4, maxOut) + 4);
  let n = 0;
  const group = [];
  const put = (v, count) => {
    if (n + count > maxOut) throw Object.assign(new Error('decoded PDF stream too large'), { code: 'ERR_BUFFER_TOO_LARGE' });
    for (let i = 0; i < count; i++) out[n++] = (v >>> (24 - 8 * i)) & 255;
  };
  const flush = (count) => {
    let v = 0;
    for (let i = 0; i < 5; i++) v = v * 85 + (i < group.length ? group[i] : 84);
    put(v, count);
    group.length = 0;
  };
  for (const ch of src) {
    if (ch === 'z' && group.length === 0) {
      put(0, 4);
      continue;
    }
    const c = ch.charCodeAt(0) - 33;
    if (c < 0 || c > 84) continue;
    group.push(c);
    if (group.length === 5) flush(4);
  }
  if (group.length > 1) flush(group.length - 1);
  return out.subarray(0, n);
}

/** Locate `endstream` after `start` (bounded), returning its absolute offset or -1. */
function findPdfEndstream(fd, fileSize, start, maxSpan) {
  const end = Math.min(fileSize, start + maxSpan);
  const chunk = Buffer.allocUnsafe(1024 * 1024 + 16);
  let pos = start;
  while (pos < end) {
    const n = readSync(fd, chunk, 0, Math.min(chunk.length, end - pos), pos);
    if (n <= 0) break;
    const idx = chunk.subarray(0, n).indexOf('endstream', 0, 'latin1');
    if (idx !== -1) return pos + idx;
    if (pos + n >= end) break;
    pos += n - 16;
  }
  return -1;
}

// ---- Minimal PDF lexer: comments, `#xx` name escapes, strings, nested dictionaries and arrays ----

const isPdfWsOrDelim = (c) =>
  c === 0 || c === 9 || c === 10 || c === 12 || c === 13 || c === 32 || c === 37 || c === 40 || c === 41 || c === 47 ||
  c === 60 || c === 62 || c === 91 || c === 93 || c === 123 || c === 125;

const decodePdfName = (raw) => (raw.includes('#') ? raw.replace(/#([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(Number.parseInt(h, 16))) : raw);

function createPdfLexer(text, start, end) {
  const lx = { i: start, end: Math.min(text.length, end) };
  lx.skipWs = () => {
    while (lx.i < lx.end) {
      const c = text.charCodeAt(lx.i);
      if (c === 37) {
        while (lx.i < lx.end && text.charCodeAt(lx.i) !== 10 && text.charCodeAt(lx.i) !== 13) lx.i++;
      } else if (c === 0 || c === 9 || c === 10 || c === 12 || c === 13 || c === 32) {
        lx.i++;
      } else {
        break;
      }
    }
  };
  lx.next = () => {
    lx.skipWs();
    if (lx.i >= lx.end) return null;
    const c = text[lx.i];
    if (c === '<' && text[lx.i + 1] === '<') {
      lx.i += 2;
      return { k: '<<' };
    }
    if (c === '>' && text[lx.i + 1] === '>') {
      lx.i += 2;
      return { k: '>>' };
    }
    if (c === '[' || c === ']' || c === '{' || c === '}') {
      lx.i++;
      return { k: c };
    }
    if (c === '(') {
      let depth = 0;
      while (lx.i < lx.end) {
        const ch = text[lx.i++];
        if (ch === '\\') lx.i++;
        else if (ch === '(') depth++;
        else if (ch === ')' && --depth === 0) break;
      }
      return { k: 'str' };
    }
    if (c === '<') {
      while (lx.i < lx.end && text[lx.i] !== '>') lx.i++;
      lx.i++;
      return { k: 'str' };
    }
    if (c === '/') {
      let j = lx.i + 1;
      while (j < lx.end && !isPdfWsOrDelim(text.charCodeAt(j))) j++;
      const v = decodePdfName(text.slice(lx.i + 1, j));
      lx.i = j;
      return { k: 'name', v };
    }
    let j = lx.i;
    while (j < lx.end && !isPdfWsOrDelim(text.charCodeAt(j))) j++;
    if (j === lx.i) {
      lx.i++;
      return { k: 'junk' };
    }
    const word = text.slice(lx.i, j);
    lx.i = j;
    if (/^[+-]?(?:\d+\.?\d*|\.\d+)$/.test(word)) return { k: 'num', v: Number(word) };
    return { k: 'kw', v: word };
  };
  return lx;
}

function readPdfValue(lx, tok, depth) {
  if (!tok) return null;
  if (tok.k === 'num') {
    const save = lx.i;
    const t2 = lx.next();
    if (t2 && t2.k === 'num') {
      const t3 = lx.next();
      if (t3 && t3.k === 'kw' && t3.v === 'R') return { k: 'ref', obj: tok.v };
    }
    lx.i = save;
    return tok;
  }
  if (tok.k === '<<') return depth > 16 ? null : readPdfDictBody(lx, depth + 1);
  if (tok.k === '[') {
    const items = [];
    for (let n = 0; n < 8192; n++) {
      const t = lx.next();
      if (!t) return null;
      if (t.k === ']') return { k: 'arr', items };
      const v = readPdfValue(lx, t, depth + 1);
      if (!v) return null;
      items.push(v);
    }
    return null;
  }
  return tok;
}

/** Parse dictionary entries after `<<` up to the matching `>>`; returns `{ k: 'dict', entries }` or null when cut off. */
function readPdfDictBody(lx, depth = 0) {
  const entries = new Map();
  for (let n = 0; n < 8192; n++) {
    const key = lx.next();
    if (!key) return null;
    if (key.k === '>>') return { k: 'dict', entries };
    if (key.k !== 'name') continue;
    const vt = lx.next();
    if (!vt) return null;
    if (vt.k === '>>') return { k: 'dict', entries };
    const v = readPdfValue(lx, vt, depth);
    if (v === null) return null;
    entries.set(key.v, v);
  }
  return null;
}

const pdfNum = (v) => (v && v.k === 'num' && Number.isFinite(v.v) ? Math.floor(v.v) : 0);
const pdfName = (v) => (v && v.k === 'name' ? v.v : '');
const pdfNames = (v) => (v && v.k === 'arr' ? v.items.map(pdfName).filter(Boolean) : v && v.k === 'name' ? [v.v] : []);
const pdfRefs = (v) =>
  !v ? [] : v.k === 'ref' ? [v.obj] : v.k === 'arr' ? v.items.filter((x) => x.k === 'ref').map((x) => x.obj) : v.k === 'dict' ? [...v.entries.values()].flatMap(pdfRefs) : [];

/**
 * Find the `N G obj << ... >>` dictionary that ends right before `endIdx` (the `stream` keyword), or the object header
 * at or before `idx`. Returns `{ obj, dict, after }` (after = index right after the dictionary and any comments).
 */
function parsePdfObjectDictAt(text, headerIdx, headerObj) {
  const lx = createPdfLexer(text, headerIdx, headerIdx + MAX_PDF_DICT_BYTES);
  const hm = /^(\d{1,10})\s+\d{1,5}\s+obj\b/.exec(text.slice(headerIdx, headerIdx + 32));
  if (!hm) return null;
  lx.i = headerIdx + hm[0].length;
  const open = lx.next();
  if (!open || open.k !== '<<') return null;
  const dict = readPdfDictBody(lx, 0);
  if (!dict) return { obj: headerObj ?? Number(hm[1]), dict: null, after: -1 };
  lx.skipWs();
  return { obj: headerObj ?? Number(hm[1]), dict, after: lx.i };
}

const PDF_OBJ_HEADER_RE = /(?<![0-9])(\d{1,10})\s+\d{1,5}\s+obj\b/g;

/**
 * The object whose dictionary ends right at `idx` (a `stream` keyword), searching back over a few object headers so a
 * header-like text inside a comment never hides the real one. Returns null when `idx` is not a stream start (e.g. the
 * word inside another stream's data), `{ dict: null }` when the dictionary cannot be parsed in the window.
 */
function findStreamObjectBefore(text, idx) {
  const floor = Math.max(0, idx - MAX_PDF_DICT_BYTES);
  let cur = idx;
  let sawCutDict = false;
  for (let attempt = 0; attempt < 8 && cur > floor; attempt++) {
    const at = text.lastIndexOf('obj', cur - 1);
    if (at < floor) break;
    cur = at;
    const hm = /(?<![0-9])(\d{1,10})\s+\d{1,5}\s+$/.exec(text.slice(Math.max(floor, at - 24), at));
    if (!hm) continue;
    const headerIdx = at - hm[0].length;
    const parsed = parsePdfObjectDictAt(text, headerIdx);
    if (!parsed) continue;
    if (!parsed.dict) {
      sawCutDict = true;
      continue;
    }
    if (parsed.after === idx) return parsed;
  }
  return sawCutDict ? { obj: -1, dict: null, after: -1 } : null;
}

/** Collect content-stream object numbers referenced from page/form dictionaries (`/Contents`, `/CharProcs`, `/AP`). */
function collectContentRefs(dict, out) {
  if (!dict || dict.k !== 'dict') return;
  for (const key of ['Contents', 'CharProcs', 'AP']) {
    for (const r of pdfRefs(dict.entries.get(key))) if (out.size < 65536) out.add(r);
  }
}

/** Width/height of every inline image (`BI ... ID`) in decoded content, tolerant of `BI/W`, comments, and name escapes. */
function scanInlineImageDicts(content, res) {
  const biRe = /(?:^|[\s\])}>])BI(?=[\s/%<[(]|$)/g;
  let bm;
  while ((bm = biRe.exec(content)) !== null) {
    const lx = createPdfLexer(content, bm.index + bm[0].length, bm.index + bm[0].length + MAX_PDF_DICT_BYTES);
    let w = 0;
    let h = 0;
    for (let n = 0; n < 512; n++) {
      const key = lx.next();
      if (!key || (key.k === 'kw' && (key.v === 'ID' || key.v === 'EI'))) break;
      if (key.k !== 'name') continue;
      const vt = lx.next();
      if (!vt || (vt.k === 'kw' && vt.v === 'ID')) break;
      const v = readPdfValue(lx, vt, 0);
      if (key.v === 'W' || key.v === 'Width') w = pdfNum(v);
      else if (key.v === 'H' || key.v === 'Height') h = pdfNum(v);
    }
    if (w > 0 && h > 0) {
      res.hits++;
      if (Math.max(w, h) > Math.max(res.maxW, res.maxH)) {
        res.maxW = w;
        res.maxH = h;
      }
    }
    biRe.lastIndex = Math.max(biRe.lastIndex, lx.i);
  }
}

/**
 * Inline images (`BI /W 3840 /H 2160 ... ID <data> EI`) live inside page and form content streams, which are usually
 * compressed, so a plain scan for image XObjects misses them. Every stream except real image XObjects is decoded
 * (Flate, ASCII85, ASCIIHex) under decoded-byte, expansion-ratio, and time budgets, and its inline image dictionaries are
 * parsed. A stream that only claims to be an image (`/Subtype /Image`) is still decoded when a page uses it as content.
 * Budgets that run out and encodings that cannot be decoded here set `truncated` (with `reason`) so callers fail closed.
 */
function scanPdfInlineImages(fd, fileSize, scanLimit, contentRefs) {
  const res = { maxW: 0, maxH: 0, hits: 0, truncated: false, reason: '' };
  const deadline = Date.now() + MAX_PDF_STREAM_SCAN_MS;
  const CH = PDF_SCAN_CHUNK_BYTES;
  const OV = PDF_SCAN_OVERLAP_BYTES;
  const buf = Buffer.allocUnsafe(Math.min(CH + 2 * OV, fileSize));
  const deferred = [];
  let inflated = 0;
  let streams = 0;
  const stop = (reason) => {
    res.truncated = true;
    res.reason ||= reason;
  };

  const decodeAndScan = ({ dataStart, rawLen, dict }) => {
    let data = readRangeBytes(fd, fileSize, dataStart, rawLen);
    const filters = pdfNames(dict.entries.get('Filter') ?? dict.entries.get('F'));
    const parms = dict.entries.get('DecodeParms') ?? dict.entries.get('DP');
    const parmDicts = parms?.k === 'arr' ? parms.items : parms ? [parms] : [];
    if (parmDicts.some((p) => p?.k === 'dict' && pdfNum(p.entries.get('Predictor')) > 1)) {
      stop('unsupported-filter');
      return;
    }
    for (const name of filters) {
      try {
        if (name === 'FlateDecode' || name === 'Fl') {
          // Sync flush keeps what a truncated stream decodes to, as renderers do
          data = inflateSync(data, { finishFlush: zlibConstants.Z_SYNC_FLUSH, maxOutputLength: Math.max(1, MAX_PDF_INFLATE_TOTAL_BYTES - inflated) });
        } else if (name === 'ASCII85Decode' || name === 'A85') {
          data = decodeAscii85(data, Math.max(1, MAX_PDF_INFLATE_TOTAL_BYTES - inflated));
        } else if (name === 'ASCIIHexDecode' || name === 'AHx') {
          data = decodeAsciiHex(data);
        } else if (name === 'LZWDecode' || name === 'LZW' || name === 'RunLengthDecode' || name === 'RL') {
          stop('unsupported-filter');
          return;
        } else {
          return; // image codecs (DCT, JPX, JBIG2, CCITT) or names a renderer cannot decode either
        }
      } catch (err) {
        if (err && (err.code === 'ERR_BUFFER_TOO_LARGE' || err instanceof RangeError)) stop('decoded-size');
        return;
      }
    }
    if (data.length >= PDF_RATIO_CHECK_MIN_BYTES && data.length > rawLen * MAX_PDF_STREAM_RATIO) {
      stop('expansion-ratio');
      return;
    }
    inflated += data.length;
    if (inflated >= MAX_PDF_INFLATE_TOTAL_BYTES) {
      stop('decoded-size');
      return;
    }
    const content = data.toString('latin1');
    scanInlineImageDicts(content, res);
    // Object streams hold page dictionaries of PDF 1.5+ files: pick up their content references too
    if (pdfName(dict.entries.get('Type')) === 'ObjStm' && content.includes('/')) {
      const re = /\/(?:Contents|CharProcs|AP)\b/g;
      let m;
      while ((m = re.exec(content)) !== null && contentRefs.size < 65536) {
        const lx = createPdfLexer(content, m.index + m[0].length, m.index + m[0].length + 4096);
        for (const r of pdfRefs(readPdfValue(lx, lx.next(), 0))) contentRefs.add(r);
      }
    }
  };

  // Each pass owns [pos, pos + CH) and sees OV bytes on both sides, so every owned dictionary fits in its text
  for (let pos = 0; pos < scanLimit && !res.truncated; pos += CH) {
    const readStart = Math.max(0, pos - OV);
    const n = readSync(fd, buf, 0, Math.min(buf.length, fileSize - readStart), readStart);
    if (n <= 0) break;
    const text = buf.subarray(0, n).toString('latin1');
    if (pos === 0 && /\/Encrypt\b/.test(text)) return res;
    const re = /stream(?:\r\n|\n|\r)/g;
    let m;
    while ((m = re.exec(text)) !== null) {
      const kwAbs = readStart + m.index;
      if (kwAbs >= pos + CH || kwAbs >= scanLimit) break;
      if (kwAbs < pos || (m.index >= 3 && text.slice(m.index - 3, m.index) === 'end')) continue;
      // `stream` inside another stream's data, or not preceded by a dictionary: not a stream start
      const parsed = findStreamObjectBefore(text, m.index);
      if (!parsed) continue;
      if (!parsed.dict) {
        stop('unparsed-dict');
        break;
      }
      if (++streams > MAX_PDF_STREAMS) {
        stop('stream-count');
        break;
      }
      if (Date.now() > deadline) {
        stop('time-budget');
        break;
      }
      const dataStart = kwAbs + m[0].length;
      // Trust /Length only when `endstream` follows it (renderers recover from a wrong length the same way)
      let rawLen = parsed.dict.entries.get('Length')?.k === 'num' ? pdfNum(parsed.dict.entries.get('Length')) : -1;
      if (rawLen < 0 || !/^\s*endstream/.test(readRangeBytes(fd, fileSize, dataStart + rawLen, 32).toString('latin1'))) {
        const endIdx = findPdfEndstream(fd, fileSize, dataStart, MAX_PDF_STREAM_RAW_BYTES);
        rawLen = endIdx === -1 ? -1 : endIdx - dataStart;
      }
      if (rawLen < 0 || rawLen > MAX_PDF_STREAM_RAW_BYTES) {
        stop('stream-size');
        break;
      }
      re.lastIndex = Math.max(re.lastIndex, Math.min(text.length, m.index + m[0].length + rawLen));
      const item = { obj: parsed.obj, dataStart, rawLen, dict: parsed.dict };
      // Real image XObjects are measured by their /Width and /Height; decoding them would only cost time
      if (pdfName(parsed.dict.entries.get('Subtype')) === 'Image') {
        if (deferred.length < 4096) deferred.push(item);
        continue;
      }
      decodeAndScan(item);
      if (res.truncated) break;
    }
  }
  for (const item of deferred) {
    if (res.truncated) break;
    if (!contentRefs.has(item.obj)) continue;
    if (Date.now() > deadline) {
      stop('time-budget');
      break;
    }
    decodeAndScan(item);
  }
  return res;
}

export function probePdfImageWrapper(filePath) {
  if (!filePath || isUnsafeNetworkPath(filePath) || !safeExistsSync(filePath)) return null;
  let fd;
  try {
    const st = statSync(filePath);
    if (!st.isFile() || st.size < 16) return null;
    fd = openSync(filePath, 'r');
    const sig = readRangeBytes(fd, st.size, 0, 16);
    if (sig.length < 5 || sig.toString('latin1', 0, 5) !== '%PDF-') return null;

    let hasFont = false;
    let maxW = 0;
    let maxH = 0;
    let maxMediaW = 0;
    let maxMediaH = 0;
    let hits = 0;
    const indirectDimRefs = []; // { wObj, hObj }
    const scalarObjValues = new Map(); // objNum -> integer value
    const contentRefs = new Set();

    const scanLimit = Math.min(st.size, MAX_PDF_SCAN_BYTES);
    let scanTruncated = st.size > MAX_PDF_SCAN_BYTES;
    let truncatedReason = scanTruncated ? 'file-size' : '';
    const chunkBuf = Buffer.allocUnsafe(Math.min(PDF_SCAN_CHUNK_BYTES + 2 * PDF_SCAN_OVERLAP_BYTES, st.size));
    const dictDeadline = Date.now() + MAX_PDF_DICT_SCAN_MS;
    let pos = 0;

    while (pos < scanLimit) {
      const readStart = Math.max(0, pos - PDF_SCAN_OVERLAP_BYTES);
      const readLen = Math.min(chunkBuf.length, st.size - readStart);
      const nRead = readSync(fd, chunkBuf, 0, readLen, readStart);
      if (nRead <= 0) break;
      const text = chunkBuf.subarray(0, nRead).toString('latin1');
      const ownedEnd = Math.min(pos + PDF_SCAN_CHUNK_BYTES, scanLimit);

      if (!hasFont && /\/(?:Type\s*\/Font|BaseFont|FontDescriptor)\b/.test(text)) {
        hasFont = true;
      }

      // Object dictionaries, parsed with comments and `#xx` name escapes resolved: image XObjects and their sizes,
      // and the content streams pages refer to
      if (text.includes('obj')) {
        const re = new RegExp(PDF_OBJ_HEADER_RE.source, 'g');
        re.lastIndex = pos - readStart;
        let m;
        while ((m = re.exec(text)) !== null) {
          if (readStart + m.index >= ownedEnd) break;
          if (Date.now() > dictDeadline) {
            scanTruncated = true;
            truncatedReason ||= 'time-budget';
            break;
          }
          const parsed = parsePdfObjectDictAt(text, m.index);
          if (!parsed || !parsed.dict) continue;
          const e = parsed.dict.entries;
          collectContentRefs(parsed.dict, contentRefs);
          if (pdfName(e.get('Subtype')) !== 'Image' || hits >= MAX_PDF_IMAGE_DICTS) continue;
          hits++;
          const wv = e.get('Width');
          const hv = e.get('Height');
          if (wv?.k === 'num' && hv?.k === 'num') {
            const w = pdfNum(wv);
            const h = pdfNum(hv);
            if (w > 0 && h > 0 && Math.max(w, h) > Math.max(maxW, maxH)) {
              maxW = w;
              maxH = h;
            }
          } else if (wv?.k === 'ref' && hv?.k === 'ref' && indirectDimRefs.length < 32) {
            indirectDimRefs.push({ wObj: String(wv.obj), hObj: String(hv.obj) });
          }
        }
      }

      if (indirectDimRefs.length > 0 && text.includes('endobj')) {
        const objRe = /(?:^|[\r\n])\s*(\d{1,7})\s+\d+\s+obj\s+(\d{1,6})\s+endobj\b/g;
        let om;
        while ((om = objRe.exec(text)) !== null) {
          scalarObjValues.set(om[1], Number.parseInt(om[2], 10));
        }
      }

      if (text.includes('/MediaBox')) {
        const mbRe = /\/MediaBox\s*\[\s*-?\d+(?:\.\d+)?\s+-?\d+(?:\.\d+)?\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s*\]/g;
        let mbm;
        while ((mbm = mbRe.exec(text)) !== null) {
          const w = Math.round(Number(mbm[1]));
          const h = Math.round(Number(mbm[2]));
          if (w > 0 && h > 0 && Math.max(w, h) > Math.max(maxMediaW, maxMediaH)) {
            maxMediaW = w;
            maxMediaH = h;
          }
        }
      }

      pos += PDF_SCAN_CHUNK_BYTES;
    }

    // Resolve any indirect `/Width N 0 R` / `/Height M 0 R` references collected during scan
    for (const ref of indirectDimRefs) {
      const w = scalarObjValues.get(ref.wObj) || 0;
      const h = scalarObjValues.get(ref.hObj) || 0;
      if (w > 0 && h > 0 && Math.max(w, h) > Math.max(maxW, maxH)) {
        maxW = w;
        maxH = h;
      }
    }

    const inline = scanPdfInlineImages(fd, st.size, scanLimit, contentRefs);
    if (inline.truncated) {
      scanTruncated = true;
      truncatedReason ||= inline.reason;
    }
    if (inline.hits > 0) {
      hits += inline.hits;
      if (Math.max(inline.maxW, inline.maxH) > Math.max(maxW, maxH)) {
        maxW = inline.maxW;
        maxH = inline.maxH;
      }
    }

    // Fallback when an image XObject exists but its dimensions could not be resolved directly: use /MediaBox
    if (hits > 0 && maxW === 0 && maxH === 0 && maxMediaW > 0 && maxMediaH > 0) {
      maxW = maxMediaW;
      maxH = maxMediaH;
    }

    const hasRasterImage = hits > 0 || (maxW > 0 && maxH > 0);
    if (!hasRasterImage && !scanTruncated) {
      return {
        format: 'pdf',
        kind: 'pdf',
        width: 0,
        height: 0,
        hasFont,
        hasRasterImage: false,
        isImageOnly: false,
        scanTruncated: false,
        size: st.size,
        mtimeMs: st.mtimeMs,
      };
    }

    return {
      format: 'pdf',
      kind: 'pdf-image',
      width: maxW,
      height: maxH,
      hasFont,
      hasRasterImage,
      isImageOnly: !hasFont && hasRasterImage,
      scanTruncated,
      ...(scanTruncated ? { truncatedReason: truncatedReason || 'time-budget' } : {}),
      size: st.size,
      mtimeMs: st.mtimeMs,
    };
  } catch {
    return null;
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
  }
}

/**
 * Streaming synchronous SHA-256 hash using fixed 4 MiB chunks so files > 2 GiB
 * (e.g. long ProRes / raw captures) never fail with ERR_FS_FILE_TOO_LARGE.
 */
export function sha256File(filePath) {
  const hash = createHash('sha256');
  const fd = openSync(filePath, 'r');
  try {
    const chunk = Buffer.allocUnsafe(4 * 1024 * 1024);
    let pos = 0;
    while (true) {
      const n = readSync(fd, chunk, 0, chunk.length, pos);
      if (n <= 0) break;
      hash.update(n === chunk.length ? chunk : chunk.subarray(0, n));
      pos += n;
    }
    return hash.digest('hex');
  } finally {
    closeSync(fd);
  }
}
