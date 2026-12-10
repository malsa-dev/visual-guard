// Text of data files that are not plain UTF-8: UTF-16 text, gzip/zlib/zstd streams, zip archives, SQLite databases,
// Parquet files and other binary files. Every decoder works on bytes in memory with a hard output cap; what cannot be
// opened is reported as opaque instead of guessed at.
import * as zlib from 'node:zlib';

// Decoded output one data file may produce
const MAX_DECODED_BYTES = 64 * 1024 * 1024;
// Containers (gzip, zip, SQLite, Parquet) are decoded whole, so larger ones stay opaque
export const MAX_CONTAINER_BYTES = 64 * 1024 * 1024;
const MIN_RUN = 5;
const MAX_DEPTH = 3;

/** What a file's first bytes show: 'text', 'binary', a container that must be read whole, or 'opaque'. */
export function dataKind(head) {
  const b = head;
  if (b.length >= 2 && b[0] === 0x1f && b[1] === 0x8b) return 'container';
  if (b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && (b[2] === 3 || b[2] === 5) && (b[3] === 4 || b[3] === 6)) return 'container';
  if (b.length >= 4 && b[0] === 0x28 && b[1] === 0xb5 && b[2] === 0x2f && b[3] === 0xfd) return 'container';
  if (b.length >= 16 && b.toString('latin1', 0, 16) === 'SQLite format 3\0') return 'container';
  if (b.length >= 4 && b.toString('latin1', 0, 4) === 'PAR1') return 'container';
  if (b.length >= 2 && b[0] === 0x78 && (b[0] * 256 + b[1]) % 31 === 0 && (b[1] & 0x20) === 0) return 'container';
  if (opaqueMagic(b)) return 'opaque';
  return isText(b) ? 'text' : 'binary';
}

/** Archive and compression formats there is no decoder for here: bzip2, xz, 7z, rar, encrypted Parquet. */
function opaqueMagic(b) {
  if (b.length >= 3 && b[0] === 0x42 && b[1] === 0x5a && b[2] === 0x68) return 'bzip2';
  if (b.length >= 6 && b[0] === 0xfd && b.toString('latin1', 1, 6) === '7zXZ\0') return 'xz';
  if (b.length >= 6 && b[0] === 0x37 && b[1] === 0x7a && b[2] === 0xbc && b[3] === 0xaf && b[4] === 0x27 && b[5] === 0x1c) return '7z';
  if (b.length >= 4 && b.toString('latin1', 0, 4) === 'Rar!') return 'rar';
  if (b.length >= 4 && b.toString('latin1', 0, 4) === 'PARE') return 'encrypted Parquet';
  if (b.length >= 4 && b[0] === 0x28 && b[1] === 0xb5 && b[2] === 0x2f && b[3] === 0xfd && typeof zlib.zstdDecompressSync !== 'function') return 'zstd';
  return '';
}

/** UTF-8 text: no zero bytes and few control characters in what was read (UTF-16 is told apart by its zero bytes). */
function isText(b) {
  const n = Math.min(b.length, 8192);
  let ctrl = 0;
  for (let i = 0; i < n; i++) {
    const c = b[i];
    if (c === 0) return false;
    if (c < 9 || (c > 13 && c < 32)) ctrl++;
  }
  return ctrl * 50 <= n;
}

/** 'le' / 'be' when bytes are UTF-16 text (a byte-order mark, or the zero bytes of mostly-ASCII text), else ''. */
function utf16Order(b) {
  if (b.length >= 2 && b[0] === 0xff && b[1] === 0xfe) return 'le';
  if (b.length >= 2 && b[0] === 0xfe && b[1] === 0xff) return 'be';
  const n = Math.min(b.length, 8192) & ~1;
  if (n < 8) return '';
  let evenZero = 0;
  let oddZero = 0;
  for (let i = 0; i < n; i += 2) {
    if (b[i] === 0) evenZero++;
    if (b[i + 1] === 0) oddZero++;
  }
  const half = n / 2;
  if (oddZero >= half * 0.3 && evenZero <= half * 0.05) return 'le';
  if (evenZero >= half * 0.3 && oddZero <= half * 0.05) return 'be';
  return '';
}

function decodeUtf16(b, order) {
  const start = (order === 'le' && b[0] === 0xff && b[1] === 0xfe) || (order === 'be' && b[0] === 0xfe && b[1] === 0xff) ? 2 : 0;
  const body = b.subarray(start, start + ((b.length - start) & ~1));
  if (order === 'le') return body.toString('utf16le');
  const sw = Buffer.from(body);
  sw.swap16();
  return sw.toString('utf16le');
}

/** Collects candidate strings with a size cap; `full` once the cap stops it. */
class Sink {
  constructor() {
    this.parts = [];
    this.size = 0;
    this.full = false;
  }
  push(s) {
    if (this.full) return;
    if (this.size + s.length > MAX_DECODED_BYTES) {
      this.full = true;
      return;
    }
    this.parts.push(s);
    this.size += s.length + 1;
  }
  /** A run of a binary file, also from its second to fourth character and from each drive letter or `file:` in it, since a length byte may stand in front of a name. */
  run(s) {
    this.push(s);
    if (s.length > 4096) return;
    for (let k = 1; k <= 3 && k < s.length - MIN_RUN; k++) this.push(s.slice(k));
    for (const m of s.matchAll(/(?<=.)(?:[A-Za-z]:[\\/]|file:)/gi)) this.push(s.slice(m.index));
  }
  text() {
    return this.parts.join('\n');
  }
}

/** A UTF-16 code unit that names can hold: printable Latin, Greek, Cyrillic, Hangul, kana and CJK, general punctuation. */
const nameUnit = (u) =>
  (u >= 0x20 && u !== 0x7f && u < 0x250) ||
  (u >= 0x370 && u < 0x530) ||
  (u >= 0x1100 && u < 0x1200) ||
  (u >= 0x2000 && u < 0x2070) ||
  (u >= 0x3040 && u < 0x3190) ||
  (u >= 0x4e00 && u < 0xa000) ||
  (u >= 0xac00 && u < 0xd7a4);

// Only paths and media names matter in a binary file: runs that hold a separator or a media extension
const PATH_CHAR = new Uint8Array(256);
PATH_CHAR[0x2e] = PATH_CHAR[0x2f] = PATH_CHAR[0x5c] = 1;
const PATH_OR_MEDIA_RE = /[\\/]|\.(?:png|jpe?g|webp|gif|bmp|tiff?|avif|heic|pdf|mp4|mov|mkv|webm|avi|m4v)/i;

/**
 * Printable runs of bytes as UTF-8 strings, and runs of UTF-16 name characters (both byte orders and alignments, grown
 * from each '.', '/' or '\' found), that hold a path or a media name, into the sink.
 */
function binaryRuns(b, sink) {
  let start = -1;
  let pathy = false;
  for (let i = 0; i <= b.length && !sink.full; i++) {
    const c = i < b.length ? b[i] : 0;
    if (c >= 0x20 && c !== 0x7f) {
      if (start < 0) {
        start = i;
        pathy = false;
      }
      if (PATH_CHAR[c]) pathy = true;
    } else if (start >= 0) {
      if (pathy && i - start >= MIN_RUN) {
        const s = b.toString('utf8', start, i);
        if (PATH_OR_MEDIA_RE.test(s)) sink.run(s);
      }
      start = -1;
    }
  }
  for (const le of [true, false]) {
    const unit = le ? (i) => b[i] | (b[i + 1] << 8) : (i) => (b[i] << 8) | b[i + 1];
    const anchors = [];
    for (const ch of [0x2e, 0x2f, 0x5c]) {
      const pat = Buffer.from(le ? [ch, 0] : [0, ch]);
      for (let at = b.indexOf(pat); at >= 0; at = b.indexOf(pat, at + 1)) anchors.push(at);
    }
    anchors.sort((x, y) => x - y);
    const covered = [-1, -1];
    for (const at of anchors) {
      if (sink.full) return;
      if (at < covered[at & 1]) continue;
      let s = at;
      while (s >= 2 && nameUnit(unit(s - 2))) s -= 2;
      let e = at + 2;
      while (e + 1 < b.length && nameUnit(unit(e))) e += 2;
      covered[at & 1] = e;
      if ((e - s) / 2 < MIN_RUN) continue;
      const str = decodeUtf16(b.subarray(s, e), le ? 'le' : 'be');
      if (PATH_OR_MEDIA_RE.test(str)) sink.run(str);
    }
  }
}

/** Raw Snappy block (Parquet SNAPPY pages) of exactly `expected` bytes, or null. */
function snappyDecompress(src, expected) {
  let p = 0;
  let len = 0;
  for (let shift = 0; ; shift += 7) {
    if (p >= src.length || shift > 28) return null;
    const b = src[p++];
    len += (b & 0x7f) * 2 ** shift;
    if (b < 0x80) break;
  }
  if (len !== expected) return null;
  const out = Buffer.allocUnsafe(len);
  let op = 0;
  while (p < src.length) {
    const tag = src[p++];
    if ((tag & 3) === 0) {
      let n = tag >>> 2;
      if (n >= 60) {
        const k = n - 59;
        n = 0;
        for (let i = 0; i < k; i++) n += src[p++] * 2 ** (8 * i);
      }
      n += 1;
      if (p + n > src.length || op + n > len) return null;
      src.copy(out, op, p, p + n);
      p += n;
      op += n;
      continue;
    }
    let n;
    let off;
    if ((tag & 3) === 1) {
      n = ((tag >>> 2) & 7) + 4;
      off = ((tag >>> 5) << 8) | src[p++];
    } else if ((tag & 3) === 2) {
      n = (tag >>> 2) + 1;
      off = src[p] | (src[p + 1] << 8);
      p += 2;
    } else {
      n = (tag >>> 2) + 1;
      off = (src[p] | (src[p + 1] << 8) | (src[p + 2] << 16) | (src[p + 3] << 24)) >>> 0;
      p += 4;
    }
    if (!off || off > op || op + n > len || p > src.length) return null;
    for (let i = 0; i < n; i++) out[op + i] = out[op - off + i];
    op += n;
  }
  return op === len ? out : null;
}

/** Raw LZ4 block of exactly `expected` bytes, or null. */
function lz4Decompress(src, expected) {
  const out = Buffer.allocUnsafe(expected);
  let ip = 0;
  let op = 0;
  while (ip < src.length) {
    const token = src[ip++];
    let lit = token >>> 4;
    if (lit === 15) for (let b = 255; b === 255 && ip < src.length; lit += b) b = src[ip++];
    if (ip + lit > src.length || op + lit > expected) return null;
    src.copy(out, op, ip, ip + lit);
    ip += lit;
    op += lit;
    if (ip >= src.length) break;
    const off = src[ip] | (src[ip + 1] << 8);
    ip += 2;
    let ml = (token & 15) + 4;
    if ((token & 15) === 15) for (let b = 255; b === 255 && ip < src.length; ml += b) b = src[ip++];
    if (!off || off > op || op + ml > expected) return null;
    for (let i = 0; i < ml; i++) out[op + i] = out[op - off + i];
    op += ml;
  }
  return op === expected ? out : null;
}

/** Decompresses one Parquet page body with the column's codec to `expected` bytes; null when it cannot. */
function parquetInflate(body, codec, expected) {
  try {
    switch (codec) {
      case 0:
        return body.length === expected ? body : null;
      case 1:
        return snappyDecompress(body, expected);
      case 2: {
        const out = zlib.gunzipSync(body, { maxOutputLength: expected + 1 });
        return out.length === expected ? out : null;
      }
      case 4: {
        const out = zlib.brotliDecompressSync(body, { maxOutputLength: expected + 1 });
        return out.length === expected ? out : null;
      }
      case 5:
        // Hadoop framing: big-endian sizes, then an LZ4 block
        return body.length > 8 && body.readUInt32BE(0) === expected ? lz4Decompress(body.subarray(8, 8 + body.readUInt32BE(4)), expected) : lz4Decompress(body, expected);
      case 6:
        if (typeof zlib.zstdDecompressSync !== 'function') return null;
        return zlib.zstdDecompressSync(body, { maxOutputLength: expected + 1 });
      case 7:
        return lz4Decompress(body, expected);
      default:
        return null;
    }
  } catch {
    return null;
  }
}

// Thrift compact protocol, as much as Parquet's footer and page headers need
const fail = () => {
  throw new Error('thrift');
};
function varint(b, st) {
  let v = 0;
  for (let shift = 0; shift <= 63; shift += 7) {
    if (st.p >= b.length) fail();
    const x = b[st.p++];
    v += (x & 0x7f) * 2 ** shift;
    if (x < 0x80) return v;
  }
  return fail();
}
const zigzag = (n) => (n % 2 ? -(n + 1) / 2 : n / 2);
function skipValue(b, st, type, depth) {
  if (type === 1 || type === 2) return;
  if (type === 3) st.p += 1;
  else if (type === 4 || type === 5 || type === 6) varint(b, st);
  else if (type === 7) st.p += 8;
  else if (type === 8) {
    const len = varint(b, st);
    st.p += len;
  }
  else if (type === 9 || type === 10) list(b, st, (et) => skipElem(b, st, et, depth));
  else if (type === 11) {
    const n = varint(b, st);
    if (n > 0) {
      const kv = b[st.p++];
      for (let i = 0; i < n; i++) {
        skipElem(b, st, kv >>> 4, depth);
        skipElem(b, st, kv & 15, depth);
      }
    }
  } else if (type === 12) struct(b, st, depth + 1, null);
  else fail();
  if (st.p > b.length) fail();
}
function skipElem(b, st, type, depth) {
  if (type === 1 || type === 2) st.p += 1;
  else skipValue(b, st, type, depth);
}
function list(b, st, each) {
  if (st.p >= b.length) fail();
  const h = b[st.p++];
  let n = h >>> 4;
  if (n === 15) n = varint(b, st);
  if (n > 1e7) fail();
  for (let i = 0; i < n; i++) each(h & 15);
}
/** Reads a struct; `onField(id, type)` returns true when it read the value itself. */
function struct(b, st, depth, onField) {
  if (depth > 24) fail();
  let last = 0;
  for (;;) {
    if (st.p >= b.length) fail();
    const h = b[st.p++];
    if (h === 0) return;
    const type = h & 15;
    const id = h >>> 4 ? last + (h >>> 4) : zigzag(varint(b, st));
    last = id;
    if (!onField?.(id, type)) skipValue(b, st, type, depth);
  }
}
const i32 = (b, st) => zigzag(varint(b, st));

/** Column chunks listed in a Parquet footer: `{ start, size, codec, external }`. */
function parquetChunks(b, footerStart) {
  const st = { p: footerStart };
  const chunks = [];
  struct(b, st, 0, (id, type) => {
    if (id !== 4 || type !== 9) return false;
    list(b, st, () =>
      struct(b, st, 1, (rid, rtype) => {
        if (rid !== 1 || rtype !== 9) return false;
        list(b, st, () => {
          const c = { start: -1, size: 0, codec: 0, external: false, data: -1, dict: -1 };
          struct(b, st, 2, (cid, ctype) => {
            if (cid === 1 && ctype === 8) {
              const len = varint(b, st);
              st.p += len;
              c.external = len > 0;
              return true;
            }
            if (cid !== 3 || ctype !== 12) return false;
            struct(b, st, 3, (mid, mtype) => {
              if (mid === 4 && mtype === 5) c.codec = i32(b, st);
              else if (mid === 7 && mtype === 6) c.size = i32(b, st);
              else if (mid === 9 && mtype === 6) c.data = i32(b, st);
              else if (mid === 11 && mtype === 6) c.dict = i32(b, st);
              else return false;
              return true;
            });
            return true;
          });
          c.start = c.dict > 0 && c.dict < c.data ? c.dict : c.data;
          chunks.push(c);
        });
        return true;
      }),
    );
    return true;
  });
  return chunks;
}

/** Every page of a Parquet file, decompressed, into the sink; the reason it could not when a page stays unread. */
function parquetText(b, sink) {
  const n = b.length;
  if (n < 12 || b.toString('latin1', n - 4) !== 'PAR1') return 'incomplete Parquet file';
  const footerLen = b.readUInt32LE(n - 8);
  const footerStart = n - 8 - footerLen;
  if (footerStart < 4) return 'damaged Parquet footer';
  // Schema names, key-value metadata and column statistics are stored as they are
  binaryRuns(b.subarray(footerStart, n - 8), sink);
  let chunks;
  try {
    chunks = parquetChunks(b, footerStart);
  } catch {
    return 'unreadable Parquet footer';
  }
  for (const c of chunks) {
    if (c.external) return 'Parquet column stored in another file';
    if (c.start < 4 || c.start + c.size > footerStart) return 'damaged Parquet column';
    for (let p = c.start; p < c.start + c.size && !sink.full; ) {
      const st = { p };
      const h = { usize: -1, csize: -1, levels: 0, compressed: true };
      try {
        struct(b, st, 0, (id, type) => {
          if (id === 2 && type === 5) h.usize = i32(b, st);
          else if (id === 3 && type === 5) h.csize = i32(b, st);
          else if (id === 8 && type === 12) {
            struct(b, st, 1, (vid, vtype) => {
              if ((vid === 5 || vid === 6) && vtype === 5) h.levels += i32(b, st);
              else if (vid === 7 && (vtype === 1 || vtype === 2)) h.compressed = vtype === 1;
              else return false;
              return true;
            });
          } else return false;
          return true;
        });
      } catch {
        return 'unreadable Parquet page';
      }
      if (h.csize < 0 || h.usize < 0 || st.p + h.csize > footerStart) return 'damaged Parquet page';
      const body = b.subarray(st.p, st.p + h.csize);
      // A v2 page keeps its level bytes uncompressed in front of the values
      const rest = body.subarray(h.levels);
      const raw = h.compressed ? parquetInflate(rest, c.codec, h.usize - h.levels) : rest;
      if (!raw) return `Parquet page compressed with codec ${c.codec}`;
      binaryRuns(raw, sink);
      p = st.p + h.csize;
    }
  }
  return '';
}

/** Entries of a zip archive (through its central directory), decoded in turn; the reason when one cannot be. */
function zipText(b, sink, depth) {
  const from = Math.max(0, b.length - 65557);
  let eocd = -1;
  for (let i = b.length - 22; i >= from; i--) {
    if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 5 && b[i + 3] === 6) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) return 'zip archive without a directory';
  const count = b.readUInt16LE(eocd + 10);
  let p = b.readUInt32LE(eocd + 16);
  if (count === 0xffff || p === 0xffffffff) return 'zip64 archive';
  for (let k = 0; k < count && !sink.full; k++) {
    if (p + 46 > b.length || b.readUInt32LE(p) !== 0x02014b50) return 'damaged zip directory';
    const flags = b.readUInt16LE(p + 8);
    const method = b.readUInt16LE(p + 10);
    const csize = b.readUInt32LE(p + 20);
    const usize = b.readUInt32LE(p + 24);
    const nameLen = b.readUInt16LE(p + 28);
    const local = b.readUInt32LE(p + 42);
    sink.push(b.toString('utf8', p + 46, p + 46 + nameLen));
    p += 46 + nameLen + b.readUInt16LE(p + 30) + b.readUInt16LE(p + 32);
    if (flags & 1) return 'encrypted zip entry';
    if (local + 30 > b.length || b.readUInt32LE(local) !== 0x04034b50) return 'damaged zip entry';
    const at = local + 30 + b.readUInt16LE(local + 26) + b.readUInt16LE(local + 28);
    const data = b.subarray(at, at + csize);
    let out;
    if (method === 0) out = data;
    else if (method === 8) {
      try {
        out = zlib.inflateRawSync(data, { maxOutputLength: Math.min(usize, MAX_DECODED_BYTES) + 1 });
      } catch {
        return 'unreadable zip entry';
      }
    } else return `zip entry compressed with method ${method}`;
    const why = decodeInto(out, sink, depth + 1);
    if (why) return why;
  }
  return '';
}

/** SQLite variable-length integer at `p`: [value, offset after it]. */
function sqliteVarint(b, p) {
  let v = 0;
  for (let i = 0; i < 8; i++) {
    const x = b[p + i];
    v = v * 128 + (x & 0x7f);
    if (x < 0x80) return [v, p + i + 1];
  }
  return [v * 256 + b[p + 8], p + 9];
}

/**
 * SQLite stores its strings as they are (UTF-8 or UTF-16 by the header), so printable runs of the pages find them,
 * except where a record too long for its page continues on overflow pages: those records are put back together
 * first. `wal` is the database's write-ahead log, whose pages are newer than the file's.
 */
function sqliteText(b, sink, wal) {
  binaryRuns(b, sink);
  let pageSize = b.readUInt16BE(16);
  if (pageSize === 1) pageSize = 65536;
  if (pageSize < 512 || pageSize & (pageSize - 1)) return 'damaged SQLite header';
  const usable = pageSize - b[20];
  const pages = new Map();
  for (let n = 1; n * pageSize <= b.length; n++) pages.set(n, b.subarray((n - 1) * pageSize, n * pageSize));
  if (wal && wal.length > 32 && wal.readUInt32BE(8) === pageSize) {
    binaryRuns(wal, sink);
    for (let at = 32; at + 24 + pageSize <= wal.length; at += 24 + pageSize) pages.set(wal.readUInt32BE(at), wal.subarray(at + 24, at + 24 + pageSize));
  }
  const minLocal = Math.floor(((usable - 12) * 32) / 255) - 23;
  // Overflow chains of an intact file add up to its size: more than twice that means pages that loop
  let budget = 2 * (b.length + (wal?.length || 0));
  try {
    for (const [n, pg] of pages) {
      const h = n === 1 ? 100 : 0;
      const type = pg[h];
      if (type !== 2 && type !== 10 && type !== 13) continue;
      const maxLocal = type === 13 ? usable - 35 : Math.floor(((usable - 12) * 64) / 255) - 23;
      const cells = pg.readUInt16BE(h + 3);
      for (let i = 0; i < cells && !sink.full; i++) {
        let p = pg.readUInt16BE(h + (type === 2 ? 12 : 8) + 2 * i) + (type === 2 ? 4 : 0);
        let size;
        [size, p] = sqliteVarint(pg, p);
        if (type === 13) p = sqliteVarint(pg, p)[1];
        if (size <= maxLocal) continue;
        size = Math.min(size, MAX_DECODED_BYTES);
        let local = minLocal + ((size - minLocal) % (usable - 4));
        if (local > maxLocal) local = minLocal;
        const parts = [pg.subarray(p, p + local)];
        let got = local;
        for (let next = pg.readUInt32BE(p + local); next && got < size; ) {
          const ov = pages.get(next);
          if (!ov) return 'SQLite record whose overflow page is missing';
          const take = Math.min(usable - 4, size - got);
          if ((budget -= take) < 0) return 'SQLite overflow pages that loop';
          parts.push(ov.subarray(4, 4 + take));
          got += take;
          next = ov.readUInt32BE(0);
        }
        binaryRuns(Buffer.concat(parts), sink);
      }
    }
  } catch {
    return 'damaged SQLite page';
  }
  return '';
}

/** Decodes one data file's bytes into the sink; returns why some of it stays unread ('' when all of it was read). */
function decodeInto(b, sink, depth, wal = null) {
  if (depth > MAX_DEPTH) return 'archive nested too deep';
  const kind = dataKind(b.subarray(0, 8192));
  if (kind === 'opaque') return `${opaqueMagic(b)} data`;
  if (kind === 'text') {
    sink.push(b.toString('utf8'));
    return '';
  }
  if (kind === 'binary') {
    const order = utf16Order(b);
    if (order) sink.push(decodeUtf16(b, order));
    else binaryRuns(b, sink);
    return '';
  }
  if (b[0] === 0x1f && b[1] === 0x8b) {
    try {
      return decodeInto(zlib.gunzipSync(b, { maxOutputLength: MAX_DECODED_BYTES }), sink, depth + 1);
    } catch {
      return 'gzip data that does not decompress within the size limit';
    }
  }
  if (b[0] === 0x78) {
    try {
      return decodeInto(zlib.inflateSync(b, { maxOutputLength: MAX_DECODED_BYTES }), sink, depth + 1);
    } catch {
      binaryRuns(b, sink);
      return '';
    }
  }
  if (b[0] === 0x28 && b[1] === 0xb5) {
    try {
      return decodeInto(zlib.zstdDecompressSync(b, { maxOutputLength: MAX_DECODED_BYTES }), sink, depth + 1);
    } catch {
      return 'zstd data that does not decompress within the size limit';
    }
  }
  if (b[0] === 0x50 && b[1] === 0x4b) return zipText(b, sink, depth);
  if (b.toString('latin1', 0, 4) === 'PAR1') return parquetText(b, sink);
  return sqliteText(b, sink, wal);
}

/**
 * The text a data file holds, for the names it lists: UTF-8 text as it is; UTF-16 text (by its byte-order mark or the
 * zero bytes of ASCII text) decoded; gzip, zlib and zstd streams, zip archives (and the archives in them), SQLite
 * databases and Parquet files opened and their strings taken; other binary files' printable runs in UTF-8 and UTF-16.
 * `opaque` says why part of it could not be read (unknown compression, encryption, output past the size cap), else ''.
 * `wal` is a SQLite database's write-ahead log, when it has one.
 */
export function decodeDataBuffer(buf, wal = null) {
  const sink = new Sink();
  const why = decodeInto(buf, sink, 0, wal);
  return { text: sink.text(), opaque: why || (sink.full ? 'more text than visual-guard reads from one file' : '') };
}

/** The text of one chunk of a plain text or binary file (read in parts): UTF-8, UTF-16 or printable runs. */
export function decodeDataChunk(buf) {
  const kind = dataKind(buf.subarray(0, 8192));
  if (kind === 'text') return buf.toString('utf8');
  const order = utf16Order(buf);
  if (order) return decodeUtf16(buf, order);
  const sink = new Sink();
  binaryRuns(buf, sink);
  return sink.text();
}
