import { deflateSync, inflateSync } from 'node:zlib';

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const MAX_PIXELS = 100_000_000; // 100 MP decompression bomb guard
const MAX_INFLATED_BYTES = 256 * 1024 * 1024; // 256 MiB raw scanline memory cap for zero-dep path

const CHANNELS_BY_COLOR_TYPE = {
  0: 1, // Grayscale
  2: 3, // Truecolor RGB
  3: 1, // Indexed-color (palette)
  4: 2, // Grayscale + Alpha
  6: 4, // Truecolor + Alpha (RGBA)
};

// Standard IEEE 802.3 CRC-32 table
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[n] = c >>> 0;
}

export function crc32(buf, start = 0, end = buf.length) {
  let c = 0xffffffff;
  for (let i = start; i < end; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function paethPredictor(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

function makeChunk(typeStr, data) {
  const typeBuf = Buffer.from(typeStr, 'ascii');
  const out = Buffer.allocUnsafe(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  typeBuf.copy(out, 4);
  if (data.length > 0) data.copy(out, 8);
  const crc = crc32(out, 4, 8 + data.length);
  out.writeUInt32BE(crc, 8 + data.length);
  return out;
}

/**
 * Decode a standard non-interlaced 8-bit or 16-bit PNG buffer into raw scanline pixel bytes.
 * For unsupported valid PNG variants (Adam7 interlaced, 1/2/4-bit packed), returns
 * `{ supported: false, reason }` so callers can safely fall back to ffmpeg/Pillow without corruption.
 */
export function decodePng(buf, { verifyCrc = true } = {}) {
  if (!Buffer.isBuffer(buf) || buf.length < 33 || !buf.subarray(0, 8).equals(PNG_SIG)) {
    throw new Error('Invalid PNG signature');
  }

  let offset = 8;
  let ihdr = null;
  const idatChunks = [];
  const prePlteChunks = []; // cHRM, gAMA, iCCP, sRGB, sBIT
  let plteChunk = null;
  let trnsChunk = null;
  let seenIend = false;

  while (offset + 12 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    const type = buf.toString('ascii', offset + 4, offset + 8);
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > buf.length) {
      throw new Error(`Truncated PNG chunk "${type}"`);
    }

    if (verifyCrc) {
      const expectedCrc = buf.readUInt32BE(dataEnd);
      const actualCrc = crc32(buf, offset + 4, dataEnd);
      if (expectedCrc !== actualCrc) {
        throw new Error(`PNG CRC mismatch in chunk "${type}"`);
      }
    }

    const data = buf.subarray(dataStart, dataEnd);
    offset = dataEnd + 4;

    if (type === 'IHDR') {
      if (ihdr) throw new Error('Duplicate IHDR chunk in PNG');
      if (length !== 13) throw new Error('Invalid IHDR length');
      ihdr = {
        width: data.readUInt32BE(0),
        height: data.readUInt32BE(4),
        bitDepth: data[8],
        colorType: data[9],
        compressionMethod: data[10],
        filterMethod: data[11],
        interlaceMethod: data[12],
      };
    } else if (type === 'eXIf') {
      // PNG with EXIF orientation should fall back to Pillow/exif_transpose so display orientation matches
      prePlteChunks.push({ type, data: Buffer.from(data) });
    } else if (type === 'IDAT') {
      idatChunks.push(data);
    } else if (type === 'PLTE') {
      plteChunk = Buffer.from(data);
    } else if (type === 'tRNS') {
      trnsChunk = Buffer.from(data);
    } else if (type === 'sRGB' || type === 'gAMA' || type === 'cHRM' || type === 'iCCP' || type === 'sBIT') {
      prePlteChunks.push({ type, data: Buffer.from(data) });
    } else if (type === 'IEND') {
      seenIend = true;
      break;
    }
  }

  if (!ihdr) throw new Error('PNG missing IHDR chunk');
  if (!seenIend) throw new Error('PNG missing IEND chunk');
  if (ihdr.width === 0 || ihdr.height === 0) throw new Error('PNG has zero dimensions');
  if (ihdr.width * ihdr.height > MAX_PIXELS) {
    return {
      supported: false,
      reason: `PNG exceeds in-memory native pixel cap (${MAX_PIXELS} pixels); requires external decoder fallback`,
      ihdr,
    };
  }
  if (ihdr.compressionMethod !== 0 || ihdr.filterMethod !== 0) {
    return { supported: false, reason: `Unsupported PNG compression/filter method (${ihdr.compressionMethod}/${ihdr.filterMethod})`, ihdr };
  }
  if (ihdr.interlaceMethod !== 0) {
    return { supported: false, reason: 'Interlaced (Adam7) PNG requires external decoder fallback', ihdr };
  }

  const channels = CHANNELS_BY_COLOR_TYPE[ihdr.colorType];
  if (!channels) {
    return { supported: false, reason: `Unsupported PNG colorType ${ihdr.colorType}`, ihdr };
  }
  if (ihdr.bitDepth !== 8 && ihdr.bitDepth !== 16) {
    return { supported: false, reason: `Sub-8-bit PNG (bitDepth=${ihdr.bitDepth}) requires external decoder fallback`, ihdr };
  }
  if (ihdr.colorType === 3 && ihdr.bitDepth !== 8) {
    return { supported: false, reason: `Indexed PNG with bitDepth=${ihdr.bitDepth} requires external decoder fallback`, ihdr };
  }
  if (ihdr.colorType === 3 && !plteChunk) {
    throw new Error('Indexed PNG missing required PLTE chunk');
  }

  const bpp = (ihdr.bitDepth * channels) / 8;
  const rowBytes = ihdr.width * bpp;
  const expectedInflatedLen = ihdr.height * (1 + rowBytes);
  if (expectedInflatedLen > MAX_INFLATED_BYTES) {
    return {
      supported: false,
      reason: `PNG raw buffer (${Math.round(expectedInflatedLen / (1024 * 1024))} MiB) exceeds in-memory decode cap`,
      ihdr,
    };
  }
  const compressed = Buffer.concat(idatChunks);
  const inflated = inflateSync(compressed, { maxOutputLength: expectedInflatedLen + 1024 });

  if (inflated.length !== expectedInflatedLen) {
    throw new Error(`Unexpected inflated PNG length: got ${inflated.length}, expected ${expectedInflatedLen}`);
  }

  const pixels = Buffer.allocUnsafe(ihdr.height * rowBytes);
  for (let y = 0; y < ihdr.height; y++) {
    const srcRowStart = y * (1 + rowBytes);
    const filterType = inflated[srcRowStart];
    const src = srcRowStart + 1;
    const dst = y * rowBytes;
    const prev = (y - 1) * rowBytes;

    if (filterType === 0) {
      inflated.copy(pixels, dst, src, src + rowBytes);
    } else if (filterType === 1) {
      for (let i = 0; i < rowBytes; i++) {
        const a = i >= bpp ? pixels[dst + i - bpp] : 0;
        pixels[dst + i] = (inflated[src + i] + a) & 0xff;
      }
    } else if (filterType === 2) {
      for (let i = 0; i < rowBytes; i++) {
        const b = y > 0 ? pixels[prev + i] : 0;
        pixels[dst + i] = (inflated[src + i] + b) & 0xff;
      }
    } else if (filterType === 3) {
      for (let i = 0; i < rowBytes; i++) {
        const a = i >= bpp ? pixels[dst + i - bpp] : 0;
        const b = y > 0 ? pixels[prev + i] : 0;
        pixels[dst + i] = (inflated[src + i] + ((a + b) >>> 1)) & 0xff;
      }
    } else if (filterType === 4) {
      for (let i = 0; i < rowBytes; i++) {
        const a = i >= bpp ? pixels[dst + i - bpp] : 0;
        const b = y > 0 ? pixels[prev + i] : 0;
        const c = y > 0 && i >= bpp ? pixels[prev + i - bpp] : 0;
        pixels[dst + i] = (inflated[src + i] + paethPredictor(a, b, c)) & 0xff;
      }
    } else {
      throw new Error(`Invalid PNG scanline filter type ${filterType} at row ${y}`);
    }
  }

  return {
    supported: true,
    width: ihdr.width,
    height: ihdr.height,
    bitDepth: ihdr.bitDepth,
    colorType: ihdr.colorType,
    channels,
    bpp,
    pixels,
    prePlteChunks,
    plteChunk,
    trnsChunk,
  };
}

/** Lossless 1:1 native-pixel crop of a decoded PNG image. Zero resampling, zero color conversion. */
export function cropDecodedPng(decoded, x0, y0, x1, y1) {
  if (!decoded?.supported) throw new Error('Cannot crop unsupported decoded PNG');
  const ix0 = Math.trunc(x0);
  const iy0 = Math.trunc(y0);
  const ix1 = Math.trunc(x1);
  const iy1 = Math.trunc(y1);
  if (ix0 < 0 || iy0 < 0 || ix1 <= ix0 || iy1 <= iy0 || ix1 > decoded.width || iy1 > decoded.height) {
    throw new Error(`Invalid crop bounds (${ix0},${iy0})..(${ix1},${iy1}) for ${decoded.width}x${decoded.height}`);
  }

  const outW = ix1 - ix0;
  const outH = iy1 - iy0;
  const bpp = decoded.bpp;
  const srcStride = decoded.width * bpp;
  const dstStride = outW * bpp;
  const outPixels = Buffer.allocUnsafe(outH * dstStride);
  const srcByteX0 = ix0 * bpp;
  const srcByteX1 = ix1 * bpp;

  for (let row = 0; row < outH; row++) {
    const srcStart = (iy0 + row) * srcStride + srcByteX0;
    decoded.pixels.copy(outPixels, row * dstStride, srcStart, srcStart + dstStride);
  }

  return {
    supported: true,
    width: outW,
    height: outH,
    bitDepth: decoded.bitDepth,
    colorType: decoded.colorType,
    channels: decoded.channels,
    bpp,
    pixels: outPixels,
    prePlteChunks: decoded.prePlteChunks || [],
    plteChunk: decoded.plteChunk || null,
    trnsChunk: decoded.trnsChunk || null,
  };
}

/** Encode raw scanline pixels back to a lossless standard PNG buffer, preserving color metadata. */
export function encodePng(img, { compressionLevel = 6 } = {}) {
  const {
    width,
    height,
    bitDepth = 8,
    colorType = 6,
    pixels,
    prePlteChunks = [],
    plteChunk = null,
    trnsChunk = null,
  } = img;

  const channels = CHANNELS_BY_COLOR_TYPE[colorType];
  if (!channels) throw new Error(`Unsupported colorType ${colorType}`);
  if (bitDepth !== 8 && bitDepth !== 16) throw new Error(`Unsupported bitDepth ${bitDepth}`);
  const bpp = (bitDepth * channels) / 8;
  const rowBytes = width * bpp;
  if (!Buffer.isBuffer(pixels) || pixels.length !== height * rowBytes) {
    throw new Error(`Pixel buffer size mismatch: got ${pixels?.length}, expected ${height * rowBytes}`);
  }

  const ihdr = Buffer.allocUnsafe(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = bitDepth;
  ihdr[9] = colorType;
  ihdr[10] = 0; // deflate
  ihdr[11] = 0; // adaptive filtering
  ihdr[12] = 0; // no interlace

  // Use None for indexed palette (best for sharp palette indices), Sub filter for continuous-tone images
  const useSub = colorType !== 3;
  const filtered = Buffer.allocUnsafe(height * (1 + rowBytes));
  for (let y = 0; y < height; y++) {
    const src = y * rowBytes;
    const dst = y * (1 + rowBytes);
    if (!useSub) {
      filtered[dst] = 0;
      pixels.copy(filtered, dst + 1, src, src + rowBytes);
    } else {
      filtered[dst] = 1;
      for (let i = 0; i < rowBytes; i++) {
        const left = i >= bpp ? pixels[src + i - bpp] : 0;
        filtered[dst + 1 + i] = (pixels[src + i] - left) & 0xff;
      }
    }
  }

  const compressed = deflateSync(filtered, { level: compressionLevel });
  const parts = [PNG_SIG, makeChunk('IHDR', ihdr)];

  for (const c of prePlteChunks) {
    parts.push(makeChunk(c.type, c.data));
  }
  if (plteChunk) {
    parts.push(makeChunk('PLTE', plteChunk));
  }
  if (trnsChunk) {
    parts.push(makeChunk('tRNS', trnsChunk));
  }

  parts.push(makeChunk('IDAT', compressed));
  parts.push(makeChunk('IEND', Buffer.alloc(0)));
  return Buffer.concat(parts);
}
