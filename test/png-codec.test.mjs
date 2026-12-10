import test from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync } from 'node:zlib';
import { crc32, cropDecodedPng, decodePng, encodePng } from '../src/png-codec.mjs';

function makeRawChunk(type, data) {
  const buf = Buffer.alloc(12 + data.length);
  buf.writeUInt32BE(data.length, 0);
  Buffer.from(type, 'ascii').copy(buf, 4);
  data.copy(buf, 8);
  buf.writeUInt32BE(crc32(buf, 4, 8 + data.length), 8 + data.length);
  return buf;
}

function makePatternPixels(w, h, channels, bitDepth = 8) {
  const bytesPerSample = bitDepth / 8;
  const bpp = channels * bytesPerSample;
  const buf = Buffer.alloc(w * h * bpp);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      for (let c = 0; c < channels; c++) {
        const off = (y * w + x) * bpp + c * bytesPerSample;
        if (bitDepth === 8) {
          buf[off] = (x * 37 + y * 53 + c * 97) & 0xff;
        } else {
          buf.writeUInt16BE(((x * 257 + y * 521 + c * 997) & 0xffff), off);
        }
      }
    }
  }
  return buf;
}

test('encodePng + decodePng + cropDecodedPng is bit-exact across color types and bit depths', () => {
  const cases = [
    { name: '8-bit Grayscale', colorType: 0, channels: 1, bitDepth: 8 },
    { name: '16-bit Grayscale', colorType: 0, channels: 1, bitDepth: 16 },
    { name: '8-bit RGB', colorType: 2, channels: 3, bitDepth: 8 },
    { name: '16-bit RGB', colorType: 2, channels: 3, bitDepth: 16 },
    { name: '8-bit Grayscale+Alpha', colorType: 4, channels: 2, bitDepth: 8 },
    { name: '8-bit RGBA', colorType: 6, channels: 4, bitDepth: 8 },
    { name: '16-bit RGBA', colorType: 6, channels: 4, bitDepth: 16 },
  ];

  for (const tc of cases) {
    const w = 47;
    const h = 39;
    const pixels = makePatternPixels(w, h, tc.channels, tc.bitDepth);
    const srgbData = Buffer.from([0]); // perceptual intent
    const png = encodePng({
      width: w,
      height: h,
      colorType: tc.colorType,
      bitDepth: tc.bitDepth,
      pixels,
      prePlteChunks: [{ type: 'sRGB', data: srgbData }],
    });

    const dec = decodePng(png);
    assert.equal(dec.supported, true, tc.name);
    assert.equal(dec.width, w);
    assert.equal(dec.height, h);
    assert.equal(dec.bitDepth, tc.bitDepth);
    assert.equal(dec.colorType, tc.colorType);
    assert.ok(dec.pixels.equals(pixels), `${tc.name} roundtrip pixels must match bit-exact`);
    assert.equal(dec.prePlteChunks.length, 1);
    assert.equal(dec.prePlteChunks[0].type, 'sRGB');

    const cropped = cropDecodedPng(dec, 7, 5, 31, 29);
    const recoded = encodePng(cropped);
    const redec = decodePng(recoded);
    assert.equal(redec.width, 24);
    assert.equal(redec.height, 24);
    assert.equal(redec.prePlteChunks[0].type, 'sRGB');

    // Verify every single cropped pixel byte matches the source coordinates
    const bpp = dec.bpp;
    for (let y = 0; y < 24; y++) {
      const srcStart = ((y + 5) * w + 7) * bpp;
      const dstStart = y * 24 * bpp;
      assert.ok(
        redec.pixels.subarray(dstStart, dstStart + 24 * bpp).equals(pixels.subarray(srcStart, srcStart + 24 * bpp)),
        `${tc.name} row ${y} crop mismatch`,
      );
    }
  }
});

test('8-bit Indexed Palette PNG preserves PLTE and tRNS chunks on crop', () => {
  const w = 16;
  const h = 16;
  const pixels = Buffer.alloc(w * h);
  for (let i = 0; i < pixels.length; i++) pixels[i] = i % 4;
  const plte = Buffer.from([255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0]);
  const trns = Buffer.from([255, 128, 64, 0]);

  const png = encodePng({ width: w, height: h, colorType: 3, bitDepth: 8, pixels, plteChunk: plte, trnsChunk: trns });
  const dec = decodePng(png);
  assert.equal(dec.supported, true);
  assert.ok(dec.plteChunk.equals(plte));
  assert.ok(dec.trnsChunk.equals(trns));

  const cropped = cropDecodedPng(dec, 4, 4, 12, 12);
  const redec = decodePng(encodePng(cropped));
  assert.ok(redec.plteChunk.equals(plte));
  assert.ok(redec.trnsChunk.equals(trns));
  assert.equal(redec.width, 8);
  assert.equal(redec.height, 8);
});

test('decodePng accurately reconstructs all 5 PNG scanline filters (None, Sub, Up, Average, Paeth)', () => {
  const w = 13;
  const h = 10;
  const bpp = 4;
  const rowBytes = w * bpp;
  const pixels = makePatternPixels(w, h, 4, 8);

  const paeth = (a, b, c) => {
    const p = a + b - c;
    const pa = Math.abs(p - a);
    const pb = Math.abs(p - b);
    const pc = Math.abs(p - c);
    return pa <= pb && pa <= pc ? a : (pb <= pc ? b : c);
  };

  // Cycle through filter types 0,1,2,3,4 across rows
  const filtered = Buffer.alloc(h * (1 + rowBytes));
  for (let y = 0; y < h; y++) {
    const ftype = y % 5;
    const dst = y * (1 + rowBytes);
    filtered[dst] = ftype;
    for (let i = 0; i < rowBytes; i++) {
      const cur = pixels[y * rowBytes + i];
      const a = i >= bpp ? pixels[y * rowBytes + i - bpp] : 0;
      const b = y > 0 ? pixels[(y - 1) * rowBytes + i] : 0;
      const c = y > 0 && i >= bpp ? pixels[(y - 1) * rowBytes + i - bpp] : 0;
      let val = cur;
      if (ftype === 1) val = (cur - a) & 0xff;
      else if (ftype === 2) val = (cur - b) & 0xff;
      else if (ftype === 3) val = (cur - ((a + b) >>> 1)) & 0xff;
      else if (ftype === 4) val = (cur - paeth(a, b, c)) & 0xff;
      filtered[dst + 1 + i] = val;
    }
  }

  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;

  const png = Buffer.concat([sig, makeRawChunk('IHDR', ihdr), makeRawChunk('IDAT', deflateSync(filtered)), makeRawChunk('IEND', Buffer.alloc(0))]);
  const dec = decodePng(png);
  assert.equal(dec.supported, true);
  assert.ok(dec.pixels.equals(pixels));
});

test('decodePng returns supported=false cleanly for Adam7 interlaced and 4-bit PNGs, and rejects corrupt CRCs', () => {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

  // Adam7 interlaced
  const ihdrInterlaced = Buffer.alloc(13);
  ihdrInterlaced.writeUInt32BE(8, 0);
  ihdrInterlaced.writeUInt32BE(8, 4);
  ihdrInterlaced[8] = 8;
  ihdrInterlaced[9] = 2;
  ihdrInterlaced[12] = 1; // Adam7
  const pngAdam7 = Buffer.concat([sig, makeRawChunk('IHDR', ihdrInterlaced), makeRawChunk('IEND', Buffer.alloc(0))]);
  const decAdam7 = decodePng(pngAdam7);
  assert.equal(decAdam7.supported, false);
  assert.match(decAdam7.reason, /Adam7/i);

  // 4-bit packed
  const ihdr4bit = Buffer.alloc(13);
  ihdr4bit.writeUInt32BE(8, 0);
  ihdr4bit.writeUInt32BE(8, 4);
  ihdr4bit[8] = 4;
  ihdr4bit[9] = 0;
  const png4bit = Buffer.concat([sig, makeRawChunk('IHDR', ihdr4bit), makeRawChunk('IEND', Buffer.alloc(0))]);
  const dec4bit = decodePng(png4bit);
  assert.equal(dec4bit.supported, false);

  // Corrupt CRC
  const good = encodePng({ width: 4, height: 4, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(4 * 4 * 4) });
  good[good.length - 1] ^= 0xff;
  assert.throws(() => decodePng(good), /CRC mismatch/);
});
