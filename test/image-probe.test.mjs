import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseBmpHeader,
  parseFfprobeJson,
  parseGifHeader,
  parseImageBuffer,
  parseJpegHeader,
  parsePngHeader,
  parseWebpHeader,
} from '../src/image-probe.mjs';
import { encodePng } from '../src/png-codec.mjs';

function makeMinimalJpeg(width, height, { orientation = 1, littleEndian = true } = {}) {
  const parts = [Buffer.from([0xff, 0xd8])];

  if (orientation !== 1) {
    // Build APP1 Exif segment with single Orientation tag (0x0112)
    const tiff = Buffer.alloc(26);
    if (littleEndian) {
      tiff.write('II', 0, 'ascii');
      tiff.writeUInt16LE(42, 2);
      tiff.writeUInt32LE(8, 4);
      tiff.writeUInt16LE(1, 8); // 1 entry
      tiff.writeUInt16LE(0x0112, 10);
      tiff.writeUInt16LE(3, 12); // SHORT
      tiff.writeUInt32LE(1, 14);
      tiff.writeUInt16LE(orientation, 18);
    } else {
      tiff.write('MM', 0, 'ascii');
      tiff.writeUInt16BE(42, 2);
      tiff.writeUInt32BE(8, 4);
      tiff.writeUInt16BE(1, 8);
      tiff.writeUInt16BE(0x0112, 10);
      tiff.writeUInt16BE(3, 12);
      tiff.writeUInt32BE(1, 14);
      tiff.writeUInt16BE(orientation, 18);
    }
    const exifPayload = Buffer.concat([Buffer.from('Exif\0\0', 'ascii'), tiff]);
    const app1 = Buffer.alloc(4 + exifPayload.length);
    app1[0] = 0xff;
    app1[1] = 0xe1;
    app1.writeUInt16BE(2 + exifPayload.length, 2);
    exifPayload.copy(app1, 4);
    parts.push(app1);
  }

  // SOF0 segment
  const sof = Buffer.alloc(11);
  sof[0] = 0xff;
  sof[1] = 0xc0;
  sof.writeUInt16BE(9, 2);
  sof[4] = 8; // precision
  sof.writeUInt16BE(height, 5);
  sof.writeUInt16BE(width, 7);
  sof[9] = 3;
  parts.push(sof, Buffer.from([0xff, 0xd9]));
  return Buffer.concat(parts);
}

test('parsePngHeader reads PNG dimensions and metadata', () => {
  const png = encodePng({ width: 1080, height: 240, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(1080 * 240 * 4) });
  const info = parsePngHeader(png);
  assert.equal(info.format, 'png');
  assert.equal(info.width, 1080);
  assert.equal(info.height, 240);
  assert.equal(info.interlaceMethod, 0);
});

test('parseJpegHeader reads dimensions and swaps width/height for EXIF orientations 5-8 (LE and BE)', () => {
  const normal = parseJpegHeader(makeMinimalJpeg(1920, 1080));
  assert.equal(normal.width, 1920);
  assert.equal(normal.height, 1080);
  assert.equal(normal.orientation, 1);

  const rotLe = parseJpegHeader(makeMinimalJpeg(2400, 1080, { orientation: 6, littleEndian: true }));
  assert.equal(rotLe.width, 1080);
  assert.equal(rotLe.height, 2400);
  assert.equal(rotLe.rawWidth, 2400);
  assert.equal(rotLe.rawHeight, 1080);

  const rotBe = parseJpegHeader(makeMinimalJpeg(2400, 1080, { orientation: 8, littleEndian: false }));
  assert.equal(rotBe.width, 1080);
  assert.equal(rotBe.height, 2400);
});

test('parseWebpHeader handles VP8 lossy, VP8L lossless, and VP8X extended chunks', () => {
  // VP8 lossy
  const vp8 = Buffer.alloc(30);
  vp8.write('RIFF', 0, 'ascii');
  vp8.write('WEBP', 8, 'ascii');
  vp8.write('VP8 ', 12, 'ascii');
  vp8[23] = 0x9d;
  vp8[24] = 0x01;
  vp8[25] = 0x2a;
  vp8.writeUInt16LE(1440, 26);
  vp8.writeUInt16LE(900, 28);
  const r1 = parseWebpHeader(vp8);
  assert.equal(r1.width, 1440);
  assert.equal(r1.height, 900);

  // VP8L lossless
  const vp8l = Buffer.alloc(30);
  vp8l.write('RIFF', 0, 'ascii');
  vp8l.write('WEBP', 8, 'ascii');
  vp8l.write('VP8L', 12, 'ascii');
  vp8l[20] = 0x2f;
  const bits = ((1080 - 1) & 0x3fff) | (((2400 - 1) & 0x3fff) << 14);
  vp8l.writeUInt32LE(bits >>> 0, 21);
  const r2 = parseWebpHeader(vp8l);
  assert.equal(r2.width, 1080);
  assert.equal(r2.height, 2400);

  // VP8X extended
  const vp8x = Buffer.alloc(30);
  vp8x.write('RIFF', 0, 'ascii');
  vp8x.write('WEBP', 8, 'ascii');
  vp8x.write('VP8X', 12, 'ascii');
  const wMinus1 = 3840 - 1;
  const hMinus1 = 2160 - 1;
  vp8x[24] = wMinus1 & 0xff;
  vp8x[25] = (wMinus1 >> 8) & 0xff;
  vp8x[26] = (wMinus1 >> 16) & 0xff;
  vp8x[27] = hMinus1 & 0xff;
  vp8x[28] = (hMinus1 >> 8) & 0xff;
  vp8x[29] = (hMinus1 >> 16) & 0xff;
  const r3 = parseWebpHeader(vp8x);
  assert.equal(r3.width, 3840);
  assert.equal(r3.height, 2160);
});

test('parseGifHeader and parseBmpHeader (including top-down negative height)', () => {
  const gif = Buffer.alloc(10);
  gif.write('GIF89a', 0, 'ascii');
  gif.writeUInt16LE(640, 6);
  gif.writeUInt16LE(480, 8);
  assert.deepEqual({ w: parseGifHeader(gif).width, h: parseGifHeader(gif).height }, { w: 640, h: 480 });

  const bmp = Buffer.alloc(54);
  bmp.write('BM', 0, 'ascii');
  bmp.writeUInt32LE(40, 14);
  bmp.writeInt32LE(1280, 18);
  bmp.writeInt32LE(-720, 22); // top-down BMP
  const b = parseImageBuffer(bmp);
  assert.equal(b.format, 'bmp');
  assert.equal(b.width, 1280);
  assert.equal(b.height, 720);
  assert.equal(parseBmpHeader(bmp).height, 720);
});

test('parseFfprobeJson respects video display rotation metadata', () => {
  const json = {
    streams: [
      {
        codec_type: 'video',
        width: 1920,
        height: 1080,
        r_frame_rate: '60/1',
        avg_frame_rate: '60/1',
        nb_frames: '300',
        side_data_list: [{ rotation: -90 }],
      },
    ],
    format: { duration: '5.0', format_name: 'mov,mp4' },
  };
  const info = parseFfprobeJson(json);
  assert.equal(info.width, 1080);
  assert.equal(info.height, 1920);
  assert.equal(info.rotation, 270);
  assert.equal(info.fps, 60);
  assert.equal(info.nbFrames, 300);
});
