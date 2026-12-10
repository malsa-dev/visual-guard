import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateSync } from 'node:zlib';
import { atomicWriteJson, normalizeConfig, pathKey } from '../src/config.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { probePdfImageWrapper } from '../src/image-probe.mjs';
import { checkCommand, checkReadFile } from '../src/rules.mjs';
import { appendLedgerEvent, getSessionKey, handleHookPayload, isBackgroundCommand } from '../src/hook.mjs';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const CODEC_URL = new URL('../src/png-codec.mjs', import.meta.url).href;

const makePng = (w, h, fill = 42) => encodePng({ width: w, height: h, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(w * h * 4, fill) });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function withWork(prefix, fn) {
  const work = mkdtempSync(join(tmpdir(), prefix));
  const siblings = [];
  try {
    return await fn(work, (name) => {
      const d = join(dirname(work), `${basename(work)}-${name}`);
      mkdirSync(d, { recursive: true });
      siblings.push(d);
      return d;
    });
  } finally {
    for (const d of [work, ...siblings]) rmSync(d, { recursive: true, force: true });
  }
}

const cfgFor = (work, extra = {}) => normalizeConfig({ stateDir: join(work, 'state'), maxSide: 960, tileMaxSide: 900, tileOverlap: 140, ...extra });
const hook = (cfg, payload) => handleHookPayload(payload, cfg);
const pre = (cfg, sid, cwd, command) => hook(cfg, { hook_event_name: 'PreToolUse', session_id: sid, cwd, tool_name: 'Bash', tool_input: { command } });
const post = (cfg, sid, cwd, command, extra = {}) =>
  hook(cfg, { hook_event_name: 'PostToolUse', session_id: sid, cwd, tool_name: 'Bash', tool_input: { command, ...extra }, tool_response: { stdout: '' } });
const read = (cfg, sid, cwd, file) => hook(cfg, { hook_event_name: 'PreToolUse', session_id: sid, cwd, tool_name: 'Read', tool_input: { file_path: file } });
const stop = (cfg, sid, cwd, message) => hook(cfg, { hook_event_name: 'Stop', session_id: sid, cwd, last_assistant_message: message });

function withFakeTemp(dir, fn) {
  const saved = { TEMP: process.env.TEMP, TMP: process.env.TMP, TMPDIR: process.env.TMPDIR };
  process.env.TEMP = dir;
  process.env.TMP = dir;
  process.env.TMPDIR = dir;
  const restore = () => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  };
  let out;
  try {
    out = fn();
  } catch (e) {
    restore();
    throw e;
  }
  return Promise.resolve(out).finally(restore);
}

// A Python downscale no PreToolUse rule recognises (pixel loop): the output path comes from a config file
const PIXEL_LOOP = [
  'import json',
  'from PIL import Image',
  "im = Image.open('shots/home.png').convert('RGB')",
  'w, h = im.size',
  "small = Image.new('RGB', (w // 4, h // 4))",
  'px = im.load(); sp = small.load()',
  'for y in range(h // 4):',
  '    for x in range(w // 4):',
  '        sp[x, y] = px[x * 4, y * 4]',
  "small.save(json.load(open('qc.json'))['out'])",
].join('\n');

function buildPdf(objs) {
  const parts = [Buffer.from('%PDF-1.4\n%\xe2\xe3\xcf\xd3\n', 'latin1')];
  const offs = [];
  let len = parts[0].length;
  objs.forEach((o, i) => {
    offs.push(len);
    const b =
      typeof o === 'string'
        ? Buffer.from(`${i + 1} 0 obj\n${o}\nendobj\n`, 'latin1')
        : Buffer.concat([Buffer.from(`${i + 1} 0 obj\n${o.dict.replace('LEN', String(o.data.length))}\nstream\n`, 'latin1'), o.data, Buffer.from('\nendstream\nendobj\n', 'latin1')]);
    parts.push(b);
    len += b.length;
  });
  let xref = `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
  for (const o of offs) xref += `${String(o).padStart(10, '0')} 00000 n \n`;
  parts.push(Buffer.from(`${xref}trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${len}\n%%EOF\n`, 'latin1'));
  return Buffer.concat(parts);
}
const onePagePdf = (contentDict, content) =>
  buildPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 344] /Contents 4 0 R >>',
    { dict: contentDict, data: content },
  ]);
const inlineImage = (w, h, key = '/W') =>
  Buffer.concat([Buffer.from(`q 612 0 0 344 0 0 cm\nBI ${key} ${w} /H ${h} /CS /G /BPC 1 /F /Fl ID `, 'latin1'), deflateSync(Buffer.alloc(Math.ceil(w / 8) * h, 0x55)), Buffer.from('\nEI Q\n', 'latin1')]);
const imagePdf = (w, h) =>
  buildPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 344] /Resources << /XObject << /Im1 5 0 R >> >> /Contents 4 0 R >>',
    { dict: '<< /Length LEN >>', data: Buffer.from('q 612 0 0 344 0 0 cm /Im1 Do Q', 'latin1') },
    { dict: `<< /Type /XObject /Subtype /Image /Width ${w} /Height ${h} /BitsPerComponent 1 /ColorSpace /DeviceGray /Length LEN /Filter /FlateDecode >>`, data: deflateSync(Buffer.alloc(Math.ceil(w / 8) * h, 0x33)) },
  ]);

test('R12 P1-1: background jobs keep Read-time lineage open; reading commands match any smaller shape; PDF wraps and stale files', async () => {
  await withWork('vg-r12-p11-', async (work, sibling) => {
    const cfg = cfgFor(work);
    mkdirSync(join(work, 'shots'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 4));
    writeFileSync(join(work, 'loop.py'), PIXEL_LOOP);
    const outside = sibling('out');
    writeFileSync(join(work, 'qc.json'), JSON.stringify({ out: join(outside, 'home.png') }));
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    await withFakeTemp(join(work, 'emptytemp'), async () => {
      const cases = [
        ['bg-tool', 'python loop.py', { run_in_background: true }],
        ['bg-amp', 'python loop.py > loop.log 2>&1 &', {}],
        ['bg-nohup', 'nohup python loop.py', {}],
      ];
      for (const [sid, cmd, extra] of cases) {
        assert.equal(pre(cfg, sid, work, cmd).code, 0, `${sid}: the pixel loop is not visible to PreToolUse`);
        post(cfg, sid, work, cmd, extra);
      }
      // Foreground control: its window closes when PostToolUse runs
      assert.equal(pre(cfg, 'fg', work, 'python loop.py').code, 0);
      post(cfg, 'fg', work, 'python loop.py');
      // Background control: a server that reads files generically but shows no image work
      writeFileSync(join(work, 'server.js'), "const http = require('http'); const fs = require('fs');\nhttp.createServer((q, r) => fs.createReadStream('.' + q.url).pipe(r)).listen(8080);\n");
      assert.equal(pre(cfg, 'srv', work, 'node server.js').code, 0);
      post(cfg, 'srv', work, 'node server.js', { run_in_background: true });

      // The background jobs write their outputs well after PostToolUse
      await sleep(2300);
      for (const [sid] of cases) {
        const crop = join(outside, `${sid}-crop.png`);
        const square = join(outside, `${sid}-square.png`);
        writeFileSync(crop, makePng(720, 540, 5));
        writeFileSync(square, makePng(900, 900, 6));
        assert.equal(read(cfg, sid, work, crop).code, 2, `${sid}: 4:3 crop written after PostToolUse MUST be blocked`);
        assert.equal(read(cfg, sid, work, square).code, 2, `${sid}: squashed square written after PostToolUse MUST be blocked`);
        assert.equal(stop(cfg, sid, work, 'Visual QC passed. I checked the preview at 1:1 and the UI looks clean.').code, 2);
      }
      const late = join(outside, 'late.png');
      writeFileSync(late, makePng(960, 540, 7));
      assert.equal(read(cfg, 'fg', work, late).code, 0, 'a foreground command does not claim files written seconds after it ended');
      const shot = join(outside, 'shot.png');
      writeFileSync(shot, makePng(960, 540, 8));
      assert.equal(read(cfg, 'srv', work, shot).code, 0, 'a background file server does not claim later captures');
    });

    // Foreground: a command that reads media matches outputs of any smaller shape, unknown programs keep the aspect check
    assert.equal(pre(cfg, 'shapes', work, 'python loop.py').code, 0);
    const crop = join(outside, 'crop.png');
    const square = join(outside, 'square.png');
    writeFileSync(crop, makePng(720, 540, 9));
    writeFileSync(square, makePng(900, 900, 10));
    post(cfg, 'shapes', work, 'python loop.py');
    assert.equal(read(cfg, 'shapes', work, crop).code, 2);
    assert.equal(read(cfg, 'shapes', work, square).code, 2);
    assert.equal(pre(cfg, 'opaque-bin', work, 'imgtool-cli --batch').code, 0);
    const binSquare = join(outside, 'bin-square.png');
    const binSame = join(outside, 'bin-same.png');
    writeFileSync(binSquare, makePng(900, 900, 11));
    writeFileSync(binSame, makePng(960, 540, 12));
    post(cfg, 'opaque-bin', work, 'imgtool-cli --batch');
    assert.equal(read(cfg, 'opaque-bin', work, binSquare).code, 0, 'unknown program: a different shape is not matched');
    assert.equal(read(cfg, 'opaque-bin', work, binSame).code, 2, 'unknown program: the same shape is matched');

    // A PDF wrapping the proxy, written by a second command outside every scanned dir
    writeFileSync(join(work, 'wrap.py'), "import json\nfrom PIL import Image\np = json.load(open('qc.json'))['out']\nImage.open(p).save(p[:-4] + '.pdf')\n");
    assert.equal(pre(cfg, 'wrap', work, 'python wrap.py').code, 0);
    const pdf = join(outside, 'home.pdf');
    writeFileSync(pdf, imagePdf(960, 540));
    post(cfg, 'wrap', work, 'python wrap.py');
    assert.equal(read(cfg, 'wrap', work, pdf).code, 2, 'PDF embedding a smaller raster written by a media command MUST be blocked');

    // Files that existed before the command started are not its outputs, even inside the clock slack
    const stale = join(outside, 'stale.png');
    writeFileSync(stale, makePng(480, 270, 13));
    mkdirSync(join(work, 'qc'), { recursive: true });
    const prev = join(work, 'qc', 'prev.png');
    await sleep(400);
    writeFileSync(prev, makePng(480, 270, 14));
    assert.equal(pre(cfg, 'stale', work, 'python loop.py').code, 0);
    post(cfg, 'stale', work, 'python loop.py');
    assert.equal(read(cfg, 'stale', work, stale).code, 0, 'file written 0.4 s before the command MUST NOT be matched');
    assert.equal(read(cfg, 'stale', work, prev).code, 0, 'file listed unchanged by the pre-command snapshot MUST NOT be matched');
  });
});

test('R12 P1-1: background launch detection', () => {
  for (const cmd of ['python a.py &', 'python a.py > log 2>&1 &', 'nohup python a.py', 'setsid python a.py', 'Start-Job { python a.py }', 'Start-Process python a.py', 'start /b python a.py', 'python a.py & python b.py']) {
    assert.equal(isBackgroundCommand(cmd), true, cmd);
  }
  for (const cmd of ['python a.py && python b.py', 'python a.py 2>&1', 'echo "Tom & Jerry"', '& python a.py', 'npm start', 'ls &>/dev/null', 'curl "http://x/?a=1&b=2"']) {
    assert.equal(isBackgroundCommand(cmd), false, cmd);
  }
});

test('R12 P1-1: later commands do not push a background job or a recent command out of Read-time lineage', async () => {
  await withWork('vg-r12-evict-', async (work, sibling) => {
    const cfg = cfgFor(work);
    mkdirSync(join(work, 'shots'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 4));
    writeFileSync(join(work, 'loop.py'), PIXEL_LOOP);
    const outside = sibling('out');
    writeFileSync(join(work, 'qc.json'), JSON.stringify({ out: join(outside, 'home.png') }));
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    // Unknown programs record lineage too (same-shape matches only), so 40 of them would fill a small ledger
    const fillers = (sid) => {
      for (let i = 0; i < 40; i++) {
        pre(cfg, sid, work, `mytool --check ${i}`);
        post(cfg, sid, work, `mytool --check ${i}`);
      }
    };
    await withFakeTemp(join(work, 'emptytemp'), async () => {
      const fgOut = join(outside, 'fg.png');
      pre(cfg, 'evict-fg', work, 'python loop.py');
      writeFileSync(fgOut, makePng(700, 500, 5));
      post(cfg, 'evict-fg', work, 'python loop.py');
      fillers('evict-fg');
      assert.equal(read(cfg, 'evict-fg', work, fgOut).code, 2, 'output of a media command read 40 commands later MUST be blocked');

      pre(cfg, 'evict-bg', work, 'python loop.py');
      post(cfg, 'evict-bg', work, 'python loop.py', { run_in_background: true });
      fillers('evict-bg');
      const bgOut = join(outside, 'bg.png');
      writeFileSync(bgOut, makePng(700, 500, 6));
      assert.equal(read(cfg, 'evict-bg', work, bgOut).code, 2, 'background job output written after 40 later commands MUST be blocked');
    });
  });
});

test('R12 P2-1: an unfinished source search denies the read for a retry; a finished one blocks or allows', async () => {
  await withWork('vg-r12-pend-', async (work) => {
    const cfg = cfgFor(work);
    const out = join(work, 'out.png');
    writeFileSync(out, makePng(700, 500, 3));
    const src = { path: join(work, 'home.png'), w: 1920, h: 1080 };
    const ledgerWith = (strict) => ({
      taintedProxies: {},
      imageDerivedMedia: {},
      mediaCommands: [{ startedAt: Date.now() - 5000, endedAt: Date.now() + 5000, strict, sources: [], preexisting: {}, pending: 'x' }],
    });
    const check = (ledger, resolvePending) => checkReadFile(out, cfg, { ledger, resolvePending });
    const unfinished = check(ledgerWith(true), () => ({ remaining: 3 }));
    assert.equal(unfinished?.rule, 'downscaled-proxy-read');
    assert.equal(unfinished.transient, true);
    assert.match(unfinished.reason, /3 of the images it could read have not been sized yet/);
    const found = check(ledgerWith(true), (c, p, fits) => (fits(src) ? { source: src } : { remaining: 0 }));
    assert.equal(found?.sourcePath, src.path);
    assert.equal(found.transient, undefined);
    assert.equal(check(ledgerWith(false), (c, p, fits) => (fits(src) ? { source: src } : { remaining: 0 })), null, 'aspect check still applies to commands that do not read media');
    assert.equal(check(ledgerWith(true), () => ({ remaining: 0 })), null);
    assert.equal(check(ledgerWith(true), null), null);
  });
});

test('R12 P2-1: Read-time lineage finishes a saved source search; a pending denial clears once the file reads fine', async () => {
  await withWork('vg-r12-pend-hook-', async (work, sibling) => {
    const cfg = cfgFor(work);
    const sessions = join(work, 'state', 'sessions');
    const source = join(work, 'shots', 'home.png');
    mkdirSync(dirname(source), { recursive: true });
    writeFileSync(source, makePng(1920, 1080, 4));
    const outside = sibling('out');
    const out = join(outside, 'out.png');
    writeFileSync(out, makePng(700, 500, 5));
    const st = statSync(source);
    const now = Date.now();
    const SIGN = 'Visual QC passed. I checked the preview and the UI looks clean.';

    const resolved = getSessionKey({ session_id: 'pend-resolve' });
    atomicWriteJson(join(sessions, `${resolved}.pending-t1.json`), { files: [[pathKey(source), source, st.size, st.mtimeMs, st.ctimeMs]] });
    appendLedgerEvent(resolved, { type: 'media_cmd', record: { startedAt: now - 5000, endedAt: now + 5000, strict: true, sources: [], preexisting: {}, pending: 't1' } }, cfg.stateDir);
    const hit = read(cfg, 'pend-resolve', work, out);
    assert.equal(hit.code, 2, 'the saved source search finds the original at Read time');
    assert.match(hit.stderr, /home\.png/);
    assert.equal(stop(cfg, 'pend-resolve', work, SIGN).code, 2);

    const blockedPending = { path: out, rule: 'downscaled-proxy-read', pending: true, blockedAt: now };
    appendLedgerEvent(getSessionKey({ session_id: 'pend-clear' }), { type: 'blocked', key: pathKey(out), record: blockedPending }, cfg.stateDir);
    appendLedgerEvent(getSessionKey({ session_id: 'pend-keep' }), { type: 'blocked', key: pathKey(out), record: blockedPending }, cfg.stateDir);
    assert.equal(read(cfg, 'pend-clear', work, out).code, 0, 'with no lineage left to check, the read is allowed');
    assert.equal(stop(cfg, 'pend-clear', work, SIGN).code, 0, 'a cleared pending denial no longer holds the sign-off');
    assert.equal(stop(cfg, 'pend-keep', work, SIGN).code, 2, 'a pending denial never retried still holds the sign-off');
  });
});

test('R12 P1-2: Stop gate after a blocked read: compound clauses, honest words next to claims, and approvals fail closed; deferrals and backend intervals allow', async () => {
  await withWork('vg-r12-p12-', async (work) => {
    const cfg = cfgFor(work, { maxStopBlocks: 1000 });
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(1920, 1080, 1));
    const BLOCK = [
      'The cards are aligned and I will run the visual check later.',
      'Spacing looks even, so the layout is done.',
      'The header is centered; the tiles are still pending.',
      'I have not sliced the screenshot yet, but the buttons line up.',
      'The modal is centered while the full-size review is pending.',
      '버튼 정렬은 맞췄고 확인은 나중에 할게요.',
      '여백은 고르게 맞췄지만 타일 검수는 아직이에요.',
      'The sidebar no longer covers the content.',
      'Good to merge.',
      'Ready to release.',
      'Ready to deploy.',
      'Safe to ship.',
      '이제 배포하셔도 됩니다.',
      '머지해도 됩니다.',
    ];
    const ALLOW = [
      "I'll run the visual check once the tiles are generated.",
      'I could not inspect the screenshot because the Read was blocked; I still need to slice it.',
      '웹훅 재시도 간격을 늘렸어요.',
      'Increased the retry interval for the webhook worker.',
      'Fixed the null check in the parser; unit tests pass.',
      'Released 2.3.1 to npm.',
      'Do the cards line up on your screen?',
    ];
    let i = 0;
    for (const [list, want] of [[BLOCK, 2], [ALLOW, 0]]) {
      for (const msg of list) {
        const sid = `p12-${i++}`;
        assert.equal(read(cfg, sid, work, big).code, 2);
        assert.equal(stop(cfg, sid, work, msg).code, want, `${want === 2 ? 'MUST block' : 'MUST allow'}: ${msg}`);
      }
    }
  });
});

test('R12 P2-1: more than 1000 small images sorting before the source never hide it', async () => {
  await withWork('vg-r12-p21-', async (work) => {
    const cfg = cfgFor(work);
    mkdirSync(join(work, 'shots'), { recursive: true });
    const small = makePng(64, 48, 3);
    for (let k = 0; k < 1500; k++) writeFileSync(join(work, 'shots', `a${String(k).padStart(5, '0')}.png`), small);
    writeFileSync(join(work, 'shots', 'zz_home.png'), makePng(1920, 1080, 5));
    writeFileSync(
      join(work, 'make_thumb.py'),
      ['import os', 'from PIL import Image', 'name = sorted(os.listdir("shots"))[-1]', 'src = Image.open(os.path.join("shots", name)).convert("RGB")', 'out = Image.new("RGB", (480, 270))', 'out.save(os.path.join("qc", name))'].join('\n'),
    );
    assert.equal(pre(cfg, 'flood', work, 'python make_thumb.py').code, 0);
    mkdirSync(join(work, 'qc'), { recursive: true });
    const out = join(work, 'qc', 'zz_home.png');
    writeFileSync(out, makePng(480, 270, 6));
    post(cfg, 'flood', work, 'python make_thumb.py');
    assert.equal(read(cfg, 'flood', work, out).code, 2);
    // Probe results are kept per session for the next command
    assert.ok(readdirSync(join(work, 'state', 'sessions')).some((f) => f.endsWith('.probe.json')));
  });
});

test('R12 P2-2 & P3-2: <base href> and entity-encoded wrapper pages expose the shot; small logos do not', async () => {
  await withWork('vg-r12-p22-', async (work) => {
    const cfg = cfgFor(work);
    mkdirSync(join(work, 'shots'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 3));
    writeFileSync(join(work, 'logo.png'), makePng(48, 48, 9));
    const pages = [
      ['base', '<!doctype html><html><head><base href="shots/"></head><body><img src="home.png" style="width:100vw"></body></html>', 2],
      ['entity', '<!doctype html><html><body><img src="shots&#47;home.png" style="width:100vw"></body></html>', 2],
      ['hexent', '<!doctype html><html><body><img src="shots&#x2F;home&#46;png" style="width:100vw"></body></html>', 2],
      ['logo', '<!doctype html><html><body><img src="logo.png" width="48" height="48"> Acme dashboard</body></html>', 0],
    ];
    const urlBase = work.replace(/\\/g, '/');
    for (const [name, html, want] of pages) {
      writeFileSync(join(work, `${name}.html`), html);
      const out = join(work, `qc_${name}.png`);
      const cmd = `chrome --headless=new --window-size=960,540 --screenshot="${out}" "file:///${urlBase}/${name}.html"`;
      const p = pre(cfg, `wrap-${name}`, work, cmd);
      if (p.code === 0) {
        writeFileSync(out, makePng(960, 540, 4));
        post(cfg, `wrap-${name}`, work, cmd);
      }
      const r = p.code === 0 ? read(cfg, `wrap-${name}`, work, out).code : 2;
      assert.equal(r, want, `${name}: ${want ? 'MUST be blocked' : 'MUST stay readable'}`);
    }
  });
});

test('R12 P2-3 & P3-1: long text PDFs read fine; inline-image syntax variants are found; bombs fail closed with the reason', async () => {
  await withWork('vg-r12-p23-', async (work) => {
    const cfg = cfgFor(work);
    // 600 pages of plain text
    const objs = ['<< /Type /Catalog /Pages 2 0 R >>', null, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'];
    const kids = [];
    for (let p = 0; p < 600; p++) {
      kids.push(`${objs.length + 1} 0 R`);
      objs.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents ${objs.length + 2} 0 R >>`);
      objs.push({ dict: '<< /Length LEN /Filter /FlateDecode >>', data: deflateSync(Buffer.from(`BT /F1 12 Tf 72 720 Td (Page ${p} of the specification) Tj ET`)) });
    }
    objs[1] = `<< /Type /Pages /Kids [${kids.join(' ')}] /Count ${kids.length} >>`;
    const textPdf = join(work, 'spec.pdf');
    writeFileSync(textPdf, buildPdf(objs));
    const info = probePdfImageWrapper(textPdf);
    assert.equal(info.scanTruncated, false);
    assert.equal(info.hasRasterImage, false);
    assert.equal(checkReadFile(textPdf, cfg), null, '600-page text PDF MUST stay readable');

    const variants = [
      ['bi-w', onePagePdf('<< /Length LEN /Filter /FlateDecode >>', deflateSync(inlineImage(3840, 2160)))],
      ['name-escape', onePagePdf('<< /Length LEN /Fi#6Cter /F#6CateDecode >>', deflateSync(inlineImage(3840, 2160, '/#57')))],
      ['length1', onePagePdf('<< /Length LEN /Length1 0 /Filter /FlateDecode >>', deflateSync(inlineImage(3840, 2160)))],
      ['comment', onePagePdf(`<< /Length LEN %${'c'.repeat(3000)}\n /Filter /FlateDecode >>`, deflateSync(inlineImage(3840, 2160)))],
      ['subtype-lie', onePagePdf('<< /Length LEN /Filter /FlateDecode /Subtype /Image /Width 1 /Height 1 >>', deflateSync(inlineImage(3840, 2160)))],
    ];
    for (const [name, bytes] of variants) {
      const f = join(work, `${name}.pdf`);
      writeFileSync(f, bytes);
      assert.equal(checkReadFile(f, cfg)?.rule, 'oversized-pdf-image-read', `${name}: inline 3840x2160 image MUST be found`);
    }
    const small = join(work, 'small.pdf');
    writeFileSync(small, onePagePdf('<< /Length LEN /Filter /FlateDecode >>', deflateSync(Buffer.concat([Buffer.from('BT /F1 12 Tf (Hello) Tj ET\n'), inlineImage(64, 64)]))));
    assert.equal(checkReadFile(small, cfg), null, 'small inline image MUST stay readable');

    // Decompression bomb: a 40 MiB stream of zeros squeezed into a few KiB
    const bomb = join(work, 'bomb.pdf');
    writeFileSync(bomb, onePagePdf('<< /Length LEN /Filter /FlateDecode >>', deflateSync(Buffer.alloc(40 * 1024 * 1024))));
    const hit = checkReadFile(bomb, cfg);
    assert.equal(hit?.rule, 'oversized-pdf-image-read');
    assert.match(hit.reason, /could not be fully scanned because/);
    assert.doesNotMatch(hit.reason, /0 MiB/);
  });
});

test('R12 P2-4: baseline updates and Playwright test runs are not tainted; wrapper specs and downscaling shims still are', async () => {
  await withWork('vg-r12-p24-', async (work) => {
    const cfg = cfgFor(work);
    const setup = (name, shimTarget) => {
      const w = join(work, name);
      for (const d of ['design', 'tests/__screenshots__', 'node_modules/.bin']) mkdirSync(join(w, d), { recursive: true });
      writeFileSync(join(w, 'design', 'mock.png'), makePng(1920, 1080, 3));
      for (let k = 0; k < 30; k++) writeFileSync(join(w, 'tests', '__screenshots__', `page-${k}.png`), makePng(960, 540, 4));
      writeFileSync(
        join(w, 'tests', 'update-baselines.mjs'),
        [
          "import { readdirSync, writeFileSync } from 'node:fs';",
          `import { encodePng } from '${CODEC_URL}';`,
          "const dir = 'tests/__screenshots__';",
          "for (const n of readdirSync(dir).filter((x) => x.endsWith('.png')).slice(0, 5)) {",
          '  const px = Buffer.alloc(960 * 540 * 4, 200);',
          "  writeFileSync(dir + '/' + n, encodePng({ width: 960, height: 540, colorType: 6, bitDepth: 8, pixels: px }));",
          '}',
        ].join('\n'),
      );
      writeFileSync(join(w, 'node_modules', '.bin', 'playwright'), `#!/bin/sh\nexec node "$(dirname "$0")/${shimTarget}" "$@"\n`);
      writeFileSync(join(w, 'package.json'), JSON.stringify({ name: 'app', private: true, scripts: { test: 'node -e "console.log(1)"', 'test:visual': 'playwright test --update-snapshots' } }));
      return w;
    };
    const baseline = (w, sid, cmd) => {
      assert.equal(pre(cfg, sid, w, cmd).code, 0, `${sid}: allowed`);
      const out = join(w, 'tests', '__screenshots__', 'page-5.png');
      writeFileSync(out, makePng(960, 540, 30));
      post(cfg, sid, w, cmd);
      assert.equal(read(cfg, sid, w, out).code, 0, `${sid}: rewritten baseline MUST NOT be tainted`);
      assert.equal(stop(cfg, sid, w, '12 tests pass.').code, 0);
    };
    const emul = setup('emul', '../../tests/update-baselines.mjs');
    baseline(emul, 'npm-test', 'npm test');
    baseline(emul, 'direct', 'node tests/update-baselines.mjs');
    baseline(emul, 'npm-visual', 'npm run test:visual');
    baseline(emul, 'npx-visual', 'npx playwright test --update-snapshots');

    // The real CLI lives inside an installed package: a Playwright test run is a browser capture
    const real = setup('real', '../@playwright/test/cli.js');
    mkdirSync(join(real, 'node_modules', '@playwright', 'test'), { recursive: true });
    writeFileSync(join(real, 'node_modules', '@playwright', 'test', 'cli.js'), "require('playwright/lib/cli');\n");
    writeFileSync(join(real, 'tests', 'home.spec.ts'), "import { test, expect } from '@playwright/test';\ntest('home', async ({ page }) => { await page.goto('/'); await expect(page).toHaveScreenshot(); });\n");
    assert.equal(pre(cfg, 'pw-real', real, 'npx playwright test').code, 0);
    mkdirSync(join(real, 'test-results'), { recursive: true });
    const shot = join(real, 'test-results', 'home.png');
    writeFileSync(shot, makePng(960, 540, 5));
    post(cfg, 'pw-real', real, 'npx playwright test');
    assert.equal(read(cfg, 'pw-real', real, shot).code, 0, 'Playwright test screenshot MUST NOT be tainted');

    // A spec that opens a local page showing the mock is a wrapper capture
    writeFileSync(join(real, 'view.html'), '<!doctype html><html><body><img src="design/mock.png" style="width:100vw"></body></html>');
    writeFileSync(join(real, 'tests', 'wrap.spec.ts'), "import { test } from '@playwright/test';\nimport { resolve } from 'node:path';\ntest('w', async ({ page }) => { await page.goto('file://' + resolve('view.html')); await page.screenshot({ path: 'test-results/wrap.png' }); });\n");
    assert.equal(pre(cfg, 'pw-wrap', real, 'npx playwright test').code, 0);
    const wrapShot = join(real, 'test-results', 'wrap.png');
    writeFileSync(wrapShot, makePng(960, 540, 6));
    post(cfg, 'pw-wrap', real, 'npx playwright test');
    assert.equal(read(cfg, 'pw-wrap', real, wrapShot).code, 2, 'spec capturing a local wrapper of the mock MUST be tainted');

    // A shim that runs a project script is inspected like that script
    const fake = setup('fake', '../../tools/shrink.mjs');
    mkdirSync(join(fake, 'tools'), { recursive: true });
    writeFileSync(join(fake, 'tools', 'shrink.mjs'), "import sharp from 'sharp';\nawait sharp('design/mock.png').resize(960).toFile('tests/__screenshots__/page-1.png');\n");
    assert.equal(pre(cfg, 'pw-fake', fake, 'npx playwright test').code, 2, 'shim running a downscaler MUST be blocked');
  });
});

test('R12 P3-5: lerna, npx -w, loader aliases, decoded payloads, bytecode, sourced scripts, canvas, tkinter and matplotlib thumbnails block at PreToolUse', async () => {
  await withWork('vg-r12-p35-', async (work) => {
    const cfg = cfgFor(work);
    const job = "from PIL import Image\nim = Image.open('shots/home.png')\nim.thumbnail((960, 960))\nim.save('qc/home.png')\n";
    mkdirSync(join(work, 'shots'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 2));

    // Monorepo with a previews script in packages/web
    mkdirSync(join(work, 'packages', 'web', 'tools'), { recursive: true });
    writeFileSync(join(work, 'package.json'), JSON.stringify({ name: 'mono', private: true, workspaces: ['packages/*'] }));
    writeFileSync(join(work, 'lerna.json'), JSON.stringify({ version: '0.0.0', packages: ['packages/*'] }));
    writeFileSync(join(work, 'packages', 'web', 'package.json'), JSON.stringify({ name: 'web', private: true, scripts: { previews: 'python tools/previews.py' } }));
    writeFileSync(join(work, 'packages', 'web', 'tools', 'previews.py'), job);
    for (const cmd of ['npx lerna run previews --scope web', 'npx lerna exec --scope web -- npm run previews', 'npx -w web python tools/previews.py']) {
      assert.equal(checkCommand(cmd, cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd', cmd);
    }

    writeFileSync(join(work, 'job.txt'), job);
    writeFileSync(join(work, 'job.z'), deflateSync(Buffer.from(job)));
    writeFileSync(join(work, 'job.sh'), `python - <<'EOF'\n${job}EOF\n`);
    // Compiled bytecode: a marshal string table naming PIL, Image, open, thumbnail
    const names = ['PIL', 'Image', 'open', 'thumbnail', 'save', 'shots/home.png'];
    writeFileSync(join(work, 'job.pyc'), Buffer.concat([Buffer.alloc(16), ...names.map((n) => Buffer.concat([Buffer.from([0xda, n.length]), Buffer.from(n, 'latin1')]))]));
    for (const cmd of [
      `python -c "from importlib.machinery import SourceFileLoader as L; L('job', 'job.txt').load_module()"`,
      `python -c "import zlib; exec(zlib.decompress(open('job.z', 'rb').read()))"`,
      'python job.pyc',
      'source job.sh',
      '. job.sh',
    ]) {
      assert.ok(checkCommand(cmd, cfg, { cwd: work }), `MUST block: ${cmd}`);
    }

    writeFileSync(join(work, 'mpl.py'), "import os\nimport matplotlib.image as mpimg\nfor f in os.listdir('shots'):\n    mpimg.thumbnail(os.path.join('shots', f), os.path.join('qc', f), scale=0.25)\n");
    writeFileSync(join(work, 'mplfrom.py'), "from matplotlib.image import thumbnail\nthumbnail('shots/home.png', 'qc/home.png', scale=0.25)\n");
    writeFileSync(join(work, 'tk.py'), "import os\nimport tkinter as tk\nroot = tk.Tk()\nfor f in os.listdir('shots'):\n    tk.PhotoImage(file=os.path.join('shots', f)).subsample(4, 4).write(os.path.join('qc', f), format='png')\n");
    writeFileSync(join(work, 'canvas.mjs'), "import { createCanvas, loadImage } from 'canvas';\nimport { writeFileSync } from 'node:fs';\nconst img = await loadImage('shots/home.png');\nconst c = createCanvas(960, 540);\nc.getContext('2d').drawImage(img, 0, 0, 960, 540);\nwriteFileSync('qc/home.png', c.toBuffer());\n");
    for (const cmd of ['python mpl.py', 'python mplfrom.py', 'python tk.py', 'node canvas.mjs']) {
      assert.equal(checkCommand(cmd, cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd', cmd);
    }
    // Control: plotting an array is not image downscaling
    writeFileSync(join(work, 'cm.py'), "import numpy as np\nimport matplotlib.pyplot as plt\ncm = np.array([[5, 1], [2, 7]])\nplt.imshow(cm, cmap='Blues')\nplt.colorbar()\nplt.savefig('confusion_matrix.png')\n");
    assert.equal(checkCommand('python cm.py', cfg, { cwd: work }), null, 'confusion-matrix plot MUST stay allowed');
  });
});

test('R12 P3-7: npm test discovers every test file', () => {
  const pkg = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts.test, 'node --test');
});

test('R12 P3: packaged files carry no review labels', () => {
  const files = [join(REPO_ROOT, 'package.json'), join(REPO_ROOT, 'README.md'), join(REPO_ROOT, 'CHANGELOG.md')];
  const walk = (d) => {
    for (const ent of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, ent.name);
      if (ent.isDirectory()) walk(p);
      else files.push(p);
    }
  };
  for (const d of ['src', 'bin', 'skills', 'examples']) walk(join(REPO_ROOT, d));
  const labelRe = /\b(?:R(?:[1-9]|1[0-3])|P[0-3](?:-[0-9A-Z]+)?)\b/;
  const hits = files.filter((f) => statSync(f).isFile() && labelRe.test(readFileSync(f, 'utf8')));
  assert.deepEqual(hits, []);
});
