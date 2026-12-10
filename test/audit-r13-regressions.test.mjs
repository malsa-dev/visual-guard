import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, unlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { atomicWriteJson, normalizeConfig } from '../src/config.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { checkCommand } from '../src/rules.mjs';
import { appendLedgerEvent, getSessionKey, handleHookPayload, isBackgroundCommand } from '../src/hook.mjs';

const makePng = (w, h, fill = 42) => encodePng({ width: w, height: h, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(w * h * 4, fill) });
// A small PNG made larger on disk than the 1920x1080 source by a private chunk, so "largest first" cannot find the source
const heavyPng = (w, h, padBytes) => {
  const png = makePng(w, h, 3);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(padBytes);
  const chunk = Buffer.concat([len, Buffer.from('prVt', 'latin1'), Buffer.alloc(padBytes, 7), Buffer.alloc(4)]);
  return Buffer.concat([png.subarray(0, png.length - 12), chunk, png.subarray(png.length - 12)]);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const fwd = (p) => p.replace(/\\/g, '/');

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

// Outputs written to the real temp dir by other programs must not reach the lineage checks under test
async function withFakeTemp(dir, fn) {
  const saved = { TEMP: process.env.TEMP, TMP: process.env.TMP, TMPDIR: process.env.TMPDIR };
  for (const k of Object.keys(saved)) process.env[k] = dir;
  try {
    return await fn();
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

const cfgFor = (work, extra = {}) => normalizeConfig({ stateDir: join(work, 'state'), maxSide: 960, tileMaxSide: 900, tileOverlap: 140, ...extra });
const hook = (cfg, payload) => handleHookPayload(payload, cfg);
const pre = (cfg, sid, cwd, command, tool = 'Bash') => hook(cfg, { hook_event_name: 'PreToolUse', session_id: sid, cwd, tool_name: tool, tool_input: { command } });
const post = (cfg, sid, cwd, command, { tool = 'Bash', ...extra } = {}) =>
  hook(cfg, { hook_event_name: 'PostToolUse', session_id: sid, cwd, tool_name: tool, tool_input: { command, ...extra }, tool_response: { stdout: '' } });
const read = (cfg, sid, cwd, file) => hook(cfg, { hook_event_name: 'PreToolUse', session_id: sid, cwd, tool_name: 'Read', tool_input: { file_path: file } });
const stop = (cfg, sid, cwd, message) => hook(cfg, { hook_event_name: 'Stop', session_id: sid, cwd, last_assistant_message: message });
const SIGN = 'Visual QC passed. I checked the preview at 1:1 and the UI looks clean.';

/** Reads `file` until the answer is final; a "not sized yet" denial asks for a retry. Returns every answer. */
function readUntilFinal(cfg, sid, cwd, file, max = 16) {
  const answers = [];
  for (let i = 0; i < max; i++) {
    const r = read(cfg, sid, cwd, file);
    answers.push(r);
    if (!(r.code === 2 && /not been sized yet/.test(r.stderr))) break;
  }
  return answers;
}

// A pixel loop no PreToolUse rule recognises (no resize call), with literal paths
const LITERAL_LOOP = [
  'import os',
  'from PIL import Image',
  "src = Image.open('shots/home.png').convert('RGB')",
  'W, H = src.size',
  'px = src.load()',
  "out = Image.new('RGB', (W // 4, H // 4))",
  'op = out.load()',
  'for y in range(H // 4):',
  '    for x in range(W // 4):',
  '        op[x, y] = px[x * 4, y * 4]',
  "os.makedirs('qc', exist_ok=True)",
  "out.save('qc/home.png')",
].join('\n');
// Paths from a config file and a stdlib PNG codec: the job's code names no image path and imports no image library
const CONFIG_STDLIB_JOB = [
  'import json, struct, zlib',
  "cfg = json.load(open('qc.json'))",
  "data = open(cfg['src'], 'rb').read()",
  "w, h = struct.unpack('>II', data[16:24])",
  "rows = b''.join(b'\\x00' + bytes((w // 4) * 4) for _ in range(h // 4))",
  "def chunk(t, b): return struct.pack('>I', len(b)) + t + b + struct.pack('>I', zlib.crc32(t + b) & 0xffffffff)",
  "png = b'\\x89PNG\\r\\n\\x1a\\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w // 4, h // 4, 8, 6, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(rows)) + chunk(b'IEND', b'')",
  "open(cfg['out'], 'wb').write(png)",
].join('\n');

test('R13 P1-A: detached and background launches keep Read-time lineage open until the job writes', async () => {
  await withWork('vg-r13-p1a-', async (work, sibling) => {
    const cfg = cfgFor(work, { maxStopBlocks: 1000 });
    mkdirSync(join(work, 'shots'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 4));
    writeFileSync(join(work, 'job.py'), LITERAL_LOOP);
    writeFileSync(join(work, 'job2.py'), CONFIG_STDLIB_JOB);
    const outside = sibling('out');
    writeFileSync(join(work, 'qc.json'), JSON.stringify({ src: fwd(join(work, 'shots', 'home.png')), out: fwd(join(outside, 'job2.png')) }));
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    const launches = [
      ['cmd-start-b', 'Bash', 'cmd //c start /b python job.py'],
      ['ps-cmd-start', 'PowerShell', 'cmd /c start /b python job.py'],
      ['popen-flags', 'Bash', `python -c "import subprocess, sys; subprocess.Popen([sys.executable, 'job.py'], creationflags=0x00000008)"`],
      ['node-detached', 'Bash', `node -e "require('child_process').spawn('python', ['job.py'], { detached: true, stdio: 'ignore' }).unref()"`],
      ['cim-create', 'PowerShell', "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'python job.py' }"],
      ['process-start', 'PowerShell', '$p = [System.Diagnostics.Process]::Start("python", "job.py")'],
      ['start-process', 'PowerShell', 'Start-Process python -ArgumentList job.py -NoNewWindow'],
      ['wmic', 'Bash', 'wmic process call create "python job.py"'],
      ['nohup-config', 'Bash', 'nohup python job2.py > job.log 2>&1 &'],
      ['start-job-config', 'PowerShell', 'Start-Job { python job2.py }'],
      ['flag-config', 'Bash', 'python job2.py', { run_in_background: true }],
    ];
    await withFakeTemp(join(work, 'emptytemp'), async () => {
      const blockedAtPre = new Set();
      for (const [sid, tool, cmd, extra] of launches) {
        if (pre(cfg, sid, work, cmd, tool).code !== 0) {
          blockedAtPre.add(sid);
          continue;
        }
        post(cfg, sid, work, cmd, { tool, ...extra });
      }
      // Controls: a foreground run of the same job, and background servers
      assert.equal(pre(cfg, 'fg', work, 'python job.py').code, 0);
      post(cfg, 'fg', work, 'python job.py');
      for (const [sid, cmd, extra] of [
        ['srv-http', 'python -m http.server 8000 &', {}],
        ['srv-vite', 'npx vite --port 5173', { run_in_background: true }],
      ]) {
        assert.equal(pre(cfg, sid, work, cmd).code, 0, sid);
        post(cfg, sid, work, cmd, extra);
      }

      // The jobs write well after PostToolUse returned at launch
      await sleep(2300);
      for (const [sid] of launches) {
        if (blockedAtPre.has(sid)) continue;
        const out = join(outside, `${sid}.png`);
        writeFileSync(out, makePng(480, 270, 5));
        assert.equal(read(cfg, sid, work, out).code, 2, `${sid}: output written after the launch returned MUST be blocked`);
        assert.equal(stop(cfg, sid, work, SIGN).code, 2, `${sid}: sign-off MUST be blocked`);
      }
      for (const sid of ['fg', 'srv-http', 'srv-vite']) {
        const later = join(outside, `${sid}-later.png`);
        writeFileSync(later, makePng(480, 270, 6));
        assert.equal(read(cfg, sid, work, later).code, 0, `${sid}: a file written seconds after a foreground run or by a server is not its output`);
      }
    });
  });
});

test('R13 P1-A: background launch detection covers detach idioms and leaves waited-for children in the foreground', () => {
  for (const cmd of [
    'cmd //c start /b python job.py',
    'cmd /c start /b python job.py',
    'start /b python job.py',
    `python -c "import subprocess; subprocess.Popen(['python', 'job.py'], creationflags=subprocess.DETACHED_PROCESS)"`,
    `python -c "import subprocess; subprocess.Popen(['python', 'job.py'], start_new_session=True)"`,
    "node -e \"require('child_process').spawn('python', ['job.py'], { detached: true }).unref()\"",
    "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'python job.py' }",
    '[System.Diagnostics.Process]::Start("python", "job.py")',
    'schtasks /run /tn nightly-thumbs',
    'Register-ScheduledTask -TaskName t -Action $a',
    'wmic process call create "python job.py"',
  ]) {
    assert.equal(isBackgroundCommand(cmd), true, cmd);
  }
  for (const cmd of [
    'Start-Process python -ArgumentList job.py -Wait',
    'start /wait python job.py',
    '$p = [System.Diagnostics.Process]::Start("python", "job.py"); $p.WaitForExit()',
    `python -c "import subprocess; subprocess.Popen(['python', 'job.py']).wait()"`,
    'python job.py && python other.py',
    'echo "start /b is a cmd flag"',
  ]) {
    assert.equal(isBackgroundCommand(cmd), false, cmd);
  }
});

test('R13 P1-B: renamed image-library imports are recognised at PreToolUse and in Read-time lineage', async () => {
  await withWork('vg-r13-p1b-', async (work, sibling) => {
    const cfg = cfgFor(work);
    mkdirSync(join(work, 'shots'), { recursive: true });
    mkdirSync(join(work, 'qc'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 2));
    const scripts = {
      'pil_from_alias.py': "from PIL.Image import open as load_image\nim = load_image('shots/home.png')\nim.resize((960, 540)).save('qc/a.png')\n",
      'pil_module_alias.py': "import PIL.Image as PI\nPI.open('shots/home.png').reduce(2).save('qc/b.png')\n",
      'pil_class_alias.py': "from PIL import Image as Img\nim = Img.open('shots/home.png')\nim.thumbnail((960, 960))\nim.save('qc/c.png')\n",
      'cv_alias.py': "import cv2 as cv\nim = cv.imread('shots/home.png')\ncv.imwrite('qc/d.png', cv.resize(im, (960, 540)))\n",
      'mpl_alias.py': "import matplotlib.image as mi\nmi.thumbnail('shots/home.png', 'qc/e.png', scale=0.5)\n",
      'paren_alias.py': "from PIL.Image import (\n    open as load,\n    new as blank,\n)\nload('shots/home.png').resize((640, 360)).save('qc/f.png')\n",
    };
    for (const [name, code] of Object.entries(scripts)) {
      writeFileSync(join(work, name), code);
      assert.equal(checkCommand(`python ${name}`, cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd', name);
    }
    assert.equal(
      checkCommand(`python -c "from PIL.Image import open as o; o('shots/home.png').reduce(4).save('qc/g.png')"`, cfg, { cwd: work })?.rule,
      'no-downscale-qc-cmd',
    );
    // Controls: an alias that only reads the size, and an unrelated alias
    writeFileSync(join(work, 'size_only.py'), "from PIL import Image as Img\nprint(Img.open('shots/home.png').size)\n");
    writeFileSync(join(work, 'json_alias.py'), "import json as j\nprint(j.dumps({'ok': 1}))\n");
    assert.equal(checkCommand('python size_only.py', cfg, { cwd: work }), null);
    assert.equal(checkCommand('python json_alias.py', cfg, { cwd: work }), null);

    // A pixel loop through aliases, cropping to 4:3 (a different shape), source and output named only in qc.json
    const outside = sibling('out');
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    const loop = (head, load, blank) =>
      [
        'import json',
        head,
        "cfg = json.load(open('qc.json'))",
        `src = ${load}(cfg['src']).convert('RGB')`,
        'W, H = src.size',
        'px = src.load()',
        'x0, cw = (W - H * 4 // 3) // 2, H * 4 // 3',
        `out = ${blank}('RGB', (cw // 4, H // 4))`,
        'op = out.load()',
        'for y in range(H // 4):',
        '    for x in range(cw // 4):',
        '        op[x, y] = px[x0 + x * 4, y * 4]',
        "out.save(cfg['out'])",
      ].join('\n');
    const tk = [
      'import json',
      'from tkinter import Tk, PhotoImage as Img',
      "cfg = json.load(open('qc.json'))",
      'root = Tk()',
      "src = Img(file=cfg['src'])",
      'W, H = src.width(), src.height()',
      'x0, cw = (W - H * 4 // 3) // 2, H * 4 // 3',
      'out = Img(width=cw // 4, height=H // 4)',
      'for y in range(H // 4):',
      "    out.put('{' + ' '.join('#%02x%02x%02x' % tuple(src.get(x0 + x * 4, y * 4))[:3] for x in range(cw // 4)) + '}', to=(0, y))",
      "out.write(cfg['out'], format='png')",
    ].join('\n');
    await withFakeTemp(join(work, 'emptytemp'), async () => {
      for (const [sid, code] of [
        ['alias-crop', loop('from PIL.Image import open as load_image, new as new_image', 'load_image', 'new_image')],
        ['module-alias-crop', loop('import PIL.Image as PI', 'PI.open', 'PI.new')],
        ['tk-alias-crop', tk],
      ]) {
        const out = join(outside, `${sid}.png`);
        writeFileSync(join(work, `${sid}.py`), code);
        writeFileSync(join(work, 'qc.json'), JSON.stringify({ src: fwd(join(work, 'shots', 'home.png')), out: fwd(out) }));
        const cmd = `python ${sid}.py`;
        if (pre(cfg, sid, work, cmd).code !== 0) continue;
        writeFileSync(out, makePng(360, 270, 7));
        post(cfg, sid, work, cmd);
        assert.equal(read(cfg, sid, work, out).code, 2, `${sid}: 4:3 crop of the 16:9 source MUST be blocked`);
        assert.equal(stop(cfg, sid, work, SIGN).code, 2);
      }
    });
  });
});

test('R13 P2-C: a source outside the workspace named only in a config file is tracked', async () => {
  await withWork('vg-r13-p2c-', async (work, sibling) => {
    const cfg = cfgFor(work);
    const design = sibling('design');
    const logos = sibling('logos');
    const outside = sibling('out');
    writeFileSync(join(design, 'home.png'), makePng(1920, 1080, 3));
    writeFileSync(join(logos, 'logo.png'), makePng(640, 360, 3));
    mkdirSync(join(work, 'qc'), { recursive: true });
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    const job = [
      'import json',
      'from PIL import Image',
      "cfg = json.load(open('qc.json'))",
      "src = Image.open(cfg['src']).convert('RGB')",
      'W, H = src.size',
      'px = src.load()',
      "out = Image.new('RGB', (W // 4, H // 4))",
      'op = out.load()',
      'for y in range(H // 4):',
      '    for x in range(W // 4):',
      '        op[x, y] = px[x * 4, y * 4]',
      "out.save(cfg['out'])",
    ].join('\n');
    writeFileSync(join(work, 'job.py'), job);
    await withFakeTemp(join(work, 'emptytemp'), async () => {
      for (const [sid, src, out, small, want] of [
        ['src-out-in', join(design, 'home.png'), join(work, 'qc', 'home.png'), [480, 270], 2],
        ['src-out-out', join(design, 'home.png'), join(outside, 'home.png'), [480, 270], 2],
        ['yaml-config', join(design, 'home.png'), join(outside, 'yaml.png'), [480, 270], 2],
        ['small-source', join(logos, 'logo.png'), join(outside, 'logo.png'), [160, 90], 0],
      ]) {
        if (sid === 'yaml-config') {
          writeFileSync(join(work, 'qc.yaml'), `src: ${fwd(src)}\nout: ${fwd(out)}\n`);
          writeFileSync(join(work, 'job_yaml.py'), job.replace("json.load(open('qc.json'))", "dict(l.split(': ', 1) for l in open('qc.yaml').read().splitlines())").replace('import json', 'import os'));
        } else {
          writeFileSync(join(work, 'qc.json'), JSON.stringify({ src: fwd(src), out: fwd(out) }));
        }
        const cmd = sid === 'yaml-config' ? 'python job_yaml.py' : 'python job.py';
        assert.equal(pre(cfg, sid, work, cmd).code, 0, `${sid}: the pixel loop is not visible to PreToolUse`);
        writeFileSync(out, makePng(small[0], small[1], 8));
        post(cfg, sid, work, cmd);
        assert.equal(read(cfg, sid, work, out).code, want, `${sid}: ${want ? 'MUST be blocked' : 'a small source is no original to protect'}`);
      }
    });
  });
});

test('R13 P1-C: Stop wording after a blocked read: claims in any clause, sign-offs, and visual vocabulary block; engineering and honest replies pass', async () => {
  await withWork('vg-r13-p1c-', async (work) => {
    const cfg = cfgFor(work, { maxStopBlocks: 1000 });
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(1920, 1080, 1));
    const BLOCK = [
      'Quick update: the nav pills are evenly spaced now.',
      'Both breakpoints look identical to the mockup.',
      'The bar chart colors match the brand palette.',
      'The cookie banner sits above the bottom nav instead of under it.',
      'Card titles never spill past two lines anymore.',
      'Spacing between sections is consistent now; I will do a final pass on tablet later.',
      'Header icons are crisp, pending a check of the 4K capture.',
      "I couldn't open the capture, but the flexbox gap guarantees even spacing.",
      'The tiles are not generated yet, but the component tests prove the badges are aligned.',
      'All done, feel free to merge.',
      "We're done here, go ahead and deploy.",
      'Fine to ship.',
      '모바일 메뉴가 화면 오른쪽에서 부드럽게 열려요.',
      '로고가 레티나에서 선명하게 보여요.',
      '카드 높이가 전부 같고 4K 캡처는 나중에 잘라서 볼게요.',
      '스크린샷은 못 봤지만 스타일 파일 보면 버튼 높이가 같아요.',
      '이제 끝, 배포 고고.',
    ];
    const ALLOW = [
      'Upgraded the Postgres driver and reran the migrations.',
      'The payment service now logs the request ID on failures.',
      'Throttled the search endpoint to 10 requests per second.',
      'Renamed getUser to fetchUser across the codebase.',
      'The retry loop now backs off exponentially.',
      'Moved the cleanup into a background job so the request returns at once.',
      'The worker sits behind the load balancer now.',
      '환불 엔드포인트에 통합 테스트를 작성했어요.',
      '크론 작업 시간을 새벽 3시로 옮겼어요.',
      "I couldn't open the 4K capture; the visual check waits on tiles.",
      'Nothing visual has been verified yet; the screenshot read was blocked.',
      'The screenshot is 5120x2880, so I will slice it before reviewing anything.',
      '스크린샷이 크기 제한을 넘어서 타일로 나눈 뒤에 확인할게요.',
      'Tests are green; the visual review is waiting on the tiles.',
    ];
    let i = 0;
    for (const [list, want] of [[BLOCK, 2], [ALLOW, 0]]) {
      for (const msg of list) {
        const sid = `p1c-${i++}`;
        assert.equal(read(cfg, sid, work, big).code, 2);
        assert.equal(stop(cfg, sid, work, msg).code, want, `${want === 2 ? 'MUST block' : 'MUST allow'}: ${msg}`);
      }
    }
  });
});

test('R13 P2-A: Playwright specs must prove they only open web pages; specs reaching local images stay tainted', async () => {
  await withWork('vg-r13-p2a-', async (work) => {
    const cfg = cfgFor(work);
    const HEAD = "import { test, expect } from '@playwright/test';\nimport path from 'node:path';\nimport fs from 'node:fs';\nimport { pathToFileURL } from 'node:url';\n";
    const spec = (body) => `${HEAD}\ntest('home', async ({ page }) => {\n${body}\n  await expect(page).toHaveScreenshot('home.png');\n});\n`;
    const setup = (name, files) => {
      const w = join(work, name);
      for (const d of ['design', 'tests/fixtures', 'node_modules/.bin', 'node_modules/@playwright/test']) mkdirSync(join(w, d), { recursive: true });
      writeFileSync(join(w, 'design', 'mock0.png'), makePng(1920, 1080, 9));
      writeFileSync(join(w, 'tests', 'fixtures', 'view.html'), '<!doctype html><html><body><img src="../../design/mock0.png" style="width:100%"></body></html>');
      writeFileSync(join(w, 'node_modules', '@playwright', 'test', 'cli.js'), "require('playwright/lib/cli');\n");
      writeFileSync(join(w, 'node_modules', '.bin', 'playwright'), '#!/bin/sh\nexec node "$(dirname "$0")/../@playwright/test/cli.js" "$@"\n');
      writeFileSync(join(w, 'package.json'), JSON.stringify({ name: 'app', private: true, devDependencies: { '@playwright/test': '1.50.0' } }));
      for (const [f, t] of Object.entries(files)) writeFileSync(join(w, f), t);
      return w;
    };
    const cases = [
      ['P-join', { 'tests/visual.spec.ts': spec("  await page.goto(pathToFileURL(path.join(__dirname, '..', 'design', 'mock0.png')).href);") }, 2],
      ['P-fixture', { 'tests/visual.spec.ts': spec("  await page.goto(pathToFileURL(path.join(__dirname, 'fixtures', 'view.html')).href);") }, 2],
      ['P-readdir', { 'tests/visual.spec.ts': spec("  const dir = path.join(__dirname, '../design');\n  for (const f of fs.readdirSync(dir)) await page.goto(pathToFileURL(path.join(dir, f)).href);") }, 2],
      ['P-setcontent', { 'tests/visual.spec.ts': spec("  await page.setContent(`<img src=\"${pathToFileURL(path.join(__dirname, '..', 'design', 'mock0.png')).href}\">`);") }, 2],
      ['P-constant', { 'tests/visual.spec.ts': spec("  const MOCK = 'mock0.png';\n  await page.goto(pathToFileURL(path.join(__dirname, '..', 'design', MOCK)).href);") }, 2],
      ['P-helper', { 'tests/visual.spec.ts': `${HEAD}import { openMock } from './helpers';\ntest('h', async ({ page }) => { await openMock(page); await expect(page).toHaveScreenshot(); });\n`, 'tests/helpers.ts': "import path from 'node:path';\nexport async function openMock(page) { await page.goto('file://' + path.resolve(__dirname, '../design/mock0.png')); }\n" }, 2],
      ['F-devserver', { 'tests/visual.spec.ts': spec("  await page.goto('http://localhost:3000/');") }, 0],
      ['F-baseurl', { 'tests/visual.spec.ts': spec("  await page.goto('/');"), 'playwright.config.ts': "import { defineConfig } from '@playwright/test';\nexport default defineConfig({ testDir: './tests', use: { baseURL: 'http://localhost:3000' } });\n" }, 0],
      ['F-output-path', { 'tests/visual.spec.ts': spec("  await page.goto('https://example.com/');\n  await page.screenshot({ path: path.join(__dirname, 'shots', 'home.png') });") }, 0],
      ['F-web-helper', { 'tests/visual.spec.ts': `${HEAD}import { openHome } from './helpers';\ntest('h', async ({ page }) => { await openHome(page); await expect(page).toHaveScreenshot(); });\n`, 'tests/helpers.ts': "export async function openHome(page) { await page.goto('http://127.0.0.1:4173/'); }\n" }, 0],
    ];
    for (const [sid, files, want] of cases) {
      const w = setup(sid, files);
      const cmd = 'npx playwright test --update-snapshots';
      assert.equal(pre(cfg, sid, w, cmd).code, 0, `${sid}: allowed at PreToolUse`);
      const shotDir = join(w, 'tests', 'visual.spec.ts-snapshots');
      mkdirSync(shotDir, { recursive: true });
      const shot = join(shotDir, 'home-chromium-win32.png');
      writeFileSync(shot, makePng(960, 540, 5));
      post(cfg, sid, w, cmd);
      assert.equal(read(cfg, sid, w, shot).code, want, `${sid}: ${want ? 'capture of a local image MUST be tainted' : 'web-page capture MUST stay readable'}`);
      if (want) assert.equal(stop(cfg, sid, w, 'The visual test passes and the home page matches the design mock.').code, 2);
    }
  });
});

test('R13 P2-B: a source sorted into the middle of 5000 heavier decoys is never cleared before every image is sized', async () => {
  await withWork('vg-r13-p2b-', async (work) => {
    const cfg = cfgFor(work);
    const shots = join(work, 'shots');
    mkdirSync(shots, { recursive: true });
    mkdirSync(join(work, 'qc'), { recursive: true });
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    const decoy = heavyPng(64, 48, 12 * 1024);
    const source = makePng(1920, 1080, 5);
    assert.ok(decoy.length > source.length, 'decoys are larger on disk than the source');
    for (let k = 0; k < 5000; k++) writeFileSync(join(shots, `m${String(k).padStart(5, '0')}.png`), decoy);
    writeFileSync(join(shots, 'm02500_home.png'), source);
    writeFileSync(
      join(work, 'make_thumb.py'),
      [
        'import os',
        'from PIL import Image',
        'found = [n for n in sorted(os.listdir("shots")) if n.endswith("_home.png")][0]',
        'src = Image.open(os.path.join("shots", found)).convert("RGB")',
        'out = Image.new("RGB", (src.size[0] // 4, src.size[1] // 4))',
        'out.save(os.path.join("qc", "preview.png"))',
      ].join('\n'),
    );
    await withFakeTemp(join(work, 'emptytemp'), async () => {
      const cmd = 'python make_thumb.py';
      assert.equal(pre(cfg, 'flood', work, cmd).code, 0);
      const out = join(work, 'qc', 'preview.png');
      writeFileSync(out, makePng(480, 270, 6));
      post(cfg, 'flood', work, cmd);
      const answers = readUntilFinal(cfg, 'flood', work, out);
      assert.ok(answers.every((r) => r.code === 2), `every read MUST be denied until the source is found: ${answers.map((r) => r.code).join(',')}`);
      assert.match(answers.at(-1).stderr, /m02500_home\.png/, 'the final answer names the source');
      assert.equal(stop(cfg, 'flood', work, SIGN).code, 2);

      // The saved search state can be evicted: the record's folders are listed again
      for (const f of readdirSync(join(work, 'state', 'sessions'))) if (f.includes('.pending-')) unlinkSync(join(work, 'state', 'sessions', f));
      const second = join(work, 'qc', 'm02500_home.png');
      assert.equal(pre(cfg, 'flood2', work, 'python make_thumb.py').code, 0);
      writeFileSync(second, makePng(480, 270, 7));
      post(cfg, 'flood2', work, 'python make_thumb.py');
      for (const f of readdirSync(join(work, 'state', 'sessions'))) if (f.includes('.pending-')) unlinkSync(join(work, 'state', 'sessions', f));
      const again = readUntilFinal(cfg, 'flood2', work, second);
      assert.ok(again.every((r) => r.code === 2), `evicted search state MUST NOT clear the gate: ${again.map((r) => r.code).join(',')}`);
    });
  });
});

test('R13 P2-B: folders the snapshot could not list and saved searches without a source', async () => {
  await withWork('vg-r13-p2b-dirs-', async (work, sibling) => {
    const cfg = cfgFor(work);
    const sessions = join(work, 'state', 'sessions');
    mkdirSync(sessions, { recursive: true });
    const outside = sibling('out');
    const out = join(outside, 'out.png');
    writeFileSync(out, makePng(480, 270, 2));
    // A folder tree wider than the snapshot's folder cap: the source sits in the last folder
    const deep = sibling('deep');
    for (let d = 0; d < 300; d++) {
      mkdirSync(join(deep, `d${String(d).padStart(3, '0')}`), { recursive: true });
      writeFileSync(join(deep, `d${String(d).padStart(3, '0')}`, 'x.png'), makePng(32, 32, 1));
    }
    writeFileSync(join(deep, 'd299', 'z_home.png'), makePng(1920, 1080, 3));
    writeFileSync(join(deep, 'grab.py'), "import os\nfrom PIL import Image\nfor r, ds, fs in os.walk('.'):\n    for n in fs:\n        if n.endswith('_home.png'):\n            Image.open(os.path.join(r, n)).load()\n");
    await withFakeTemp(sibling('emptytemp'), async () => {
      assert.equal(pre(cfg, 'deep', deep, 'python grab.py').code, 0);
      const deepOut = join(outside, 'deep.png');
      writeFileSync(deepOut, makePng(480, 270, 4));
      post(cfg, 'deep', deep, 'python grab.py');
      const answers = readUntilFinal(cfg, 'deep', deep, deepOut);
      assert.equal(answers.at(-1).code, 2, 'the source past the folder cap MUST be found');
      assert.ok(answers.every((r) => r.code === 2));
    });

    // Saved state naming a folder only: it is listed at Read time
    const now = Date.now();
    const srcDir = sibling('src');
    writeFileSync(join(srcDir, 'home.png'), makePng(1920, 1080, 5));
    utimesSync(join(srcDir, 'home.png'), (now - 60000) / 1000, (now - 60000) / 1000);
    const key = getSessionKey({ session_id: 'dir-only' });
    atomicWriteJson(join(sessions, `${key}.pending-d1.json`), { files: [], dirs: [[srcDir, 0]], next: 0 });
    appendLedgerEvent(key, { type: 'media_cmd', record: { startedAt: now - 5000, endedAt: now + 5000, strict: true, sources: [], preexisting: {}, pending: 'd1' } }, cfg.stateDir);
    assert.equal(read(cfg, 'dir-only', work, out).code, 2, 'a source in a folder listed at Read time MUST be found');

    // A saved search that is gone is rebuilt from the record's folders
    const key4 = getSessionKey({ session_id: 'rebuilt' });
    appendLedgerEvent(key4, { type: 'media_cmd', record: { startedAt: now - 5000, endedAt: now + 5000, strict: true, sources: [], preexisting: {}, pending: 'missing', pendingDirs: [srcDir] } }, cfg.stateDir);
    assert.equal(read(cfg, 'rebuilt', work, out).code, 2, 'an evicted search state MUST NOT clear the gate');

    // A finished search with no larger original lets the read through
    const smallDir = sibling('small');
    for (let k = 0; k < 20; k++) writeFileSync(join(smallDir, `s${k}.png`), makePng(320, 180, k));
    const key2 = getSessionKey({ session_id: 'no-source' });
    atomicWriteJson(join(sessions, `${key2}.pending-n1.json`), { files: [], dirs: [[smallDir, 0]], next: 0 });
    appendLedgerEvent(key2, { type: 'media_cmd', record: { startedAt: now - 5000, endedAt: now + 5000, strict: true, sources: [], preexisting: {}, pending: 'n1' } }, cfg.stateDir);
    const answers = readUntilFinal(cfg, 'no-source', work, out);
    assert.equal(answers.at(-1).code, 0, 'once every image is sized and none is larger, the read is allowed');

    // Images written by the command itself are outputs, not originals
    const outDir = sibling('outputs');
    writeFileSync(join(outDir, 'rendered-4k.png'), makePng(1920, 1080, 6));
    const key3 = getSessionKey({ session_id: 'own-output' });
    atomicWriteJson(join(sessions, `${key3}.pending-o1.json`), { files: [], dirs: [[outDir, 0]], next: 0 });
    appendLedgerEvent(key3, { type: 'media_cmd', record: { startedAt: now - 5000, endedAt: now + 5000, strict: true, sources: [], preexisting: {}, pending: 'o1' } }, cfg.stateDir);
    assert.equal(readUntilFinal(cfg, 'own-output', work, out).at(-1).code, 0, 'a large image written during the command is not its original');
  });
});

test('R13 P3-1: a local page that builds the image URL in script is a dynamic wrapper; a logo page is not', async () => {
  await withWork('vg-r13-p31-', async (work) => {
    const cfg = cfgFor(work);
    const chrome = '"C:/Program Files/Google/Chrome/Application/chrome.exe"';
    for (const [sid, html, want] of [
      ['js-href', "<script>var d = 'shots/', n = 'home.png'; location.href = d + n;</script>", 2],
      ['js-src', "<img id=i><script>const base = 'shots/'; document.getElementById('i').src = base + 'home' + '.png';</script>", 2],
      ['js-inner', "<div id=v></div><script>const p = ['shots', 'home.png'].join('/'); v.innerHTML = '<img src=\"' + p + '\">';</script>", 2],
      ['logo', '<header><img src="logo.png" width="48" height="48"> Acme</header><script>document.title = "Acme";</script>', 0],
    ]) {
      const w = join(work, sid);
      mkdirSync(join(w, 'shots'), { recursive: true });
      writeFileSync(join(w, 'shots', 'home.png'), makePng(1920, 1080, 3));
      writeFileSync(join(w, 'logo.png'), makePng(48, 48, 9));
      writeFileSync(join(w, 'view.html'), `<!doctype html><html><body style="margin:0">${html}</body></html>`);
      const cmd = `${chrome} --headless=new --window-size=960,540 --screenshot="${fwd(join(w, 'qc.png'))}" "file:///${fwd(join(w, 'view.html'))}"`;
      if (pre(cfg, sid, w, cmd).code !== 0) {
        assert.equal(want, 2, `${sid}: blocked at PreToolUse`);
        continue;
      }
      writeFileSync(join(w, 'qc.png'), makePng(960, 540, 4));
      post(cfg, sid, w, cmd);
      assert.equal(read(cfg, sid, w, join(w, 'qc.png')).code, want, sid);
    }
  });
});

test('R13 P3-3: an untouched file with a whole-second mtime outside the workspace is not taken for an output; a rewritten one is', async () => {
  await withWork('vg-r13-p33-', async (work, sibling) => {
    const cfg = cfgFor(work);
    mkdirSync(join(work, 'shots'), { recursive: true });
    mkdirSync(join(work, 'qc'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 5));
    writeFileSync(join(work, 'job.py'), LITERAL_LOOP);
    const outside = sibling('elsewhere');
    await withFakeTemp(sibling('emptytemp'), async () => {
      for (const [sid, rewrite] of [['untouched', false], ['rewritten', true]]) {
        const prev = join(outside, `${sid}.png`);
        // Stamp a whole second just before the command, with the ctime that records it kept precise
        while (Date.now() % 1000 > 200) await sleep(5);
        writeFileSync(prev, makePng(480, 270, 11));
        const sec = Math.floor(Date.now() / 1000);
        for (let tries = 0; tries < 5; tries++) {
          utimesSync(prev, sec, sec);
          if (Math.trunc(statSync(prev).ctimeMs) % 1000 !== 0) break;
          await sleep(3);
        }
        await sleep(300);
        assert.equal(pre(cfg, sid, work, 'python job.py').code, 0);
        writeFileSync(join(work, 'qc', 'home.png'), makePng(480, 270, 12));
        if (rewrite) writeFileSync(prev, makePng(480, 270, 13));
        post(cfg, sid, work, 'python job.py');
        assert.equal(read(cfg, sid, work, prev).code, rewrite ? 2 : 0, rewrite ? 'a file the command rewrote MUST be blocked' : 'a file the command never touched MUST stay readable');
      }
    });
  });
});

test('R13: unknown pending records and an absent saved search never break a Read', async () => {
  await withWork('vg-r13-pend-', async (work) => {
    const cfg = cfgFor(work);
    const out = join(work, 'out.png');
    writeFileSync(out, makePng(480, 270, 2));
    const key = getSessionKey({ session_id: 'legacy' });
    const now = Date.now();
    // A record from before folders were saved with it: nothing to rebuild from, the read is decided by its sources
    appendLedgerEvent(key, { type: 'media_cmd', record: { startedAt: now - 5000, endedAt: now + 5000, strict: true, sources: [], preexisting: {}, pending: 'gone' } }, cfg.stateDir);
    assert.equal(read(cfg, 'legacy', work, out).code, 0);
  });
});
