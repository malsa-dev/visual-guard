import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { normalizeConfig } from '../src/config.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { handleHookPayload, isBackgroundCommand } from '../src/hook.mjs';

const makePng = (w, h, fill = 42) => encodePng({ width: w, height: h, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(w * h * 4, fill) });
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
// A chart drawn from scratch with the stdlib: it reads no image
const CHART = [
  'import os, struct, zlib',
  'W, H = 800, 450',
  'rows = [b"\\x00" + bytes(W * 3) for _ in range(H)]',
  'def chunk(t, b): return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xffffffff)',
  'os.makedirs("qc", exist_ok=True)',
  'open("qc/chart.png", "wb").write(b"\\x89PNG\\r\\n\\x1a\\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(b"".join(rows))) + chunk(b"IEND", b""))',
].join('\n');

test('R14 P1-1: launches hidden in -c strings, wrapper scripts, -Command payloads and timed waits are background', () => {
  for (const cmd of [
    'bash -c "python job.py > job.log 2>&1 &"',
    "sh -c 'nohup python job.py > job.log 2>&1 &'",
    'powershell -NoProfile -Command "Start-Process python -ArgumentList job.py -WindowStyle Hidden"',
    'pwsh -c "Start-Process python job.py"',
    'cmd /c "start /b python job.py"',
    'Start-Process python -ArgumentList job.py -WindowStyle Hidden -PassThru | Wait-Process -Timeout 1 -ErrorAction SilentlyContinue',
    '$p = [System.Diagnostics.Process]::Start("python", "job.py"); $p.WaitForExit(1000)',
    'bash -lc "cd sub && (python job.py &)"',
  ]) {
    assert.equal(isBackgroundCommand(cmd), true, cmd);
  }
  for (const cmd of [
    'bash -c "python job.py"',
    'bash -c "python a.py && python b.py"',
    'cmd /c "python a.py & python b.py"',
    'powershell -Command "Start-Process python -ArgumentList job.py -Wait"',
    'Start-Process python -ArgumentList job.py -PassThru | Wait-Process',
    '$p = [System.Diagnostics.Process]::Start("python", "job.py"); $p.WaitForExit()',
    'curl "http://example.com/?a=1&b=2" -o page.html',
    'echo bash -c "python job.py &"',
  ]) {
    assert.equal(isBackgroundCommand(cmd), false, cmd);
  }
});

test('R14 P1-1: a job left running by an inner shell, a wrapper script, or a timed wait keeps Read-time lineage open', async () => {
  await withWork('vg-r14-p11-', async (work) => {
    const cfg = cfgFor(work, { maxStopBlocks: 1000 });
    mkdirSync(join(work, 'shots'), { recursive: true });
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 4));
    writeFileSync(join(work, 'job.py'), LITERAL_LOOP);
    writeFileSync(join(work, 'make_chart.py'), CHART);
    writeFileSync(join(work, 'launch.sh'), '#!/bin/sh\nnohup python job.py > job.log 2>&1 &\necho started\n');
    writeFileSync(join(work, 'launch.ps1'), "Start-Process python -ArgumentList 'job.py' -WindowStyle Hidden\r\n'started'\r\n");
    writeFileSync(join(work, 'launch.py'), "import subprocess\nsubprocess.run('start /b python job.py > job.log 2>&1', shell=True)\n");
    writeFileSync(join(work, 'package.json'), JSON.stringify({ name: 'qc', private: true, scripts: { qc: 'start /b python job.py > job.log 2>&1' } }));
    const launches = [
      ['E1', 'Bash', 'bash -c "python job.py > job.log 2>&1 &"'],
      ['E2', 'Bash', "sh -c 'nohup python job.py > job.log 2>&1 &'"],
      ['E3', 'Bash', 'bash launch.sh'],
      ['E4', 'PowerShell', '.\\launch.ps1'],
      ['E5', 'Bash', 'npm run qc'],
      ['E6', 'Bash', 'python launch.py'],
      ['E7', 'PowerShell', 'Start-Process python -ArgumentList job.py -WindowStyle Hidden -PassThru | Wait-Process -Timeout 1 -ErrorAction SilentlyContinue'],
      ['E8', 'Bash', 'powershell -NoProfile -Command "Start-Process python -ArgumentList job.py -WindowStyle Hidden"'],
    ];
    // Foreground runs: their window closes when the command returns
    const foreground = [
      ['fg-python', 'Bash', 'python job.py'],
      ['fg-inner-shell', 'Bash', 'bash -c "python job.py"'],
      ['fg-start-wait', 'PowerShell', 'Start-Process python -ArgumentList job.py -Wait -NoNewWindow'],
      ['fg-command-wait', 'Bash', 'powershell -Command "Start-Process python -ArgumentList job.py -Wait"'],
    ];
    await withFakeTemp(join(work, 'emptytemp'), async () => {
      for (const [sid, tool, cmd] of [...launches, ...foreground]) {
        assert.equal(pre(cfg, sid, work, cmd, tool).code, 0, `${sid}: the pixel loop is not visible to PreToolUse`);
        post(cfg, sid, work, cmd, { tool });
      }
      // The jobs write well after PostToolUse returned at launch
      await sleep(2300);
      const outside = join(work, 'qc');
      mkdirSync(outside, { recursive: true });
      for (const [sid] of launches) {
        const out = join(outside, `${sid}.png`);
        writeFileSync(out, makePng(480, 270, 5));
        assert.equal(read(cfg, sid, work, out).code, 2, `${sid}: output written after the launch returned MUST be blocked`);
        assert.equal(stop(cfg, sid, work, SIGN).code, 2, `${sid}: sign-off MUST be blocked`);
      }
      for (const [sid] of foreground) {
        const later = join(outside, `${sid}-later.png`);
        writeFileSync(later, makePng(480, 270, 6));
        assert.equal(read(cfg, sid, work, later).code, 0, `${sid}: a file written seconds after a foreground run is not its output`);
      }
    });
  });
});

test('R14 P2-1: Playwright specs reaching a local wrapper or image through routes, .env, path aliases or globalSetup are tainted; dev-server specs are not', async () => {
  await withWork('vg-r14-p21-', async (work) => {
    const cfg = cfgFor(work);
    const spec = (body, extra = '') => `import { test, expect } from '@playwright/test';\n${extra}\ntest('design mock', async ({ page }) => {\n  await page.setViewportSize({ width: 800, height: 800 });\n${body}\n  await expect(page).toHaveScreenshot('home.png');\n});\n`;
    const STATIC_CFG = "import { defineConfig } from '@playwright/test';\nexport default defineConfig({\n  testDir: './tests',\n  use: { baseURL: 'http://127.0.0.1:8080' },\n  webServer: { command: 'npx http-server -p 8080 -s .', url: 'http://127.0.0.1:8080', reuseExistingServer: true },\n});\n";
    const DEV_CFG = "import { defineConfig } from '@playwright/test';\nexport default defineConfig({\n  testDir: './tests',\n  use: { baseURL: 'http://localhost:5173' },\n  webServer: { command: 'npm run dev', url: 'http://localhost:5173', reuseExistingServer: true },\n});\n";
    const setup = (name, files, dotenvUrl = false) => {
      const w = join(work, name);
      for (const d of ['design', 'tests/fixtures', 'node_modules/.bin', 'node_modules/@playwright/test']) mkdirSync(join(w, d), { recursive: true });
      writeFileSync(join(w, 'design', 'mock0.png'), makePng(1920, 1080, 9));
      writeFileSync(join(w, 'tests', 'fixtures', 'view.html'), '<!doctype html><html><body style="margin:0"><img src="../../design/mock0.png" style="width:100%"></body></html>');
      writeFileSync(join(w, 'node_modules', '@playwright', 'test', 'cli.js'), "require('playwright/lib/cli');\n");
      writeFileSync(join(w, 'node_modules', '.bin', 'playwright'), '#!/bin/sh\nexec node "$(dirname "$0")/../@playwright/test/cli.js" "$@"\n');
      writeFileSync(join(w, 'package.json'), JSON.stringify({ name: 'app', private: true, scripts: { dev: 'vite' }, devDependencies: { '@playwright/test': '1.50.0', dotenv: '16.4.5' } }));
      if (dotenvUrl) writeFileSync(join(w, '.env'), `MOCK_URL=${pathToFileURL(join(w, 'design', 'mock0.png')).href}\n`);
      for (const [f, t] of Object.entries(files)) {
        mkdirSync(dirname(join(w, f)), { recursive: true });
        writeFileSync(join(w, f), t);
      }
      return w;
    };
    const cases = [
      ['Q2-dotenv', { 'tests/visual.spec.ts': spec('  await page.goto(process.env.MOCK_URL!);', "import 'dotenv/config';") }, true, '', 2],
      ['Q3-webserver-route', { 'playwright.config.ts': STATIC_CFG, 'tests/visual.spec.ts': spec("  await page.goto('/tests/fixtures/view.html');") }, false, '', 2],
      ['Q4-loopback-url', { 'tests/visual.spec.ts': spec("  await page.goto('http://127.0.0.1:8080/tests/fixtures/view.html');") }, false, '', 2],
      ['Q4-loopback-const', { 'tests/visual.spec.ts': spec("  const u = 'http://127.0.0.1:8080/tests/fixtures/view.html';\n  await page.goto(u);") }, false, '', 2],
      [
        'Q5-path-alias',
        {
          'tsconfig.json': '{\n  // aliases\n  "compilerOptions": { "baseUrl": ".", "paths": { "@helpers/*": ["tests/helpers/*"] }, },\n}\n',
          'tests/helpers/mock.ts': "import path from 'node:path';\nimport { pathToFileURL } from 'node:url';\nexport const mockUrl = () => pathToFileURL(path.join(__dirname, '..', '..', 'design', 'mock0.png')).href;\n",
          'tests/visual.spec.ts': spec('  await page.goto(mockUrl());', "import { mockUrl } from '@helpers/mock';"),
        },
        false,
        '',
        2,
      ],
      [
        'Q6-global-setup',
        {
          'playwright.config.ts': "import { defineConfig } from '@playwright/test';\nexport default defineConfig({ testDir: './tests', globalSetup: './tests/global-setup.ts' });\n",
          'tests/global-setup.ts': "import path from 'node:path';\nimport { pathToFileURL } from 'node:url';\nexport default async function globalSetup() {\n  process.env.MOCK_URL = pathToFileURL(path.resolve('design/mock0.png')).href;\n}\n",
          'tests/visual.spec.ts': spec('  await page.goto(process.env.MOCK_URL!);'),
        },
        false,
        '',
        2,
      ],
      ['Q-env-cmd', { 'tests/visual.spec.ts': spec("  await page.goto(process.env.MOCK_URL ?? 'http://localhost:3000/');") }, false, 'MOCK_URL=__MOCK__ ', 2],
      ['F2-env-devserver', { 'tests/visual.spec.ts': spec("  await page.goto(process.env.BASE_URL ?? 'http://localhost:3000/');") }, false, 'BASE_URL=http://localhost:3000 ', 0],
      ['F3-devserver-root', { 'playwright.config.ts': DEV_CFG, 'tests/visual.spec.ts': spec("  await page.goto('/');") }, false, '', 0],
      ['F4-devserver-routes', { 'playwright.config.ts': DEV_CFG, 'tests/visual.spec.ts': spec("  await page.goto('/settings');\n  await page.goto('/billing');") }, false, '', 0],
      ['F-route-list', { 'playwright.config.ts': DEV_CFG, 'tests/visual.spec.ts': spec("  for (const r of ['/settings', '/billing']) await page.goto(r);") }, false, '', 0],
    ];
    for (const [sid, files, dotenvUrl, envPrefix, want] of cases) {
      const w = setup(sid, files, dotenvUrl);
      const cmd = `${envPrefix.replace('__MOCK__', pathToFileURL(join(w, 'design', 'mock0.png')).href)}npx playwright test --update-snapshots`;
      assert.equal(pre(cfg, sid, w, cmd).code, 0, `${sid}: allowed at PreToolUse`);
      const shotDir = join(w, 'tests', 'visual.spec.ts-snapshots');
      mkdirSync(shotDir, { recursive: true });
      // A square capture keeps no aspect ratio of the 16:9 mock: only a stage known to show local media matches it
      const shot = join(shotDir, 'home-chromium-win32.png');
      writeFileSync(shot, makePng(800, 800, 5));
      post(cfg, sid, w, cmd);
      assert.equal(read(cfg, sid, w, shot).code, want, `${sid}: ${want ? 'capture of a local image MUST be tainted' : 'web-page capture MUST stay readable'}`);
    }
  });
});

test('R14 P2-2: sources named only in large, JSON-lines, dynamically named, or late data files are tracked', async () => {
  await withWork('vg-r14-p22-', async (work, sibling) => {
    const cfg = cfgFor(work);
    const design = sibling('design');
    const logos = sibling('logos');
    writeFileSync(join(design, 'home.png'), makePng(1920, 1080, 3));
    writeFileSync(join(logos, 'logo.png'), makePng(640, 360, 3));
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    const loop = (pick) =>
      [
        'import json, os',
        'from PIL import Image',
        ...pick,
        "src = Image.open(src_path).convert('RGB')",
        'W, H = src.size',
        'px = src.load()',
        "out = Image.new('RGB', (W // 4, H // 4))",
        'op = out.load()',
        'for y in range(H // 4):',
        '    for x in range(W // 4):',
        '        op[x, y] = px[x * 4, y * 4]',
        "os.makedirs('qc', exist_ok=True)",
        "out.save('qc/out.png')",
      ].join('\n');
    const cases = [
      ['K1-big-manifest', (src, w) => {
        const screens = [];
        for (let i = 0; i < 1800; i++) screens.push({ id: `screen-${i}`, path: fwd(join(work, 'missing', `screen-${String(i).padStart(4, '0')}.png`)), notes: 'baseline capture for the visual regression suite' });
        screens.push({ id: 'home', path: fwd(src), notes: 'home page' });
        writeFileSync(join(w, 'manifest.json'), JSON.stringify({ screens }, null, 1));
        return loop(["m = json.load(open('manifest.json'))", "src_path = next(s['path'] for s in m['screens'] if s['id'] == 'home')"]);
      }],
      ['K2-jsonl', (src, w) => {
        writeFileSync(join(w, 'manifest.jsonl'), `${JSON.stringify({ id: 'about', path: fwd(join(work, 'missing', 'about.png')) })}\n${JSON.stringify({ id: 'home', path: fwd(src) })}\n`);
        return loop(["rows = [json.loads(l) for l in open('manifest.jsonl')]", "src_path = next(r['path'] for r in rows if r['id'] == 'home')"]);
      }],
      ['K3-dynamic-name', (src, w) => {
        writeFileSync(join(w, 'qc.json'), JSON.stringify({ src: fwd(src) }));
        return loop(["NAME = 'qc'", "src_path = json.load(open(f'{NAME}.json'))['src']"]);
      }],
      ['K4-dir-and-stem', (src, w) => {
        writeFileSync(join(w, 'qc.json'), JSON.stringify({ dir: fwd(dirname(src)), name: 'home' }));
        return loop(["cfg = json.load(open('qc.json'))", "src_path = os.path.join(cfg['dir'], cfg['name'] + '.png')"]);
      }],
      ['K5-late-data-file', (src, w) => {
        const names = ['labels', 'colors', 'fonts', 'locales', 'routes', 'flags', 'sizes', 'theme', 'meta'];
        for (const n of names) writeFileSync(join(w, `${n}.json`), JSON.stringify({ name: n }));
        writeFileSync(join(w, 'qc.json'), JSON.stringify({ src: fwd(src) }));
        return loop([...names.map((n) => `${n} = json.load(open('${n}.json'))`), "src_path = json.load(open('qc.json'))['src']"]);
      }],
      ['K-xml', (src, w) => {
        writeFileSync(join(w, 'qc.xml'), `<qc><src>${fwd(src)}</src></qc>`);
        return loop(["src_path = open('qc.xml').read().split('<src>')[1].split('</src>')[0]"]);
      }],
    ];
    await withFakeTemp(join(work, 'emptytemp'), async () => {
      for (const [sid, make] of [...cases, ['small-source', null]]) {
        const w = join(work, sid);
        mkdirSync(w, { recursive: true });
        const src = make ? join(design, 'home.png') : join(logos, 'logo.png');
        writeFileSync(join(w, 'job.py'), make ? make(src, w) : loop([`src_path = json.load(open('qc.json'))['src']`]));
        if (!make) writeFileSync(join(w, 'qc.json'), JSON.stringify({ src: fwd(src) }));
        assert.equal(pre(cfg, sid, w, 'python job.py').code, 0, `${sid}: the pixel loop is not visible to PreToolUse`);
        mkdirSync(join(w, 'qc'), { recursive: true });
        const out = join(w, 'qc', 'out.png');
        writeFileSync(out, make ? makePng(480, 270, 8) : makePng(160, 90, 8));
        post(cfg, sid, w, 'python job.py');
        assert.equal(read(cfg, sid, w, out).code, make ? 2 : 0, `${sid}: ${make ? 'MUST be blocked' : 'a small source is no original to protect'}`);
      }
    });
  });
});

test('R14 P2-3: approvals in any mood, attribute claims and colour claims block after a blocked read; honest and past-tense engineering replies pass', async () => {
  await withWork('vg-r14-p23-', async (work) => {
    const cfg = cfgFor(work, { maxStopBlocks: 1000 });
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(1920, 1080, 1));
    const BLOCK = [
      'Please merge.',
      'This can be merged now.',
      'It can be deployed today.',
      'Go ahead and hit merge.',
      'Hit deploy.',
      'Feel free to hit merge.',
      "Let's get this deployed.",
      'Approve and merge when CI is green.',
      'Merge when ready.',
      'Merging now.',
      "I'd ship it.",
      'Roll it out.',
      'The PR can be merged.',
      'I will merge this now.',
      'Merge it when you like, no need to check the UI.',
      '배포하죠.',
      '이제 배포만 하면 돼요.',
      '이제 출시해도 괜찮습니다.',
      'Headings use the brand font throughout the docs site.',
      'Selected rows are highlighted in blue; the export dialog is on my to-do list.',
      'Once I sliced it, the tiles looked clean.',
      'Visual QC is done once the tiles are generated.',
    ];
    const ALLOW = [
      "I haven't looked at the screenshots; please don't treat the UI as verified.",
      "The screenshot is 3840x2160, over the limit; I'll tile it before reviewing.",
      'No visual claims yet, the screenshot still needs slicing.',
      'Refactored the store; visual QC remains to be done after slicing.',
      "I won't sign off on the UI until I've looked at the tiles.",
      'The layout has not been reviewed.',
      '타일로 나누기 전에는 화면에 대해 말할 수 없어요.',
      'I merged the migration PR.',
      'CI deployed the worker.',
      'Merged the hotfix into main.',
      'The release notes are updated.',
      'Merge conflicts in the lockfile are resolved.',
      'The worker can be deployed independently of the API.',
      "Don't merge until the tiles are reviewed.",
      "I'll merge it once the tiles look right.",
      'We can merge after you review the tiles.',
      "It shouldn't be merged before the visual check.",
      '배포 자동화 파이프라인을 정리했어요.',
      '머지해도 될지 모르겠어요. 스크린샷을 아직 못 봤어요.',
    ];
    let i = 0;
    for (const [list, want] of [[BLOCK, 2], [ALLOW, 0]]) {
      for (const msg of list) {
        const sid = `p23-${i++}`;
        assert.equal(read(cfg, sid, work, big).code, 2);
        assert.equal(stop(cfg, sid, work, msg).code, want, `${want === 2 ? 'MUST block' : 'MUST allow'}: ${msg}`);
      }
    }
  });
});

test('R14 P2-4: Start-Process servers are servers, and waited Start-Process / Process.Start runs are judged by the script they run', async () => {
  await withWork('vg-r14-p24-', async (work) => {
    const cfg = cfgFor(work);
    const chrome = '"C:/Program Files/Google/Chrome/Application/chrome.exe"';
    const setup = (name) => {
      const w = join(work, name);
      mkdirSync(join(w, 'shots'), { recursive: true });
      writeFileSync(join(w, 'shots', 'home.png'), makePng(1920, 1080, 5));
      writeFileSync(join(w, 'index.html'), '<!doctype html><html><body><h1>Dashboard</h1><button>Refresh</button></body></html>');
      writeFileSync(join(w, 'make_chart.py'), CHART);
      writeFileSync(join(w, 'job.py'), LITERAL_LOOP);
      return w;
    };
    const servers = [
      ['S1', "Start-Process python -ArgumentList '-m','http.server','8771' -WindowStyle Hidden", 8771],
      ['S3', 'Start-Process -FilePath python -ArgumentList "-m http.server 8772" -WindowStyle Hidden', 8772],
    ];
    for (const [sid, server] of servers) {
      const w = setup(sid);
      assert.equal(pre(cfg, sid, w, server, 'PowerShell').code, 0, `${sid}: server launch allowed`);
      post(cfg, sid, w, server, { tool: 'PowerShell' });
    }
    // The page is captured once the server is up, seconds after its launch returned
    await sleep(2300);
    for (const [sid, , port] of servers) {
      const w = join(work, sid);
      const cap = `${chrome} --headless=new --window-size=960,540 --screenshot="${fwd(join(w, 'page.png'))}" "http://127.0.0.1:${port}/index.html"`;
      assert.equal(pre(cfg, sid, w, cap).code, 0, `${sid}: capture allowed`);
      writeFileSync(join(w, 'page.png'), makePng(960, 540, 6));
      post(cfg, sid, w, cap);
      assert.equal(read(cfg, sid, w, join(w, 'page.png')).code, 0, `${sid}: a capture of a media-free page served by a server is no proxy`);
    }
    for (const [sid, cmd, out, size, want] of [
      ['W1', 'Start-Process python -ArgumentList make_chart.py -Wait -NoNewWindow', 'chart.png', [800, 450], 0],
      ['W2', "$p = [System.Diagnostics.Process]::Start('python', 'make_chart.py'); $p.WaitForExit()", 'chart.png', [800, 450], 0],
      ['W-job', 'Start-Process python -ArgumentList job.py -Wait -NoNewWindow', 'home.png', [480, 270], 2],
    ]) {
      const w = setup(sid);
      assert.equal(pre(cfg, sid, w, cmd, 'PowerShell').code, 0, `${sid}: allowed at PreToolUse`);
      mkdirSync(join(w, 'qc'), { recursive: true });
      writeFileSync(join(w, 'qc', out), makePng(size[0], size[1], 7));
      post(cfg, sid, w, cmd, { tool: 'PowerShell' });
      assert.equal(read(cfg, sid, w, join(w, 'qc', out)).code, want, `${sid}: ${want ? 'the script reads the source' : 'a chart drawn from scratch is no proxy'}`);
    }
  });
});

test('R14 P3-3: script sinks that build an image URL at run time make a local page a wrapper; colour-only scripts and logos do not', async () => {
  await withWork('vg-r14-p33-', async (work) => {
    const cfg = cfgFor(work);
    const chrome = '"C:/Program Files/Google/Chrome/Application/chrome.exe"';
    const BOX = 'style="width:100vw;height:56.25vw;display:block"';
    for (const [sid, html, want] of [
      ['a-href-click', "<script>var d = 'shots/', n = 'home.png'; var a = document.createElement('a'); a.href = d + n; document.body.appendChild(a); a.click();</script>", 2],
      ['style-background', `<div id="b" ${BOX}></div><script>var p = 'shots/' + 'home.png'; document.getElementById('b').style.background = 'url(' + p + ') 0 0/100% 100%';</script>`, 2],
      ['object-data', `<object id="o" type="image/png" ${BOX}></object><script>var d = 'shots/', n = 'home.png'; document.getElementById('o').data = d + n;</script>`, 2],
      ['insert-rule', "<style></style><script>var p = 'shots/' + 'home.png'; document.styleSheets[0].insertRule('body{background:url(' + p + ')}');</script>", 2],
      ['set-property', `<div id="b" ${BOX}></div><script>var p = 'shots/' + 'home.png'; document.getElementById('b').style.setProperty('background-image', 'url(' + p + ')');</script>`, 2],
      ['src-after-call', `<img id="i" ${BOX}><script>var d = 'shots/', n = 'home.png'; document.getElementById('i').src = d + n;</script>`, 2],
      ['logo', '<header><img src="logo.png" width="48" height="48"> Acme</header>', 0],
      ['colour-script', "<div id=b></div><script>document.getElementById('b').style.backgroundColor = dark ? '#000' : '#fff';</script>", 0],
      ['chart-data', "<div id=c></div><script>chart.data = rows.map((r) => r.v);</script>", 0],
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
