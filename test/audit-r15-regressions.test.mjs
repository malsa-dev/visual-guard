import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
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
const CHROME = '"C:/Program Files/Google/Chrome/Application/chrome.exe"';

// A pixel loop no PreToolUse rule recognises (no resize call), reading shots/home.png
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
const LAUNCH_SH = '#!/bin/sh\nnohup python job.py > job.log 2>&1 &\necho started\n';

test('R15 P1-1: shell options before -c, keywords and compound commands, waits for other processes, coproc and WScript.Shell.Run leave the job running', () => {
  for (const [cmd, shell] of [
    ['bash --login -c "python job.py > job.log 2>&1 &"', 'sh'],
    ['bash --norc --noprofile -c "python job.py > job.log 2>&1 &"', 'sh'],
    ['if [ -f job.py ]; then bash -c "python job.py > job.log 2>&1 &"; fi', 'sh'],
    ['for i in 1; do bash -c "python job.py > job.log 2>&1 &"; done', 'sh'],
    ["Start-Process python -ArgumentList job.py -WindowStyle Hidden; Start-Process git -ArgumentList '--version' -Wait -NoNewWindow", 'ps'],
    ["Start-Process python -ArgumentList job.py -WindowStyle Hidden; Wait-Process -Name 'no_such_proc' -ErrorAction SilentlyContinue", 'ps'],
    ['Start-Process python -ArgumentList job.py -WindowStyle Hidden; Get-Job | Wait-Job', 'ps'],
    ["[System.Diagnostics.Process]::Start('python', 'job.py') | Out-Null; Wait-Process -Name 'no_such_proc' -ErrorAction SilentlyContinue", 'ps'],
    ['coproc python job.py 2> job.log', 'sh'],
    ["(New-Object -ComObject WScript.Shell).Run('python job.py', 0, $false) | Out-Null", 'ps'],
    ['command bash -c "python job.py > job.log 2>&1 &"', 'sh'],
    ['{ bash -c "python job.py > job.log 2>&1 &"; }', 'sh'],
    ['time bash -c "python job.py > job.log 2>&1 &"', 'sh'],
  ]) {
    assert.equal(isBackgroundCommand(cmd, { shell }), true, cmd);
  }
  for (const [cmd, shell] of [
    ['bash --login -c "python job.py"', 'sh'],
    ['if [ -f job.py ]; then bash -c "python job.py"; fi', 'sh'],
    ['Start-Process python -ArgumentList job.py -Wait -NoNewWindow; Start-Process git -ArgumentList --version -Wait', 'ps'],
    ['$p = Start-Process python -ArgumentList job.py -PassThru; Wait-Process -Id $p.Id', 'ps'],
    ["(New-Object -ComObject WScript.Shell).Run('python job.py', 0, $true) | Out-Null", 'ps'],
    ['for f in *.py; do python "$f"; done', 'sh'],
  ]) {
    assert.equal(isBackgroundCommand(cmd, { shell }), false, cmd);
  }
});

test('R15 P1-1: jobs left running by those forms, by a piped or sourced script, a polled Popen or a detached Node spawn keep Read-time lineage open', async () => {
  await withWork('vg-r15-p11-', async (work) => {
    const cfg = cfgFor(work, { maxStopBlocks: 1000 });
    mkdirSync(join(work, 'shots'), { recursive: true });
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 4));
    writeFileSync(join(work, 'job.py'), LITERAL_LOOP);
    writeFileSync(join(work, 'launch.sh'), LAUNCH_SH);
    writeFileSync(
      join(work, 'launch.py'),
      "import subprocess, time\np = subprocess.Popen(['python', 'job.py'], stdout=open('job.log', 'w'), stderr=subprocess.STDOUT)\ntime.sleep(1)\nif p.poll() is not None:\n    raise SystemExit('job exited early')\nprint('started', p.pid)\n",
    );
    writeFileSync(join(work, 'launch.js'), "const { spawn } = require('node:child_process');\nspawn('python', ['job.py'], { detached: true, stdio: 'ignore', windowsHide: true });\nconsole.log('started');\nprocess.exit(0);\n");
    writeFileSync(join(work, 'launch_wait.py'), "import subprocess\np = subprocess.Popen(['python', 'job.py'])\np.wait()\n");
    const launches = [
      ['B1', 'Bash', 'bash --login -c "python job.py > job.log 2>&1 &"'],
      ['B3', 'Bash', 'if [ -f job.py ]; then bash -c "python job.py > job.log 2>&1 &"; fi'],
      ['B4', 'Bash', 'for i in 1; do bash -c "python job.py > job.log 2>&1 &"; done'],
      ['B5', 'PowerShell', "Start-Process python -ArgumentList job.py -WindowStyle Hidden; Start-Process git -ArgumentList '--version' -Wait -NoNewWindow"],
      ['B7', 'PowerShell', 'Start-Process python -ArgumentList job.py -WindowStyle Hidden; Get-Job | Wait-Job'],
      ['B9', 'Bash', 'coproc python job.py 2> job.log'],
      ['B10', 'PowerShell', "(New-Object -ComObject WScript.Shell).Run('python job.py', 0, $false) | Out-Null"],
      ['B11', 'Bash', 'python launch.py'],
      ['B12', 'Bash', 'node launch.js'],
      ['B13', 'Bash', 'command bash -c "python job.py > job.log 2>&1 &"'],
      ['C1', 'Bash', 'source launch.sh'],
      ['C2', 'Bash', 'bash < launch.sh'],
      ['C3', 'Bash', 'cat launch.sh | bash'],
    ];
    // Foreground runs: their window closes when the command returns
    const foreground = [
      ['fg-login-shell', 'Bash', 'bash --login -c "python job.py"'],
      ['fg-keyword', 'Bash', 'if [ -f job.py ]; then python job.py; fi'],
      ['fg-waits', 'PowerShell', 'Start-Process python -ArgumentList job.py -Wait -NoNewWindow; Start-Process git -ArgumentList --version -Wait -NoNewWindow'],
      ['fg-shell-run-wait', 'PowerShell', "(New-Object -ComObject WScript.Shell).Run('python job.py', 0, $true) | Out-Null"],
      ['fg-popen-wait', 'Bash', 'python launch_wait.py'],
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

test('R15 P2-1: Playwright specs reaching a wrapper through template literals, a package-script webServer or a globalSetup server are tainted; dev-server specs are not', async () => {
  await withWork('vg-r15-p21-', async (work) => {
    const cfg = cfgFor(work);
    const spec = (body, extra = '') => `import { test, expect } from '@playwright/test';\n${extra}\ntest('design mock', async ({ page }) => {\n  await page.setViewportSize({ width: 800, height: 800 });\n${body}\n  await expect(page).toHaveScreenshot('home.png');\n});\n`;
    const config = (body) => `import { defineConfig } from '@playwright/test';\n\nexport default defineConfig({\n${body}\n});\n`;
    const setup = (name, files, scripts = {}) => {
      const w = join(work, name);
      for (const d of ['design', 'tests/fixtures', 'site/img', 'node_modules/.bin', 'node_modules/@playwright/test']) mkdirSync(join(w, d), { recursive: true });
      writeFileSync(join(w, 'design', 'mock0.png'), makePng(1920, 1080, 9));
      writeFileSync(join(w, 'site', 'img', 'mock0.png'), makePng(1920, 1080, 11));
      writeFileSync(join(w, 'tests', 'fixtures', 'view.html'), '<!doctype html><html><body style="margin:0"><img src="../../design/mock0.png" style="width:100%"></body></html>');
      writeFileSync(join(w, 'site', 'view.html'), '<!doctype html><html><body style="margin:0"><img src="img/mock0.png" style="width:100%"></body></html>');
      writeFileSync(join(w, 'node_modules', '@playwright', 'test', 'cli.js'), "require('playwright/lib/cli');\n");
      writeFileSync(join(w, 'node_modules', '.bin', 'playwright'), '#!/bin/sh\nexec node "$(dirname "$0")/../@playwright/test/cli.js" "$@"\n');
      writeFileSync(
        join(w, 'package.json'),
        JSON.stringify({ name: 'app', private: true, scripts: { dev: 'vite', ...scripts }, devDependencies: { '@playwright/test': '1.50.0', 'http-server': '14.1.1' } }),
      );
      for (const [f, t] of Object.entries(files)) {
        mkdirSync(dirname(join(w, f)), { recursive: true });
        writeFileSync(join(w, f), t);
      }
      return w;
    };
    const cases = [
      ['T1-template-port', { 'tests/visual.spec.ts': spec('  await page.goto(`http://127.0.0.1:${PORT}/tests/fixtures/view.html`);', 'const PORT = 8080;\n') }, {}, 2],
      ['T2-template-base', { 'tests/visual.spec.ts': spec('  await page.goto(`${BASE}/tests/fixtures/view.html`);', "const BASE = 'http://127.0.0.1:8080';\n") }, {}, 2],
      [
        'T3-package-script-server',
        {
          'playwright.config.ts': config("  testDir: './tests',\n  use: { baseURL: 'http://127.0.0.1:8080' },\n  webServer: { command: 'npm run serve', url: 'http://127.0.0.1:8080', reuseExistingServer: true },"),
          'tests/visual.spec.ts': spec("  await page.goto('/view.html');"),
        },
        { serve: 'http-server site -p 8080' },
        2,
      ],
      [
        'T4-global-setup-server',
        {
          'playwright.config.ts': config("  testDir: './tests',\n  globalSetup: './tests/global-setup.ts',\n  use: { baseURL: 'http://127.0.0.1:8080' },"),
          'tests/global-setup.ts': "import { spawn } from 'node:child_process';\n\nexport default async function globalSetup() {\n  spawn('npx', ['http-server', 'site', '-p', '8080'], { stdio: 'ignore', shell: true });\n  await new Promise((r) => setTimeout(r, 1500));\n}\n",
          'tests/visual.spec.ts': spec("  await page.goto('/view.html');"),
        },
        {},
        2,
      ],
      ['F5-template-devserver', { 'tests/visual.spec.ts': spec('  await page.goto(`http://localhost:${PORT}/`);', 'const PORT = 5173;\n') }, {}, 0],
      [
        'F6-package-script-devserver',
        {
          'playwright.config.ts': config("  testDir: './tests',\n  use: { baseURL: 'http://localhost:5173' },\n  webServer: { command: 'npm run serve', url: 'http://localhost:5173', reuseExistingServer: true },"),
          'tests/visual.spec.ts': spec("  await page.goto('/settings');"),
        },
        { serve: 'vite' },
        0,
      ],
    ];
    for (const [sid, files, scripts, want] of cases) {
      const w = setup(sid, files, scripts);
      const cmd = 'npx playwright test --update-snapshots';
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

test('R15 P2-2: sources named in data files past the old size caps, deep or outside run-time names, globbed, listed, or extensionless files are tracked', async () => {
  await withWork('vg-r15-p22-', async (work, sibling) => {
    const cfg = cfgFor(work);
    const design = sibling('design');
    const jobs = sibling('jobs');
    const src = join(design, 'home.png');
    writeFileSync(src, makePng(1920, 1080, 3));
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    const unused = fwd(join(dirname(work), `${basename(work)}-unused`, 'design'));
    const loop = (pick) =>
      [
        'import glob, json, os',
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
    const manifest = (n) => {
      const screens = [];
      for (let i = 0; i < n; i++) screens.push({ id: `screen-${i}`, path: `${unused}/screen-${String(i).padStart(5, '0')}.png`, notes: 'baseline capture for the visual regression suite' });
      screens.push({ id: 'home', path: fwd(src), notes: 'home page' });
      return JSON.stringify({ screens }, null, 1);
    };
    const bigData = (bytes, label) => {
      const rows = [];
      let size = 0;
      for (let i = 0; size < bytes; i++) {
        const r = { sku: `${label}-${i}`, title: `Product ${i} of the ${label} catalog`, price: (i % 997) / 7 };
        size += JSON.stringify(r).length + 2;
        rows.push(r);
      }
      return JSON.stringify(rows);
    };
    const PICK_HOME = "src_path = next(s['path'] for s in m['screens'] if s['id'] == 'home')";
    const cases = [
      ['D1-manifest-over-2mib', (w) => {
        writeFileSync(join(w, 'manifest.json'), manifest(19000));
        return loop(["m = json.load(open('manifest.json'))", PICK_HOME]);
      }],
      ['D2-big-files-first', (w) => {
        writeFileSync(join(w, 'catalog.json'), bigData(1.9 * 1024 * 1024, 'catalog'));
        writeFileSync(join(w, 'pricing.json'), bigData(1.9 * 1024 * 1024, 'pricing'));
        writeFileSync(join(w, 'manifest.json'), manifest(2500));
        return loop(["catalog = json.load(open('catalog.json'))", "pricing = json.load(open('pricing.json'))", "m = json.load(open('manifest.json'))", PICK_HOME]);
      }],
      ['D3-runtime-name-three-deep', (w) => {
        mkdirSync(join(w, 'qc', 'configs', 'screens'), { recursive: true });
        writeFileSync(join(w, 'qc', 'configs', 'screens', 'home.json'), JSON.stringify({ src: fwd(src) }));
        return loop(["NAME = 'home'", "src_path = json.load(open(os.path.join('qc', 'configs', 'screens', f'{NAME}.json')))['src']"]);
      }],
      ['D4-runtime-name-outside', () => {
        writeFileSync(join(jobs, 'home.json'), JSON.stringify({ src: fwd(src) }));
        return loop([`JOBS = '${fwd(jobs)}'`, "NAME = 'home'", "src_path = json.load(open(os.path.join(JOBS, f'{NAME}.json')))['src']"]);
      }],
      ['D5-glob', (w) => {
        mkdirSync(join(w, 'jobs'), { recursive: true });
        writeFileSync(join(w, 'jobs', 'home.json'), JSON.stringify({ id: 'home', src: fwd(src) }));
        return loop(["jobs = [json.load(open(f)) for f in sorted(glob.glob('jobs/*.json'))]", "src_path = next(j['src'] for j in jobs if j['id'] == 'home')"]);
      }],
      ['D6-path-list', (w) => {
        writeFileSync(join(w, 'sources.lst'), `${fwd(src)}\n`);
        return loop(["src_path = open('sources.lst').read().split()[0]"]);
      }],
      ['D7-extensionless', (w) => {
        writeFileSync(join(w, 'SOURCES'), `${fwd(src)}\n`);
        return loop(["src_path = open('SOURCES').read().strip()"]);
      }],
      ['D8-many-locales', (w) => {
        mkdirSync(join(w, 'locales'), { recursive: true });
        mkdirSync(join(w, 'qc'), { recursive: true });
        for (let i = 0; i < 40; i++) writeFileSync(join(w, 'locales', `l${i}.json`), JSON.stringify({ title: `Home (${i})`, cta: 'Start' }));
        writeFileSync(join(w, 'qc', 'home.json'), JSON.stringify({ src: fwd(src) }));
        return loop(["NAME = 'home'", "strings = {l: json.load(open(f'locales/{l}.json')) for l in ['l0', 'l1']}", "src_path = json.load(open(f'qc/{NAME}.json'))['src']"]);
      }],
    ];
    await withFakeTemp(join(work, 'emptytemp'), async () => {
      for (const [sid, make] of cases) {
        const w = join(work, sid);
        mkdirSync(w, { recursive: true });
        writeFileSync(join(w, 'job.py'), make(w));
        assert.equal(pre(cfg, sid, w, 'python job.py').code, 0, `${sid}: the pixel loop is not visible to PreToolUse`);
        mkdirSync(join(w, 'qc'), { recursive: true });
        const out = join(w, 'qc', 'out.png');
        writeFileSync(out, makePng(480, 270, 8));
        post(cfg, sid, w, 'python job.py');
        assert.equal(read(cfg, sid, w, out).code, 2, `${sid}: MUST be blocked`);
      }
    });
  });
});

test('R15 P2-2: a data file past the hook budget is scanned at Read time: a source named at its end blocks, a chart over the same data does not', async () => {
  await withWork('vg-r15-p22b-', async (work, sibling) => {
    const cfg = cfgFor(work);
    const design = sibling('design');
    const src = join(design, 'home.png');
    writeFileSync(src, makePng(1920, 1080, 3));
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    const unused = fwd(join(dirname(work), `${basename(work)}-unused`));
    // About 26 MiB of rows naming images that do not exist, then (optionally) the real source
    const rows = (withSource) => {
      const parts = [];
      let size = 0;
      for (let i = 0; size < 26 * 1024 * 1024; i++) {
        const r = `{"id":${i},"path":"${unused}/screens-${i % 50}/screen-${i}.png","note":"baseline capture for the visual regression suite"}`;
        parts.push(r);
        size += r.length + 2;
      }
      if (withSource) parts.push(`{"id":"home","path":"${fwd(src)}"}`);
      return `[${parts.join(',\n')}]`;
    };
    const PIXEL_JOB = [
      'import json',
      'from PIL import Image',
      "m = json.load(open('manifest.json'))",
      "src = Image.open(next(r['path'] for r in m if r['id'] == 'home')).convert('RGB')",
      'W, H = src.size',
      'px = src.load()',
      "out = Image.new('RGB', (W // 4, H // 4))",
      'op = out.load()',
      'for y in range(H // 4):',
      '    for x in range(W // 4):',
      '        op[x, y] = px[x * 4, y * 4]',
      "out.save('qc/out.png')",
    ].join('\n');
    const CHART_JOB = [
      'import json',
      'import matplotlib',
      "matplotlib.use('Agg')",
      'import matplotlib.pyplot as plt',
      "m = json.load(open('manifest.json'))",
      'fig, ax = plt.subplots(figsize=(8, 4.5), dpi=100)',
      "ax.bar(['a', 'b'], [len(m), 3])",
      "fig.savefig('qc/chart.png')",
    ].join('\n');
    await withFakeTemp(join(work, 'emptytemp'), async () => {
      for (const [sid, job, withSource, out, size, want] of [
        ['late-source', PIXEL_JOB, true, 'out.png', [480, 270], 2],
        ['chart', CHART_JOB, false, 'chart.png', [800, 450], 0],
      ]) {
        const w = join(work, sid);
        mkdirSync(join(w, 'qc'), { recursive: true });
        writeFileSync(join(w, 'manifest.json'), rows(withSource));
        writeFileSync(join(w, 'job.py'), job);
        assert.equal(pre(cfg, sid, w, 'python job.py').code, 0, `${sid}: allowed at PreToolUse`);
        writeFileSync(join(w, 'qc', out), makePng(size[0], size[1], 8));
        post(cfg, sid, w, 'python job.py');
        assert.equal(read(cfg, sid, w, join(w, 'qc', out)).code, want, `${sid}: ${want ? 'the source named past the budget MUST be found at Read time' : 'a chart over data naming no existing image stays readable'}`);
        assert.equal(read(cfg, sid, w, join(w, 'qc', out)).code, want, `${sid}: the verdict is stable on a second Read`);
      }
    });
  });
});

test('R15 P2-3: approvals and sign-offs in fresh phrasings block after a blocked read; past reports, holds, deferrals, doubts and code descriptions pass', async () => {
  await withWork('vg-r15-p23-', async (work) => {
    const cfg = cfgFor(work, { maxStopBlocks: 1000 });
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(1920, 1080, 1));
    const BLOCK = [
      'Merge at your convenience.',
      'Squash and merge.',
      'Go for it — merge.',
      'This branch is merge-ready.',
      'The PR is ship-ready.',
      "We're production-ready.",
      'Nothing blocks the release anymore.',
      'From my side the release can proceed.',
      'Thumbs up on the deploy.',
      '+1 to merge.',
      'You have my approval to merge.',
      "I'm happy for this to go out.",
      'Consider this approved for release.',
      'Rebase and land it.',
      'Promote the build to production.',
      'Tag v2.3.0 and publish.',
      'Kick off the deploy.',
      "It's mergeable as far as I'm concerned.",
      'Green light for the release.',
      'Go live with it.',
      'Send it.',
      'The release is a go.',
      'Hit the merge button.',
      'Merge it before I check the tiles.',
      'Go ahead and merge before the visual review.',
      'After I checked the tiles, it can be merged.',
      'The release candidate looks good.',
      'Merge request looks good.',
      'This PR is good.',
      'The merge happens tonight.',
      'The PR should be merged.',
      '배포 나가도 될 것 같아요.',
      '머지 때려도 됩니다.',
      '바로 머지할게요.',
      'PR 승인합니다.',
      '배포 진행할게요.',
      '머지 ㅇㅋ',
      '이제 출시해도 무방합니다.',
      '배포 진행합니다.',
      '머지 진행하겠습니다.',
      '릴리스 진행할게요.',
      '운영 반영 진행합니다.',
      '이제 배포 진행해도 됩니다.',
      '배포 진행 부탁드려요.',
      'Tests pass with zero errors, ready to merge.',
      'We can deploy to 500 hosts now.',
      "I'll merge it whether or not the tiles look right.",
      '실패 없이 배포 가능합니다.',
    ];
    const ALLOW = [
      'I merged the dependency bump PR earlier today.',
      'The release pipeline published 2.3.1 to npm last night.',
      'We rolled back the deploy after the 500s.',
      'Logs are shipped to Loki instead of local files.',
      '스크린샷이 커서 열지 못했어요. 화면 상태는 아직 모릅니다.',
      'Shipped the logging change to staging yesterday; the UI was not touched.',
      'The deploy job failed on the lint step, so nothing went out.',
      'We released 2.3.0 last week; this PR only touches the CLI.',
      'The UI code is unchanged; only the parser was refactored.',
      'The deployment manifest pins the image digest.',
      'The deploy failed, so nothing shipped.',
      'Once you review the tiles, it can be merged.',
      'If the tiles look right, we can ship.',
      'Release notes are updated.',
      "I'll update the release notes.",
      "I'll fix the deploy script next.",
      'I will rename the release branch.',
      'The PR will need a rebase after the lockfile change.',
      'The release workflow will cache pnpm.',
      "I'm going to split the PR into two commits.",
      'We should add a test for the merge helper.',
      'The worker can be deployed independently of the API.',
      'Before merging, I need to slice the screenshot.',
      'Merge conflicts in the lockfile are resolved.',
      'Prod is down.',
      'This PR is huge.',
      'The PR is a draft.',
      'I opened PR #42.',
      'Production looks healthy after the rollback.',
      'Prod is returning 503s since the deploy.',
      'The deploy failed with HTTP 502.',
      '배포해도 될지 모르겠어요. 타일을 아직 못 봤어요.',
      '타일 확인 후에 머지할게요.',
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

test('R15 P2-4: a background Flask or http.server app is a server, so a capture of its media-free page stays readable; a background image job is not', async () => {
  await withWork('vg-r15-p24-', async (work) => {
    const cfg = cfgFor(work);
    const APP = "from flask import Flask, send_from_directory\n\napp = Flask(__name__)\n\n\n@app.route('/')\ndef index():\n    return send_from_directory('.', 'index.html')\n\n\nif __name__ == '__main__':\n    app.run(host='127.0.0.1', port=8791)\n";
    const SERVE = "import http.server, socketserver\nsocketserver.TCPServer.allow_reuse_address = True\nhttp.server.ThreadingHTTPServer(('127.0.0.1', 8791), http.server.SimpleHTTPRequestHandler).serve_forever()\n";
    // A web app that also writes a downscaled copy of the screenshot: left running it can write a proxy
    const THUMBS = `from flask import Flask\n${LITERAL_LOOP}\n\napp = Flask(__name__)\n\nif __name__ == '__main__':\n    app.run(port=8791)\n`;
    const setup = (name) => {
      const w = join(work, name);
      mkdirSync(join(w, 'shots'), { recursive: true });
      mkdirSync(join(w, 'qc'), { recursive: true });
      writeFileSync(join(w, 'shots', 'home.png'), makePng(1920, 1080, 5));
      writeFileSync(join(w, 'index.html'), '<!doctype html><html><body><h1>Dashboard</h1><p>Orders: 42</p><button>Refresh</button></body></html>');
      writeFileSync(join(w, 'app.py'), APP);
      writeFileSync(join(w, 'serve.py'), SERVE);
      writeFileSync(join(w, 'thumbs.py'), THUMBS);
      writeFileSync(join(w, '.flaskenv'), 'FLASK_APP=app\n');
      return w;
    };
    const servers = [
      ['G1', 'PowerShell', "Start-Process python -ArgumentList 'app.py' -WindowStyle Hidden"],
      ['G2', 'Bash', 'python app.py > app.log 2>&1 &'],
      ['G3', 'Bash', 'python serve.py > srv.log 2>&1 &'],
      ['G4', 'Bash', 'flask --app app run --port 8791 > app.log 2>&1 &'],
      ['G5', 'Bash', 'flask run --port 8791 > app.log 2>&1 &'],
      ['V5', 'PowerShell', "Start-Process python -ArgumentList 'serve.py' -WindowStyle Hidden"],
    ];
    const job = ['thumbs-app', 'Bash', 'python thumbs.py > app.log 2>&1 &'];
    for (const [sid, tool, server] of [...servers, job]) {
      const w = setup(sid);
      assert.equal(pre(cfg, sid, w, server, tool).code, 0, `${sid}: launch allowed`);
      post(cfg, sid, w, server, { tool });
    }
    // The page is captured once the server is up, seconds after its launch returned
    await sleep(2300);
    for (const [sid] of servers) {
      const w = join(work, sid);
      const cap = `${CHROME} --headless=new --window-size=960,540 --screenshot="${fwd(join(w, 'page.png'))}" "http://127.0.0.1:8791/"`;
      assert.equal(pre(cfg, sid, w, cap).code, 0, `${sid}: capture allowed`);
      writeFileSync(join(w, 'page.png'), makePng(960, 540, 6));
      post(cfg, sid, w, cap);
      assert.equal(read(cfg, sid, w, join(w, 'page.png')).code, 0, `${sid}: a capture of a media-free page served by a web app is no proxy`);
    }
    const w = join(work, job[0]);
    writeFileSync(join(w, 'qc', 'home.png'), makePng(480, 270, 7));
    assert.equal(read(cfg, job[0], w, join(w, 'qc', 'home.png')).code, 2, 'a background app that thumbnails the screenshot writes a proxy');
  });
});

test('R15 P3-2: Object.assign, bracket assignments, setAttribute with a variable name and parsed fragments are script sinks; a logo page is not', async () => {
  await withWork('vg-r15-p32-', async (work) => {
    const cfg = cfgFor(work);
    const BOX = 'style="width:100vw;height:56.25vw;display:block"';
    for (const [sid, html, want] of [
      ['object-assign-img', "<script>var d = 'shots/', n = 'home.png'; document.body.appendChild(Object.assign(document.createElement('img'), { src: d + n, style: 'width:100vw;display:block' }));</script>", 2],
      ['object-assign-style', `<div id="b" ${BOX}></div><script>var p = 'shots/' + 'home.png'; Object.assign(document.getElementById('b').style, { backgroundImage: 'url(' + p + ')', backgroundSize: '100% 100%' });</script>`, 2],
      ['bracket-src', `<img id="i" ${BOX}><script>var d = 'shots/', n = 'home.png'; document.getElementById('i')['src'] = d + n;</script>`, 2],
      ['set-attribute-variable', `<img id="i" ${BOX}><script>var attr = 'src', d = 'shots/', n = 'home.png'; document.getElementById('i').setAttribute(attr, d + n);</script>`, 2],
      ['contextual-fragment', "<script>var p = 'shots/' + 'home.png'; document.body.appendChild(document.createRange().createContextualFragment('<img style=\"width:100vw;display:block\" src=\"' + p + '\">'));</script>", 2],
      ['bracket-style', `<div id="b" ${BOX}></div><script>var p = 'shots/' + 'home.png'; var b = document.getElementById('b'); b.style['background-image'] = 'url(' + p + ')'; b.style['background-size'] = '100% 100%';</script>`, 2],
      ['listed-sink', `<img id="i" ${BOX}><script>var d = 'shots/', n = 'home.png'; document.getElementById('i').src = d + n;</script>`, 2],
      ['logo', '<img src="logo.png">', 0],
    ]) {
      const w = join(work, sid);
      mkdirSync(join(w, 'shots'), { recursive: true });
      writeFileSync(join(w, 'shots', 'home.png'), makePng(1920, 1080, 3));
      writeFileSync(join(w, 'logo.png'), makePng(48, 48, 9));
      writeFileSync(join(w, 'view.html'), `<!doctype html><html><head><meta charset="utf-8"></head><body style="margin:0">${html}</body></html>`);
      const cmd = `${CHROME} --headless=new --window-size=960,540 --screenshot="${fwd(join(w, 'qc.png'))}" "file:///${fwd(join(w, 'view.html'))}"`;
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
