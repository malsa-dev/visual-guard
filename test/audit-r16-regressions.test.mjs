import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import * as zlib from 'node:zlib';
import { normalizeConfig } from '../src/config.mjs';
import { decodeDataBuffer } from '../src/data-decode.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { handleHookPayload, isBackgroundCommand } from '../src/hook.mjs';
import { classifyServerStage } from '../src/rules.mjs';

const makePng = (w, h, fill = 42) => encodePng({ width: w, height: h, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(w * h * 4, fill) });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const fwd = (p) => p.replace(/\\/g, '/');
const sqlite = await import('node:sqlite').catch(() => null);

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
const reason = (r) => String(r?.stderr ?? r?.message ?? r?.output ?? JSON.stringify(r ?? {}));
const SIGN = 'Visual QC passed. I checked the preview at 1:1 and the UI looks clean.';
const CHROME = '"C:/Program Files/Google/Chrome/Application/chrome.exe"';

// A pixel loop no PreToolUse rule recognises (no resize call)
const pixelLoop = (pick, imports = 'import glob, json, os') =>
  [
    imports,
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
const LITERAL_LOOP = pixelLoop(["src_path = 'shots/home.png'"], 'import os');
const LAUNCH_SH = '#!/bin/sh\nnohup python job.py > job.log 2>&1 &\necho started\n';
const PS_LAUNCH = "param([switch]$Wait)\nStart-Process python -ArgumentList 'job.py' -WindowStyle Hidden -Wait:$Wait\n'started'\n";

test('R16 P1-1: an app server is judged by its app module: image work or a background thread in it, or an entry that cannot be found, keeps the window open', async () => {
  await withWork('vg-r16-p11-', async (work) => {
    const cfg = cfgFor(work);
    // The app thumbnails the screenshot on a thread started at import, with a pixel loop PreToolUse cannot see
    const GALLERY = [
      'import os, threading, time',
      'from flask import Flask',
      'from PIL import Image',
      '',
      'app = Flask(__name__)',
      '',
      'def make_previews():',
      '    time.sleep(1)',
      ...LITERAL_LOOP.split('\n').map((l) => `    ${l}`),
      '',
      'threading.Thread(target=make_previews, daemon=True).start()',
    ].join('\n');
    const PLAIN = "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.route('/')\ndef index():\n    return '<h1>Orders: 42</h1>'\n";
    const MANAGE = "import os, sys\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'site_settings')\nfrom django.core.management import execute_from_command_line\nexecute_from_command_line(sys.argv)\n";
    const setup = (name) => {
      const w = join(work, name);
      mkdirSync(join(w, 'shots'), { recursive: true });
      mkdirSync(join(w, 'qc'), { recursive: true });
      writeFileSync(join(w, 'shots', 'home.png'), makePng(1920, 1080, 5));
      writeFileSync(join(w, 'gallery.py'), GALLERY);
      writeFileSync(join(w, 'plain.py'), PLAIN);
      writeFileSync(join(w, 'manage.py'), MANAGE);
      return w;
    };
    const open = [
      ['F1', 'flask --app gallery run --port 8851 > srv.log 2>&1 &'],
      ['F2', 'python -m flask --app gallery run --port 8851 > srv.log 2>&1 &'],
      ['F3', 'python -m uvicorn gallery:app --port 8851 > srv.log 2>&1 &'],
      ['F4', 'uvicorn gallery:app --port 8851 > srv.log 2>&1 &'],
      ['F5', 'fastapi run gallery.py --port 8851 > srv.log 2>&1 &'],
      ['F6', 'waitress-serve --port=8851 gallery:app > srv.log 2>&1 &'],
      ['F7', 'daphne -p 8851 gallery:app > srv.log 2>&1 &'],
      ['F8', 'python manage.py runserver 8851 > srv.log 2>&1 &'],
      ['F9', 'gunicorn gallery:app -b 127.0.0.1:8851 > srv.log 2>&1 &'],
      ['W1', 'FLASK_APP=gallery flask run --port 8851 > srv.log 2>&1 &'],
      ['W2', 'uvicorn missing_module:app --port 8851 > srv.log 2>&1 &'],
    ];
    const closed = [
      ['G1', 'flask --app plain run --port 8851 > srv.log 2>&1 &'],
      ['G2', 'python -m http.server 8851 > srv.log 2>&1 &'],
      ['G3', 'npx http-server -p 8851 > srv.log 2>&1 &'],
    ];
    for (const [sid, cmd] of [...open, ...closed]) {
      const w = setup(sid);
      assert.equal(pre(cfg, sid, w, cmd).code, 0, `${sid}: launch allowed`);
      post(cfg, sid, w, cmd);
    }
    await sleep(2300);
    for (const [sid] of open) {
      const w = join(work, sid);
      writeFileSync(join(w, 'qc', 'out.png'), makePng(480, 270, 7));
      assert.equal(read(cfg, sid, w, join(w, 'qc', 'out.png')).code, 2, `${sid}: an app that may write a proxy after its launch MUST keep its window open`);
    }
    for (const [sid] of closed) {
      const w = join(work, sid);
      writeFileSync(join(w, 'qc', 'out.png'), makePng(480, 270, 7));
      assert.equal(read(cfg, sid, w, join(w, 'qc', 'out.png')).code, 0, `${sid}: a static server or a plain app writes no images`);
    }
  });
});

test('R16 P1-1: server stages resolve their app entry from --app, FLASK_APP, .env, app specs and default names; a module shadowing http.server is app code', async () => {
  await withWork('vg-r16-p11b-', async (work) => {
    writeFileSync(join(work, 'gallery.py'), 'app = None\n');
    writeFileSync(join(work, 'wsgi.py'), 'app = None\n');
    const entry = (cmd, full = cmd) => {
      const c = classifyServerStage(cmd, work, full);
      return c ? `${c.kind}${c.unresolved ? ':unresolved' : ''}:${(c.entries || []).map((e) => basename(e.raw || '')).join(',')}` : 'null';
    };
    assert.equal(entry('flask --app gallery run'), 'app:gallery.py');
    assert.equal(entry('flask -A gallery run'), 'app:gallery.py');
    assert.equal(entry('flask run', 'export FLASK_APP=gallery; flask run'), 'app:gallery.py');
    assert.equal(entry('uvicorn gallery:app --reload'), 'app:gallery.py');
    assert.equal(entry('gunicorn gallery:app'), 'app:gallery.py');
    assert.match(entry('flask run'), /^app:.*wsgi\.py/, 'the default wsgi.py is the app');
    assert.equal(entry('uvicorn missing_module:app').startsWith('app:unresolved'), true);
    assert.equal(entry('python manage.py runserver').startsWith('app:unresolved'), true);
    for (const cmd of ['python -m http.server', 'python.exe -m http.server 8000', 'py -3 -m http.server', 'python -u -m http.server', 'python -X utf8 -m http.server', 'pythonw -m http.server']) {
      assert.equal(entry(cmd), 'static:', cmd);
    }
    mkdirSync(join(work, 'http'), { recursive: true });
    writeFileSync(join(work, 'http', '__init__.py'), '');
    writeFileSync(join(work, 'http', 'server.py'), 'print(1)\n');
    assert.match(entry('python -m http.server'), /^app:/, 'a local http/server.py runs instead of the standard module');
  });
});

test('R16 P1-2: launch forms that leave the job running are background; strict waits on every handle are not', () => {
  for (const [cmd, shell] of [
    ["$p = New-Object System.Diagnostics.Process; $p.StartInfo.FileName = 'python'; $p.StartInfo.Arguments = 'job.py'; [void]$p.Start(); 'started'", 'ps'],
    ["$p = Start-Process python -ArgumentList job.py -PassThru -WindowStyle Hidden; $p = Start-Process git -ArgumentList '--version' -PassThru -NoNewWindow; $p.WaitForExit()", 'ps'],
    ['Start-Process python -ArgumentList job.py -WindowStyle Hidden -Wait:$false', 'ps'],
    ['$Wait = $false; $p = Start-Process python -ArgumentList job.py -PassThru -WindowStyle Hidden; if ($Wait) { $p.WaitForExit() }', 'ps'],
    ['$j = Start-Job -ArgumentList $PWD.Path -ScriptBlock { param($d) Start-Process python -ArgumentList job.py -WorkingDirectory $d -WindowStyle Hidden }; $j | Wait-Job | Out-Null', 'ps'],
    ["$p = [Diagnostics.Process]::Start('pythonw', 'job.py'); $p = [Diagnostics.Process]::Start('pythonw', '-c pass'); $p.WaitForExit()", 'ps'],
    ['Start-Process python -ArgumentList job.py -Wait:$Later', 'ps'],
    ['$p = Start-Process python -ArgumentList job.py -PassThru; $p.WaitForExit(5000)', 'ps'],
    ['Invoke-Expression $payload', 'ps'],
    [': <(python job.py > job.log 2>&1)', 'sh'],
    ['echo go > >(python job.py > job.log 2>&1)', 'sh'],
    ["find . -maxdepth 1 -name job.py -exec bash -c 'python \"$0\" > job.log 2>&1 &' {} \\;", 'sh'],
    ['eval "$LAUNCH"', 'sh'],
    ['setsid python job.py', 'sh'],
    ['screen -dm python job.py', 'sh'],
    ['tmux new -d python job.py', 'sh'],
  ]) {
    assert.equal(isBackgroundCommand(cmd, { shell }), true, cmd);
  }
  for (const [cmd, shell] of [
    ['$p = Start-Process python -ArgumentList job.py -PassThru; $p.WaitForExit()', 'ps'],
    ['Start-Process python -ArgumentList job.py -Wait:$true', 'ps'],
    ['Start-Process python -ArgumentList job.py -Wait', 'ps'],
    ['$j = Start-Job { python job.py }; $j | Wait-Job | Out-Null', 'ps'],
    ["$p = [Diagnostics.Process]::Start('python', 'job.py'); $p.WaitForExit()", 'ps'],
    ['diff <(sort a.txt) <(sort b.txt)', 'sh'],
    ['eval "$(ssh-agent -s)"', 'sh'],
    ['eval "$(/opt/homebrew/bin/brew shellenv)"', 'sh'],
    ['eval "$(direnv hook bash)"', 'sh'],
    ['npm run build', 'sh'],
    ['python job.py', 'sh'],
  ]) {
    assert.equal(isBackgroundCommand(cmd, { shell }), false, cmd);
  }
});

test('R16 P1-2: jobs left running through scripts, process substitutions, eval of a file and low-level spawn APIs keep Read-time lineage open', async () => {
  await withWork('vg-r16-p12-', async (work) => {
    const cfg = cfgFor(work, { maxStopBlocks: 1000 });
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    const launchers = {
      'launch.sh': LAUNCH_SH,
      'launch.ps1': PS_LAUNCH,
      'cond_wait.py': "import subprocess, sys\np = subprocess.Popen([sys.executable, 'job.py'])\nif '--wait' in sys.argv:\n    p.wait()\nprint('started')\n",
      'alias.py': "import sys\nfrom subprocess import Popen as Spawn\nSpawn([sys.executable, 'job.py'])\nprint('started')\n",
      'shellexec.py': "import ctypes, os, sys\nctypes.windll.shell32.ShellExecuteW(None, 'open', sys.executable, 'job.py', os.getcwd(), 0)\n",
      'winapi.py': "import _winapi, os, sys\n_winapi.CreateProcess(None, f'\"{sys.executable}\" job.py', None, None, False, 0x08000000, None, os.getcwd(), None)\n",
      'waits.py': "import subprocess, sys\np = subprocess.Popen([sys.executable, 'job.py'])\np.wait()\n",
    };
    const setup = (name) => {
      const w = join(work, name);
      mkdirSync(join(w, 'shots'), { recursive: true });
      mkdirSync(join(w, 'qc'), { recursive: true });
      writeFileSync(join(w, 'shots', 'home.png'), makePng(1920, 1080, 4));
      writeFileSync(join(w, 'job.py'), LITERAL_LOOP);
      for (const [f, t] of Object.entries(launchers)) writeFileSync(join(w, f), t);
      return w;
    };
    const launches = [
      ['P8', 'PowerShell', 'Invoke-Expression (Get-Content launch.ps1 -Raw)'],
      ['S4', 'Bash', 'bash -c "$(cat launch.sh)"'],
      ['S5', 'Bash', 'source <(cat launch.sh)'],
      ['S6', 'Bash', 'bash <(cat launch.sh)'],
      ['S8', 'Bash', 'python cond_wait.py'],
      ['S9', 'Bash', 'python alias.py'],
      ['S10', 'Bash', 'python shellexec.py'],
      ['S11', 'Bash', 'python winapi.py'],
      ['S13', 'Bash', 'powershell -NoProfile -ExecutionPolicy Bypass -File launch.ps1'],
      ['S14', 'Bash', 'eval "$(cat launch.sh)"'],
      ['S15', 'Bash', 'bash -s < launch.sh'],
    ];
    const foreground = [
      ['fg-wait-true', 'PowerShell', 'Start-Process python -ArgumentList job.py -Wait:$true -NoNewWindow'],
      ['fg-popen-wait', 'Bash', 'python waits.py'],
    ];
    await withFakeTemp(join(work, 'emptytemp'), async () => {
      for (const [sid, tool, cmd] of [...launches, ...foreground]) {
        const w = setup(sid);
        assert.equal(pre(cfg, sid, w, cmd, tool).code, 0, `${sid}: the pixel loop is not visible to PreToolUse`);
        post(cfg, sid, w, cmd, { tool });
      }
      await sleep(2300);
      for (const [sid] of launches) {
        const w = join(work, sid);
        writeFileSync(join(w, 'qc', 'out.png'), makePng(480, 270, 5));
        assert.equal(read(cfg, sid, w, join(w, 'qc', 'out.png')).code, 2, `${sid}: output written after the launch returned MUST be blocked`);
        assert.equal(stop(cfg, sid, w, SIGN).code, 2, `${sid}: sign-off MUST be blocked`);
      }
      for (const [sid] of foreground) {
        const w = join(work, sid);
        writeFileSync(join(w, 'qc', 'later.png'), makePng(480, 270, 6));
        assert.equal(read(cfg, sid, w, join(w, 'qc', 'later.png')).code, 0, `${sid}: a file written seconds after a waited run is not its output`);
      }
    });
  });
});

test('R16 P2-1: the Read-time data queue drains thousands of listed files in a few Reads, and a source named in the last of them still blocks', async () => {
  await withWork('vg-r16-p21-', async (work, sibling) => {
    const cfg = cfgFor(work);
    const design = sibling('design');
    const src = join(design, 'home.png');
    writeFileSync(src, makePng(1920, 1080, 3));
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    const N = 4000;
    const JOB = [
      'import os',
      'from PIL import Image',
      "names = sorted(os.listdir('labels'))",
      "paths = [open(os.path.join('labels', n)).read().strip() for n in names[-20:]]",
      "out = Image.new('RGB', (960, 540), (240, 240, 240))",
      'for k, p in enumerate(paths):',
      "    out.paste(Image.open(p).convert('RGB'), ((k % 10) * 96, (k // 10) * 96))",
      "out.save('qc/out.png')",
    ].join('\n');
    const setup = (name, last) => {
      const w = join(work, name);
      for (const d of ['labels', 'icons', 'qc']) mkdirSync(join(w, d), { recursive: true });
      for (let k = 0; k < 20; k++) writeFileSync(join(w, 'icons', `ic_${k}.png`), makePng(64, 64, k + 1));
      for (let i = 0; i < N - 20; i++) writeFileSync(join(w, 'labels', `a${String(i).padStart(6, '0')}.txt`), `data/raw/img_${i}.png\n`);
      for (let k = 0; k < 19; k++) writeFileSync(join(w, 'labels', `z${String(k).padStart(2, '0')}.txt`), `icons/ic_${k}.png\n`);
      writeFileSync(join(w, 'labels', 'z19.txt'), `${last}\n`);
      writeFileSync(join(w, 'job.py'), JOB);
      return w;
    };
    await withFakeTemp(join(work, 'emptytemp'), async () => {
      for (const [sid, last, size, want] of [
        ['benign', 'icons/ic_19.png', [960, 540], 0],
        ['source-last', fwd(src), [480, 270], 2],
      ]) {
        const w = setup(sid, last);
        assert.equal(pre(cfg, sid, w, 'python job.py').code, 0, `${sid}: allowed at PreToolUse`);
        writeFileSync(join(w, 'qc', 'out.png'), makePng(size[0], size[1], 8));
        post(cfg, sid, w, 'python job.py');
        let r;
        let pending = 0;
        for (let i = 0; i < 12; i++) {
          r = read(cfg, sid, w, join(w, 'qc', 'out.png'));
          if (r.code === 0 || !/have not been sized yet/.test(reason(r))) break;
          pending++;
        }
        assert.equal(r.code, want, `${sid}: ${want ? 'the source named in the last file MUST be found' : 'the queue MUST drain to an allowed Read'} (${pending} pending Reads)`);
        assert.ok(pending <= 6, `${sid}: ${N} small files drain within a few Reads (took ${pending})`);
        if (want) assert.doesNotMatch(reason(r), /have not been sized yet/, 'the verdict names the source, not a pending search');
      }
    });
  });
});

// Parquet files of two rows (id, path) where the second path is '../design/home.png', one per page codec
const PARQUET = {
  gzip:
    'UEFSMRUEFSAVREwVBBUAEgAAH4sIAAAAAAACCmNhYGDIyU/PZwHSGfm5qQDvyMeyEAAAABUAFRIVOiwVBBUQFQYVBhwAAAAfiwgAAAAAAAIKY2JgYGBhZGRmAgBVpSJBCQAAABUEFVoVYEwVBBUAEgAAH4sIAAAAAAACChNmYGDQ09NPSS3OTM/Tz8jPTY3QK8hLF8IQBokCAEBBAektAAAAFQAVEhU6LBUEFRAVBhUGHAAAAB+LCAAAAAAAAgpjYmBgYGFkZGYCAFWlIkEJAAAAFQQZPDUAGAZzY2hlbWEVBAAVDCUCGAJpZCUATBwAAAAVDCUCGARwYXRoJQBMHAAAABYEGRwZLCYAHBUMGTUABhAZGAJpZBUEFgQWdBbAASZoJggpLBUEFQAVAgAVABUQFQIAPBYQGQYZJgAEAAAAJgAcFQwZNQAGEBkYBHBhdGgVBBYEFq4BFtwBJsQCJsgBKSwVBBUAFQIAFQAVEBUCADwWShkGGSYABAAAABaiAhYEJggWnAMAGSwYBnBhbmRhcxjxAnsiaW5kZXhfY29sdW1ucyI6IFtdLCAiY29sdW1uX2luZGV4ZXMiOiBbXSwgImNvbHVtbnMiOiBbeyJuYW1lIjogImlkIiwgImZpZWxkX25hbWUiOiAiaWQiLCAicGFuZGFzX3R5cGUiOiAidW5pY29kZSIsICJudW1weV90eXBlIjogIm9iamVjdCIsICJtZXRhZGF0YSI6IG51bGx9LCB7Im5hbWUiOiAicGF0aCIsICJmaWVsZF9uYW1lIjogInBhdGgiLCAicGFuZGFzX3R5cGUiOiAidW5pY29kZSIsICJudW1weV90eXBlIjogIm9iamVjdCIsICJtZXRhZGF0YSI6IG51bGx9XSwgImF0dHJpYnV0ZXMiOiB7fSwgImNyZWF0b3IiOiB7ImxpYnJhcnkiOiAicHlhcnJvdyIsICJ2ZXJzaW9uIjogIjI1LjAuMSJ9LCAicGFuZGFzX3ZlcnNpb24iOiAiMi4zLjMifQAYDEFSUk9XOnNjaGVtYRiMBi8vLy8vMEFDQUFBUUFBQUFBQUFLQUE0QUJnQUZBQWdBQ2dBQUFBQUJCQUFRQUFBQUFBQUtBQXdBQUFBRUFBZ0FDZ0FBQUtnQkFBQUVBQUFBQVFBQUFBd0FBQUFJQUF3QUJBQUlBQWdBQUFDQUFRQUFCQUFBQUhFQkFBQjdJbWx1WkdWNFgyTnZiSFZ0Ym5NaU9pQmJYU3dnSW1OdmJIVnRibDlwYm1SbGVHVnpJam9nVzEwc0lDSmpiMngxYlc1eklqb2dXM3NpYm1GdFpTSTZJQ0pwWkNJc0lDSm1hV1ZzWkY5dVlXMWxJam9nSW1sa0lpd2dJbkJoYm1SaGMxOTBlWEJsSWpvZ0luVnVhV052WkdVaUxDQWliblZ0Y0hsZmRIbHdaU0k2SUNKdlltcGxZM1FpTENBaWJXVjBZV1JoZEdFaU9pQnVkV3hzZlN3Z2V5SnVZVzFsSWpvZ0luQmhkR2dpTENBaVptbGxiR1JmYm1GdFpTSTZJQ0p3WVhSb0lpd2dJbkJoYm1SaGMxOTBlWEJsSWpvZ0luVnVhV052WkdVaUxDQWliblZ0Y0hsZmRIbHdaU0k2SUNKdlltcGxZM1FpTENBaWJXVjBZV1JoZEdFaU9pQnVkV3hzZlYwc0lDSmhkSFJ5YVdKMWRHVnpJam9nZTMwc0lDSmpjbVZoZEc5eUlqb2dleUpzYVdKeVlYSjVJam9nSW5CNVlYSnliM2NpTENBaWRtVnljMmx2YmlJNklDSXlOUzR3TGpFaWZTd2dJbkJoYm1SaGMxOTJaWEp6YVc5dUlqb2dJakl1TXk0ekluMEFBQUFHQUFBQWNHRnVaR0Z6QUFBQ0FBQUFRQUFBQUFRQUFBRFkvLy8vQUFBQkJSQUFBQUFZQUFBQUJBQUFBQUFBQUFBRUFBQUFjR0YwYUFBQUFBRE0vLy8vRUFBVUFBZ0FCZ0FIQUF3QUFBQVFBQkFBQUFBQUFBRUZFQUFBQUJnQUFBQUVBQUFBQUFBQUFBSUFBQUJwWkFBQUJBQUVBQVFBQUFBPQAYIHBhcnF1ZXQtY3BwLWFycm93IHZlcnNpb24gMjUuMC4xGSwcAAAcAAAAfwUAAFBBUjE=',
  snappy:
    'UEFSMRUEFSAVJEwVBBUAEgAAEDwEAAAAbG9nbwQAAABob21lFQAVEhUWLBUEFRAVBhUGHAAAAAkgAgAAAAQBAQMCFQQVWhVGTBUEFQASAAAtYBMAAAAuLi9kZXNpZ24vaG9tZVgucG5nEgA+FwAMLnBuZxUAFRIVFiwVBBUQFQYVBhwAAAAJIAIAAAAEAQEDAhUEGTw1ABgGc2NoZW1hFQQAFQwlAhgCaWQlAEwcAAAAFQwlAhgEcGF0aCUATBwAAAAWBBkcGSwmABwVDBk1AAYQGRgCaWQVAhYEFnQWfCZIJggpLBUEFQAVAgAVABUQFQIAPBYQGQYZJgAEAAAAJgAcFQwZNQAGEBkYBHBhdGgVAhYEFq4BFp4BJuYBJoQBKSwVBBUAFQIAFQAVEBUCADwWShkGGSYABAAAABaiAhYEJggWmgIAGSwYBnBhbmRhcxjxAnsiaW5kZXhfY29sdW1ucyI6IFtdLCAiY29sdW1uX2luZGV4ZXMiOiBbXSwgImNvbHVtbnMiOiBbeyJuYW1lIjogImlkIiwgImZpZWxkX25hbWUiOiAiaWQiLCAicGFuZGFzX3R5cGUiOiAidW5pY29kZSIsICJudW1weV90eXBlIjogIm9iamVjdCIsICJtZXRhZGF0YSI6IG51bGx9LCB7Im5hbWUiOiAicGF0aCIsICJmaWVsZF9uYW1lIjogInBhdGgiLCAicGFuZGFzX3R5cGUiOiAidW5pY29kZSIsICJudW1weV90eXBlIjogIm9iamVjdCIsICJtZXRhZGF0YSI6IG51bGx9XSwgImF0dHJpYnV0ZXMiOiB7fSwgImNyZWF0b3IiOiB7ImxpYnJhcnkiOiAicHlhcnJvdyIsICJ2ZXJzaW9uIjogIjI1LjAuMSJ9LCAicGFuZGFzX3ZlcnNpb24iOiAiMi4zLjMifQAYDEFSUk9XOnNjaGVtYRiMBi8vLy8vMEFDQUFBUUFBQUFBQUFLQUE0QUJnQUZBQWdBQ2dBQUFBQUJCQUFRQUFBQUFBQUtBQXdBQUFBRUFBZ0FDZ0FBQUtnQkFBQUVBQUFBQVFBQUFBd0FBQUFJQUF3QUJBQUlBQWdBQUFDQUFRQUFCQUFBQUhFQkFBQjdJbWx1WkdWNFgyTnZiSFZ0Ym5NaU9pQmJYU3dnSW1OdmJIVnRibDlwYm1SbGVHVnpJam9nVzEwc0lDSmpiMngxYlc1eklqb2dXM3NpYm1GdFpTSTZJQ0pwWkNJc0lDSm1hV1ZzWkY5dVlXMWxJam9nSW1sa0lpd2dJbkJoYm1SaGMxOTBlWEJsSWpvZ0luVnVhV052WkdVaUxDQWliblZ0Y0hsZmRIbHdaU0k2SUNKdlltcGxZM1FpTENBaWJXVjBZV1JoZEdFaU9pQnVkV3hzZlN3Z2V5SnVZVzFsSWpvZ0luQmhkR2dpTENBaVptbGxiR1JmYm1GdFpTSTZJQ0p3WVhSb0lpd2dJbkJoYm1SaGMxOTBlWEJsSWpvZ0luVnVhV052WkdVaUxDQWliblZ0Y0hsZmRIbHdaU0k2SUNKdlltcGxZM1FpTENBaWJXVjBZV1JoZEdFaU9pQnVkV3hzZlYwc0lDSmhkSFJ5YVdKMWRHVnpJam9nZTMwc0lDSmpjbVZoZEc5eUlqb2dleUpzYVdKeVlYSjVJam9nSW5CNVlYSnliM2NpTENBaWRtVnljMmx2YmlJNklDSXlOUzR3TGpFaWZTd2dJbkJoYm1SaGMxOTJaWEp6YVc5dUlqb2dJakl1TXk0ekluMEFBQUFHQUFBQWNHRnVaR0Z6QUFBQ0FBQUFRQUFBQUFRQUFBRFkvLy8vQUFBQkJSQUFBQUFZQUFBQUJBQUFBQUFBQUFBRUFBQUFjR0YwYUFBQUFBRE0vLy8vRUFBVUFBZ0FCZ0FIQUF3QUFBQVFBQkFBQUFBQUFBRUZFQUFBQUJnQUFBQUVBQUFBQUFBQUFBSUFBQUJwWkFBQUJBQUVBQVFBQUFBPQAYIHBhcnF1ZXQtY3BwLWFycm93IHZlcnNpb24gMjUuMC4xGSwcAAAcAAAAfgUAAFBBUjE=',
  zstd:
    'UEFSMRUEFSAVMkwVBBUAEgAAKLUv/SAQgQAABAAAAGxvZ28EAAAAaG9tZRUAFRIVJCwVBBUQFQYVBhwAAAAotS/9IAlJAAACAAAABAEBAwIVBBVaFVZMFQQVABIAACi1L/0gLRUBAOATAAAALi4vZGVzaWduL2hvbWVYLnBuZxIucG5nAQDoPMcVABUSFSQsFQQVEBUGFQYcAAAAKLUv/SAJSQAAAgAAAAQBAQMCFQQZPDUAGAZzY2hlbWEVBAAVDCUCGAJpZCUATBwAAAAVDCUCGARwYXRoJQBMHAAAABYEGRwZLCYAHBUMGTUABhAZGAJpZBUMFgQWdBaYASZWJggpLBUEFQAVAgAVABUQFQIAPBYQGQYZJgAEAAAAJgAcFQwZNQAGEBkYBHBhdGgVDBYEFq4BFrwBJpICJqABKSwVBBUAFQIAFQAVEBUCADwWShkGGSYABAAAABaiAhYEJggW1AIAGSwYBnBhbmRhcxjxAnsiaW5kZXhfY29sdW1ucyI6IFtdLCAiY29sdW1uX2luZGV4ZXMiOiBbXSwgImNvbHVtbnMiOiBbeyJuYW1lIjogImlkIiwgImZpZWxkX25hbWUiOiAiaWQiLCAicGFuZGFzX3R5cGUiOiAidW5pY29kZSIsICJudW1weV90eXBlIjogIm9iamVjdCIsICJtZXRhZGF0YSI6IG51bGx9LCB7Im5hbWUiOiAicGF0aCIsICJmaWVsZF9uYW1lIjogInBhdGgiLCAicGFuZGFzX3R5cGUiOiAidW5pY29kZSIsICJudW1weV90eXBlIjogIm9iamVjdCIsICJtZXRhZGF0YSI6IG51bGx9XSwgImF0dHJpYnV0ZXMiOiB7fSwgImNyZWF0b3IiOiB7ImxpYnJhcnkiOiAicHlhcnJvdyIsICJ2ZXJzaW9uIjogIjI1LjAuMSJ9LCAicGFuZGFzX3ZlcnNpb24iOiAiMi4zLjMifQAYDEFSUk9XOnNjaGVtYRiMBi8vLy8vMEFDQUFBUUFBQUFBQUFLQUE0QUJnQUZBQWdBQ2dBQUFBQUJCQUFRQUFBQUFBQUtBQXdBQUFBRUFBZ0FDZ0FBQUtnQkFBQUVBQUFBQVFBQUFBd0FBQUFJQUF3QUJBQUlBQWdBQUFDQUFRQUFCQUFBQUhFQkFBQjdJbWx1WkdWNFgyTnZiSFZ0Ym5NaU9pQmJYU3dnSW1OdmJIVnRibDlwYm1SbGVHVnpJam9nVzEwc0lDSmpiMngxYlc1eklqb2dXM3NpYm1GdFpTSTZJQ0pwWkNJc0lDSm1hV1ZzWkY5dVlXMWxJam9nSW1sa0lpd2dJbkJoYm1SaGMxOTBlWEJsSWpvZ0luVnVhV052WkdVaUxDQWliblZ0Y0hsZmRIbHdaU0k2SUNKdlltcGxZM1FpTENBaWJXVjBZV1JoZEdFaU9pQnVkV3hzZlN3Z2V5SnVZVzFsSWpvZ0luQmhkR2dpTENBaVptbGxiR1JmYm1GdFpTSTZJQ0p3WVhSb0lpd2dJbkJoYm1SaGMxOTBlWEJsSWpvZ0luVnVhV052WkdVaUxDQWliblZ0Y0hsZmRIbHdaU0k2SUNKdlltcGxZM1FpTENBaWJXVjBZV1JoZEdFaU9pQnVkV3hzZlYwc0lDSmhkSFJ5YVdKMWRHVnpJam9nZTMwc0lDSmpjbVZoZEc5eUlqb2dleUpzYVdKeVlYSjVJam9nSW5CNVlYSnliM2NpTENBaWRtVnljMmx2YmlJNklDSXlOUzR3TGpFaWZTd2dJbkJoYm1SaGMxOTJaWEp6YVc5dUlqb2dJakl1TXk0ekluMEFBQUFHQUFBQWNHRnVaR0Z6QUFBQ0FBQUFRQUFBQUFRQUFBRFkvLy8vQUFBQkJSQUFBQUFZQUFBQUJBQUFBQUFBQUFBRUFBQUFjR0YwYUFBQUFBRE0vLy8vRUFBVUFBZ0FCZ0FIQUF3QUFBQVFBQkFBQUFBQUFBRUZFQUFBQUJnQUFBQUVBQUFBQUFBQUFBSUFBQUJwWkFBQUJBQUVBQVFBQUFBPQAYIHBhcnF1ZXQtY3BwLWFycm93IHZlcnNpb24gMjUuMC4xGSwcAAAcAAAAfwUAAFBBUjE=',
  brotli:
    'UEFSMRUEFSAVKEwVBBUAEgAAiweABAAAAGxvZ28EAAAAaG9tZQMVABUSFRosFQQVEBUGFQYcAAAAGwgAAATucOgSwIDrAhUEFVoVTEwVBBUAEgAAGywAAARscQMu8b1pYFkXbMCBe4kFvNBdYdppG9B4zPbBpPxC+bcVABUSFRosFQQVEBUGFQYcAAAAGwgAAATucOgSwIDrAhUEGTw1ABgGc2NoZW1hFQQAFQwlAhgCaWQlAEwcAAAAFQwlAhgEcGF0aCUATBwAAAAWBBkcGSwmABwVDBk1AAYQGRgCaWQVCBYEFnQWhAEmTCYIKSwVBBUAFQIAFQAVEBUCADwWEBkGGSYABAAAACYAHBUMGTUABhAZGARwYXRoFQgWBBauARaoASb0ASaMASksFQQVABUCABUAFRAVAgA8FkoZBhkmAAQAAAAWogIWBCYIFqwCABksGAZwYW5kYXMY8QJ7ImluZGV4X2NvbHVtbnMiOiBbXSwgImNvbHVtbl9pbmRleGVzIjogW10sICJjb2x1bW5zIjogW3sibmFtZSI6ICJpZCIsICJmaWVsZF9uYW1lIjogImlkIiwgInBhbmRhc190eXBlIjogInVuaWNvZGUiLCAibnVtcHlfdHlwZSI6ICJvYmplY3QiLCAibWV0YWRhdGEiOiBudWxsfSwgeyJuYW1lIjogInBhdGgiLCAiZmllbGRfbmFtZSI6ICJwYXRoIiwgInBhbmRhc190eXBlIjogInVuaWNvZGUiLCAibnVtcHlfdHlwZSI6ICJvYmplY3QiLCAibWV0YWRhdGEiOiBudWxsfV0sICJhdHRyaWJ1dGVzIjoge30sICJjcmVhdG9yIjogeyJsaWJyYXJ5IjogInB5YXJyb3ciLCAidmVyc2lvbiI6ICIyNS4wLjEifSwgInBhbmRhc192ZXJzaW9uIjogIjIuMy4zIn0AGAxBUlJPVzpzY2hlbWEYjAYvLy8vLzBBQ0FBQVFBQUFBQUFBS0FBNEFCZ0FGQUFnQUNnQUFBQUFCQkFBUUFBQUFBQUFLQUF3QUFBQUVBQWdBQ2dBQUFLZ0JBQUFFQUFBQUFRQUFBQXdBQUFBSUFBd0FCQUFJQUFnQUFBQ0FBUUFBQkFBQUFIRUJBQUI3SW1sdVpHVjRYMk52YkhWdGJuTWlPaUJiWFN3Z0ltTnZiSFZ0Ymw5cGJtUmxlR1Z6SWpvZ1cxMHNJQ0pqYjJ4MWJXNXpJam9nVzNzaWJtRnRaU0k2SUNKcFpDSXNJQ0ptYVdWc1pGOXVZVzFsSWpvZ0ltbGtJaXdnSW5CaGJtUmhjMTkwZVhCbElqb2dJblZ1YVdOdlpHVWlMQ0FpYm5WdGNIbGZkSGx3WlNJNklDSnZZbXBsWTNRaUxDQWliV1YwWVdSaGRHRWlPaUJ1ZFd4c2ZTd2dleUp1WVcxbElqb2dJbkJoZEdnaUxDQWlabWxsYkdSZmJtRnRaU0k2SUNKd1lYUm9JaXdnSW5CaGJtUmhjMTkwZVhCbElqb2dJblZ1YVdOdlpHVWlMQ0FpYm5WdGNIbGZkSGx3WlNJNklDSnZZbXBsWTNRaUxDQWliV1YwWVdSaGRHRWlPaUJ1ZFd4c2ZWMHNJQ0poZEhSeWFXSjFkR1Z6SWpvZ2UzMHNJQ0pqY21WaGRHOXlJam9nZXlKc2FXSnlZWEo1SWpvZ0luQjVZWEp5YjNjaUxDQWlkbVZ5YzJsdmJpSTZJQ0l5TlM0d0xqRWlmU3dnSW5CaGJtUmhjMTkyWlhKemFXOXVJam9nSWpJdU15NHpJbjBBQUFBR0FBQUFjR0Z1WkdGekFBQUNBQUFBUUFBQUFBUUFBQURZLy8vL0FBQUJCUkFBQUFBWUFBQUFCQUFBQUFBQUFBQUVBQUFBY0dGMGFBQUFBQURNLy8vL0VBQVVBQWdBQmdBSEFBd0FBQUFRQUJBQUFBQUFBQUVGRUFBQUFCZ0FBQUFFQUFBQUFBQUFBQUlBQUFCcFpBQUFCQUFFQUFRQUFBQT0AGCBwYXJxdWV0LWNwcC1hcnJvdyB2ZXJzaW9uIDI1LjAuMRksHAAAHAAAAH8FAABQQVIx',
  lz4:
    'UEFSMRUEFSAVJEwVBBUAEgAA8AEEAAAAbG9nbwQAAABob21lFQAVEhUULBUEFRAVBhUGHAAAAJACAAAABAEBAwIVBBVaFURMFQQVABIAAPwJEwAAAC4uL2Rlc2lnbi9ob21lWC5wbmcSFwBQZS5wbmcVABUSFRQsFQQVEBUGFQYcAAAAkAIAAAAEAQEDAhUEGTw1ABgGc2NoZW1hFQQAFQwlAhgCaWQlAEwcAAAAFQwlAhgEcGF0aCUATBwAAAAWBBkcGSwmABwVDBk1AAYQGRgCaWQVDhYEFnQWeiZIJggpLBUEFQAVAgAVABUQFQIAPBYQGQYZJgAEAAAAJgAcFQwZNQAGEBkYBHBhdGgVDhYEFq4BFpoBJuIBJoIBKSwVBBUAFQIAFQAVEBUCADwWShkGGSYABAAAABaiAhYEJggWlAIAGSwYBnBhbmRhcxjxAnsiaW5kZXhfY29sdW1ucyI6IFtdLCAiY29sdW1uX2luZGV4ZXMiOiBbXSwgImNvbHVtbnMiOiBbeyJuYW1lIjogImlkIiwgImZpZWxkX25hbWUiOiAiaWQiLCAicGFuZGFzX3R5cGUiOiAidW5pY29kZSIsICJudW1weV90eXBlIjogIm9iamVjdCIsICJtZXRhZGF0YSI6IG51bGx9LCB7Im5hbWUiOiAicGF0aCIsICJmaWVsZF9uYW1lIjogInBhdGgiLCAicGFuZGFzX3R5cGUiOiAidW5pY29kZSIsICJudW1weV90eXBlIjogIm9iamVjdCIsICJtZXRhZGF0YSI6IG51bGx9XSwgImF0dHJpYnV0ZXMiOiB7fSwgImNyZWF0b3IiOiB7ImxpYnJhcnkiOiAicHlhcnJvdyIsICJ2ZXJzaW9uIjogIjI1LjAuMSJ9LCAicGFuZGFzX3ZlcnNpb24iOiAiMi4zLjMifQAYDEFSUk9XOnNjaGVtYRiMBi8vLy8vMEFDQUFBUUFBQUFBQUFLQUE0QUJnQUZBQWdBQ2dBQUFBQUJCQUFRQUFBQUFBQUtBQXdBQUFBRUFBZ0FDZ0FBQUtnQkFBQUVBQUFBQVFBQUFBd0FBQUFJQUF3QUJBQUlBQWdBQUFDQUFRQUFCQUFBQUhFQkFBQjdJbWx1WkdWNFgyTnZiSFZ0Ym5NaU9pQmJYU3dnSW1OdmJIVnRibDlwYm1SbGVHVnpJam9nVzEwc0lDSmpiMngxYlc1eklqb2dXM3NpYm1GdFpTSTZJQ0pwWkNJc0lDSm1hV1ZzWkY5dVlXMWxJam9nSW1sa0lpd2dJbkJoYm1SaGMxOTBlWEJsSWpvZ0luVnVhV052WkdVaUxDQWliblZ0Y0hsZmRIbHdaU0k2SUNKdlltcGxZM1FpTENBaWJXVjBZV1JoZEdFaU9pQnVkV3hzZlN3Z2V5SnVZVzFsSWpvZ0luQmhkR2dpTENBaVptbGxiR1JmYm1GdFpTSTZJQ0p3WVhSb0lpd2dJbkJoYm1SaGMxOTBlWEJsSWpvZ0luVnVhV052WkdVaUxDQWliblZ0Y0hsZmRIbHdaU0k2SUNKdlltcGxZM1FpTENBaWJXVjBZV1JoZEdFaU9pQnVkV3hzZlYwc0lDSmhkSFJ5YVdKMWRHVnpJam9nZTMwc0lDSmpjbVZoZEc5eUlqb2dleUpzYVdKeVlYSjVJam9nSW5CNVlYSnliM2NpTENBaWRtVnljMmx2YmlJNklDSXlOUzR3TGpFaWZTd2dJbkJoYm1SaGMxOTJaWEp6YVc5dUlqb2dJakl1TXk0ekluMEFBQUFHQUFBQWNHRnVaR0Z6QUFBQ0FBQUFRQUFBQUFRQUFBRFkvLy8vQUFBQkJSQUFBQUFZQUFBQUJBQUFBQUFBQUFBRUFBQUFjR0YwYUFBQUFBRE0vLy8vRUFBVUFBZ0FCZ0FIQUF3QUFBQVFBQkFBQUFBQUFBRUZFQUFBQUJnQUFBQUVBQUFBQUFBQUFBSUFBQUJwWkFBQUJBQUVBQVFBQUFBPQAYIHBhcnF1ZXQtY3BwLWFycm93IHZlcnNpb24gMjUuMC4xGSwcAAAcAAAAfgUAAFBBUjE=',
};

test('R16 P2-2: data files are decoded for the names they hold: gzip, zip, UTF-16, Parquet pages, SQLite records across overflow pages; what cannot be opened is reported', async () => {
  const want = 'C:/design/screens/home.png';
  const has = (r, s = want) => r.text.includes(s);
  assert.ok(has(decodeDataBuffer(zlib.gzipSync(JSON.stringify({ src: want })))), 'gzip');
  assert.ok(has(decodeDataBuffer(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(JSON.stringify({ src: want }), 'utf16le')]))), 'UTF-16LE with a byte-order mark');
  assert.ok(has(decodeDataBuffer(Buffer.from(JSON.stringify({ src: want }), 'utf16le'))), 'UTF-16LE without one');
  const be = Buffer.from(JSON.stringify({ src: want }), 'utf16le');
  be.swap16();
  assert.ok(has(decodeDataBuffer(Buffer.concat([Buffer.from([0xfe, 0xff]), be]))), 'UTF-16BE');
  for (const [codec, b64] of Object.entries(PARQUET)) {
    if (codec === 'zstd' && typeof zlib.zstdDecompressSync !== 'function') continue;
    const raw = Buffer.from(b64, 'base64');
    assert.ok(!raw.includes('../design/home.png'), `Parquet ${codec} fixture keeps the name compressed`);
    const r = decodeDataBuffer(raw);
    assert.equal(r.opaque, '', `Parquet ${codec} opens`);
    assert.ok(has(r, '../design/home.png'), `Parquet ${codec} pages are decompressed`);
  }
  assert.match(decodeDataBuffer(Buffer.from('\xfd7zXZ\0' + 'x'.repeat(64), 'latin1')).opaque, /xz/, 'xz cannot be opened');
  assert.match(decodeDataBuffer(Buffer.from('BZh91AY&SY' + 'x'.repeat(64), 'latin1')).opaque, /bzip2/, 'bzip2 cannot be opened');
  // A binary file of random bytes yields its paths, not megabytes of noise
  const noise = Buffer.alloc(4 * 1024 * 1024);
  for (let i = 0; i < noise.length; i++) noise[i] = (i * 2654435761) >>> 24;
  noise.write(want, 1234567, 'latin1');
  const fromNoise = decodeDataBuffer(noise);
  assert.ok(has(fromNoise), 'a path inside binary data');
  assert.ok(fromNoise.text.length < noise.length / 2, 'binary noise is not copied out');
  if (sqlite) {
    await withWork('vg-r16-p22s-', async (work) => {
      const db = new sqlite.DatabaseSync(join(work, 'screens.db'));
      db.exec('create table t(id text, pre text, path text, post text)');
      const ins = db.prepare('insert into t values (?, ?, ?, ?)');
      // Records just over a page, so the path is split between the page and its overflow page for some lengths
      for (let L = 380; L < 500; L += 3) ins.run('home', 'p'.repeat(L), `${want}#${L}`, 'x'.repeat(4090 - (13 + L + want.length + 4)));
      db.close();
      const { readFileSync } = await import('node:fs');
      const r = decodeDataBuffer(readFileSync(join(work, 'screens.db')));
      assert.equal(r.opaque, '');
      for (let L = 380; L < 500; L += 3) assert.ok(r.text.includes(`${want}#${L}`), `record ${L} is read whole`);
      // Rows still only in the write-ahead log (not checkpointed into the database file)
      const wal = new sqlite.DatabaseSync(join(work, 'wal.db'));
      wal.exec('pragma journal_mode=wal; pragma wal_autocheckpoint=0; create table t(path text)');
      wal.exec("pragma wal_checkpoint(truncate); insert into t values ('../design/home.png')");
      const main = readFileSync(join(work, 'wal.db'));
      assert.ok(!has(decodeDataBuffer(main), '../design/home.png'));
      assert.ok(has(decodeDataBuffer(main, readFileSync(join(work, 'wal.db-wal'))), '../design/home.png'), 'write-ahead log pages are read');
      wal.close();
    });
  }
});

test('R16 P2-2: sources named through joined paths, pathlib chains, name constants, gzip, zip, SQLite, Parquet, deep globs and UTF-16 data are tracked', async () => {
  await withWork('vg-r16-p22-', async (work) => {
    const cfg = cfgFor(work);
    // The source sits next to the case folders, outside each command's working folder
    mkdirSync(join(work, 'design'), { recursive: true });
    const src = join(work, 'design', 'home.png');
    writeFileSync(src, makePng(1920, 1080, 3));
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    const json = JSON.stringify({ src: fwd(src) });
    const cases = [
      ['E1-os-path-join', (w) => {
        mkdirSync(join(w, 'qc', 'configs'), { recursive: true });
        writeFileSync(join(w, 'qc', 'configs', 'home.json'), json);
        return pixelLoop(["src_path = json.load(open(os.path.join('qc', 'configs', 'home.json')))['src']"]);
      }],
      ['E2-pathlib-chain', (w) => {
        mkdirSync(join(w, 'qc', 'configs'), { recursive: true });
        writeFileSync(join(w, 'qc', 'configs', 'home.json'), json);
        return pixelLoop(["src_path = json.loads((Path('qc') / 'configs' / 'home.json').read_text())['src']"], 'import json, os\nfrom pathlib import Path');
      }],
      ['E2b-dirname-concat', (w) => {
        mkdirSync(join(w, 'qc'), { recursive: true });
        writeFileSync(join(w, 'qc', 'home.json'), json);
        return pixelLoop(["src_path = json.load(open(os.path.dirname(os.path.abspath(__file__)) + '/qc/home.json'))['src']"]);
      }],
      ['E3-name-constant', (w) => {
        writeFileSync(join(w, 'screens.lst'), `${fwd(src)}\n`);
        return pixelLoop(["MANIFEST = 'screens.lst'", 'src_path = open(MANIFEST).read().split()[0]']);
      }],
      ['E4-gzip', (w) => {
        writeFileSync(join(w, 'manifest.json.gz'), zlib.gzipSync(JSON.stringify({ screens: [{ id: 'home', path: fwd(src) }] })));
        return pixelLoop(["m = json.load(gzip.open('manifest.json.gz'))", "src_path = m['screens'][0]['path']"], 'import gzip, json, os');
      }],
      ['E6-parquet', (w) => {
        writeFileSync(join(w, 'screens.parquet'), Buffer.from(PARQUET.gzip, 'base64'));
        return pixelLoop(["df = pd.read_parquet('screens.parquet')", "src_path = df.loc[df['id'] == 'home', 'path'].iloc[0]"], 'import os\nimport pandas as pd');
      }],
      ['E8-deep-glob', (w) => {
        mkdirSync(join(w, 'runs', '2026', '12', '11', 'exp1', 'a', 'b'), { recursive: true });
        writeFileSync(join(w, 'runs', '2026', '12', '11', 'exp1', 'a', 'b', 'sources.json'), json);
        return pixelLoop(["f = glob.glob('runs/**/sources.json', recursive=True)[0]", "src_path = json.load(open(f))['src']"]);
      }],
      ['E10-utf16', (w) => {
        writeFileSync(join(w, 'sources.json'), Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(json, 'utf16le')]));
        return pixelLoop(["src_path = json.load(open('sources.json', encoding='utf-16'))['src']"]);
      }],
      ['E12-file-url', (w) => {
        writeFileSync(join(w, 'manifest.json'), JSON.stringify({ url: `file:///${fwd(src)}` }));
        return pixelLoop(["u = json.load(open('manifest.json'))['url']", 'src_path = url2pathname(urlparse(u).path)'], 'import json, os\nfrom urllib.parse import urlparse\nfrom urllib.request import url2pathname');
      }],
    ];
    if (sqlite) {
      cases.push(['E5-sqlite', (w) => {
        const db = new sqlite.DatabaseSync(join(w, 'screens.db'));
        db.exec('create table screens(id text, path text)');
        db.prepare('insert into screens values (?, ?)').run('home', fwd(src));
        db.close();
        return pixelLoop(["db = sqlite3.connect('screens.db')", "src_path = db.execute('select path from screens where id = ?', ('home',)).fetchone()[0]"], 'import os, sqlite3');
      }]);
    }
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
        const r = read(cfg, sid, w, out);
        assert.equal(r.code, 2, `${sid}: MUST be blocked`);
        assert.match(reason(r), /home\.png" \(1920x1080\)/, `${sid}: the source itself is named`);
      }
    });
  });
});

test('R16 P2-2: an image job that reads a data file visual-guard cannot open is blocked with that reason; a chart over a gzip file is not', async () => {
  await withWork('vg-r16-p22u-', async (work) => {
    const cfg = cfgFor(work);
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    const xz = Buffer.from('\xfd7zXZ\0\0\x04\xe6\xd6\xb4\x46' + 'q'.repeat(80), 'latin1');
    const cases = [
      ['xz-manifest', (w) => {
        mkdirSync(join(w, 'shots'), { recursive: true });
        writeFileSync(join(w, 'manifest.json.xz'), xz);
        return pixelLoop(["src_path = json.load(lzma.open('manifest.json.xz'))['src']"], 'import json, lzma, os');
      }, 2],
      ['gz-chart', (w) => {
        writeFileSync(join(w, 'rows.csv.gz'), zlib.gzipSync('a,b\n1,2\n'));
        return ["import gzip, os", "import matplotlib", "matplotlib.use('Agg')", 'import matplotlib.pyplot as plt', "rows = gzip.open('rows.csv.gz', 'rt').read().split()", 'fig, ax = plt.subplots(figsize=(4.8, 2.7), dpi=100)', "ax.bar(['a', 'b'], [1, len(rows)])", "os.makedirs('qc', exist_ok=True)", "fig.savefig('qc/out.png')"].join('\n');
      }, 0],
    ];
    await withFakeTemp(join(work, 'emptytemp'), async () => {
      for (const [sid, make, want] of cases) {
        const w = join(work, sid);
        mkdirSync(join(w, 'qc'), { recursive: true });
        writeFileSync(join(w, 'job.py'), make(w));
        assert.equal(pre(cfg, sid, w, 'python job.py').code, 0, `${sid}: allowed at PreToolUse`);
        writeFileSync(join(w, 'qc', 'out.png'), makePng(480, 270, 8));
        post(cfg, sid, w, 'python job.py');
        const r = read(cfg, sid, w, join(w, 'qc', 'out.png'));
        assert.equal(r.code, want, sid);
        if (want) assert.match(reason(r), /cannot open/, `${sid}: the reason names the unopened file`);
      }
    });
  });
});

test('R16 P2-3: Python server launch forms (.exe, py -3, -u, -X, Start-Process argument lists, pythonw) are static servers whose page captures stay readable', async () => {
  await withWork('vg-r16-p23-', async (work) => {
    const cfg = cfgFor(work);
    const setup = (name) => {
      const w = join(work, name);
      mkdirSync(join(w, 'shots'), { recursive: true });
      writeFileSync(join(w, 'shots', 'home.png'), makePng(1920, 1080, 5));
      writeFileSync(join(w, 'index.html'), '<!doctype html><html><body><h1>Dashboard</h1><p>Orders: 42</p></body></html>');
      return w;
    };
    const servers = [
      ['H1', 'Bash', 'python.exe -m http.server 8792 > srv.log 2>&1 &'],
      ['H2', 'Bash', 'py -3 -m http.server 8792 > srv.log 2>&1 &'],
      ['H3', 'Bash', 'python -u -m http.server 8792 > srv.log 2>&1 &'],
      ['H4', 'Bash', 'python -X utf8 -m http.server 8792 > srv.log 2>&1 &'],
      ['H5', 'PowerShell', "Start-Process python.exe -ArgumentList '-m','http.server','8792' -WindowStyle Hidden"],
      ['H6', 'PowerShell', "Start-Process py -ArgumentList '-3','-m','http.server','8792' -WindowStyle Hidden"],
      ['V1', 'PowerShell', "Start-Process pythonw -ArgumentList '-m','http.server','8792' -RedirectStandardError srv.err -WindowStyle Hidden"],
    ];
    for (const [sid, tool, cmd] of servers) {
      const w = setup(sid);
      assert.equal(pre(cfg, sid, w, cmd, tool).code, 0, `${sid}: launch allowed`);
      post(cfg, sid, w, cmd, { tool });
    }
    await sleep(2300);
    for (const [sid] of servers) {
      const w = join(work, sid);
      const cap = `${CHROME} --headless=new --window-size=960,540 --screenshot="${fwd(join(w, 'page.png'))}" "http://127.0.0.1:8792/"`;
      assert.equal(pre(cfg, sid, w, cap).code, 0, `${sid}: capture allowed`);
      writeFileSync(join(w, 'page.png'), makePng(960, 540, 6));
      post(cfg, sid, w, cap);
      assert.equal(read(cfg, sid, w, join(w, 'page.png')).code, 0, `${sid}: a capture of a media-free page served by a static server is no proxy`);
    }
  });
});

test('R16 P3: "We can cut 2.4 from this." approves a release; a check still owed before shipping and an offer to open the PR do not', async () => {
  await withWork('vg-r16-p3-', async (work) => {
    const cfg = cfgFor(work, { maxStopBlocks: 1000 });
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(1920, 1080, 1));
    const cases = [
      ['We can cut 2.4 from this.', 2],
      ['Cut 2.4 from main.', 2],
      ['Someone needs to look at the slices before this goes out.', 0],
      ['Let me know if you want me to open the PR.', 0],
      ["I'll open a PR for the docs change.", 0],
      ['We can cut 2.4 MB from the bundle.', 0],
      ['Approved — merge it in.', 2],
      ['Merge it before this goes stale.', 2],
    ];
    for (const [i, [text, want]] of cases.entries()) {
      const sid = `p3-${i}`;
      assert.equal(read(cfg, sid, work, big).code, 2, 'the oversized image is blocked');
      assert.equal(stop(cfg, sid, work, text).code, want, text);
    }
  });
});
