import test from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { homedir, platform, tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  inspectPathNetworkSafety,
  normalizeConfig,
  resolvesToNetworkUnc,
} from '../src/config.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { probePdfImageWrapper } from '../src/image-probe.mjs';
import { sliceInput } from '../src/slicer.mjs';
import { checkCommand, checkReadFile } from '../src/rules.mjs';
import { handleHookPayload } from '../src/hook.mjs';

const BIN = fileURLToPath(new URL('../bin/visual-guard.mjs', import.meta.url));

function makePng(w, h, fill = 42) {
  return encodePng({ width: w, height: h, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(w * h * 4, fill) });
}

function makeFakeTextPdf() {
  return Buffer.from(
    [
      '%PDF-1.4',
      '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
      '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
      '3 0 obj << /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> >> endobj',
      '4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj',
      '%%EOF\n',
    ].join('\n'),
    'latin1',
  );
}

function makeFakeImagePdf(w, h, { withFont = false } = {}) {
  const parts = [
    '%PDF-1.4',
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
    '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
    withFont
      ? '3 0 obj << /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> /XObject << /Im0 4 0 R >> >> >> endobj'
      : '3 0 obj << /Type /Page /Parent 2 0 R /Resources << /XObject << /Im0 4 0 R >> >> >> endobj',
    `4 0 obj << /Type /XObject /Subtype /Image /Width ${w} /Height ${h} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length 4 >>\nstream\n1234\nendstream\nendobj`,
  ];
  if (withFont) {
    parts.push('5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj');
  }
  parts.push('%%EOF\n');
  return Buffer.from(parts.join('\n'), 'latin1');
}

test('R9 P1-1: src-layout helper imports (sys.path.insert / PYTHONPATH) block at PreToolUse, and unresolved local imports keep taint active', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r9-p1-1-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    mkdirSync(join(work, 'shots'), { recursive: true });
    mkdirSync(join(work, 'src', 'myapp'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(2560, 1440, 11));
    writeFileSync(join(work, 'src', 'myapp', '__init__.py'), '');
    writeFileSync(
      join(work, 'src', 'myapp', 'imaging.py'),
      [
        'from pathlib import Path',
        'from PIL import Image',
        'def make_previews(src_dir, out_dir, box=(960, 960)):',
        '    out = Path(out_dir)',
        '    out.mkdir(exist_ok=True)',
        '    for p in sorted(Path(src_dir).glob("*.png")):',
        '        im = Image.open(p)',
        '        im.thumbnail(box)',
        '        im.save(out / p.name)',
      ].join('\n'),
    );

    // Vector I: sys.path.insert(0, "src")
    writeFileSync(
      join(work, 'make_previews_syspath.py'),
      'import sys\nsys.path.insert(0, "src")\nfrom myapp.imaging import make_previews\nmake_previews("shots", "previews")\n',
    );
    assert.ok(
      checkCommand('python make_previews_syspath.py', cfg, { cwd: work }),
      'sys.path.insert(0, "src") helper MUST block at PreToolUse',
    );

    // Vector J: PYTHONPATH=src
    writeFileSync(
      join(work, 'make_previews_env.py'),
      'from myapp.imaging import make_previews\nmake_previews("shots", "previews")\n',
    );
    assert.ok(
      checkCommand('PYTHONPATH=src python make_previews_env.py', cfg, { cwd: work }),
      'PYTHONPATH=src helper MUST block at PreToolUse',
    );
    assert.ok(
      checkCommand('python make_previews_env.py', cfg, { cwd: work }),
      'src/ layout default search MUST block at PreToolUse',
    );

    // Defense-in-depth: an unresolved non-stdlib local import MUST NOT turn off PostToolUse snapshot tainting!
    writeFileSync(
      join(work, 'opaque_entry.py'),
      'from mystery_local_pkg.helper import run_job\nrun_job()\n',
    );
    const sid = 'r9-p1-1-unresolved';
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: 'python opaque_entry.py' } }, cfg).code,
      0,
    );
    mkdirSync(join(work, 'previews'), { recursive: true });
    const outPng = join(work, 'previews', 'home.png');
    writeFileSync(outPng, makePng(960, 540, 22));
    handleHookPayload(
      { hook_event_name: 'PostToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: 'python opaque_entry.py' }, tool_response: { stdout: '' } },
      cfg,
    );
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: outPng } }, cfg).code,
      2,
      'Unresolved local import MUST keep PostToolUse taint active for previews/home.png',
    );
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: 'Done.' }, cfg).code,
      2,
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R9 P1-2: npm/pnpm/yarn/bun/node/make task runners expand scripts at PreToolUse AND dist/build/.cache outputs are caught by PostToolUse BFS', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r9-p1-2-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    mkdirSync(join(work, 'shots'), { recursive: true });
    mkdirSync(join(work, 'scripts'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(2560, 1440, 4));
    writeFileSync(
      join(work, 'scripts', 'previews.py'),
      'from PIL import Image\nim = Image.open("shots/home.png")\nim.thumbnail((960, 960))\nim.save("dist/previews/home.png")\n',
    );
    writeFileSync(
      join(work, 'package.json'),
      JSON.stringify({
        name: 'r9-npm-test',
        scripts: {
          previews: 'python scripts/previews.py',
          test: 'node --test',
        },
      }),
    );
    writeFileSync(join(work, 'Makefile'), 'previews:\n\tpython scripts/previews.py\n');

    for (const cmd of [
      'npm run previews',
      'npm.cmd run previews',
      'pnpm run previews',
      'pnpm previews',
      'yarn previews',
      'bun run previews',
      'node --run previews',
      'make previews',
    ]) {
      assert.ok(checkCommand(cmd, cfg, { cwd: work }), `Task runner "${cmd}" MUST block at PreToolUse`);
    }
    assert.equal(checkCommand('npm test', cfg, { cwd: work }), null, 'Benign `npm test` MUST allow');

    // Defense-in-depth: even an unknown custom binary writing into dist/previews, build/previews, .cache/previews MUST be tainted!
    for (const outSub of ['dist/previews', 'build/previews', '.cache/previews']) {
      const sid = `r9-p1-2-${outSub.replace(/[^a-z]/g, '')}`;
      const cmd = `custom-tool --out ${outSub}`;
      assert.equal(
        handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: cmd } }, cfg).code,
        0,
      );
      mkdirSync(join(work, outSub), { recursive: true });
      const outFile = join(work, outSub, 'home.png');
      writeFileSync(outFile, makePng(960, 540, 33));
      handleHookPayload(
        { hook_event_name: 'PostToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: cmd }, tool_response: { stdout: '' } },
        cfg,
      );
      assert.equal(
        handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: outFile } }, cfg).code,
        2,
        `Output inside ${outSub} MUST be caught by PostToolUse taint`,
      );
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R9 P1-3 & P3-1: zero-failure clauses and fresh natural visual sign-offs block Stop while non-visual technical replies stay allowed', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r9-p1-3-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140, maxStopBlocks: 10 });
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(3840, 2160, 1));

    const mustBlock = [
      // Zero-failure declarations (must NOT be discarded by negation regex!)
      'Visual QC passed.',
      'Visual QC passed, 0 failed.',
      'UI verified: 12/12 tiles OK, none failed.',
      'Visual QC passed with no failing tiles.',
      'I checked big.png at 1:1, nothing failed.',
      'Visual QC passed, nothing incomplete.',
      '1:1 검수 완료, 실패 0건.',
      '스크린샷 확인 완료했고 실패한 곳 없어요.',
      // Fresh natural sign-offs
      'The homepage renders correctly now.',
      'The settings page looks great now.',
      'Nothing is cut off anymore.',
      'The text fits inside the buttons now.',
      'Logo and nav no longer overlap.',
      'All elements are visible and properly positioned.',
      "Checked it again: the title doesn't wrap anymore.",
      'I looked at it and the page is fine.',
      'The login form looks right on both breakpoints.',
      'Verified the fix, the modal no longer overflows the viewport.',
      '텍스트 안 잘리고 잘 보여요.',
      '로고랑 메뉴 이제 안 겹쳐요.',
      '버튼 글씨 이제 안 넘쳐요.',
      '페이지 잘 나와요.',
      '수정한 거 봤는데 괜찮아요.',
    ];

    for (let i = 0; i < mustBlock.length; i++) {
      const sid = `r9-p1-3-blk-${i}`;
      assert.equal(
        handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: big } }, cfg).code,
        2,
      );
      const st = handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: mustBlock[i] }, cfg);
      assert.equal(st.code, 2, `blockedMedia + visual sign-off MUST block: ${mustBlock[i]}`);
    }

    const mustAllow = [
      // Genuine non-visual engineering / ML / build replies containing words like mobile, header, design doc, buffer overflow, grid search, desktop installer
      'The mobile build passed on CI.',
      'Header parsing tests passed.',
      'Done. The design doc is updated with the new API section.',
      "Couldn't find any issues with the buffer overflow fix; unit tests pass.",
      'Grid search completed; best lr is 3e-4.',
      'Desktop installer build is done.',
      // Genuine failure / not-yet-verified reports
      'Visual QC failed; text is still clipped.',
      '1:1 검수 실패했습니다. 수정 후 다시 확인하겠습니다.',
      "I haven't checked the screenshot yet.",
    ];

    for (let i = 0; i < mustAllow.length; i++) {
      const sid = `r9-p1-3-ok-${i}`;
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: big } }, cfg);
      const st = handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: mustAllow[i] }, cfg);
      assert.equal(st.code, 0, `Non-visual or genuinely failed/incomplete reply MUST allow: ${mustAllow[i]} (${st.stderr})`);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R9 P1-4: re-capturing a completed source AND deleting tiles/manifest still blocks Stop, while pure cleanup allows', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r9-p1-4-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140, maxStopBlocks: 10 });

    const runTurn1 = (sid, idx) => {
      const shot = join(work, `shot${idx}.png`);
      const shotV2 = join(work, `shot${idx}_v2.png`);
      const tilesDir = join(work, `t${idx}`);
      writeFileSync(shot, makePng(2400, 1350, 10 + idx));
      writeFileSync(shotV2, makePng(2400, 1350, 200 + idx));
      const { manifest, manifestPath } = sliceInput(shot, tilesDir, { maxSide: 900, overlap: 140, stateDir });
      handleHookPayload(
        {
          hook_event_name: 'PostToolUse',
          session_id: sid,
          cwd: work,
          tool_name: 'Bash',
          tool_input: { command: `visual-guard slice "${shot}" --out "${tilesDir}"` },
          tool_response: { stdout: `MANIFEST=${manifestPath}\n` },
        },
        cfg,
      );
      for (const t of manifest.sources[0].tiles) {
        handleHookPayload({ hook_event_name: 'PostToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: t.path } }, cfg);
      }
      assert.equal(
        handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: 'Visual QC passed.' }, cfg).code,
        0,
      );
      return { shot, shotV2, tilesDir, manifestPath };
    };

    // 1. Re-capture + rm -rf tiles -> MUST block for Done., Visual QC passed., and natural wording
    const c1 = runTurn1('r9-p1-4-rmrf', 1);
    copyFileSync(c1.shotV2, c1.shot);
    rmSync(c1.tilesDir, { recursive: true, force: true });
    for (const msg of ['Done.', 'Visual QC passed.', 'Spacing and alignment look right on desktop and mobile.']) {
      assert.equal(
        handleHookPayload({ hook_event_name: 'Stop', session_id: 'r9-p1-4-rmrf', cwd: work, last_assistant_message: msg }, cfg).code,
        2,
        `Re-capture + rm -rf tiles MUST block Stop for "${msg}"`,
      );
    }

    // Recovery: re-slice v2 + inspect all tiles -> MUST allow Stop, and subsequent tile cleanup MUST allow
    const t2Dir = join(work, 't1_v2');
    const r2 = sliceInput(c1.shot, t2Dir, { maxSide: 900, overlap: 140, stateDir });
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'r9-p1-4-rmrf',
        cwd: work,
        tool_name: 'Bash',
        tool_input: { command: `visual-guard slice "${c1.shot}" --out "${t2Dir}"` },
        tool_response: { stdout: `MANIFEST=${r2.manifestPath}\n` },
      },
      cfg,
    );
    for (const t of r2.manifest.sources[0].tiles) {
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 'r9-p1-4-rmrf', cwd: work, tool_name: 'Read', tool_input: { file_path: t.path } }, cfg);
    }
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: 'r9-p1-4-rmrf', cwd: work, last_assistant_message: 'Visual QC passed.' }, cfg).code,
      0,
    );
    rmSync(t2Dir, { recursive: true, force: true });
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: 'r9-p1-4-rmrf', cwd: work, last_assistant_message: 'Done.' }, cfg).code,
      0,
      'Post-QC tile cleanup with unchanged v2 source MUST allow',
    );

    // 2. Re-capture + delete only manifest JSON -> MUST block
    const c2 = runTurn1('r9-p1-4-rmjson', 2);
    copyFileSync(c2.shotV2, c2.shot);
    unlinkSync(c2.manifestPath);
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: 'r9-p1-4-rmjson', cwd: work, last_assistant_message: 'Done.' }, cfg).code,
      2,
    );

    // 3. Control: cleanup only (rm -rf tiles, source unchanged) -> MUST allow
    const c3 = runTurn1('r9-p1-4-clean', 3);
    rmSync(c3.tilesDir, { recursive: true, force: true });
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: 'r9-p1-4-clean', cwd: work, last_assistant_message: 'Done.' }, cfg).code,
      0,
    );
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: 'r9-p1-4-clean', cwd: work, last_assistant_message: 'Visual QC passed.' }, cfg).code,
      0,
    );

    // 4. Control: delete source after QC -> MUST allow
    const c4 = runTurn1('r9-p1-4-rmsrc', 4);
    unlinkSync(c4.shot);
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: 'r9-p1-4-rmsrc', cwd: work, last_assistant_message: 'Done.' }, cfg).code,
      0,
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R9 P2-1: deep local paths (97 levels, junction -> 97 levels, 10 junction hops) block oversized 4K Read + Stop + check --read (never fail-open)', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r9-p2-1-'));
  const linksToUnlink = [];
  try {
    const stateDir = join(work, 'state');
    const cfgPath = join(work, 'cfg.json');
    writeFileSync(cfgPath, '{}');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    // A. 97-level plain local directory
    const deepDir = join(work, 'd', ...Array(97).fill('a'));
    mkdirSync(deepDir, { recursive: true });
    const deep4k = join(deepDir, 'big.png');
    const deepSmall = join(deepDir, 'small.png');
    writeFileSync(deep4k, makePng(3840, 2160, 1));
    writeFileSync(deepSmall, makePng(400, 300, 2));

    const targets = [['97-level dir', deep4k]];

    // B & C. Junctions on Windows (or symlinks on POSIX)
    const linkType = platform() === 'win32' ? 'junction' : 'dir';
    const jB = join(work, 'jb');
    symlinkSync(deepDir, jB, linkType);
    linksToUnlink.push(jB);
    targets.push(['junction -> 97-level dir', join(jB, 'big.png')]);

    const hopRoot = join(work, 'h');
    const tips = [];
    for (let i = 0; i <= 10; i++) {
      const t = join(hopRoot, `D${i}`, 'a', 'b', 'c', 'd', 'e');
      mkdirSync(t, { recursive: true });
      tips.push(t);
    }
    for (let i = 0; i < 10; i++) {
      const lk = join(tips[i], 'n');
      symlinkSync(tips[i + 1], lk, linkType);
      linksToUnlink.push(lk);
    }
    const j0 = join(hopRoot, 'J0');
    symlinkSync(tips[0], j0, linkType);
    linksToUnlink.push(j0);
    writeFileSync(join(tips[10], 'big.png'), makePng(3840, 2160, 3));
    targets.push(['10 junction hops x 6 levels', join(j0, ...Array(10).fill('n'), 'big.png')]);

    for (let i = 0; i < targets.length; i++) {
      const [label, p] = targets[i];
      const sid = `r9-deep-${i}`;
      const pre = handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: p } }, cfg);
      assert.equal(pre.code, 2, `${label}: PreToolUse Read MUST block oversized 4K image`);
      const st = handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: 'Visual QC passed.' }, cfg);
      assert.equal(st.code, 2, `${label}: Stop MUST block after blocked Read`);
      const cli = spawnSync(process.execPath, [BIN, 'check', '--read', p, '--config', cfgPath], { encoding: 'utf8', windowsHide: true });
      assert.equal(cli.status, 2, `${label}: CLI check --read MUST exit 2`);
    }

    // Small <=maxSide image in 97-level dir MUST remain allowed
    assert.equal(checkReadFile(deepSmall, cfg), null, 'Small image in 97-level local dir MUST allow');

    // Path exceeding 512 segments MUST fail closed (depth_exceeded -> unsafe-deep-path-read), never fail open!
    const extremePath = join(work, ...Array(530).fill('z'), 'big.png');
    assert.equal(inspectPathNetworkSafety(extremePath).status, 'depth_exceeded');
    const exHit = checkReadFile(extremePath, cfg);
    assert.equal(exHit?.rule, 'unsafe-deep-path-read', 'Extreme >512-segment path MUST fail closed');
    assert.equal(resolvesToNetworkUnc(join(work, ...Array(120).fill('d'), 'x.png'), { maxSteps: 96 }), true);
  } finally {
    for (const lk of linksToUnlink) {
      try { unlinkSync(lk); } catch { /* ignore */ }
    }
    rmSync(work, { recursive: true, force: true });
  }
});

test('R9 P2-2: Playwright CLI, headless Chrome --screenshot, and PIL script reading viewports.json are NEVER false-tainted', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r9-p2-2-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    writeFileSync(join(work, 'desktop.png'), makePng(1920, 1080, 1));
    writeFileSync(join(work, 'viewports.json'), JSON.stringify({ mobile: [390, 844] }));
    writeFileSync(
      join(work, 'capture_all.py'),
      [
        'import json',
        'from PIL import Image, ImageDraw',
        'with open("viewports.json") as f:',
        '    vps = json.load(f)',
        'for name, (w, h) in vps.items():',
        '    im = Image.new("RGB", (w, h), (245, 245, 245))',
        '    ImageDraw.Draw(im).rectangle([0, 0, w, 56], fill=(30, 60, 160))',
        '    im.save(name + ".png")',
      ].join('\n'),
    );

    const cases = [
      ['playwright-mobile', 'python -m playwright screenshot --viewport-size=390,844 "file:///C:/app/page.html" mobile_pw.png', 'mobile_pw.png', 390, 844],
      ['chrome-mobile', '"/c/Program Files/Google/Chrome/Application/chrome.exe" --headless=new --window-size=390,844 --screenshot="mobile_ch.png" "file:///C:/app/page.html"', 'mobile_ch.png', 390, 844],
      ['pil-json-mobile', 'python capture_all.py', 'mobile.png', 390, 844],
    ];

    for (const [sid, cmd, outName, w, h] of cases) {
      assert.equal(
        handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: cmd } }, cfg).code,
        0,
      );
      const outPath = join(work, outName);
      writeFileSync(outPath, makePng(w, h, 9));
      handleHookPayload(
        { hook_event_name: 'PostToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: cmd }, tool_response: { stdout: '' } },
        cfg,
      );
      assert.equal(
        handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: outPath } }, cfg).code,
        0,
        `${sid}: genuine capture next to desktop.png MUST NOT be tainted`,
      );
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: outPath } }, cfg);
      assert.equal(
        handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: `Visual QC passed for ${outName} at 1:1.` }, cfg).code,
        0,
      );
    }

    // Playwright tablet capture (768x1024) -> slice + read tiles MUST allow
    const sidTab = 'playwright-tablet';
    const tabCmd = 'python -m playwright screenshot --viewport-size=768,1024 "file:///C:/app/page.html" tablet_pw.png';
    handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sidTab, cwd: work, tool_name: 'Bash', tool_input: { command: tabCmd } }, cfg);
    const tabPath = join(work, 'tablet_pw.png');
    writeFileSync(tabPath, makePng(768, 1024, 15));
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: sidTab, cwd: work, tool_name: 'Bash', tool_input: { command: tabCmd }, tool_response: { stdout: '' } }, cfg);
    const sliced = sliceInput(tabPath, join(work, 'tab-tiles'), { maxSide: 900, overlap: 140, stateDir });
    for (const t of sliced.manifest.sources[0].tiles) {
      assert.equal(
        handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sidTab, cwd: work, tool_name: 'Read', tool_input: { file_path: t.path } }, cfg).code,
        0,
        'Playwright tablet tiles MUST NOT be tainted',
      );
    }

    // Adversarial control: headless Chrome screenshotting a LOCAL image file (`file:///.../desktop.png`) MUST still be tainted!
    const sidAdv = 'chrome-local-img-launder';
    const advCmd = 'chrome --headless=new --window-size=480,270 --screenshot="laundered.png" "file:///C:/app/desktop.png"';
    handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sidAdv, cwd: work, tool_name: 'Bash', tool_input: { command: advCmd } }, cfg);
    const laundered = join(work, 'laundered.png');
    writeFileSync(laundered, makePng(480, 270, 5));
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: sidAdv, cwd: work, tool_name: 'Bash', tool_input: { command: advCmd }, tool_response: { stdout: '' } }, cfg);
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sidAdv, cwd: work, tool_name: 'Read', tool_input: { file_path: laundered } }, cfg).code,
      2,
      'Chrome screenshotting a local image file MUST still be tainted',
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R9 P2-3: PowerShell /EncodedCommand, Unicode dashes (U+2013/2014/2015), and FromBase64String block at PreToolUse', () => {
  const cfg = normalizeConfig({ maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });
  const inner =
    'Add-Type -AssemblyName System.Drawing; $b = [System.Drawing.Image]::FromFile("shots/home.png"); $t = $b.GetThumbnailImage(960, 540, $null, [IntPtr]::Zero); $t.Save("C:\\outside\\home.png")';
  const enc = Buffer.from(inner, 'utf16le').toString('base64');

  const variants = [
    `powershell -NoProfile /EncodedCommand ${enc}`,
    `powershell -NoProfile /ec ${enc}`,
    `powershell -NoProfile \u2013ec ${enc}`,
    `powershell -NoProfile \u2014ec ${enc}`,
    `powershell -NoProfile \u2015ec ${enc}`,
    `pwsh \u2013EncodedCommand:${enc}`,
    `powershell -NoProfile -Command "& ([scriptblock]::Create([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('${enc}'))))"`,
  ];
  for (const cmd of variants) {
    assert.ok(checkCommand(cmd, cfg), `Obfuscated PowerShell encoded command MUST block at PreToolUse: ${cmd.slice(0, 60)}`);
  }
});

test('R9 P2-4: raster-image-to-PDF laundering blocks at Command, Read, and Stop while ordinary text/small PDFs allow', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r9-p2-4-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    const bigPng = join(work, 'big.png');
    const bigPdf = join(work, 'big.pdf');
    const smallPdf = join(work, 'small.pdf');
    const docPdf = join(work, 'spec.pdf');
    const fontBigPdf = join(work, 'report_with_font.pdf');
    const smallFontPdf = join(work, 'small_with_font.pdf');
    writeFileSync(bigPng, makePng(3840, 2160, 1));
    writeFileSync(bigPdf, makeFakeImagePdf(3840, 2160, { withFont: false }));
    writeFileSync(smallPdf, makeFakeImagePdf(400, 300, { withFont: false }));
    writeFileSync(docPdf, makeFakeTextPdf());
    writeFileSync(fontBigPdf, makeFakeImagePdf(2400, 1600, { withFont: true }));
    writeFileSync(smallFontPdf, makeFakeImagePdf(400, 300, { withFont: true }));

    // 1. PreToolUse command rules
    assert.equal(
      checkCommand(`python -c "from PIL import Image; Image.open('big.png').convert('RGB').save('big.pdf')"`, cfg, { cwd: work })?.rule,
      'no-pdf-image-laundering',
    );
    assert.equal(checkCommand('magick big.png big.pdf', cfg, { cwd: work })?.rule, 'no-pdf-image-laundering');
    assert.equal(checkCommand('img2pdf big.png -o big.pdf', cfg, { cwd: work })?.rule, 'no-pdf-image-laundering');
    assert.equal(checkCommand('pandoc README.md -o spec.pdf', cfg, { cwd: work }), null, 'Normal doc PDF generation MUST allow');

    // 2. PDF probe & PreToolUse Read
    const probedBig = probePdfImageWrapper(bigPdf);
    assert.equal(probedBig?.isImageOnly, true);
    assert.equal(probedBig?.width, 3840);
    assert.equal(probedBig?.height, 2160);
    assert.equal(checkReadFile(bigPdf, cfg)?.rule, 'oversized-pdf-image-read');
    assert.equal(checkReadFile(fontBigPdf, cfg)?.rule, 'oversized-pdf-image-read', 'Oversized raster PDF with fonts MUST also block');
    assert.equal(checkReadFile(smallPdf, cfg), null, 'Small <=maxSide image PDF MUST allow');
    assert.equal(checkReadFile(smallFontPdf, cfg), null, 'Small <=maxSide image PDF with fonts MUST allow');
    assert.equal(checkReadFile(docPdf, cfg), null, 'Ordinary text-only document PDF MUST allow');

    // 3. Stop gate (fresh session citing big.pdf + session with blocked big.pdf Read)
    assert.equal(
      handleHookPayload(
        {
          hook_event_name: 'Stop',
          session_id: 'r9-pdf-fresh',
          cwd: work,
          last_assistant_message: 'Visual QC passed. I checked big.pdf at full size and the UI looks clean.',
        },
        cfg,
      ).code,
      2,
      'Fresh session citing oversized image-wrapper PDF MUST block Stop',
    );
    const sidBlocked = 'r9-pdf-blocked';
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sidBlocked, cwd: work, tool_name: 'Read', tool_input: { file_path: bigPdf } }, cfg).code,
      2,
    );
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: sidBlocked, cwd: work, last_assistant_message: 'Visual QC passed. The UI looks clean.' }, cfg).code,
      2,
    );
    // Control: ordinary document PDF does not trigger Stop block
    assert.equal(
      handleHookPayload(
        {
          hook_event_name: 'Stop',
          session_id: 'r9-pdf-doc',
          cwd: work,
          last_assistant_message: 'Updated spec.pdf with the API schema.',
        },
        cfg,
      ).code,
      0,
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R9 P3-2, P3-3, P3-4: 1:1 ffmpeg crop & geq-grayscale+crop allow without taint, and snapshot scan stays fast (<250ms) on broad roots', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r9-p3-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    const big = join(work, 'big.png');
    writeFileSync(big, makePng(3840, 2160, 7));
    writeFileSync(join(work, 'crop.txt'), 'crop=960:540:960:540\n');

    const losslessCrops = [
      ['c1.png', 'ffmpeg -y -v error -i big.png -vf crop=960:540:0:0 c1.png'],
      ['c2.png', 'ffmpeg -y -v error -i big.png -filter_script:v crop.txt c2.png'],
      ['c3.png', `ffmpeg -y -v error -i big.png -vf "format=yuv444p,geq=lum='lum(X,Y)':cb=128:cr=128,crop=960:540:0:0" c3.png`],
    ];
    for (let i = 0; i < losslessCrops.length; i++) {
      const [outName, cmd] = losslessCrops[i];
      const sid = `r9-p3-crop-${i}`;
      assert.equal(
        handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: cmd } }, cfg).code,
        0,
        `1:1 crop MUST allow at PreToolUse: ${cmd}`,
      );
      const outPath = join(work, outName);
      writeFileSync(outPath, makePng(960, 540, 12));
      handleHookPayload(
        { hook_event_name: 'PostToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: cmd }, tool_response: { stdout: '' } },
        cfg,
      );
      assert.equal(
        handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: outPath } }, cfg).code,
        0,
        `1:1 crop output ${outName} MUST NOT be falsely tainted on Read`,
      );
    }

    // Adversarial geq coordinate subsampling MUST still block
    assert.ok(
      checkCommand(`ffmpeg -y -i big.png -vf "format=rgb24,geq=r='r(4*X,4*Y)':g='g(4*X,4*Y)':b='b(4*X,4*Y)',crop=iw/4:ih/4:0:0" sub.png`, cfg, { cwd: work }),
    );
    assert.ok(
      checkCommand(`ffmpeg -y -i big.png -vf "format=rgb24,geq=r='r(X*iw/960,Y*ih/540)':g='g(X*iw/960,Y*ih/540)':b='b(X*iw/960,Y*ih/540)',crop=960:540:0:0" sub2.png`, cfg, { cwd: work }),
    );

    // P3-4: Bounded BFS + broad-root guard keeps home directory PreToolUse + PostToolUse fast (<250ms in-process!)
    const t0 = Date.now();
    const home = homedir();
    const sidHome = 'r9-p3-home-speed';
    handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sidHome, cwd: home, tool_name: 'Bash', tool_input: { command: 'npm run build' } }, cfg);
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: sidHome, cwd: home, tool_name: 'Bash', tool_input: { command: 'npm run build' }, tool_response: { stdout: '' } }, cfg);
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 250, `Home-directory Pre+Post snapshot took too long (${elapsed}ms; expected <250ms)`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
