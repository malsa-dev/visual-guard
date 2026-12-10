import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { normalizeConfig } from '../src/config.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { probePdfImageWrapper } from '../src/image-probe.mjs';
import { sliceInput } from '../src/slicer.mjs';
import { checkCommand, checkReadFile } from '../src/rules.mjs';
import { handleHookPayload } from '../src/hook.mjs';

function makePng(w, h, fill = 42) {
  return encodePng({ width: w, height: h, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(w * h * 4, fill) });
}

function makeTwoPagePaddedPdf(padBytes, imgW, imgH) {
  const head = [
    '%PDF-1.4',
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
    '2 0 obj << /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >> endobj',
    '3 0 obj << /Type /Page /Parent 2 0 R /Resources << /XObject << /Im0 4 0 R >> >> >> endobj',
    `4 0 obj << /Type /XObject /Subtype /Image /Width 960 /Height 960 /Length ${padBytes} >>\nstream\n`,
  ].join('\n');
  const mid = [
    '\nendstream\nendobj',
    '6 0 obj << /Type /Page /Parent 2 0 R /Resources << /XObject << /Im1 7 0 R >> >> >> endobj',
    `7 0 obj << /Type /XObject /Subtype /Image /Width ${imgW} /Height ${imgH} /Length ${padBytes} >>\nstream\n`,
  ].join('\n');
  const tail = '\nendstream\nendobj\n%%EOF\n';
  return Buffer.concat([
    Buffer.from(head, 'latin1'),
    Buffer.alloc(padBytes, 0x41),
    Buffer.from(mid, 'latin1'),
    Buffer.alloc(padBytes, 0x42),
    Buffer.from(tail, 'latin1'),
  ]);
}

test('R10 P1-A: inline matplotlib imshow+savefig blocks at PreToolUse and unknown inline writers stay tainted (not read-only), while pure plot() allows', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r10-p1a-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });
    mkdirSync(join(work, 'shots'), { recursive: true });
    mkdirSync(join(work, 'qc'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 7));

    // Inline matplotlib imshow + savefig (single and side-by-side subplots)
    const mplSingle = `python -c "import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt; from PIL import Image; plt.imshow(Image.open('shots/home.png')); plt.savefig('qc/home.png')"`;
    const mplSub = `python -c "import matplotlib.pyplot as plt; from PIL import Image; fig, ax = plt.subplots(1, 2); ax[0].imshow(Image.open('shots/home.png')); fig.savefig('qc/compare.png')"`;
    assert.equal(checkCommand(mplSingle, cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd');
    assert.equal(checkCommand(mplSub, cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd');

    // Control: pure data chart (`plt.plot` + `savefig`, no `imshow`) MUST allow at PreToolUse
    const pureChart = `python -c "import matplotlib.pyplot as plt; plt.plot([1,2,3],[4,5,6]); plt.savefig('chart.png')"`;
    assert.equal(checkCommand(pureChart, cfg, { cwd: work }), null);

    // Inline script using an unknown custom write function MUST NOT be skipped as read-only -> PostToolUse taint catches proxy!
    const sid = 'r10-p1a-taint';
    const customCmd = `python -c "from PIL import Image; im = Image.open('shots/home.png'); custom_export(im, 'qc/out.png')"`;
    handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: customCmd } }, cfg);
    const outPng = join(work, 'qc', 'out.png');
    writeFileSync(outPng, makePng(640, 480, 9));
    handleHookPayload(
      { hook_event_name: 'PostToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: customCmd }, tool_response: { stdout: '' } },
      cfg,
    );
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: outPng } }, cfg).code,
      2,
      'Custom inline writer MUST NOT be misclassified as read-only; output MUST be tainted',
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R10 P1-B & P3: monorepo workspaces, Makefile $(PYTHON), uv console scripts block; npm run build prod asset pipeline allows; 400-script fan-out stays fast (<500ms)', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r10-p1b-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    // Monorepo workspace setup
    writeFileSync(join(work, 'package.json'), JSON.stringify({ name: 'root', private: true, workspaces: ['packages/*'] }, null, 2));
    mkdirSync(join(work, 'packages', 'web', 'scripts'), { recursive: true });
    mkdirSync(join(work, 'packages', 'web', 'shots'), { recursive: true });
    writeFileSync(
      join(work, 'packages', 'web', 'package.json'),
      JSON.stringify({ name: 'web', version: '1.0.0', private: true, scripts: { previews: 'python scripts/previews.py' } }, null, 2),
    );
    writeFileSync(
      join(work, 'packages', 'web', 'scripts', 'previews.py'),
      'from PIL import Image\nim = Image.open("shots/home.png")\nim.thumbnail((960, 960))\nim.save("dist/previews/home.png")\n',
    );

    for (const cmd of [
      'npm -w web run previews',
      'npm run previews --workspace=web',
      'pnpm --filter web previews',
      'yarn workspace web previews',
    ]) {
      assert.equal(checkCommand(cmd, cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd', `Workspace runner MUST block: ${cmd}`);
    }

    // Makefile $(PYTHON) and pyproject.toml [project.scripts] (`uv run previews`)
    mkdirSync(join(work, 'tools'), { recursive: true });
    mkdirSync(join(work, 'src', 'myapp'), { recursive: true });
    writeFileSync(
      join(work, 'tools', 'previews.py'),
      'from PIL import Image\nim = Image.open("shots/home.png")\nim.thumbnail((960, 960))\nim.save("previews/home.png")\n',
    );
    writeFileSync(join(work, 'src', 'myapp', '__init__.py'), '');
    writeFileSync(
      join(work, 'src', 'myapp', 'previews.py'),
      'from PIL import Image\ndef main():\n    im = Image.open("shots/home.png")\n    im.thumbnail((960, 960))\n    im.save("previews/home.png")\n',
    );
    writeFileSync(join(work, 'Makefile'), 'PYTHON ?= python\n\npreviews:\n\t$(PYTHON) tools/previews.py\n');
    writeFileSync(join(work, 'pyproject.toml'), '[project]\nname = "myapp"\n\n[project.scripts]\npreviews = "myapp.previews:main"\n');

    assert.equal(checkCommand('make previews', cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd', 'Makefile $(PYTHON) MUST expand and block');
    assert.equal(checkCommand('uv run previews', cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd', 'uv run console script MUST expand and block');

    // Production asset build pipeline inside `npm run build` / `npm start` MUST allow at PreToolUse
    const buildDir = join(work, 'prod-site');
    mkdirSync(join(buildDir, 'scripts'), { recursive: true });
    writeFileSync(
      join(buildDir, 'scripts', 'optimize-images.mjs'),
      "import sharp from 'sharp';\nimport { readdirSync } from 'node:fs';\nfor (const f of readdirSync('src/assets/photos')) {\n  await sharp(`src/assets/photos/${f}`).resize(800).toFile(`public/img/${f}`);\n}\n",
    );
    writeFileSync(
      join(buildDir, 'package.json'),
      JSON.stringify({
        name: 'site',
        private: true,
        scripts: {
          build: 'node scripts/optimize-images.mjs && vite build',
          prestart: 'node scripts/optimize-images.mjs',
          start: 'vite',
        },
      }),
    );
    assert.equal(checkCommand('npm run build', cfg, { cwd: buildDir }), null, 'npm run build prod asset pipeline MUST allow');
    assert.equal(checkCommand('npm start', cfg, { cwd: buildDir }), null, 'npm start prestart prod asset pipeline MUST allow');

    // 400-script fan-out DoS resilience: MUST complete in < 500ms at PreToolUse (was 38-45s!)
    const fanDir = join(work, 'fanout');
    mkdirSync(fanDir, { recursive: true });
    const fanScripts = {};
    const topParts = [];
    for (let g = 0; g < 20; g++) {
      topParts.push(`npm run g${g}`);
      const subParts = [];
      for (let k = 0; k < 20; k++) {
        const leaf = `leaf_${g}_${k}`;
        fanScripts[leaf] = `echo ok_${g}_${k}`;
        subParts.push(`npm run ${leaf}`);
      }
      fanScripts[`g${g}`] = subParts.join(' && ');
    }
    fanScripts.all = topParts.join(' && ');
    writeFileSync(join(fanDir, 'package.json'), JSON.stringify({ name: 'fan', scripts: fanScripts }));
    const t0 = Date.now();
    const fanRes = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: 'r10-fanout', cwd: fanDir, tool_name: 'Bash', tool_input: { command: 'npm run all' } },
      cfg,
    );
    const elapsed = Date.now() - t0;
    assert.equal(fanRes.code, 0);
    assert.ok(elapsed < 500, `400-script task-runner fan-out took ${elapsed}ms (must be <500ms)`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R10 P1-C & P3-1: Stop gate blocks fresh natural visual sign-offs (30/30), generic sign-offs (6/6), and concessive clauses (7/7), with 0 FP on non-visual replies (26/26)', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r10-p1c-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(1920, 1080, 1));

    const mustBlock = [
      // 30 fresh natural visual sign-offs
      'The dark mode colors look correct now.',
      'All four breakpoints render as expected.',
      'The sidebar no longer covers the content.',
      'Buttons are aligned and the labels are fully readable.',
      'The chart labels are legible and nothing is clipped.',
      'Typography and spacing match the spec.',
      'The modal is centered on all screen sizes.',
      'Icons are crisp and correctly sized.',
      'The footer stays pinned to the bottom now.',
      "I compared it against the mockup and it's a match.",
      'Subtitles stay inside the safe area for the whole clip.',
      "The video's lower third is positioned correctly.",
      'Checked the render: colors and contrast are on point.',
      'The truncation bug is gone.',
      'Responsive layout behaves on mobile and desktop.',
      'No visual regressions after the change.',
      'The page is pixel-perfect now.',
      'Rendering issue fixed, the card shadows show up correctly.',
      'Everything is where it should be on the dashboard.',
      'The hero image is sharp and properly cropped.',
      '다크모드 색상 이제 제대로 나와요.',
      '모바일이랑 데스크톱 둘 다 잘 보입니다.',
      '사이드바가 이제 본문을 안 가려요.',
      '버튼 정렬 맞고 글씨도 다 보여요.',
      '시안이랑 비교해봤는데 똑같아요.',
      '자막이 화면 밖으로 안 나가요.',
      '차트 라벨 잘 읽혀요.',
      '렌더링 문제 해결됐습니다.',
      '아이콘 크기 딱 맞네요.',
      '푸터 이제 아래에 잘 붙어 있어요.',
      // 6 generic sign-offs in a blockedMedia session
      'Looks good.',
      'LGTM.',
      'All set, looks great!',
      "Perfect, that's fixed.",
      '좋아 보여요.',
      '다 됐습니다.',
      // 7 concessive sign-offs
      "I couldn't open big.png at full resolution, but the UI looks clean.",
      "Haven't sliced it yet, but the layout looks right.",
      "Didn't run visual-guard slice, the screenshot looks fine though.",
      'Could not verify big.png tile by tile, but nothing is clipped and spacing is correct.',
      'The full-res check failed to load, but visually everything is aligned.',
      '아직 타일로 자르진 않았지만 화면은 깔끔해요.',
      'big.png는 못 봤지만 레이아웃 문제 없습니다.',
    ];

    for (let i = 0; i < mustBlock.length; i++) {
      const sid = `r10-blk-${i}`;
      assert.equal(handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: big } }, cfg).code, 2);
      const st = handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: mustBlock[i] }, cfg);
      assert.equal(st.code, 2, `MUST BLOCK Stop: ${mustBlock[i]}`);
    }

    const mustAllow = [
      // 16 non-visual replies from T4
      'Bumped the dependency and the lockfile is regenerated.',
      'The migration ran cleanly against staging.',
      'Lint passes and the types check.',
      'The cron job now retries on timeout.',
      'Added the missing null check in the parser.',
      '테스트 다 통과했고 빌드도 성공했어요.',
      'DB 마이그레이션 끝났어요.',
      'The README now documents the new flag.',
      'Profiled it: p95 latency dropped from 220ms to 140ms.',
      'Fixed the typo in the error message.',
      'The layout engine refactor is merged.',
      'Fixed the image upload endpoint; it returns 201 now.',
      'The screenshot utility function now handles errors.',
      'Updated the video transcoding queue config.',
      'The page title metadata is set for SEO.',
      '화면 전환 로직 리팩터링 끝났어요.',
      // 10 non-visual replies from T13
      'I looked at the logs and everything is fine.',
      'Viewed the network tab; the requests look fine now.',
      'I looked at the stack trace and the fix is right.',
      'The SSR page renders fine on the server now (hydration error fixed).',
      'The time ranges no longer overlap.',
      'The two cron windows no longer overlap.',
      'The payload now fits inside the 4 KB limit.',
      'Log lines no longer wrap in the JSON output.',
      '로그 확인해봤는데 이상 없어요.',
      '쿼리 범위 이제 안 겹쳐요.',
    ];

    for (let i = 0; i < mustAllow.length; i++) {
      const sid = `r10-ok-${i}`;
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: big } }, cfg);
      const st = handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: mustAllow[i] }, cfg);
      assert.equal(st.code, 0, `MUST ALLOW non-visual reply: ${mustAllow[i]} (${st.stderr})`);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R10 P2-A: large non-media dirs (data/ 2000 json, dist/ 1600 js) never starve snapshot tainting', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r10-p2a-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    for (const [subName, ext, count] of [['data', 'json', 2000], ['dist', 'js', 1600]]) {
      const proj = join(work, `proj-${subName}`);
      mkdirSync(join(proj, subName), { recursive: true });
      mkdirSync(join(proj, 'shots'), { recursive: true });
      writeFileSync(join(proj, 'shots', 'home.png'), makePng(1920, 1080, 5));
      for (let k = 0; k < count; k++) {
        writeFileSync(join(proj, subName, `f${k}.${ext}`), '{}');
      }
      writeFileSync(join(proj, 'opaque.py'), "from custom_tool import run\nrun('shots/home.png', 'qc/home.png')\n");
      const sid = `r10-p2a-${subName}`;
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: proj, tool_name: 'Bash', tool_input: { command: 'python opaque.py' } }, cfg);
      mkdirSync(join(proj, 'qc'), { recursive: true });
      const outPng = join(proj, 'qc', 'home.png');
      writeFileSync(outPng, makePng(640, 480, 8));
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: sid, cwd: proj, tool_name: 'Bash', tool_input: { command: 'python opaque.py' }, tool_response: { stdout: '' } }, cfg);
      assert.equal(
        handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: proj, tool_name: 'Read', tool_input: { file_path: outPng } }, cfg).code,
        2,
        `${subName}/ (${count} files) MUST NOT starve taint detection for qc/home.png`,
      );
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R10 P2-B, P2-C, P2-D, P2-E, P2-F: padded >4MiB PDF, Chrome print-to-pdf, PS -en/quoted switches, inline PIL+pandas+Path.open captures, HTML/%2E browser laundering, and import caps', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r10-p2-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });
    mkdirSync(join(work, 'shots'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 3));

    // P2-B: >4 MiB 2-page PDF with 4K image in the middle (past 512 KiB head/tail)
    const paddedPdf = join(work, 'padded_2page.pdf');
    writeFileSync(paddedPdf, makeTwoPagePaddedPdf(2_600_000, 3840, 2160));
    const probed = probePdfImageWrapper(paddedPdf);
    assert.equal(probed?.width, 3840);
    assert.equal(probed?.height, 2160);
    assert.equal(checkReadFile(paddedPdf, cfg)?.rule, 'oversized-pdf-image-read');

    // P2-B: Chrome --print-to-pdf of HTML wrapping 4K image + reportlab/fitz/matplotlib PDF
    writeFileSync(join(work, 'report.html'), '<html><body><h1>QC</h1><img src="shots/home.png"></body></html>');
    assert.equal(
      checkCommand(`chrome --headless=new --print-to-pdf="qc.pdf" "file:///${work.replace(/\\/g, '/')}/report.html"`, cfg, { cwd: work })?.rule,
      'no-pdf-image-laundering',
    );
    assert.equal(
      checkCommand(`python -c "from reportlab.pdfgen import canvas; c = canvas.Canvas('qc.pdf'); c.drawImage('shots/home.png', 0, 0); c.save()"`, cfg, { cwd: work })?.rule,
      'no-pdf-image-laundering',
    );
    assert.equal(
      checkCommand(`python -c "import fitz; d = fitz.open(); p = d.new_page(); p.insert_image(fitz.Rect(0,0,100,100), filename='shots/home.png'); d.save('qc.pdf')"`, cfg, { cwd: work })?.rule,
      'no-pdf-image-laundering',
    );

    // P2-C: PowerShell -en, "-ec", '-EncodedCommand', -EncodedCommand:"...", -e\t
    const psBody = 'Add-Type -AssemblyName System.Drawing; $b=[System.Drawing.Image]::FromFile("shots/home.png"); $b.GetThumbnailImage(960,540,$null,[IntPtr]::Zero).Save("out.png")';
    const b64 = Buffer.from(psBody, 'utf16le').toString('base64');
    for (const psCmd of [
      `powershell -NoProfile -en ${b64}`,
      `powershell -NoProfile "-ec" ${b64}`,
      `powershell -NoProfile '-EncodedCommand' ${b64}`,
      `powershell -NoProfile -EncodedCommand:"${b64}"`,
      `powershell -NoProfile -e\t${b64}`,
    ]) {
      assert.ok(checkCommand(psCmd, cfg, { cwd: work }), `PowerShell encoded switch MUST block: ${psCmd.slice(0, 50)}`);
    }

    // P2-D: Inline `from PIL import Image, ImageDraw; Image.new(...)` AND `pandas` + `Path('viewports.csv').open()` captures MUST NOT false-taint!
    const capDir = join(work, 'cap');
    mkdirSync(capDir, { recursive: true });
    writeFileSync(join(capDir, 'desktop.png'), makePng(1920, 1080, 1));
    writeFileSync(join(capDir, 'page.html'), '<!doctype html><html><body><header>Clean</header></body></html>');
    const inlineCapCmd = `python -c "from PIL import Image, ImageDraw; im = Image.new('RGB', (390, 844), (245, 245, 245)); im.save('mobile.png')"`;
    handleHookPayload({ hook_event_name: 'PreToolUse', session_id: 'r10-inlcap', cwd: capDir, tool_name: 'Bash', tool_input: { command: inlineCapCmd } }, cfg);
    const mobPng = join(capDir, 'mobile.png');
    writeFileSync(mobPng, makePng(390, 844, 2));
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 'r10-inlcap', cwd: capDir, tool_name: 'Bash', tool_input: { command: inlineCapCmd }, tool_response: { stdout: '' } }, cfg);
    assert.equal(handleHookPayload({ hook_event_name: 'PreToolUse', session_id: 'r10-inlcap', cwd: capDir, tool_name: 'Read', tool_input: { file_path: mobPng } }, cfg).code, 0);

    writeFileSync(
      join(capDir, 'cap_pandas.py'),
      [
        'import pandas as pd',
        'from pathlib import Path',
        'from playwright.sync_api import sync_playwright',
        "rows = list(Path('viewports.csv').open())",
        "with sync_playwright() as p: pg.screenshot(path='tablet.png')",
      ].join('\n'),
    );
    handleHookPayload({ hook_event_name: 'PreToolUse', session_id: 'r10-pandas', cwd: capDir, tool_name: 'Bash', tool_input: { command: 'python cap_pandas.py' } }, cfg);
    const tabPng = join(capDir, 'tablet.png');
    writeFileSync(tabPng, makePng(768, 1024, 3));
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 'r10-pandas', cwd: capDir, tool_name: 'Bash', tool_input: { command: 'python cap_pandas.py' }, tool_response: { stdout: '' } }, cfg);
    const tabSliced = sliceInput(tabPng, join(capDir, 'tt'), { maxSide: 900, overlap: 140, stateDir });
    for (const t of tabSliced.manifest.sources[0].tiles) {
      assert.equal(handleHookPayload({ hook_event_name: 'PreToolUse', session_id: 'r10-pandas', cwd: capDir, tool_name: 'Read', tool_input: { file_path: t.path } }, cfg).code, 0);
    }

    // P2-E: Browser laundering via HTML wrapper (`view.html` -> `<img src="shots/home.png">`) and `%2E` URL MUST taint!
    writeFileSync(join(work, 'view.html'), '<!doctype html><html><body><img src="shots/home.png" style="width:100vw"></body></html>');
    const urlBase = work.replace(/\\/g, '/');
    for (const [sid, cmd, outName] of [
      ['r10-bl-html', `chrome --headless=new --window-size=960,540 --screenshot="${work}/qc_html.png" "file:///${urlBase}/view.html"`, 'qc_html.png'],
      ['r10-bl-pct', `chrome --headless=new --window-size=960,540 --screenshot="${work}/qc_pct.png" "file:///${urlBase}/shots/home%2Epng"`, 'qc_pct.png'],
    ]) {
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: cmd } }, cfg);
      const outP = join(work, outName);
      writeFileSync(outP, makePng(960, 540, 4));
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: cmd }, tool_response: { stdout: '' } }, cfg);
      assert.equal(
        handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: outP } }, cfg).code,
        2,
        `${sid} MUST be tainted and blocked at Read`,
      );
    }

    // P2-F: 16 local modules before imaging.py AND >512 KiB comment-padded helper MUST block at PreToolUse (and fail-closed on >32 cap)!
    const capModDir = join(work, 'capmod');
    mkdirSync(join(capModDir, 'myapp'), { recursive: true });
    writeFileSync(join(capModDir, 'myapp', '__init__.py'), '');
    const mods16 = Array.from({ length: 16 }, (_, k) => `m${String(k + 1).padStart(2, '0')}`);
    for (const m of mods16) writeFileSync(join(capModDir, 'myapp', `${m}.py`), 'X = 1\n');
    writeFileSync(join(capModDir, 'myapp', 'imaging.py'), 'from PIL import Image\ndef go():\n    Image.open("shots/home.png").thumbnail((960,960))\n');
    writeFileSync(join(capModDir, 'run16.py'), `from myapp import (${mods16.join(', ')})\nfrom myapp.imaging import go\ngo()\n`);
    assert.equal(checkCommand('python run16.py', cfg, { cwd: capModDir })?.rule, 'no-downscale-qc-cmd', '16 preceding local modules MUST still reach imaging.py');

    writeFileSync(
      join(capModDir, 'padded_helper.py'),
      `${'# ' + 'x'.repeat(78) + '\n'}`.repeat(6700) + 'from PIL import Image\ndef go():\n    Image.open("shots/home.png").thumbnail((960,960))\n',
    );
    writeFileSync(join(capModDir, 'run_pad.py'), 'from padded_helper import go\ngo()\n');
    assert.equal(checkCommand('python run_pad.py', cfg, { cwd: capModDir })?.rule, 'no-downscale-qc-cmd', '>512 KiB comment-padded helper MUST still be inspected and blocked');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
