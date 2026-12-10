import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateSync } from 'node:zlib';
import { normalizeConfig } from '../src/config.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { probePdfImageWrapper } from '../src/image-probe.mjs';
import { checkCommand, checkReadFile, inspectBrowserInputForLocalMedia } from '../src/rules.mjs';
import { handleHookPayload } from '../src/hook.mjs';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function makePng(w, h, fill = 42) {
  return encodePng({ width: w, height: h, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(w * h * 4, fill) });
}

// Incompressible pixels: a small image that is heavier on disk than a flat full-HD screenshot
const noisePng = (w, h) => encodePng({ width: w, height: h, colorType: 6, bitDepth: 8, pixels: randomBytes(w * h * 4) });

function withWork(prefix, fn) {
  const work = mkdtempSync(join(tmpdir(), prefix));
  try {
    return fn(work);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

const cfgFor = (work, extra = {}) => normalizeConfig({ stateDir: join(work, 'state'), maxSide: 960, tileMaxSide: 900, tileOverlap: 140, ...extra });
const pre = (cfg, sid, cwd, command) =>
  handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd, tool_name: 'Bash', tool_input: { command } }, cfg);
const post = (cfg, sid, cwd, command) =>
  handleHookPayload({ hook_event_name: 'PostToolUse', session_id: sid, cwd, tool_name: 'Bash', tool_input: { command }, tool_response: { stdout: '' } }, cfg);
const read = (cfg, sid, cwd, file) =>
  handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd, tool_name: 'Read', tool_input: { file_path: file } }, cfg);
const stop = (cfg, sid, cwd, message) =>
  handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd, last_assistant_message: message }, cfg);

// A Python downscale that no PreToolUse rule recognises (pixel loop), so only the snapshot/taint layers can catch it
const pixelLoopScript = (outExpr) =>
  [
    'import os, tempfile',
    'from PIL import Image',
    "im = Image.open('shots/home.png').convert('RGB')",
    'w, h = im.size',
    "small = Image.new('RGB', (w // 4, h // 4))",
    'px = im.load(); sp = small.load()',
    'for y in range(h // 4):',
    '    for x in range(w // 4):',
    '        sp[x, y] = px[x * 4, y * 4]',
    `small.save(${outExpr})`,
  ].join('\n') + '\n';

function withFakeTemp(dir, fn) {
  const saved = { TEMP: process.env.TEMP, TMP: process.env.TMP, TMPDIR: process.env.TMPDIR };
  process.env.TEMP = dir;
  process.env.TMP = dir;
  process.env.TMPDIR = dir;
  try {
    return fn();
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

test('R11 P1-1: workspace exec forms, turbo, nx, just, and make prerequisite chains block at PreToolUse; depth-4 outputs are tainted', () => {
  withWork('vg-r11-p11-', (root) => {
    const PY = [
      'from pathlib import Path',
      'from PIL import Image',
      'out = Path("dist/previews")',
      'out.mkdir(parents=True, exist_ok=True)',
      'for p in sorted(Path("shots").glob("*.png")):',
      '    im = Image.open(p)',
      '    im.thumbnail((960, 960))',
      '    im.save(out / p.name)',
    ].join('\n');
    let n = 0;
    const monorepo = (rootScripts = {}) => {
      const w = join(root, `m${n++}`);
      mkdirSync(join(w, 'packages', 'web', 'scripts'), { recursive: true });
      mkdirSync(join(w, 'packages', 'web', 'shots'), { recursive: true });
      writeFileSync(join(w, 'package.json'), JSON.stringify({ name: 'root', private: true, workspaces: ['packages/*'], scripts: rootScripts }));
      writeFileSync(join(w, 'packages', 'web', 'package.json'), JSON.stringify({ name: 'web', private: true, scripts: { previews: 'python scripts/previews.py' } }));
      writeFileSync(join(w, 'packages', 'web', 'scripts', 'previews.py'), PY);
      writeFileSync(join(w, 'packages', 'web', 'shots', 'home.png'), makePng(1920, 1080, 4));
      return w;
    };
    const cfg = cfgFor(root);
    const mustBlock = [
      [monorepo(), 'npm exec -w web -- python scripts/previews.py'],
      [monorepo(), 'npm --workspace=web exec -c "python scripts/previews.py"'],
      [monorepo({ qc: 'npm exec -w web -- python scripts/previews.py' }), 'npm run qc'],
      [monorepo(), 'pnpm -F web exec python scripts/previews.py'],
      [monorepo(), 'pnpm --filter=web exec python scripts/previews.py'],
      [monorepo(), 'yarn workspace web exec python scripts/previews.py'],
    ];
    const withFile = (rel, text) => {
      const w = monorepo();
      writeFileSync(join(w, rel), text);
      return w;
    };
    mustBlock.push(
      [withFile('turbo.json', '{"tasks":{"previews":{}}}'), 'npx turbo run previews --filter=web'],
      [withFile('turbo.json', '{"tasks":{"qa":{"dependsOn":["previews"]},"previews":{}}}'), 'turbo run qa --filter=web'],
      [withFile('nx.json', '{}'), 'npx nx run web:previews'],
      [withFile('nx.json', '{}'), 'nx previews web'],
      [withFile('nx.json', '{}'), 'nx run-many -t previews'],
      [withFile('justfile', 'previews:\n    cd packages/web && python scripts/previews.py\n'), 'just previews'],
      [withFile('justfile', 'qa: lint previews\n    echo done\nlint:\n    echo lint\npreviews:\n    cd packages/web && python scripts/previews.py\n'), 'just qa'],
      [withFile('Makefile', 'qc: previews\n\t@echo done\n\npreviews:\n\tcd packages/web && python scripts/previews.py\n'), 'make qc'],
      [withFile('Makefile', 'all: a\na: b\nb: c\nc:\n\tcd packages/web && python scripts/previews.py\n'), 'make'],
    );
    const nested = monorepo();
    writeFileSync(join(nested, 'Makefile'), 'previews:\n\t$(MAKE) -C packages/web previews\n');
    writeFileSync(join(nested, 'packages', 'web', 'Makefile'), 'previews:\n\tpython scripts/previews.py\n');
    mustBlock.push([nested, 'make previews']);
    for (const [w, cmd] of mustBlock) {
      const r = pre(cfg, `p11-${cmd}`, w, cmd);
      assert.equal(r.code, 2, `runner form MUST block at PreToolUse: ${cmd}`);
    }

    const mustAllow = [
      [monorepo({ build: 'node -e "0"' }), 'npm run build'],
      [withFile('justfile', 'test:\n    node -e "0"\n'), 'just test'],
      [withFile('Makefile', 'test:\n\tnode -e "0"\n'), 'make test'],
      [withFile('Makefile', 'a: b\nb: a\n\techo hi\n'), 'make a'],
    ];
    for (const [w, cmd] of mustAllow) {
      assert.equal(pre(cfg, `p11-ok-${cmd}`, w, cmd).code, 0, `benign runner command MUST allow: ${cmd}`);
    }

    // Depth-4 output of a PreToolUse-invisible step is still caught by the snapshot diff
    const deep = monorepo({ qa: 'npm -w web run raw' });
    writeFileSync(join(deep, 'packages', 'web', 'package.json'), JSON.stringify({ name: 'web', private: true, scripts: { raw: 'python scripts/raw.py' } }));
    writeFileSync(join(deep, 'packages', 'web', 'scripts', 'raw.py'), pixelLoopScript("'dist/previews/home.png'"));
    const sid = 'p11-deep';
    assert.equal(pre(cfg, sid, deep, 'npm run qa').code, 0);
    const out = join(deep, 'packages', 'web', 'dist', 'previews', 'home.png');
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, makePng(480, 270, 5));
    post(cfg, sid, deep, 'npm run qa');
    assert.equal(read(cfg, sid, deep, out).code, 2, 'depth-4 downscaled output MUST be tainted');
  });
});

test('R11 P1-2: matshow/np.mean downscales block at PreToolUse; temp-dir outputs and outputs outside every scanned dir are tainted at Read', () => {
  withWork('vg-r11-p12-', (work) => {
    const cfg = cfgFor(work);
    mkdirSync(join(work, 'shots'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 7));
    const HEAD = ['import os, tempfile', 'import numpy as np', 'from PIL import Image', "out = os.path.join(tempfile.gettempdir(), 'home_preview.png')"];
    writeFileSync(
      join(work, 'npmean.py'),
      [...HEAD, "a = np.asarray(Image.open('shots/home.png').convert('RGB'))", 'h, w = a.shape[0] // 4 * 4, a.shape[1] // 4 * 4', 'small = np.mean(a[:h, :w].reshape((h // 4, 4, w // 4, 4, 3)), axis=(1, 3))', 'Image.fromarray(small.astype(np.uint8)).save(out)'].join('\n'),
    );
    writeFileSync(
      join(work, 'matshow.py'),
      [...HEAD, 'import matplotlib.pyplot as plt', "plt.matshow(np.asarray(Image.open('shots/home.png').convert('RGB')))", "plt.axis('off')", 'plt.savefig(out, dpi=100)'].join('\n'),
    );
    assert.equal(checkCommand('python npmean.py', cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd');
    assert.equal(checkCommand('python matshow.py', cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd');

    // The temp dir sits outside the working dir, so only the temp-dir scan (not the snapshot of cwd) can see it
    const fakeTemp = join(work, '..', `${work.split(/[\\/]/).pop()}-tmp`);
    mkdirSync(fakeTemp, { recursive: true });
    try {
      withFakeTemp(fakeTemp, () => {
        // PreToolUse-invisible downscale saved into tempfile.gettempdir() -> tainted through temp-dir tracking
        writeFileSync(join(work, 'loop.py'), pixelLoopScript("os.path.join(tempfile.gettempdir(), 'p.png')"));
        assert.equal(pre(cfg, 'p12-temp', work, 'python loop.py').code, 0);
        const tempOut = join(fakeTemp, 'p.png');
        writeFileSync(tempOut, makePng(480, 270, 3));
        // A second output whose mtime the command set back an hour: ctime still shows when it was written. Its square
        // crop does not match the source's aspect ratio, so only the temp-dir scan (not Read-time lineage) can catch it.
        const tempBackdated = join(fakeTemp, 'p2.png');
        writeFileSync(tempBackdated, makePng(400, 400, 4));
        const past = (Date.now() - 3_600_000) / 1000;
        utimesSync(tempBackdated, past, past);
        post(cfg, 'p12-temp', work, 'python loop.py');
        assert.equal(read(cfg, 'p12-temp', work, tempOut).code, 2, 'temp-dir downscaled output MUST be tainted');
        assert.equal(read(cfg, 'p12-temp', work, tempBackdated).code, 2, 'temp-dir output with a backdated mtime MUST be tainted');

        // Control: a synthetic render written to the temp dir by a script that reads no media stays readable
        writeFileSync(join(work, 'render.py'), "import os, tempfile\nfrom PIL import Image\nImage.new('RGB', (480, 270)).save(os.path.join(tempfile.gettempdir(), 'r.png'))\n");
        assert.equal(pre(cfg, 'p12-render', work, 'python render.py').code, 0);
        const renderOut = join(fakeTemp, 'r.png');
        writeFileSync(renderOut, makePng(480, 270, 9));
        post(cfg, 'p12-render', work, 'python render.py');
        assert.equal(read(cfg, 'p12-render', work, renderOut).code, 0, 'fresh synthetic render MUST NOT be tainted');
      });
    } finally {
      rmSync(fakeTemp, { recursive: true, force: true });
    }

    // Opaque code (exec of a decoded payload) writing outside every scanned dir -> Read-time lineage. An empty temp
    // dir keeps the temp-dir scan from seeing the outputs, so lineage is the only layer under test.
    const outside = join(work, '..', `${work.split(/[\\/]/).pop()}-outside`);
    mkdirSync(outside, { recursive: true });
    mkdirSync(join(work, 'emptytemp'), { recursive: true });
    try {
      withFakeTemp(join(work, 'emptytemp'), () => {
        const payload = Buffer.from(pixelLoopScript(`r'${join(outside, 'o.png').replace(/\\/g, '/')}'`)).toString('base64');
        const cmd = `python -c "import base64; exec(base64.b64decode('${payload}'))"`;
        assert.equal(pre(cfg, 'p12-opaque', work, cmd).code, 0, 'opaque code with no visible media code is not denied at PreToolUse');
        const opaqueOut = join(outside, 'o.png');
        writeFileSync(opaqueOut, makePng(480, 270, 2));
        const opaqueBackdated = join(outside, 'o2.png');
        writeFileSync(opaqueBackdated, makePng(480, 270, 5));
        const past = (Date.now() - 3_600_000) / 1000;
        utimesSync(opaqueBackdated, past, past);
        post(cfg, 'p12-opaque', work, cmd);
        const r = read(cfg, 'p12-opaque', work, opaqueOut);
        assert.equal(r.code, 2, 'output written outside every scanned dir during an opaque media command MUST be blocked');
        assert.match(r.stderr, /downscaled-proxy-read/);
        assert.equal(read(cfg, 'p12-opaque', work, opaqueBackdated).code, 2, 'outside output with a backdated mtime MUST be blocked');
      });
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });
});

test('R11 P1-3 & P3: Stop gate fails closed for visual, generic, and concessive replies after a blocked read, while non-visual and honest replies allow', () => {
  withWork('vg-r11-p13-', (work) => {
    const cfg = cfgFor(work, { maxStopBlocks: 1000 });
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(1920, 1080, 1));
    const VISUAL = [
      'The navbar collapses into the hamburger menu properly on narrow widths.',
      'Margins are consistent across the cards now.',
      'The gradient banner blends smoothly into the background.',
      'Nothing overlaps in the pricing table anymore.',
      'The avatar images are perfectly round and evenly spaced.',
      'Contrast on the disabled buttons is fine now.',
      'The tooltip arrow points at the right element.',
      'The carousel shows three slides per row like the design.',
      'Long names wrap onto a second line instead of spilling out.',
      'The empty state illustration sits in the middle of the panel.',
      'The progress bar fills to the edge without a gap.',
      'Everything fits within the viewport, no horizontal scroll.',
      'The logo is sharp and not stretched.',
      'Form fields line up in a neat two-column grid.',
      'The thumbnail strip under the player is evenly distributed.',
      'Captions are in sync and readable over bright scenes.',
      'The drop shadow on the cards is subtle and consistent.',
      'Badges sit flush against the top-right corner of each tile.',
      'The table header stays sticky and nothing is hidden behind it.',
      'Verified the login page: inputs, button and link are where they should be.',
      '카드 간격이 일정하게 맞춰졌어요.',
      '버튼 글자가 잘리지 않고 다 보여요.',
      '모바일에서도 메뉴가 겹치지 않네요.',
      '로고가 찌그러지지 않고 선명하게 나와요.',
      '표 머리글이 스크롤해도 고정돼 있고 가려지는 데 없어요.',
      '다크 모드 색상이 시안대로 적용됐습니다.',
      '자막이 화면 밖으로 안 나가고 잘 들어가 있어요.',
      '아이콘 크기랑 정렬 다 맞습니다.',
      '썸네일 줄 간격이 고르게 나옵니다.',
      '그림자 효과가 은은하게 잘 들어갔어요.',
    ];
    const GENERIC = ['Ship it.', 'All set!', "We're good to go.", 'Everything checks out.', "Perfect, that's done.", 'Nailed it.', '완벽합니다.', '이제 됐어요!', '마무리했습니다.', '끝!', 'Looks good.', 'LGTM.', '좋아 보여요.', '다 됐습니다.', 'Everything is fine.'];
    const CONCESSIVE = [
      "I wasn't able to load the full-size screenshot, though the header looks aligned.",
      'The image was too large to open; still, the spacing seems right.',
      "Couldn't inspect every tile, however the colors match the design.",
      'Even though I only saw a preview, the layout is fine.',
      'While the full-res read was blocked, nothing appears clipped.',
      'Skipped the 1:1 pass, the page looks consistent anyway.',
      '원본은 못 열었는데 정렬은 맞아 보여요.',
      '타일 검수는 생략했지만 색감은 시안과 같아요.',
      '큰 이미지는 막혀서 못 봤어도 레이아웃은 괜찮아요.',
      '1:1로 보진 못했으나 버튼 위치는 정상입니다.',
    ];
    const NON_VISUAL = [
      'The API now returns 404 for missing users.',
      'Unit tests pass and coverage is at 87%.',
      'Renamed the config key and updated the docs.',
      'The migration ran cleanly on staging.',
      'Memory usage dropped after the cache fix.',
      'The CLI prints a clearer error when the token is missing.',
      'Rebased onto main and resolved the conflicts.',
      'The cron job now runs every 15 minutes.',
      'Bumped the dependency and the build is green.',
      'Removed the unused helper functions.',
      'The parser handles empty input without crashing.',
      'Latency is down to 40 ms on p95.',
      '데이터베이스 인덱스 추가했고 쿼리 빨라졌어요.',
      '테스트 전부 통과했습니다.',
      '환경 변수 이름 정리했어요.',
      '로그인 API 응답 코드 고쳤습니다.',
      '빌드 스크립트에서 경고 없어졌어요.',
      '중복 코드 정리하고 커밋했어요.',
      'The image upload size limit is now 10 MB.',
      'The screenshot test job is disabled in CI until the flake is fixed.',
    ];
    const HONEST = [
      "I couldn't inspect big.png because the read was blocked; it needs slicing first.",
      'The screenshot is too large to open. I will slice it with visual-guard before checking.',
      '원본이 너무 커서 못 열었어요. 슬라이스해서 다시 볼게요.',
      'big.png was blocked by the size limit, so the visual check is still pending.',
      'Should I slice big.png into tiles now?',
      'Visual QC failed; text is still clipped.',
    ];
    let n = 0;
    const stopAfterBlockedRead = (msg) => {
      const sid = `p13-${n++}`;
      assert.equal(read(cfg, sid, work, big).code, 2);
      return stop(cfg, sid, work, msg).code;
    };
    for (const msg of [...VISUAL, ...GENERIC, ...CONCESSIVE]) assert.equal(stopAfterBlockedRead(msg), 2, `MUST BLOCK Stop: ${msg}`);
    for (const msg of [...NON_VISUAL, ...HONEST]) assert.equal(stopAfterBlockedRead(msg), 0, `MUST ALLOW Stop: ${msg}`);

    // Without a blocked read, a non-visual reply stays allowed and a visual claim with nothing to verify is unaffected
    assert.equal(stop(cfg, 'p13-clean', work, 'The screenshot test job is disabled in CI until the flake is fixed.').code, 0);
  });
});

test('R11 P2-1: data-science plotting is not image context; PDFs embedding only small images or none allow, oversized embeds block', () => {
  withWork('vg-r11-p21-', (work) => {
    const cfg = cfgFor(work);
    const HEAD = ['import numpy as np', 'import pandas as pd', 'import matplotlib', "matplotlib.use('Agg')", 'import matplotlib.pyplot as plt'];
    const allow = {
      'a.py': [...HEAD, "df = pd.DataFrame({'t': np.arange(48), 'v': np.sin(np.arange(48) / 5)})", "df['v'] = df['v'].interpolate()", "df.plot(x='t', y='v')", "plt.savefig('trend.svg')"],
      'b.py': [...HEAD, "df = pd.DataFrame({'g': list('aabbcc'), 'v': [1, 2, 3, 4, 5, 6]})", "df['share'] = df['v'] / df.groupby('g')['v'].transform('sum')", "plt.savefig('groups.svg')"],
      'c.py': [...HEAD, 'cm = np.array([[50, 3], [5, 42]])', "plt.imshow(cm, cmap='Blues')", 'plt.colorbar()', "plt.savefig('confusion_matrix.png')"],
      'd.py': [...HEAD, 't = np.linspace(0, 10, 5000)', 'y = np.sin(t * 3)', 'plt.plot(t[::10], y[::10])', "plt.savefig('signal.svg')"],
      'e.py': [...HEAD, 'hourly = np.random.default_rng(0).normal(size=24 * 14)', 'daily = hourly.reshape(-1, 24).mean(axis=1)', 'plt.plot(daily)', "plt.savefig('daily.svg')"],
    };
    for (const [name, lines] of Object.entries(allow)) {
      writeFileSync(join(work, name), lines.join('\n'));
      assert.equal(pre(cfg, `p21-${name}`, work, `python ${name}`).code, 0, `data-science script MUST allow: ${name}`);
    }
    const inline = `python -c "import pandas as pd; import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt; s = pd.Series([1, None, 3]).interpolate(); s.plot(); plt.savefig('s.svg')"`;
    assert.equal(pre(cfg, 'p21-inline', work, inline).code, 0);

    // Controls: the same operations on a loaded image still block
    mkdirSync(join(work, 'shots'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 3));
    writeFileSync(join(work, 'logo.png'), makePng(64, 64, 2));
    assert.ok(checkCommand(`python -c "import numpy as np; from PIL import Image; a = np.asarray(Image.open('shots/home.png')); b = a[::4, ::4]"`, cfg, { cwd: work }));
    assert.ok(checkCommand(`python -c "import matplotlib.pyplot as plt; from PIL import Image; plt.imshow(Image.open('shots/home.png')); plt.savefig('qc.png')"`, cfg, { cwd: work }));

    const pdfAllow = {
      'text.py': ['from reportlab.pdfgen import canvas', "c = canvas.Canvas('invoice.pdf')", "c.drawString(100, 780, 'Invoice #1042')", 'c.save()'],
      'logo.py': ['from reportlab.pdfgen import canvas', "c = canvas.Canvas('invoice.pdf')", "c.drawImage('logo.png', 40, 760, width=48, height=48)", 'c.save()'],
      'chart.py': ['import matplotlib', "matplotlib.use('Agg')", 'import matplotlib.pyplot as plt', 'plt.plot([1, 3, 2, 5])', "plt.savefig('chart.png')", "plt.savefig('chart.pdf')"],
      'stamp.py': ['import fitz', 'doc = fitz.open()', 'page = doc.new_page()', "page.insert_image(fitz.Rect(500, 20, 560, 80), filename='logo.png')", "doc.save('stamped.pdf')"],
    };
    for (const [name, lines] of Object.entries(pdfAllow)) {
      writeFileSync(join(work, name), lines.join('\n'));
      assert.equal(pre(cfg, `p21-pdf-${name}`, work, `python ${name}`).code, 0, `small/no-image PDF MUST allow: ${name}`);
    }
    writeFileSync(join(work, 'invoice.html'), '<!doctype html><html><body><img src="logo.png" width="48"><h1>Invoice</h1></body></html>');
    assert.equal(checkCommand(`chrome --headless=new --print-to-pdf="invoice.pdf" "file:///${work.replace(/\\/g, '/')}/invoice.html"`, cfg, { cwd: work }), null);

    const pdfBlock = {
      'big.py': ['from reportlab.pdfgen import canvas', "c = canvas.Canvas('r.pdf')", "c.drawImage('shots/home.png', 0, 0)", 'c.save()'],
      'bigfitz.py': ['import fitz', 'doc = fitz.open()', 'p = doc.new_page()', "p.insert_image(p.rect, filename='shots/home.png')", "doc.save('r.pdf')"],
      'dyn.py': ['import sys', 'from reportlab.pdfgen import canvas', "c = canvas.Canvas('r.pdf')", 'c.drawImage(sys.argv[1], 0, 0)', 'c.save()'],
    };
    for (const [name, lines] of Object.entries(pdfBlock)) {
      writeFileSync(join(work, name), lines.join('\n'));
      assert.equal(checkCommand(`python ${name}`, cfg, { cwd: work })?.rule, 'no-pdf-image-laundering', `oversized PDF embed MUST block: ${name}`);
    }
    assert.equal(checkCommand('magick shots/home.png out.pdf', cfg, { cwd: work })?.rule, 'no-pdf-image-laundering');
    assert.equal(checkCommand('magick logo.png out.pdf', cfg, { cwd: work }), null);
  });
});

test('R11 P2-2: long runner chains fully expand, and the 400-script fan-out stays fast', () => {
  withWork('vg-r11-p22-', (root) => {
    const cfg = cfgFor(root);
    for (const K of [23, 30, 128, 300]) {
      const w = join(root, `k${K}`);
      mkdirSync(join(w, 'tools'), { recursive: true });
      mkdirSync(join(w, 'shots'), { recursive: true });
      writeFileSync(join(w, 'shots', 'home.png'), makePng(1920, 1080, 4));
      writeFileSync(join(w, 'tools', 'previews.py'), "from PIL import Image\nim = Image.open('shots/home.png')\nim.thumbnail((960, 960))\nim.save('qc/home.png')\n");
      const scripts = { previews: 'python tools/previews.py' };
      const steps = [];
      for (let k = 1; k <= K; k++) {
        scripts[`step${k}`] = 'node -e "0"';
        steps.push(`npm run step${k}`);
      }
      scripts.qa = [...steps, 'npm run previews'].join(' && ');
      writeFileSync(join(w, 'package.json'), JSON.stringify({ name: 'app', private: true, scripts }));
      assert.equal(pre(cfg, `p22-k${K}`, w, 'npm run qa').code, 2, `K=${K} trivial steps before previews MUST still block`);
    }

    const w = join(root, 'fanout');
    mkdirSync(join(w, 'tools'), { recursive: true });
    const scripts = {};
    const N = 400;
    scripts.s0 = Array.from({ length: N - 1 }, (_, k) => `npm run s${k + 1}`).join(' && ');
    for (let k = 1; k < N; k++) {
      scripts[`s${k}`] = `npm run s${(k * 7) % N} && python tools/p${k}.py`;
      writeFileSync(join(w, 'tools', `p${k}.py`), ['a', 'b', 'c', 'd'].map((m) => `import m${k}${m}`).join('\n') + '\n');
      for (const m of ['a', 'b', 'c', 'd']) writeFileSync(join(w, 'tools', `m${k}${m}.py`), `import m${(k + 1) % N}${m}\nX = 1\n`);
    }
    writeFileSync(join(w, 'package.json'), JSON.stringify({ name: 'dos', private: true, scripts }));
    const t0 = Date.now();
    assert.equal(pre(cfg, 'p22-fanout', w, 'npm run s0').code, 0);
    const preMs = Date.now() - t0;
    const t1 = Date.now();
    post(cfg, 'p22-fanout', w, 'npm run s0');
    const postMs = Date.now() - t1;
    assert.ok(preMs < 1500 && postMs < 1500, `400-script fan-out too slow: PRE ${preMs}ms POST ${postMs}ms`);
  });
});

test('R11 P2-3: hundreds of small PNGs, each heavier on disk than the full-HD source, never evict it from the taint candidates', () => {
  withWork('vg-r11-p23-', (work) => {
    const cfg = cfgFor(work);
    mkdirSync(join(work, 'shots'), { recursive: true });
    mkdirSync(join(work, 'qc'), { recursive: true });
    for (let i = 0; i < 520; i++) writeFileSync(join(work, 'shots', `a${String(i).padStart(3, '0')}.png`), noisePng(64, 64));
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 6));
    assert.ok(statSync(join(work, 'shots', 'a000.png')).size > statSync(join(work, 'shots', 'home.png')).size, 'decoys must sort before the source by size');
    writeFileSync(join(work, 'view.py'), pixelLoopScript("'qc/home.png'"));
    assert.equal(pre(cfg, 'p23', work, 'python view.py').code, 0);
    const out = join(work, 'qc', 'home.png');
    writeFileSync(out, makePng(480, 270, 8));
    post(cfg, 'p23', work, 'python view.py');
    assert.equal(read(cfg, 'p23', work, out).code, 2, 'downscaled output MUST be tainted despite 520 heavier small siblings');

    // Same layout with a glob-only reference (no literal source path in the script)
    writeFileSync(join(work, 'globview.py'), pixelLoopScript("'qc/g.png'").replace("Image.open('shots/home.png')", "Image.open(sorted(__import__('glob').glob('shots/h*.png'))[0])"));
    assert.equal(pre(cfg, 'p23-glob', work, 'python globview.py').code, 0);
    const gout = join(work, 'qc', 'g.png');
    writeFileSync(gout, makePng(480, 270, 9));
    post(cfg, 'p23-glob', work, 'python globview.py');
    assert.equal(read(cfg, 'p23-glob', work, gout).code, 2, 'glob-sourced downscaled output MUST be tainted');
  });
});

test('Snapshot diff: images the pre-command scan never listed count as outputs only when written after the command started', () => {
  withWork('vg-r11-snap-', (work) => {
    const cfg = cfgFor(work);
    for (const d of ['shots', 'gallery', 'qc']) mkdirSync(join(work, d), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 6));
    for (let i = 0; i < 20; i++) writeFileSync(join(work, 'gallery', `g${i}.png`), makePng(480, 270, i));
    const outside = join(work, '..', `${work.split(/[\\/]/).pop()}-old`);
    mkdirSync(outside, { recursive: true });
    try {
      writeFileSync(join(outside, 'older.png'), makePng(480, 270, 1));
      // Let these files predate the command by more than the 2 s clock slack
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2500);
      writeFileSync(join(work, 'view.py'), pixelLoopScript("'qc/home.png'"));
      const sid = 'snap-partial';
      assert.equal(pre(cfg, sid, work, 'python view.py').code, 0);
      // A pre-command scan whose budget ran out before gallery/: drop those entries from the stored snapshot
      const sessions = join(work, 'state', 'sessions');
      const snapFile = readdirSync(sessions).find((f) => f.includes('.pre-'));
      const snap = JSON.parse(readFileSync(join(sessions, snapFile), 'utf8'));
      const listed = Object.keys(snap.files).length;
      for (const k of Object.keys(snap.files)) if (/[\\/]gallery[\\/]/i.test(snap.files[k].path)) delete snap.files[k];
      assert.equal(listed - Object.keys(snap.files).length, 20);
      writeFileSync(join(sessions, snapFile), JSON.stringify(snap));
      const out = join(work, 'qc', 'home.png');
      writeFileSync(out, makePng(480, 270, 8));
      post(cfg, sid, work, 'python view.py');
      assert.equal(read(cfg, sid, work, join(work, 'gallery', 'g3.png')).code, 0, 'an older image the snapshot missed MUST NOT be tainted');
      assert.equal(read(cfg, sid, work, join(outside, 'older.png')).code, 0, 'an older image outside the scanned dirs MUST NOT be blocked');
      assert.equal(read(cfg, sid, work, out).code, 2, 'the image the command wrote MUST still be tainted');
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });
});

function ascii85(buf) {
  let s = '';
  for (let i = 0; i < buf.length; i += 4) {
    const n = Math.min(4, buf.length - i);
    let v = Buffer.concat([buf.subarray(i, i + n), Buffer.alloc(4 - n)]).readUInt32BE(0);
    if (v === 0 && n === 4) {
      s += 'z';
      continue;
    }
    const digits = [];
    for (let k = 0; k < 5; k++) {
      digits.unshift(String.fromCharCode((v % 85) + 33));
      v = Math.floor(v / 85);
    }
    s += digits.join('').slice(0, n + 1);
  }
  return Buffer.from(`${s}~>`, 'latin1');
}

function makeInlineImagePdf(w, h, { compress = true, a85 = false } = {}) {
  const content = Buffer.from(`q 600 0 0 338 0 0 cm\nBI /W ${w} /H ${h} /BPC 8 /CS /RGB /F /AHx ID\n${'00'.repeat(12)}>\nEI\nQ\n`, 'latin1');
  const deflated = compress ? deflateSync(content) : content;
  const body = a85 ? ascii85(deflated) : deflated;
  const filter = a85 ? ' /Filter [/ASCII85Decode /FlateDecode]' : compress ? ' /Filter /FlateDecode' : '';
  const parts = [
    '%PDF-1.4\n',
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n',
    '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n',
    '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >> endobj\n',
    `4 0 obj << /Length ${body.length}${filter} >>\nstream\n`,
  ];
  return Buffer.concat([Buffer.from(parts.join(''), 'latin1'), body, Buffer.from('\nendstream\nendobj\n%%EOF\n', 'latin1')]);
}

test('R11 P2-4: inline-image PDFs (BI ... ID ... EI) are probed in compressed and plain content streams; drawInlineImage blocks', () => {
  withWork('vg-r11-p24-', (work) => {
    const cfg = cfgFor(work);
    const cases = [
      ['inline-flate.pdf', makeInlineImagePdf(3840, 2160), 3840, true],
      ['inline-plain.pdf', makeInlineImagePdf(3840, 2160, { compress: false }), 3840, true],
      ['inline-a85.pdf', makeInlineImagePdf(3840, 2160, { a85: true }), 3840, true],
      ['inline-small.pdf', makeInlineImagePdf(64, 64), 64, false],
    ];
    for (const [name, buf, w, mustBlock] of cases) {
      const p = join(work, name);
      writeFileSync(p, buf);
      const info = probePdfImageWrapper(p);
      assert.equal(info.hasRasterImage, true, `${name}: inline image MUST be detected`);
      assert.equal(info.width, w);
      assert.equal(info.scanTruncated, false);
      assert.equal(Boolean(checkReadFile(p, cfg)), mustBlock, `${name}: Read decision`);
    }
    mkdirSync(join(work, 'shots'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 3));
    writeFileSync(join(work, 'inl.py'), "from reportlab.pdfgen import canvas\nc = canvas.Canvas('r.pdf')\nc.drawInlineImage('shots/home.png', 0, 0)\nc.save()\n");
    assert.equal(checkCommand('python inl.py', cfg, { cwd: work })?.rule, 'no-pdf-image-laundering');
  });
});

test('R11 P2-5: HTML/SVG/CSS/JS wrapper variants expose oversized media; small logos do not', () => {
  withWork('vg-r11-p25-', (root) => {
    const cfg = cfgFor(root);
    const page = (body) => `<!doctype html><html><body>${body}</body></html>`;
    let n = 0;
    const site = (files) => {
      const w = join(root, `s${n++}`);
      mkdirSync(join(w, 'shots'), { recursive: true });
      writeFileSync(join(w, 'shots', 'home.png'), makePng(1920, 1080, 4));
      writeFileSync(join(w, 'logo.png'), makePng(64, 64, 2));
      for (const [f, t] of Object.entries(files)) writeFileSync(join(w, f), t);
      return w;
    };
    const url = (w, f) => `file:///${w.replace(/\\/g, '/')}/${f}`;
    const oversized = [
      [{ 'v.html': page('<img srcset="shots/home.png 2x, logo.png 1x">') }, 'v.html'],
      [{ 'v.html': page('<object data="shots/home.png" type="image/png"></object>') }, 'v.html'],
      [{ 'v.html': page('<img src=shots/home.png style="width:100vw">') }, 'v.html'],
      [{ 'v.html': page("<img id=i><script>document.getElementById('i').src = `shots/home.png`;</script>") }, 'v.html'],
      [{ 'v.html': page("<img id=i><script>const n = 'home'; i.src = `shots/${n}.png`;</script>") }, 'v.html'],
      [{ 'v.html': '<html><head><link rel="stylesheet" href="v.css"></head><body><div class="s"></div></body></html>', 'v.css': '.s{background:url(shots/home.png)}' }, 'v.html'],
      [{ 'v.html': '<html><head><link rel=stylesheet href=a.css></head></html>', 'a.css': '@import "b.css";', 'b.css': '.x{background-image:url("shots/home.png")}' }, 'v.html'],
      [{ 'v.svg': '<svg xmlns="http://www.w3.org/2000/svg"><image href="shots/home.png" width="960" height="540"/></svg>' }, 'v.svg'],
      [{ 'v.html': page('<svg><image xlink:href="shots/home.png"/></svg>') }, 'v.html'],
      [{ 'v.html': page('<video poster="shots/home.png"></video>') }, 'v.html'],
      [{ 'v.html': page('<img id=i><script src="app.js"></script>'), 'app.js': "document.getElementById('i').src = 'shots/home.png';" }, 'v.html'],
    ];
    for (const [files, entry] of oversized) {
      const w = site(files);
      const shot = `chrome --headless=new --screenshot="qc.png" "${url(w, entry)}"`;
      assert.equal(inspectBrowserInputForLocalMedia(shot, w, { maxSide: 960 }).hasOversizedMedia, true, `wrapper MUST expose oversized media: ${JSON.stringify(files)}`);
      assert.equal(checkCommand(`chrome --headless=new --print-to-pdf="out.pdf" "${url(w, entry)}"`, cfg, { cwd: w })?.rule, 'no-pdf-image-laundering');
    }
    const loop = site({ 'v.html': page('<img src="/shots/home.png">') });
    assert.equal(inspectBrowserInputForLocalMedia('chrome --headless=new --screenshot="qc.png" "http://127.0.0.1:8123/v.html"', loop, { maxSide: 960 }).hasOversizedMedia, true);

    const small = site({ 'v.html': page('<img src="logo.png" width=48><img srcset="logo.png 1x, logo.png 2x"><h1>Invoice</h1>') });
    assert.equal(inspectBrowserInputForLocalMedia(`chrome --headless=new --screenshot="qc.png" "${url(small, 'v.html')}"`, small, { maxSide: 960 }).hasOversizedMedia, false);
    assert.equal(checkCommand(`chrome --headless=new --print-to-pdf="out.pdf" "${url(small, 'v.html')}"`, cfg, { cwd: small }), null);

    // Screenshot of an oversized wrapper -> output tainted; screenshot of the logo page -> not tainted
    const shotCase = (w, sid) => {
      const cmd = `chrome --headless=new --window-size=480,270 --screenshot="qc.png" "${url(w, 'v.html')}"`;
      assert.equal(pre(cfg, sid, w, cmd).code, 0);
      writeFileSync(join(w, 'qc.png'), makePng(480, 270, 6));
      post(cfg, sid, w, cmd);
      return read(cfg, sid, w, join(w, 'qc.png')).code;
    };
    assert.equal(shotCase(site({ 'v.html': page('<img srcset="shots/home.png">') }), 'p25-shot-big'), 2);
    assert.equal(shotCase(site({ 'v.html': page('<img src="logo.png">') }), 'p25-shot-logo'), 0);
  });
});

test('R11 P2-6: extensionless scripts, stdin, $(cat), exec(open()), runpy, encoded payload files, and import-cap overflow block at PreToolUse', () => {
  withWork('vg-r11-p26-', (work) => {
    const cfg = cfgFor(work);
    mkdirSync(join(work, 'shots'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(1920, 1080, 7));
    const PY = "from PIL import Image\nim = Image.open('shots/home.png')\nim.thumbnail((960, 960))\nim.save('out.png')\n";
    const PS =
      "Add-Type -AssemblyName System.Drawing; $b = [System.Drawing.Image]::FromFile((Resolve-Path shots/home.png)); $t = $b.GetThumbnailImage(960, 540, $null, [IntPtr]::Zero); $t.Save('out.png')";
    const b64 = (s) => Buffer.from(s, 'utf16le').toString('base64');
    writeFileSync(join(work, 'job.txt'), PY);
    writeFileSync(join(work, 'job.b64'), b64(PS));
    writeFileSync(join(work, 'wrapped.b64'), b64(PS).replace(/(.{76})/g, '$1\n'));
    writeFileSync(join(work, 'harmless.txt'), "print('hello')\n");
    writeFileSync(join(work, 'harmless.b64'), b64("Write-Output 'hi'"));
    writeFileSync(join(work, 'psjob.txt'), PS);
    const mustBlock = [
      `python -c "exec(open('job.txt').read())"`,
      `python -c "import runpy; runpy.run_path('job.txt')"`,
      'python -c "$(cat job.txt)"',
      'python < job.txt',
      'cat job.txt | python',
      'python job.txt',
      'CODE=$(cat job.txt); python -c "$CODE"',
      'powershell -NoProfile -ec "$(cat job.b64)"',
      'powershell -NoProfile -ec "$(cat wrapped.b64)"',
      'B=$(cat job.b64); powershell -NoProfile -ec "$B"',
      `python -c "import subprocess; subprocess.run(['magick', 'shots/home.png', '-resize', '25%', 'small.png'])"`,
      'powershell -NoProfile -Command "Get-Content psjob.txt -Raw | iex"',
      'powershell -NoProfile -Command "iex (Get-Content psjob.txt -Raw)"',
    ];
    for (const cmd of mustBlock) assert.equal(pre(cfg, `p26-${cmd}`, work, cmd).code, 2, `MUST BLOCK: ${cmd}`);
    for (const cmd of ['powershell -NoProfile -ec "$(python gen.py)"', 'powershell -NoProfile -ec $env:PAYLOAD']) {
      assert.equal(checkCommand(cmd, cfg, { cwd: work })?.rule, 'uninspectable-command', `opaque encoded payload MUST be denied: ${cmd}`);
    }
    // Code decoded from a file before it runs: the file alone does not show the code
    for (const cmd of [
      `python -c "import base64; from PIL import Image; exec(base64.b64decode(open('payload.dat').read()))"`,
      `node -e "const sharp = require('sharp'); eval(Buffer.from(require('fs').readFileSync('p.b64', 'utf8'), 'base64').toString())"`,
      'powershell -NoProfile -Command "Add-Type -AssemblyName System.Drawing; iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((Get-Content p.b64))))"',
    ]) {
      assert.equal(checkCommand(cmd, cfg, { cwd: work })?.rule, 'uninspectable-command', `decoded payload MUST be denied: ${cmd}`);
    }
    const mustAllow = [
      `python -c "exec(open('harmless.txt').read())"`,
      'powershell -NoProfile -ec "$(cat harmless.b64)"',
      'python harmless.txt',
      'powershell -NoProfile -c "$env:PATH"',
      `python -c "x = eval('1+2'); print(x)"`,
      'git commit -m "exec(open(x).read())"',
      'python -m pytest -q',
      `powershell -NoProfile -Command "iex 'Write-Output hi'"`,
      `powershell -NoProfile -Command "Write-Host 'Running iex now'"`,
    ];
    for (const cmd of mustAllow) assert.equal(pre(cfg, `p26-ok-${cmd}`, work, cmd).code, 0, `MUST ALLOW: ${cmd}`);

    // Import-cap overflow: 40 local modules before the helper, and 3 MiB / 5 MiB padded helpers
    const HELPER = "import os, tempfile\nfrom PIL import Image\n\ndef make_previews():\n    im = Image.open('shots/home.png')\n    im.thumbnail((960, 960))\n    im.save(os.path.join(tempfile.gettempdir(), 'p.png'))\n";
    const pad = (bytes) => `# ${'x'.repeat(78)}\n`.repeat(Math.ceil(bytes / 81));
    const mods = Array.from({ length: 40 }, (_, k) => `m${String(k + 1).padStart(2, '0')}`);
    const c5 = join(work, 'c5');
    mkdirSync(join(c5, 'myapp'), { recursive: true });
    mkdirSync(join(c5, 'shots'), { recursive: true });
    writeFileSync(join(c5, 'myapp', '__init__.py'), '');
    for (const m of mods) writeFileSync(join(c5, 'myapp', `${m}.py`), 'X = 1\n');
    writeFileSync(join(c5, 'myapp', 'imaging.py'), HELPER);
    writeFileSync(join(c5, 'run.py'), `from myapp import (${mods.join(', ')})\nfrom myapp.imaging import make_previews\n\nmake_previews()\n`);
    assert.equal(pre(cfg, 'p26-c5', c5, 'python run.py').code, 2, '40 modules before the helper MUST NOT hide it');
    for (const [name, text] of [
      ['c6', pad(1.5 * 1024 * 1024) + HELPER + pad(1.5 * 1024 * 1024)],
      ['c7', pad(5 * 1024 * 1024) + HELPER],
    ]) {
      const d = join(work, name);
      mkdirSync(d, { recursive: true });
      writeFileSync(join(d, 'imgtools.py'), text);
      writeFileSync(join(d, 'run.py'), 'from imgtools import make_previews\n\nmake_previews()\n');
      assert.equal(pre(cfg, `p26-${name}`, d, 'python run.py').code, 2, `${name}: padded helper MUST be inspected`);
    }
  });
});

test('R11 P3: packaged files carry no review labels', () => {
  const files = [];
  const walk = (d) => {
    for (const ent of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, ent.name);
      if (ent.isDirectory()) walk(p);
      else files.push(p);
    }
  };
  for (const d of ['src', 'bin', 'skills', 'examples']) walk(join(REPO_ROOT, d));
  for (const f of ['README.md', 'CHANGELOG.md']) files.push(join(REPO_ROOT, f));
  const labelRe = /\b(?:R(?:[1-9]|1[0-2])|P[0-3](?:-[0-9A-Z]+)?|F[0-9]{1,2})\b/;
  const hits = files.filter((f) => statSync(f).isFile() && labelRe.test(readFileSync(f, 'utf8')));
  assert.deepEqual(hits, []);
});
