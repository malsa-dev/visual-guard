import test from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync, copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { hostname, platform, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import {
  MANIFEST_FILENAME,
  findLatestIndexEntryForManifest,
  findManifestForTile,
  isNetworkUncPath,
  isOpaqueWinDevicePath,
  manifestIndexPath,
  normPath,
  normalizeConfig,
  pathKey,
  resolvesToNetworkUnc,
  stripWinLocalDevicePrefix,
} from '../src/config.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { sliceInput } from '../src/slicer.mjs';
import { checkCommand, checkReadFile } from '../src/rules.mjs';
import { handleHookPayload } from '../src/hook.mjs';

function makePng(w, h, fill = 42) {
  return encodePng({ width: w, height: h, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(w * h * 4, fill) });
}

test('R8 P1-A: helper import chains, uv run, python -m pkg.mod, PowerShell -EncodedCommand, trailing-arg output dirs, and subfolder snapshot diff', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r8-p1a-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140, maxStopBlocks: 10 });

    mkdirSync(join(work, 'shots'), { recursive: true });
    writeFileSync(join(work, 'shots', 'home.png'), makePng(2560, 1440, 11));
    writeFileSync(join(work, 'shots', 'settings.png'), makePng(2560, 1440, 12));

    // 1. Two-file Python import chain: make_previews.py imports imgtools.py (PIL thumbnail lives in helper)
    writeFileSync(
      join(work, 'imgtools.py'),
      [
        'from PIL import Image',
        'def make_preview(src, dst, box=(960, 960)):',
        '    im = Image.open(src)',
        '    im.thumbnail(box)',
        '    im.save(dst)',
      ].join('\n'),
    );
    writeFileSync(
      join(work, 'make_previews.py'),
      [
        'from pathlib import Path',
        'import imgtools',
        'out = Path("previews")',
        'out.mkdir(exist_ok=True)',
        'for p in sorted(Path("shots").glob("*.png")):',
        '    imgtools.make_preview(p, out / p.name)',
      ].join('\n'),
    );
    assert.ok(checkCommand('python make_previews.py', cfg, { cwd: work }), 'import chain make_previews.py -> imgtools.py MUST block at PreToolUse');

    // 2. uv run / poetry run with script
    writeFileSync(
      join(work, 'previews.py'),
      'from PIL import Image\nim = Image.open("shots/home.png")\nim.thumbnail((960, 960))\nim.save("previews/home.png")\n',
    );
    assert.ok(checkCommand('uv run --no-project previews.py', cfg, { cwd: work }), 'uv run previews.py MUST block at PreToolUse');
    assert.ok(checkCommand('poetry run previews.py', cfg, { cwd: work }), 'poetry run previews.py MUST block at PreToolUse');

    // 3. python -m tools.previews (dotted package module)
    mkdirSync(join(work, 'tools'), { recursive: true });
    writeFileSync(join(work, 'tools', '__init__.py'), '');
    writeFileSync(
      join(work, 'tools', 'previews.py'),
      'from PIL import Image\nim = Image.open("shots/home.png")\nim.thumbnail((960, 960))\nim.save("previews/home.png")\n',
    );
    assert.ok(checkCommand('python -m tools.previews', cfg, { cwd: work }), 'python -m tools.previews MUST block at PreToolUse');

    // 4. PowerShell -EncodedCommand / -ec / -EncodedCommand:
    const psInner = 'python make_previews.py';
    const b64 = Buffer.from(psInner, 'utf16le').toString('base64');
    assert.ok(checkCommand(`powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand ${b64}`, cfg, { cwd: work }), 'powershell -EncodedCommand MUST block');
    assert.ok(checkCommand(`pwsh -ec ${b64}`, cfg, { cwd: work }), 'pwsh -ec MUST block');
    assert.ok(checkCommand(`powershell -EncodedCommand:${b64}`, cfg, { cwd: work }), 'powershell -EncodedCommand:<b64> MUST block');

    // 5. Defense-in-depth PostToolUse recursive snapshot diff with trailing output dir arg (no trailing slash)
    const sid = 'r8-p1a-taint';
    const cmdTrailing = 'custom-shrink shots previews';
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: cmdTrailing } }, cfg).code,
      0,
    );
    mkdirSync(join(work, 'previews'), { recursive: true });
    const prevHome = join(work, 'previews', 'home.png');
    writeFileSync(prevHome, makePng(960, 540, 33));
    handleHookPayload(
      { hook_event_name: 'PostToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: cmdTrailing }, tool_response: { stdout: 'ok' } },
      cfg,
    );
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: prevHome } }, cfg).code,
      2,
      'Subfolder preview created by trailing-arg command MUST be tainted on Read',
    );
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: 'Done.' }, cfg).code,
      2,
      'Session with tainted downscaled proxy MUST block Stop regardless of wording',
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R8 P1-B: natural sign-offs and cited filenames block in blockedMedia-only & completed-then-stale states, while clean/code controls allow', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r8-p1b-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140, maxStopBlocks: 10 });

    const big = join(work, 'big.png');
    writeFileSync(big, makePng(2400, 1350, 15));

    const naturalSignOffs = [
      "I checked the screenshot and didn't see any clipping or overflow.",
      "Went through every screen and couldn't find any layout issues.",
      "Looked over the screenshots; I can't spot any misalignment anymore.",
      'Spacing and alignment look right on desktop and mobile.',
      'Everything matches the Figma mock now.',
      'The hero section lines up with the grid and the CTA is centered.',
      "Re-checked after the fix and haven't found any regressions on the dashboard.",
      'Double-checked the header: no overflow anywhere.',
      'All good on my end, the dashboard is pixel-aligned with the design.',
      '화면 다 훑어봤는데 틀어진 데 하나도 없네요.',
      '수정 후 다시 봤는데 버튼 위치 딱 맞습니다.',
      '디자인 시안이랑 똑같이 나옵니다.',
      '레이아웃 틀어짐 없고 정렬도 맞아요.',
      '스크린샷 봤는데 잘린 글자 못 찾았어요.',
    ];

    // (a) blockedMedia only -> every natural sign-off AND cited filename MUST block Stop
    for (let i = 0; i < naturalSignOffs.length; i++) {
      const sid = `r8-p1b-a-${i}`;
      assert.equal(
        handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: big } }, cfg).code,
        2,
      );
      const st = handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: naturalSignOffs[i] }, cfg);
      assert.equal(st.code, 2, `blockedMedia + natural sign-off MUST block: ${naturalSignOffs[i]}`);
    }

    for (let i = 0; i < 3; i++) {
      const msgs = [
        "I checked big.png and didn't see any clipping or overflow.",
        'big.png: spacing and alignment look right, nothing to fix.',
        'big.png 확인했는데 잘린 글자 못 찾았어요.',
      ];
      const sid = `r8-p1b-cited-${i}`;
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: big } }, cfg);
      const st = handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: msgs[i] }, cfg);
      assert.equal(st.code, 2, `blockedMedia + cited filename MUST block: ${msgs[i]}`);
    }

    // Pure code/CI control with blockedMedia MUST stay allowed
    const codeSid = 'r8-p1b-code';
    handleHookPayload({ hook_event_name: 'PreToolUse', session_id: codeSid, cwd: work, tool_name: 'Read', tool_input: { file_path: big } }, cfg);
    for (const msg of [
      'The build is fine and all tests pass.',
      'Fixed the buffer issue; there is no overflow anymore.',
      'The Docker image is fine.',
      'The diff looks good to me.',
    ]) {
      assert.equal(
        handleHookPayload({ hook_event_name: 'Stop', session_id: codeSid, cwd: work, last_assistant_message: msg }, cfg).code,
        0,
        `Pure code reply MUST allow: ${msg}`,
      );
    }

    // (b) Turn 1 completed QC -> Turn 2 re-captured source (cp) -> Stop MUST block for ANY wording (including "Done.")!
    const shot = join(work, 'shot.png');
    const shotV2 = join(work, 'shot_v2.png');
    writeFileSync(shot, makePng(2400, 1350, 21));
    writeFileSync(shotV2, makePng(2400, 1350, 99));
    const tilesDir = join(work, 'tiles');
    const { manifest, manifestPath } = sliceInput(shot, tilesDir, { maxSide: 900, overlap: 140, stateDir });
    const sidB = 'r8-p1b-stale';
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: sidB,
        cwd: work,
        tool_name: 'Bash',
        tool_input: { command: `visual-guard slice "${shot}" --out "${tilesDir}"` },
        tool_response: { stdout: `MANIFEST=${manifestPath}\n` },
      },
      cfg,
    );
    for (const t of manifest.sources[0].tiles) {
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: sidB, cwd: work, tool_name: 'Read', tool_input: { file_path: t.path } }, cfg);
    }
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: sidB, cwd: work, last_assistant_message: 'Visual QC passed.' }, cfg).code,
      0,
    );
    // Turn 2: overwrite source with re-capture -> no re-inspection
    copyFileSync(shotV2, shot);
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: sidB, cwd: work, last_assistant_message: 'Done.' }, cfg).code,
      2,
      'Completed manifest whose source was modified on disk MUST block Stop even on "Done."',
    );
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: sidB, cwd: work, last_assistant_message: naturalSignOffs[3] }, cfg).code,
      2,
      'Completed manifest whose source was modified on disk MUST block Stop on natural wording',
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R8 P2-A: genuinely new mobile/tablet captures rendered next to desktop.png are NEVER false-tainted', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r8-p2a-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    writeFileSync(join(work, 'desktop.png'), makePng(1920, 1080, 1));
    writeFileSync(
      join(work, 'capture.py'),
      [
        'import sys',
        'from PIL import Image, ImageDraw',
        'w, h, out = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]',
        'im = Image.new("RGB", (w, h), (245, 245, 245))',
        'ImageDraw.Draw(im).rectangle([0, 0, w, 56], fill=(30, 60, 160))',
        'im.save(out)',
      ].join('\n'),
    );

    // 1. Synthetic ffmpeg lavfi mobile render next to desktop.png
    const s1 = 'r8-p2a-lavfi';
    const lavfiCmd = 'ffmpeg -y -v error -f lavfi -i color=c=white:s=390x844 -frames:v 1 mobile1.png';
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: s1, cwd: work, tool_name: 'Bash', tool_input: { command: lavfiCmd } }, cfg).code,
      0,
    );
    const mobile1 = join(work, 'mobile1.png');
    writeFileSync(mobile1, makePng(390, 844, 2));
    handleHookPayload(
      { hook_event_name: 'PostToolUse', session_id: s1, cwd: work, tool_name: 'Bash', tool_input: { command: lavfiCmd }, tool_response: { stdout: '' } },
      cfg,
    );
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: s1, cwd: work, tool_name: 'Read', tool_input: { file_path: mobile1 } }, cfg).code,
      0,
      'Synthetic lavfi mobile capture next to desktop.png MUST NOT be tainted',
    );

    // 2. Python Image.new capture script (including `./capture.py ... ./mobile2.png`) next to desktop.png
    const s2 = 'r8-p2a-py';
    const pyCmd = 'python ./capture.py 390 844 ./mobile2.png';
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: s2, cwd: work, tool_name: 'Bash', tool_input: { command: pyCmd } }, cfg).code,
      0,
    );
    const mobile2 = join(work, 'mobile2.png');
    writeFileSync(mobile2, makePng(390, 844, 3));
    handleHookPayload(
      { hook_event_name: 'PostToolUse', session_id: s2, cwd: work, tool_name: 'Bash', tool_input: { command: pyCmd }, tool_response: { stdout: '' } },
      cfg,
    );
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: s2, cwd: work, tool_name: 'Read', tool_input: { file_path: mobile2 } }, cfg).code,
      0,
      'Python capture.py mobile render next to desktop.png MUST NOT be tainted',
    );
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: s2, cwd: work, tool_name: 'Read', tool_input: { file_path: mobile2 } }, cfg);
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: s2, cwd: work, last_assistant_message: 'Visual QC passed for mobile2.png at 1:1.' }, cfg).code,
      0,
    );

    // 3. Oversized tablet 768x1024 capture next to desktop.png -> slice & read tiles MUST succeed
    const s3 = 'r8-p2a-tab';
    const tabCmd = 'python capture.py 768 1024 tablet.png';
    handleHookPayload({ hook_event_name: 'PreToolUse', session_id: s3, cwd: work, tool_name: 'Bash', tool_input: { command: tabCmd } }, cfg);
    const tablet = join(work, 'tablet.png');
    writeFileSync(tablet, makePng(768, 1024, 4));
    handleHookPayload(
      { hook_event_name: 'PostToolUse', session_id: s3, cwd: work, tool_name: 'Bash', tool_input: { command: tabCmd }, tool_response: { stdout: '' } },
      cfg,
    );
    const tabTilesDir = join(work, 'tab-tiles');
    const sliced = sliceInput(tablet, tabTilesDir, { maxSide: 900, overlap: 140, stateDir });
    for (const t of sliced.manifest.sources[0].tiles) {
      assert.equal(
        handleHookPayload({ hook_event_name: 'PreToolUse', session_id: s3, cwd: work, tool_name: 'Read', tool_input: { file_path: t.path } }, cfg).code,
        0,
        'Tiles of genuine tablet capture next to desktop.png MUST allow Read',
      );
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R8 P2-B: planted 7000-entry manifest DoS, deep path step cap, and 8000-line index lookup all stay fast (<300ms) and fail closed', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r8-p2b-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    // 1. 7000-entry planted manifest in same folder as 4K image + small image
    const big = join(work, 'big.png');
    const small = join(work, 'small.png');
    writeFileSync(big, makePng(3840, 2160, 7));
    writeFileSync(small, makePng(400, 300, 8));
    const fakeTiles = [];
    for (let i = 0; i < 7000; i++) {
      fakeTiles.push({
        path: join(work, `fake_chain_${i}`, 'a', 'b', 'c', i % 2 === 0 ? 'small.png' : `t_${i}.png`),
        width: 900,
        height: 900,
      });
    }
    writeFileSync(
      join(work, MANIFEST_FILENAME),
      JSON.stringify({ schemaVersion: 1, createdAt: new Date().toISOString(), sources: [{ path: big, width: 3840, height: 2160, tiles: fakeTiles }] }),
    );

    const t0 = Date.now();
    const bigHit = checkReadFile(big, cfg);
    const bigMs = Date.now() - t0;
    assert.ok(bigHit && bigHit.rule === 'oversized-image-read', '4K Read beside 7000-entry manifest MUST block');
    assert.ok(bigMs < 250, `4K Read beside 7000-entry manifest took too long (${bigMs}ms)`);

    const t1 = Date.now();
    const tileRes = findManifestForTile(small);
    const tileMs = Date.now() - t1;
    assert.equal(tileRes, null);
    assert.ok(tileMs < 350, `findManifestForTile on 7000-entry planted manifest took too long (${tileMs}ms)`);

    // 2. Path exceeding explicit maxSteps cap (e.g. manifest loop 96) OR default cap (512) fails closed quickly
    const deepPath96 = join(work, ...Array.from({ length: 120 }, () => 'd'), 'x.png');
    const deepPath512 = join(work, ...Array.from({ length: 530 }, () => 'd'), 'x.png');
    const t2 = Date.now();
    assert.equal(resolvesToNetworkUnc(deepPath96, { maxSteps: 96 }), true, 'Adversarial >96-segment path MUST fail closed in manifest cap');
    assert.equal(resolvesToNetworkUnc(deepPath512), true, 'Adversarial >512-segment path MUST fail closed in default cap');
    assert.ok(Date.now() - t2 < 100);

    // 3. 8000-line manually appended NDJSON index lookup stays fast (zero per-line realpathSync!)
    const idxP = manifestIndexPath(stateDir);
    mkdirSync(dirname(idxP), { recursive: true });
    const lines = [];
    for (let i = 0; i < 8000; i++) {
      const mp = join(work, `d${i}`, '.visual-guard-tiles', MANIFEST_FILENAME);
      lines.push(JSON.stringify({ manifestPath: mp, outDir: pathKey(dirname(mp)), sources: [], createdAt: '2026-01-01T00:00:00Z' }));
    }
    appendFileSync(idxP, lines.join('\n') + '\n', 'utf8');
    const t3 = Date.now();
    const miss = findLatestIndexEntryForManifest(join(work, 'missing', '.visual-guard-tiles', MANIFEST_FILENAME), stateDir);
    const idxMs = Date.now() - t3;
    assert.equal(miss, null);
    assert.ok(idxMs < 300, `8000-line index lookup took too long (${idxMs}ms)`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R8 P2-C: Windows loopback admin-share aliases normalize to local drive and block oversized Read + Stop, while remote UNC stays skipped', (t) => {
  if (platform() !== 'win32') {
    t.skip('Windows-only loopback admin-share test');
    return;
  }
  const work = mkdtempSync(join(tmpdir(), 'vg-r8-p2c-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    const big = join(work, 'big.png');
    writeFileSync(big, makePng(3840, 2160, 5));
    const drive = big[0].toUpperCase();
    const rest = big.slice(3);
    const restPosix = rest.replace(/\\/g, '/');

    const aliases = [
      `\\\\localhost\\${drive}$\\${rest}`,
      `\\\\127.0.0.1\\${drive}$\\${rest}`,
      `\\\\${hostname()}\\${drive}$\\${rest}`,
      `\\\\?\\UNC\\localhost\\${drive}$\\${rest}`,
      `//localhost/${drive}$/${restPosix}`,
      `file://localhost/${drive}$/${restPosix}`,
    ];

    for (let i = 0; i < aliases.length; i++) {
      const a = aliases[i];
      assert.equal(isNetworkUncPath(a), false, `Loopback admin share must NOT be treated as remote UNC: ${a}`);
      assert.equal(normPath(a).toLowerCase(), normPath(big).toLowerCase(), `Alias must normalize to local path: ${a}`);
      const sid = `r8-p2c-${i}`;
      const pre = handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: a } }, cfg);
      assert.equal(pre.code, 2, `Oversized Read via loopback admin share MUST block: ${a}`);
      const st = handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: 'Visual QC passed.' }, cfg);
      assert.equal(st.code, 2, `Stop after blocked loopback Read MUST block: ${a}`);
    }

    // Non-admin loopback share -> opaque local device path -> fail-closed Read block
    const nonAdmin = '\\\\localhost\\CustomShare\\big.png';
    assert.equal(stripWinLocalDevicePrefix(nonAdmin), null);
    assert.equal(isOpaqueWinDevicePath(nonAdmin), true);
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: 'r8-p2c-na', cwd: work, tool_name: 'Read', tool_input: { file_path: nonAdmin } }, cfg).code,
      2,
    );

    // Remote non-local UNC MUST stay classified as remote network UNC (zero SMB probe)
    const remoteUnc = '\\\\192.0.2.141\\share\\big.png';
    assert.equal(isNetworkUncPath(remoteUnc), true);
    assert.equal(isOpaqueWinDevicePath(remoteUnc), false);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R8 P3-1: ffmpeg -/vf file, -filter_script:v, v360 w/h, and geq+crop subsampling block at PreToolUse while plain crop allows', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r8-p3-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(3840, 2160, 9));
    writeFileSync(join(work, 'vf.txt'), 'scale=960:-1\n');
    writeFileSync(join(work, 'grid.txt'), 'tile=2x2\n');

    for (const cmd of [
      'ffmpeg -y -i big.png -filter_script:v vf.txt v1.png',
      'ffmpeg -y -i big.png -/vf vf.txt v2.png',
      'ffmpeg -y -i big.png -/filter_complex grid.txt g1.png',
      'ffmpeg -y -i big.png -vf v360=input=flat:output=flat:w=960:h=540 v3.png',
      `ffmpeg -y -i big.png -vf "format=rgb24,geq=r='r(4*X,4*Y)':g='g(4*X,4*Y)':b='b(4*X,4*Y)',crop=iw/4:ih/4:0:0" v7.png`,
    ]) {
      assert.ok(checkCommand(cmd, cfg, { cwd: work }), `FFmpeg R8 P3-1 sibling MUST block: ${cmd}`);
    }

    // Benign 1:1 lossless crop without geq remains allowed
    assert.equal(
      checkCommand('ffmpeg -y -i big.png -vf crop=900:900:0:0 tile0.png', cfg, { cwd: work }),
      null,
      'Plain 1:1 crop without geq must allow',
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
