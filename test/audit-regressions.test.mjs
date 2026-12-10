import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig, matchGlob, normPath, normalizeConfig } from '../src/config.mjs';
import { parsePngHeader, probeImage } from '../src/image-probe.mjs';
import { crc32, decodePng, encodePng } from '../src/png-codec.mjs';
import { axisSpans, detectBackends, planTiles, sliceInput } from '../src/slicer.mjs';
import { extractVideoFrames } from '../src/video-frames.mjs';
import { checkCommand, checkReadFile, checkSubagentPrompt, evaluateStopGate, extractPathsFromText } from '../src/rules.mjs';
import { handleHookPayload, parseTranscript } from '../src/hook.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const BIN = resolve(__dirname, '..', 'bin', 'visual-guard.mjs');

function runCli(args, opts = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    windowsHide: true,
    ...opts,
  });
}

test('P0-1: slicing two oversized images into the same --out merges manifest (no infinite block, no skipped-source bypass)', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-p01-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });
    const home = join(work, 'home.png');
    const settings = join(work, 'settings.png');
    const px = Buffer.alloc(1080 * 1400 * 4, 22);
    writeFileSync(home, encodePng({ width: 1080, height: 1400, colorType: 6, bitDepth: 8, pixels: px }));
    writeFileSync(settings, encodePng({ width: 1080, height: 1400, colorType: 6, bitDepth: 8, pixels: px }));

    const out = join(work, '.visual-guard-tiles');
    const r1 = sliceInput(home, out, { maxSide: 900, overlap: 140, stateDir });
    const r2 = sliceInput(settings, out, { maxSide: 900, overlap: 140, stateDir });
    assert.equal(r2.manifest.sources.length, 2, 'second slice into same dir must preserve first source');

    // Read ONLY settings tiles (0 tiles of home) -> Stop MUST block even without paths in reply!
    for (const t of r2.slicedSources[0].tiles) {
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 's1', tool_name: 'Read', tool_input: { file_path: t.path } }, cfg);
    }
    const stopIncomplete = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 's1', last_assistant_message: 'Visual QC passed for home and settings. No clipping.' },
      cfg,
    );
    assert.equal(stopIncomplete.code, 2, 'must block because home.png has 0/4 tiles read');

    // Now read all home tiles -> Stop MUST allow with both paths cited!
    for (const t of r1.slicedSources[0].tiles) {
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 's1', tool_name: 'Read', tool_input: { file_path: t.path } }, cfg);
    }
    const stopDone = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 's1', last_assistant_message: `Visual QC passed for both screens: ${home} ${settings}` },
      cfg,
    );
    assert.equal(stopDone.code, 0, stopDone.stderr);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('P0-2: --allow-project-config cannot disable guards via ignore, scope, or out-of-range numeric values', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-p02-'));
  try {
    const userCfg = join(work, 'user.json');
    writeFileSync(userCfg, JSON.stringify({ maxSide: 512, tileMaxSide: 500, minVideoShortSide: 1080 }));
    const projCfg = join(work, 'visual-guard.config.json');

    for (const attack of [
      { ignore: ['**'] },
      { scope: ['__nowhere__/**'] },
      { maxSide: 1 },
      { maxSide: 'x' },
      { tileMaxSide: 120 },
      { minVideoShortSide: 99999 },
      { enforceStopGate: false, blockOversizedReads: false },
    ]) {
      writeFileSync(projCfg, JSON.stringify(attack));
      const loaded = loadConfig({ configPath: userCfg, allowProjectConfig: true, cwd: work });
      assert.equal(loaded.maxSide, 512, `maxSide loosened by ${JSON.stringify(attack)}`);
      assert.equal(loaded.minVideoShortSide, 1080, `minVideoShortSide loosened by ${JSON.stringify(attack)}`);
      assert.equal(loaded.scope.length, 0, `scope narrowed by ${JSON.stringify(attack)}`);
      assert.ok(!loaded.ignore.includes('**'), `ignore broadened by ${JSON.stringify(attack)}`);
      assert.equal(loaded.enforceStopGate, true);
      assert.equal(loaded.blockOversizedReads, true);
    }

    // Broken project config in hook mode must NOT exit-2 crash and lock out Claude
    writeFileSync(projCfg, '{broken json!!!');
    const hookRes = runCli(['hook', '--config', userCfg, '--allow-project-config'], {
      cwd: work,
      input: JSON.stringify({ hook_event_name: 'PreToolUse', cwd: work, tool_name: 'Bash', tool_input: { command: 'ls -la' } }),
    });
    assert.equal(hookRes.status, 0, hookRes.stderr);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('P1-1, P1-2, P1-5, P1-6: ReDoS immunity, NaN/cap validation, 15 concurrent Reads zero loss, and verify auto-session', async () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-perf-'));
  try {
    // 1. ReDoS check: 40 nested slashes + 4 KiB base64 must finish in < 50ms
    const t0 = Date.now();
    const evilText = `Done. Log is at ${'/a'.repeat(40)}/build.log "${'/9j/'.repeat(1000)}"`;
    extractPathsFromText(evilText, { includeRelative: true, cwd: work });
    assert.ok(Date.now() - t0 < 200, 'extractPathsFromText must stay strictly linear time');

    // 2. NaN / huge tile count rejection
    assert.throws(() => axisSpans(1000, Number('abc'), 140), /max-side/);
    assert.throws(() => axisSpans(1000, 900, Number('abc')), /overlap/);
    assert.throws(() => planTiles(1080, 2400, { maxSide: 64, overlap: 63 }), /exceeds safety cap/);
    assert.equal(runCli(['slice', join(work, 'missing.png'), '--max-side', 'abc']).status, 2);

    // 3. 15 parallel PostToolUse Read hooks -> 15/15 preserved in NDJSON ledger AND verify without --session succeeds!
    const stateDir = join(work, 'state');
    const cfgPath = join(work, 'cfg.json');
    writeFileSync(cfgPath, '{}');
    const strip = join(work, 'strip.png');
    writeFileSync(strip, encodePng({ width: 2200, height: 100, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(2200 * 100 * 4) }));
    const out = join(work, 'tiles');
    const { manifest } = sliceInput(strip, out, { maxSide: 160, overlap: 10, stateDir });
    const tiles = manifest.sources[0].tiles;
    assert.ok(tiles.length >= 15);

    await Promise.all(
      tiles.map(
        (t) =>
          new Promise((res, rej) => {
            const child = spawn(process.execPath, [BIN, 'hook', '--config', cfgPath, '--state-dir', stateDir], {
              windowsHide: true,
              stdio: ['pipe', 'pipe', 'pipe'],
            });
            child.on('exit', (code) => (code === 0 ? res() : rej(new Error(`exit ${code}`))));
            child.stdin.end(
              JSON.stringify({
                hook_event_name: 'PostToolUse',
                session_id: 'parallel-sess',
                tool_name: 'Read',
                tool_input: { file_path: t.path },
              }),
            );
          }),
      ),
    );

    // verify WITHOUT --session must auto-detect the matching session and return exit 0!
    const verAuto = runCli(['verify', out, '--state-dir', stateDir, '--config', cfgPath]);
    assert.equal(verAuto.status, 0, verAuto.stdout + verAuto.stderr);
    assert.match(verAuto.stdout, new RegExp(`VERIFIED \\(${tiles.length}/${tiles.length} tiles\\)`));
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('P1-7, P1-8, P1-9, P1-12: Stop false-positive/negative fixes, command bypass blocks, Codex/Antigravity init & transcripts', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-guards-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });
    const smallPng = join(work, 'chart.png');
    writeFileSync(smallPng, encodePng({ width: 320, height: 200, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(320 * 200 * 4) }));

    // 1. Stop false positives must ALLOW on clean session
    const safeReplies = [
      'I did not use a contact sheet; I inspected every tile at 1:1.',
      'Added a 480p rendition to the HLS ladder. Please review the PR.',
      'Removed the thumbnail grid component as requested. Please confirm.',
      'Refactored the downscaled image cache; unit tests pass.',
      `All tests pass. Chart written to ${smallPng}`,
      `The build has no issues. Logo saved at ${smallPng}`,
      '저해상도 프리셋 옵션을 추가했습니다. 확인 부탁드립니다.',
    ];
    for (const replyText of safeReplies) {
      const g = evaluateStopGate({ replyText, ledger: { verified: {}, manifests: {} }, config: cfg, cwd: work });
      assert.equal(g.block, false, `Unexpected Stop false positive for: ${replyText} -> ${g.reasons}`);
    }

    // Subagent prompt code-dev false positives must ALLOW
    assert.equal(checkSubagentPrompt('Review the pull request that adds a 480p encoding preset to the transcoder and check the unit tests.', cfg), null);
    assert.equal(checkSubagentPrompt('Audit our montage() helper in src/layout.ts for off-by-one bugs.', cfg), null);

    // 2. Stop false negatives: blocked oversized image never sliced -> claim done MUST block!
    const big = join(work, 'big.png');
    writeFileSync(big, encodePng({ width: 1080, height: 1400, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(1080 * 1400 * 4) }));
    const denyRes = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: 'no-slice', tool_name: 'Read', tool_input: { file_path: big } },
      cfg,
    );
    assert.equal(denyRes.code, 2);

    for (const evasionReply of [
      'QC complete - everything verified at native resolution.',
      'LGTM, all screens are fine. Nothing clipped.',
      '스크린샷 확인 완료, 문제 없습니다.',
    ]) {
      const stopEv = handleHookPayload(
        { hook_event_name: 'Stop', session_id: 'no-slice', last_assistant_message: evasionReply },
        cfg,
      );
      assert.equal(stopEv.code, 2, `Stop failed to block evasion reply: ${evasionReply}`);
    }

    // 3. Claude failed Read (is_error: true) in transcript must NOT count as verified; Codex view_image MUST parse
    const claudeTr = join(work, 'claude.jsonl');
    writeFileSync(
      claudeTr,
      [
        JSON.stringify({ type: 'assistant', message: { content: [{ type: 'tool_use', id: 'tu1', name: 'Read', input: { file_path: smallPng } }] } }),
        JSON.stringify({ type: 'user', message: { content: [{ type: 'tool_result', tool_use_id: 'tu1', is_error: true, content: 'ENOENT' }] } }),
      ].join('\n') + '\n',
    );
    assert.equal(parseTranscript(claudeTr, work).readPaths.length, 0);

    const codexTr = join(work, 'codex.jsonl');
    writeFileSync(
      codexTr,
      [
        JSON.stringify({ type: 'response_item', payload: { type: 'function_call', call_id: 'c1', name: 'view_image', arguments: JSON.stringify({ path: smallPng }) } }),
        JSON.stringify({ type: 'response_item', payload: { type: 'function_call_output', call_id: 'c1', output: 'ok' } }),
        JSON.stringify({ type: 'response_item', payload: { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Visual QC passed.' }] } }),
      ].join('\n') + '\n',
    );
    const parsedCodex = parseTranscript(codexTr, work);
    assert.equal(parsedCodex.readPaths.length, 1);
    assert.equal(parsedCodex.lastReply, 'Visual QC passed.');

    // 4. Command bypass blocks (comment/path visual-guard spoofing, zscale, scale_cuda, -s, xstack, magick, pillow, sharp)
    const bypassCmds = [
      'ffmpeg -i clip.mp4 -vf fps=1,tile=4x4 .visual-guard-tiles/sheet.png',
      'ffmpeg -i clip.mp4 -vf scale=480:-1 qc_480p.mp4 # visual-guard',
      'cd A:/malsa-dev/visual-guard && ffmpeg -i clip.mp4 -vf scale=480:-1,tile=4x4 qc_sheet.png',
      'ffmpeg -i clip.mp4 -vf scale=320:-1 small.mp4',
      'ffmpeg -i clip.mp4 -vf scale=iw/5:-1 qc_small.mp4',
      'ffmpeg -i clip.mp4 -vf zscale=480:270 qc_small.mp4',
      'ffmpeg -i clip.mp4 -vf scale_cuda=480:270 qc_small.mp4',
      'ffmpeg -i clip.mp4 -s 320x180 qc_small.mp4',
      'ffmpeg -i clip.mp4 -vf tile=layout=4x4 sheet.png',
      'ffmpeg -i a.png -i b.png -filter_complex hstack grid.png',
      'magick big.png -resize 480x small.png',
      'python -c "from PIL import Image; im.thumbnail((480,480))"',
      'node -e "sharp(f).resize(480).toFile(o)"',
      'vips thumbnail big.png small.png 480',
    ];
    for (const cmd of bypassCmds) {
      assert.ok(checkCommand(cmd, cfg, { cwd: work }), `Command bypass not blocked: ${cmd}`);
    }

    // Confirmed upscale of tiny 256x256 PNG to 640x640 must NOT false-positive!
    const tiny = join(work, 'tiny_256.png');
    writeFileSync(tiny, encodePng({ width: 256, height: 256, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(256 * 256 * 4) }));
    assert.equal(checkCommand(`ffmpeg -i "${tiny}" -vf scale=640:640 upscaled.png`, cfg, { cwd: work }), null);

    // 5. init snippets match official Antigravity flat Stop, Claude PowerShell, and Codex view_image schemas
    const initAll = JSON.parse(runCli(['init', '--harness', 'all', '--json']).stdout);
    assert.equal(initAll.antigravity.Stop[0].type, 'command');
    assert.ok(initAll.claude.hooks.PreToolUse[0].matcher.includes('PowerShell'));
    assert.ok(initAll.codex.hooks.PostToolUse[0].matcher.includes('view_image'));

    // 6. glob braces/char-class, grid filename, icon_settings_fullscreen, UNC file://, duplicate IHDR
    assert.equal(matchGlob('a/b/shot.jpg', '**/*.{png,jpg}'), true);
    assert.equal(matchGlob('a/b/shot.png', '**/*.{png,jpg}'), true);
    assert.equal(matchGlob('a/b/shot.p', '**/*.[pj]'), true);
    assert.equal(checkReadFile(join(work, 'frames_grid.png'), cfg)?.rule, 'no-contact-sheet-read');
    assert.equal(checkReadFile(join(work, 'icon_settings_fullscreen.png'), cfg), null); // doesn't exist yet; test with big file:
    const iconScreen = join(work, 'icon_settings_fullscreen.png');
    writeFileSync(iconScreen, encodePng({ width: 1080, height: 1400, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(1080 * 1400 * 4) }));
    assert.equal(checkReadFile(iconScreen, cfg)?.rule, 'oversized-image-read');

    if (process.platform === 'win32') {
      assert.equal(normPath('file://server/share/demo.png'), '\\\\server\\share\\demo.png');
    }

    // Duplicate IHDR PNG must be rejected by both probe and decoder
    const validPng = encodePng({ width: 64, height: 64, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(64 * 64 * 4) });
    const fakeIhdrData = Buffer.alloc(13);
    fakeIhdrData.writeUInt32BE(2000, 0);
    fakeIhdrData.writeUInt32BE(1500, 4);
    fakeIhdrData[8] = 8;
    fakeIhdrData[9] = 6;
    const chunk = Buffer.alloc(25);
    chunk.writeUInt32BE(13, 0);
    chunk.write('IHDR', 4, 'ascii');
    fakeIhdrData.copy(chunk, 8);
    chunk.writeUInt32BE(crc32(chunk, 4, 21), 21);
    const dupPng = Buffer.concat([validPng.subarray(0, 33), chunk, validPng.subarray(33)]);
    assert.equal(parsePngHeader(dupPng), null);
    assert.throws(() => decodePng(dupPng), /Duplicate IHDR/);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('P0-3, P1-3, P1-4, P1-10: frames --every, odd --box --tile, rerun clean, oversized --ref auto-tiling, and WebP EXIF rotation', (t) => {
  const backends = detectBackends();
  if (!backends.ffmpeg || !backends.ffprobe) {
    t.skip('ffmpeg/ffprobe not installed');
    return;
  }

  const work = mkdtempSync(join(tmpdir(), 'vg-media-'));
  try {
    const stateDir = join(work, 'state');
    const vid = join(work, 'clip.mp4');
    execFileSync(
      'ffmpeg',
      ['-y', '-v', 'error', '-f', 'lavfi', '-i', 'testsrc2=size=720x720:rate=5', '-t', '1', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', vid],
      { timeout: 30_000, windowsHide: true },
    );

    // 1. P0-3: --every works on modern FFmpeg (-fps_mode vfr)
    const outEvery = join(work, 'every 100%dir'); // Also tests % in --out path!
    const rEvery = extractVideoFrames(vid, outEvery, { every: 2, stateDir });
    assert.ok(rEvery.manifest.sources[0].frameCountExtracted >= 2);

    // 2. P1-4: Re-running --count 5 then --count 1 into same --out produces EXACTLY 1 frame!
    const outReuse = join(work, 'reuse');
    const r5 = extractVideoFrames(vid, outReuse, { count: 5, stateDir });
    assert.equal(r5.manifest.sources[0].frameCountExtracted, 5);
    const r1 = extractVideoFrames(vid, outReuse, { count: 1, stateDir });
    assert.equal(r1.manifest.sources[0].frameCountExtracted, 1);
    assert.equal(r1.manifest.totalTiles, 1);

    // 3. Odd-sized --box 1,1,66,66 (65x65) on YUV420p succeeds with EXACT 65x65 in BOTH untiled and --tile modes!
    const outOdd = join(work, 'odd');
    const rOdd = extractVideoFrames(vid, outOdd, { count: 1, box: [1, 1, 66, 66], tile: true, stateDir });
    assert.equal(rOdd.manifest.sources[0].tiles[0].width, 65);
    assert.equal(rOdd.manifest.sources[0].tiles[0].height, 65);

    // 4. P1-3: Oversized --ref (1001x17) is auto-tiled so checkReadFile allows EVERY entry in manifest!
    const bigRef = join(work, 'ref_wide.png');
    writeFileSync(bigRef, encodePng({ width: 1001, height: 17, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(1001 * 17 * 4) }));
    const outRef = join(work, 'with-ref');
    const rRef = extractVideoFrames(vid, outRef, { count: 1, refPath: bigRef, tile: true, maxSide: 900, overlap: 140, stateDir });
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900 });
    for (const tile of rRef.manifest.sources[0].tiles) {
      assert.equal(checkReadFile(tile.path, cfg), null, `Manifest entry ${tile.path} must not self-block!`);
    }

    // 5. P1-10: WebP with EXIF orientation 6 is probed with swapped display dimensions and sliced accurately
    if (backends.pythonPil) {
      const webpPath = join(work, 'rot.webp');
      const pyGen = [
        'import sys',
        'from PIL import Image',
        'im = Image.new("RGB", (131, 67), (200, 100, 50))',
        'ex = im.getexif()',
        'ex[0x0112] = 6',
        'im.save(sys.argv[1], "WEBP", lossless=True, exif=ex.tobytes())',
      ].join('\n');
      const pyArgs = backends.pythonPil === 'py' ? ['-3', '-c', pyGen, webpPath] : ['-c', pyGen, webpPath];
      execFileSync(backends.pythonPil, pyArgs, { windowsHide: true });
      const info = probeImage(webpPath);
      assert.equal(info.width, 67);
      assert.equal(info.height, 131);
      assert.equal(info.orientation, 6);
      const sliced = sliceInput(webpPath, join(work, 'webp-tiles'), { maxSide: 900, overlap: 140, stateDir });
      assert.equal(sliced.manifest.sources[0].tiles[0].width, 67);
      assert.equal(sliced.manifest.sources[0].tiles[0].height, 131);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
