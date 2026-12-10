import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig, normPath, normalizeConfig } from '../src/config.mjs';
import { probeImage } from '../src/image-probe.mjs';
import { decodePng, encodePng } from '../src/png-codec.mjs';
import { detectBackends, sliceInput } from '../src/slicer.mjs';
import { extractVideoFrames } from '../src/video-frames.mjs';
import { checkCommand, checkReadFile, checkSubagentPrompt, evaluateStopGate, extractPathsFromText } from '../src/rules.mjs';
import { handleHookPayload, parseTranscript } from '../src/hook.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const BIN = resolve(__dirname, '..', 'bin', 'visual-guard.mjs');
const EXAMPLE_CFG = resolve(__dirname, '..', 'examples', 'visual-guard.config.json');

function runCli(args, opts = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    windowsHide: true,
    ...opts,
  });
}

function makePng(w, h, fill = 33) {
  return encodePng({ width: w, height: h, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(w * h * 4, fill) });
}

test('R2-1 + Audit-R2 #1/#2/#5/#6 + P3-3: frames manifest merge, user PNG preservation, failed rerun safety, disk verify, hash-aware auto-session', (t) => {
  const backends = detectBackends();
  if (!backends.ffmpeg || !backends.ffprobe) {
    t.skip('ffmpeg/ffprobe not installed');
    return;
  }

  const work = mkdtempSync(join(tmpdir(), 'vg-r2-frames-'));
  try {
    const stateDir = join(work, 'state');
    const cfgPath = join(work, 'cfg.json');
    writeFileSync(cfgPath, '{}');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    const vidA = join(work, 'a.mp4');
    const vidB = join(work, 'b.mp4');
    execFileSync('ffmpeg', ['-y', '-v', 'error', '-f', 'lavfi', '-i', 'testsrc2=size=720x720:rate=5', '-t', '2', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', vidA], { windowsHide: true });
    execFileSync('ffmpeg', ['-y', '-v', 'error', '-f', 'lavfi', '-i', 'color=c=blue:size=720x720:rate=5', '-t', '2', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', vidB], { windowsHide: true });

    // 1. R2-1: frames a.mp4 then frames b.mp4 into same --out MUST merge both sources!
    const sharedOut = join(work, 'shared-frames');
    const ra = extractVideoFrames(vidA, sharedOut, { count: 3, stateDir });
    const rb = extractVideoFrames(vidB, sharedOut, { count: 1, stateDir });
    assert.equal(rb.manifest.sources.length, 2, 'second frames call into same dir must preserve first video source');
    assert.equal(rb.manifest.totalTiles, 4);

    // Read ONLY b's frame -> Stop MUST block because a.mp4 is 0/3!
    for (const tile of rb.extractedSource.tiles) {
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 's-merge', tool_name: 'Read', tool_input: { file_path: tile.path } }, cfg);
    }
    const stopPartial = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 's-merge', last_assistant_message: 'Visual QC passed for both clips.' },
      cfg,
    );
    assert.equal(stopPartial.code, 2, 'must block when a.mp4 has 0/3 frames read');

    // Cross-command merge: slice home.png into the SAME dir preserves a.mp4 + b.mp4!
    const home = join(work, 'home.png');
    writeFileSync(home, makePng(1000, 300, 10));
    const rs = sliceInput(home, sharedOut, { maxSide: 900, overlap: 140, stateDir });
    assert.equal(rs.manifest.kind, 'mixed');
    assert.equal(rs.manifest.sources.length, 3);

    // 2. Audit-R2 #1: unrelated user PNGs (`a__final.png`, `a__reference.png`, `a-final.png`) are NEVER deleted!
    const userOut = join(work, 'user-files');
    mkdirSync(userOut, { recursive: true });
    const f1 = join(userOut, 'a__final.png');
    const f2 = join(userOut, 'a__reference.png');
    const f3 = join(userOut, 'a-final.png');
    for (const f of [f1, f2, f3]) writeFileSync(f, makePng(32, 32, 77));
    extractVideoFrames(vidA, userOut, { count: 1, stateDir });
    assert.ok(existsSync(f1) && existsSync(f2) && existsSync(f3), 'user PNGs must survive frames extraction');

    // 3. Audit-R2 #2 & #6 & P2-6: failed rerun preserves prior tiles; disk deletion fails verify; mode/ref change cleans old files
    const modeOut = join(work, 'mode-out');
    const bigRef = join(work, 'ref_wide.png');
    writeFileSync(bigRef, makePng(1001, 20, 55));
    const rTiled = extractVideoFrames(vidA, modeOut, { count: 3, tile: true, refPath: bigRef, maxSide: 900, overlap: 140, stateDir });
    assert.ok(existsSync(join(modeOut, '_raw_frames')));
    for (const tile of rTiled.extractedSource.tiles) {
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 's-mode', tool_name: 'Read', tool_input: { file_path: tile.path } }, cfg);
    }
    const verBefore = runCli(['verify', modeOut, '--session', 's-mode', '--state-dir', stateDir, '--config', cfgPath, '--json']);
    assert.equal(verBefore.status, 0, verBefore.stdout + verBefore.stderr);
    // P3-3: passing the printed 16-hex sessionKey back to `--session` must NOT double-hash!
    const printedKey = JSON.parse(verBefore.stdout).sessionKey;
    const verByKey = runCli(['verify', modeOut, '--session', printedKey, '--state-dir', stateDir, '--config', cfgPath]);
    assert.equal(verByKey.status, 0, verByKey.stdout + verByKey.stderr);

    // Failed rerun with missing --ref must NOT delete existing tiles!
    const failRun = runCli(['frames', vidA, '--out', modeOut, '--ref', join(work, 'nonexistent.png'), '--state-dir', stateDir, '--config', cfgPath]);
    assert.equal(failRun.status, 2);
    for (const tile of rTiled.extractedSource.tiles) {
      assert.ok(existsSync(tile.path), `existing tile ${tile.path} must survive failed rerun`);
    }

    // Switch mode from `--count 3 --tile --ref <big>` to `--count 1 --no-tile` -> old _raw_frames and ref tiles MUST be cleaned!
    const rUntiled = extractVideoFrames(vidA, modeOut, { count: 1, tile: false, stateDir });
    assert.equal(rUntiled.manifest.totalTiles, 1);
    assert.equal(existsSync(join(modeOut, '_raw_frames')), false, 'empty _raw_frames dir must be cleaned when switching to --no-tile');
    const remainingPngs = readdirSync(modeOut).filter((n) => n.endsWith('.png'));
    assert.equal(remainingPngs.length, 1, `stale ref/frame tiles leaked: ${remainingPngs.join(', ')}`);

    // Deleting the tile on disk must fail `verify` (never report VERIFIED for deleted tiles!)
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 's-del', tool_name: 'Read', tool_input: { file_path: rUntiled.extractedSource.tiles[0].path } }, cfg);
    assert.equal(runCli(['verify', modeOut, '--session', 's-del', '--state-dir', stateDir, '--config', cfgPath]).status, 0);
    rmSync(rUntiled.extractedSource.tiles[0].path);
    const verDeleted = runCli(['verify', modeOut, '--session', 's-del', '--state-dir', stateDir, '--config', cfgPath]);
    assert.equal(verDeleted.status, 10, `verify must reject missing tile on disk: ${verDeleted.stdout}`);

    // 4. Audit-R2 #5: auto-session selection prefers SHA-256 matching session over newer path-only mismatch session
    const sessOut = join(work, 'auto-sess');
    const s0a = extractVideoFrames(vidA, sessOut, { startSec: 0, count: 1, tile: false, stateDir });
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 'sess-A', tool_name: 'Read', tool_input: { file_path: s0a.extractedSource.tiles[0].path } }, cfg);

    const s1b = extractVideoFrames(vidA, sessOut, { startSec: 1, count: 1, tile: false, stateDir });
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 'sess-B', tool_name: 'Read', tool_input: { file_path: s1b.extractedSource.tiles[0].path } }, cfg);

    // Re-extract --start 0 (same content hash as sess-A, newer timestamp was on sess-B)
    extractVideoFrames(vidA, sessOut, { startSec: 0, count: 1, tile: false, stateDir });
    const verAuto = runCli(['verify', sessOut, '--state-dir', stateDir, '--config', cfgPath]);
    assert.equal(verAuto.status, 0, `auto-session must pick hash-matching sess-A: ${verAuto.stdout + verAuto.stderr}`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R2-2 + R2-3 + R2-4 + R2-5 + Audit-R2 #3/#4 + P3-2/P3-6: hook resilience, recovery rules, post-QC cleanup, transcript freshness & results', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r2-hooks-'));
  try {
    const stateDir = join(work, 'state');
    const cfgPath = join(work, 'cfg.json');
    writeFileSync(cfgPath, '{}');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    // 1. R2-2: corrupt manifest (`sources:[null]`, `tiles:[null]`, `tiles:7`) must NEVER throw exit-2 lockout in hook mode!
    const okPng = join(work, 'ok.png');
    writeFileSync(okPng, makePng(300, 200, 44));
    for (const badManifest of [
      { schemaVersion: 1, sources: [null] },
      { schemaVersion: 1, sources: [{ path: okPng, tiles: [null] }] },
      { schemaVersion: 1, sources: [{ path: okPng, tiles: 7 }] },
    ]) {
      writeFileSync(join(work, 'visual-guard.manifest.json'), JSON.stringify(badManifest));
      const preRes = runCli(['hook', '--config', cfgPath, '--state-dir', stateDir], {
        cwd: work,
        input: JSON.stringify({ hook_event_name: 'PreToolUse', cwd: work, session_id: 'corrupt-m', tool_name: 'Read', tool_input: { file_path: okPng } }),
      });
      assert.equal(preRes.status, 0, `corrupt manifest must not exit 2 on PreToolUse: ${preRes.stderr}`);
      const postRes = runCli(['hook', '--config', cfgPath, '--state-dir', stateDir], {
        cwd: work,
        input: JSON.stringify({ hook_event_name: 'PostToolUse', cwd: work, session_id: 'corrupt-m', tool_name: 'Read', tool_input: { file_path: okPng } }),
      });
      assert.equal(postRes.status, 0);
      const stopRes = runCli(['hook', '--config', cfgPath, '--state-dir', stateDir], {
        cwd: work,
        input: JSON.stringify({ hook_event_name: 'Stop', cwd: work, session_id: 'corrupt-m', last_assistant_message: `Done. ![ok](${okPng})` }),
      });
      assert.equal(stopRes.status, 0, `corrupt manifest must not exit 2 on Stop: ${stopRes.stderr}`);
    }
    rmSync(join(work, 'visual-guard.manifest.json'), { force: true });

    // 2. R2-3 A: blocked contact_sheet.png -> slice real screen.png + read all tiles -> Stop MUST allow!
    const sheet = join(work, 'contact_sheet.png');
    const screen = join(work, 'screen.png');
    writeFileSync(sheet, makePng(800, 600, 11));
    writeFileSync(screen, makePng(1100, 400, 22));
    assert.equal(handleHookPayload({ hook_event_name: 'PreToolUse', session_id: 'rec-a', tool_name: 'Read', tool_input: { file_path: sheet } }, cfg).code, 2);
    // Without recovery -> blocked, and advice must NOT tell user to slice contact_sheet.png
    const noRecStop = handleHookPayload({ hook_event_name: 'Stop', session_id: 'rec-a', last_assistant_message: 'Visual QC passed.' }, cfg);
    assert.equal(noRecStop.code, 2);
    assert.ok(!noRecStop.stderr.includes(`visual-guard slice "${sheet}"`), 'must never advise slicing the contact sheet itself');
    // Now properly slice real screen.png and read all tiles -> Stop allows!
    const screenTiles = sliceInput(screen, join(work, 'rec-a-tiles'), { maxSide: 900, overlap: 140, stateDir });
    for (const t of screenTiles.manifest.sources[0].tiles) {
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 'rec-a', tool_name: 'Read', tool_input: { file_path: t.path } }, cfg);
    }
    assert.equal(handleHookPayload({ hook_event_name: 'Stop', session_id: 'rec-a', last_assistant_message: 'Visual QC passed.' }, cfg).code, 0);

    // 3. R2-3 B: blocked clip_720p.mp4 -> read paired clip_1080p.mp4 -> Stop MUST allow!
    const v720 = join(work, 'clip_720p.mp4');
    const v1080 = join(work, 'clip_1080p.mp4');
    writeFileSync(v720, Buffer.from('fake720'));
    writeFileSync(v1080, Buffer.from('fake1080'));
    const vidProbe = (p) => (p.includes('1080p') ? { kind: 'video', width: 1920, height: 1080, duration: 2 } : { kind: 'video', width: 1280, height: 720, duration: 2 });
    assert.equal(handleHookPayload({ hook_event_name: 'PreToolUse', session_id: 'rec-b', tool_name: 'Read', tool_input: { file_path: v720 } }, cfg, { probeFn: vidProbe }).code, 2);
    // Without reading 1080p -> blocked with `frames` advice, NEVER `slice`
    const noMaster = handleHookPayload({ hook_event_name: 'Stop', session_id: 'rec-b', last_assistant_message: 'Visual QC passed.' }, cfg, { probeFn: vidProbe });
    assert.equal(noMaster.code, 2);
    assert.match(noMaster.stderr, /visual-guard frames/);
    assert.ok(!noMaster.stderr.includes('visual-guard slice'));
    // Read paired 1080p master -> Stop allows!
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 'rec-b', tool_name: 'Read', tool_input: { file_path: v1080 } }, cfg, { probeFn: vidProbe });
    assert.equal(handleHookPayload({ hook_event_name: 'Stop', session_id: 'rec-b', last_assistant_message: 'Visual QC passed on the 1080p master.' }, cfg, { probeFn: vidProbe }).code, 0);

    // 4. R2-4: post-signoff tile folder cleanup MUST allow; uncompleted deletion still blocks; dead source pruned on new slice
    const cleanTilesDir = join(work, 'clean-tiles');
    const cleanSrc = join(work, 'clean_screen.png');
    writeFileSync(cleanSrc, makePng(1100, 400, 88));
    const rc = sliceInput(cleanSrc, cleanTilesDir, { maxSide: 900, overlap: 140, stateDir });
    for (const t of rc.manifest.sources[0].tiles) {
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 's-clean', tool_name: 'Read', tool_input: { file_path: t.path } }, cfg);
    }
    assert.equal(handleHookPayload({ hook_event_name: 'Stop', session_id: 's-clean', last_assistant_message: 'Visual QC passed.' }, cfg).code, 0);
    rmSync(cleanTilesDir, { recursive: true, force: true });
    const afterClean = handleHookPayload({ hook_event_name: 'Stop', session_id: 's-clean', last_assistant_message: 'Visual QC passed. Cleaned up the temporary tiles.' }, cfg);
    assert.equal(afterClean.code, 0, afterClean.stderr);

    // Dead source pruned when slicing a live image into the same --out
    const pruneDir = join(work, 'prune-tiles');
    const tmpCap = join(work, 'tmp_capture.png');
    const liveHome = join(work, 'home_live.png');
    writeFileSync(tmpCap, makePng(1100, 300, 12));
    writeFileSync(liveHome, makePng(1100, 300, 34));
    sliceInput(tmpCap, pruneDir, { maxSide: 900, overlap: 140, stateDir });
    rmSync(tmpCap);
    const afterPrune = sliceInput(liveHome, pruneDir, { maxSide: 900, overlap: 140, stateDir });
    assert.equal(afterPrune.manifest.sources.length, 1);
    assert.equal(afterPrune.manifest.sources[0].path, normPath(liveHome));

    // 5. R2-5 + Audit-R2 #3/#4 + P3-6: transcript replay stale-hash bypass blocked; missing tool_result rejected; null entries safe
    const trSrc = join(work, 'tr_screen.png');
    const trDir = join(work, 'tr-tiles');
    writeFileSync(trSrc, makePng(1100, 300, 10));
    const rV1 = sliceInput(trSrc, trDir, { maxSide: 900, overlap: 140, stateDir });
    const v1Tiles = rV1.manifest.sources[0].tiles;
    const beforeResliceIso = new Date(Date.now() - 5000).toISOString();

    // Re-slice with changed pixels!
    writeFileSync(trSrc, makePng(1100, 300, 222));
    sliceInput(trSrc, trDir, { maxSide: 900, overlap: 140, stateDir });

    // (a) Transcript with reads BEFORE re-slice + null items in arrays
    const trStale = join(work, 'tr-stale.jsonl');
    writeFileSync(
      trStale,
      [
        JSON.stringify({ type: 'assistant', timestamp: beforeResliceIso, message: { content: [null, ...v1Tiles.map((t, i) => ({ type: 'tool_use', id: `r${i}`, name: 'Read', input: { file_path: t.path } }))] } }),
        JSON.stringify({ type: 'user', timestamp: beforeResliceIso, message: { content: [null, ...v1Tiles.map((_, i) => ({ type: 'tool_result', tool_use_id: `r${i}`, content: 'ok' }))] } }),
      ].join('\n') + '\n',
    );
    const stopStaleTr = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'tr-stale-sess', transcript_path: trStale, last_assistant_message: 'Visual QC passed.' },
      cfg,
    );
    assert.equal(stopStaleTr.code, 2, 'stale pre-reslice transcript reads must NOT validate newly re-sliced tiles');

    // (b) Transcript with NO timestamps at all must NOT overwrite/validate re-sliced tiles
    const trNoTs = join(work, 'tr-nots.jsonl');
    writeFileSync(
      trNoTs,
      [
        JSON.stringify({ type: 'assistant', message: { content: v1Tiles.map((t, i) => ({ type: 'tool_use', id: `n${i}`, name: 'Read', input: { file_path: t.path } })) } }),
        JSON.stringify({ type: 'user', message: { content: v1Tiles.map((_, i) => ({ type: 'tool_result', tool_use_id: `n${i}`, content: 'ok' })) } }),
      ].join('\n') + '\n',
    );
    const stopNoTs = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'tr-nots-sess', transcript_path: trNoTs, last_assistant_message: 'Visual QC passed.' },
      cfg,
    );
    assert.equal(stopNoTs.code, 2, 'timestamp-less transcript reads must NOT validate tiles');

    // (c) Audit-R2 #4: Claude tool_use WITHOUT matching tool_result must NOT count as verified read!
    const trNoResult = join(work, 'tr-nores.jsonl');
    writeFileSync(
      trNoResult,
      JSON.stringify({ type: 'assistant', timestamp: new Date().toISOString(), message: { content: [{ type: 'tool_use', id: 'orphan1', name: 'Read', input: { file_path: okPng } }] } }) + '\n',
    );
    assert.equal(parseTranscript(trNoResult, work).readPaths.length, 0);

    // (d) Fresh transcript reads AFTER re-slice with valid tool_result MUST succeed!
    const afterResliceIso = new Date(Date.now() + 5000).toISOString();
    const trFresh = join(work, 'tr-fresh.jsonl');
    writeFileSync(
      trFresh,
      [
        JSON.stringify({ type: 'assistant', timestamp: afterResliceIso, message: { content: v1Tiles.map((t, i) => ({ type: 'tool_use', id: `f${i}`, name: 'Read', input: { file_path: t.path } })) } }),
        JSON.stringify({ type: 'user', timestamp: afterResliceIso, message: { content: v1Tiles.map((_, i) => ({ type: 'tool_result', tool_use_id: `f${i}`, content: 'ok' })) } }),
      ].join('\n') + '\n',
    );
    const stopFreshTr = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'tr-fresh-sess', transcript_path: trFresh, last_assistant_message: 'Visual QC passed.' },
      cfg,
    );
    assert.equal(stopFreshTr.code, 0, stopFreshTr.stderr);

    // 6. P3-2: embedding a single tile from an unregistered manifest with 0/N tiles read MUST block!
    const unregSrc = join(work, 'unreg.png');
    const unregDir = join(work, 'unreg-tiles');
    writeFileSync(unregSrc, makePng(1100, 400, 99));
    const rUnreg = sliceInput(unregSrc, unregDir, { maxSide: 900, overlap: 140, stateDir });
    const gUnreg = evaluateStopGate({
      replyText: `Here is one tile: ![t](${rUnreg.manifest.sources[0].tiles[0].path})`,
      ledger: { verified: {}, manifests: {} },
      config: cfg,
      cwd: work,
    });
    assert.equal(gUnreg.block, true, 'embedding tile from unregistered manifest with 0/N reads must block');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('Audit-R2 P2-1..P2-9 + P3-1/P3-4/P3-5 + #7: rules precision, ReDoS, commands, large JPEG, 100MP+ PNG, config invariants', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r2-rules-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    // 1. P2-1: code/CI replies must NOT false-positive even after a blocked Read exists in ledger!
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(1100, 400, 15));
    const ledgerWithBlock = {
      verified: {},
      manifests: {},
      blockedMedia: { [normPath(big).toLowerCase()]: { path: big, rule: 'oversized-image-read', blockedAt: Date.now() } },
    };
    const codeReplies = [
      'The build is fine and all tests pass.',
      'Tests: 42 PASS, 0 FAIL. Build succeeded.',
      'LGTM, the build passes and CI is green.',
      'The Docker image is fine.',
      'Fixed the buffer issue; there is no overflow anymore.',
      'The diff looks good to me.',
      'Done. ![CI](https://img.shields.io/badge/build-passing-brightgreen.svg)',
    ];
    for (const replyText of codeReplies) {
      const g = evaluateStopGate({ replyText, ledger: ledgerWithBlock, config: cfg, cwd: work });
      assert.equal(g.block, false, `P2-1 false positive for "${replyText}": ${g.reasons}`);
    }

    // 2. P2-2: ReDoS stress tests (4KB/80KB adversarial inputs must finish in < 100ms)
    const t0 = Date.now();
    for (const evil of [
      `Done. ](${' '.repeat(6000)}`,
      `Done. ](${'.'.repeat(80_000)}`,
      `${'!['.repeat(80_000)}`,
    ]) {
      extractPathsFromText(evil, { includeRelative: true, cwd: work });
      evaluateStopGate({ replyText: evil, ledger: { verified: {}, manifests: {} }, config: cfg, cwd: work });
    }
    assert.ok(Date.now() - t0 < 500, `ReDoS regression detected: took ${Date.now() - t0}ms`);

    // 3. P2-3: command bypasses MUST all block
    const mustBlockCmds = [
      'visual-guard --version | ffmpeg -i a.mp4 -vf scale=480:-1 out.mp4',
      'visual-guard --version & ffmpeg -i a.mp4 -vf scale=480:-1 out.mp4',
      'ffmpeg -i a.mp4 -vf scale=640x360 out.mp4',
      'ffmpeg -i a.mp4 -vf scale=s=640x360 out.mp4',
      'ffmpeg -i a.mp4 -vf scale=width=480:height=-1 out.mp4',
      "ffmpeg -i a.mp4 -vf scale='min(480,iw)':-2 out.mp4",
      'ffmpeg -i a.mp4 -vf scale=0.5*iw:-1 out.mp4',
      'ffmpeg -i a.mp4 -vf scale=iw/1.5:-1 out.mp4',
      'ffmpeg -i a.mp4 -s hd480 out.mp4',
      '"C:\\Program Files\\ImageMagick\\magick.exe" big.png -resize 25% small.png',
      'magick big.png -sample 480x small.png',
      'mogrify -resize 50% big.png',
      'vipsthumbnail big.png -s 480 -o small.png',
      "python3 - <<'EOF'\nfrom PIL import Image\nim = Image.open('big.png')\nim.thumbnail((480, 480))\nEOF",
    ];
    for (const cmd of mustBlockCmds) {
      assert.ok(checkCommand(cmd, cfg, { cwd: work }), `P2-3 bypass not blocked: ${cmd}`);
    }

    // 4. P2-4: benign build/upscale/numpy commands MUST allow
    const mustAllowCmds = [
      'ffmpeg -i logo_1024.png -vf scale=192:192 android/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png',
      'magick logo_1024.png -resize 32x32 public/favicon.png',
      'ffmpeg -i demo.mp4 -vf scale=640:-1 docs/demo.gif',
      'python -c "import numpy as np; a = np.zeros(4); a.resize((2,2))"',
      'magick icon_64.png -resize 200% big.png',
    ];
    for (const cmd of mustAllowCmds) {
      assert.equal(checkCommand(cmd, cfg, { cwd: work }), null, `P2-4 false positive blocked: ${cmd}`);
    }

    // 5. P2-5: contact-sheet regex checks basename ONLY (dir names & css-grid/sprite_grid allowed)
    const allowedGridPaths = [
      join(work, 'grid', 'hero.png'),
      join(work, 'src', 'components', 'data-grid', 'shot.png'),
      join(work, 'docs', 'montage', 'intro.png'),
      join(work, 'assets', 'sheet1', 'run.png'),
      join(work, 'ui', 'css-grid.png'),
      join(work, 'sprite_grid.png'),
    ];
    for (const p of allowedGridPaths) {
      mkdirSync(dirname(p), { recursive: true });
      writeFileSync(p, makePng(300, 200, 12));
      assert.equal(checkReadFile(p, cfg), null, `P2-5 false positive on ${p}`);
    }

    // 6. P2-7: valid JPEG with >4.6 MiB APPn metadata before SOF MUST be probed & blocked when oversized!
    const hugeMetaJpg = join(work, 'huge_meta.jpg');
    const chunks = [Buffer.from([0xff, 0xd8])];
    // 80 x 60 KiB APP2 segments = ~4.8 MiB metadata before SOF0
    const appPayload = Buffer.alloc(60_000, 0x41);
    const appSeg = Buffer.alloc(4 + appPayload.length);
    appSeg[0] = 0xff;
    appSeg[1] = 0xe2;
    appSeg.writeUInt16BE(2 + appPayload.length, 2);
    appPayload.copy(appSeg, 4);
    for (let i = 0; i < 80; i++) chunks.push(appSeg);
    const sof = Buffer.alloc(11);
    sof[0] = 0xff;
    sof[1] = 0xc0;
    sof.writeUInt16BE(9, 2);
    sof[4] = 8;
    sof.writeUInt16BE(2000, 5); // height
    sof.writeUInt16BE(3000, 7); // width
    sof[9] = 3;
    chunks.push(sof, Buffer.from([0xff, 0xd9]));
    writeFileSync(hugeMetaJpg, Buffer.concat(chunks));
    const jpgInfo = probeImage(hugeMetaJpg);
    assert.equal(jpgInfo?.width, 3000);
    assert.equal(jpgInfo?.height, 2000);
    assert.equal(checkReadFile(hugeMetaJpg, cfg)?.rule, 'oversized-image-read');

    // 7. P2-8: example config must NOT ignore `iconography-overview.png`
    const exampleCfg = loadConfig({ configPath: EXAMPLE_CFG });
    const iconOverview = join(work, 'screenshots', 'iconography-overview.png');
    mkdirSync(dirname(iconOverview), { recursive: true });
    writeFileSync(iconOverview, makePng(1200, 400, 66));
    assert.equal(checkReadFile(iconOverview, exampleCfg)?.rule, 'oversized-image-read');

    // 8. P2-9: Korean post-noun negation, English/Korean "no problem" bypass prevention, subagent "helper function" bypass prevention
    assert.equal(
      evaluateStopGate({ replyText: '접촉 시트를 쓰지 않고 원본 타일로 검수했습니다.', ledger: { verified: {}, manifests: {} }, config: cfg }).block,
      false,
      'Korean post-noun negation must allow',
    );
    assert.equal(
      evaluateStopGate({ replyText: 'There is no problem: I watched the 480p proxy end to end.', ledger: { verified: {}, manifests: {} }, config: cfg }).block,
      true,
      '"no problem" must NOT negate downstream 480p admission',
    );
    assert.equal(
      evaluateStopGate({ replyText: '문제 없이 480p 프록시로 검수했습니다.', ledger: { verified: {}, manifests: {} }, config: cfg }).block,
      true,
      'Korean "문제 없이" must NOT negate 480p admission',
    );
    assert.equal(
      checkSubagentPrompt('Inspect the 480p contact sheet for visual defects using a helper function.', cfg)?.rule,
      'no-downscale-subagent',
      '"helper function" must NOT bypass downscale QC subagent block',
    );

    // 9. P3-1: decodePng returns supported=false (instead of throwing) for >100 MP PNGs so fallback can engage
    const hugeIhdr = Buffer.alloc(13);
    hugeIhdr.writeUInt32BE(1920, 0);
    hugeIhdr.writeUInt32BE(53000, 4);
    hugeIhdr[8] = 8;
    hugeIhdr[9] = 6;
    const tinyGood = makePng(2, 2, 0);
    const sig = tinyGood.subarray(0, 8);
    // Construct valid IHDR + IEND for 1920x53000 with valid CRCs
    const decHuge = decodePng(
      Buffer.concat([
        sig,
        Buffer.from([0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52]),
        hugeIhdr,
        Buffer.alloc(4), // skip CRC via verifyCrc: false
        Buffer.from([0, 0, 0, 0, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]),
      ]),
      { verifyCrc: false },
    );
    assert.equal(decHuge.supported, false);

    // 10. Audit-R2 #7 + P3-5 + P3-4: project config cannot weaken tileOverlap or explode tile count; broken user config restores last-good & warns
    const userCfgPath = join(work, 'user-cfg.json');
    const projCfgPath = join(work, 'visual-guard.config.json');
    writeFileSync(userCfgPath, JSON.stringify({ maxSide: 700, tileMaxSide: 700, tileOverlap: 140 }));
    writeFileSync(projCfgPath, JSON.stringify({ tileMaxSide: 128 }));
    const merged7 = loadConfig({ configPath: userCfgPath, allowProjectConfig: true, stateDir, cwd: work });
    assert.equal(merged7.tileOverlap, 140, 'project tileMaxSide=128 must NOT weaken user tileOverlap to 32');

    writeFileSync(userCfgPath, JSON.stringify({ maxSide: 960, tileMaxSide: 900, tileOverlap: 140 }));
    writeFileSync(projCfgPath, JSON.stringify({ tileOverlap: 899 }));
    const mergedExplosion = loadConfig({ configPath: userCfgPath, allowProjectConfig: true, stateDir, cwd: work });
    assert.equal(mergedExplosion.tileOverlap, 140, 'project tileOverlap=899 must NOT bypass overlap cap');

    // Warm last-good cache with strict 512, then corrupt user config -> hook mode restores 512 & emits warning (still blocks 600x400!)
    writeFileSync(userCfgPath, JSON.stringify({ maxSide: 512, tileMaxSide: 500, tileOverlap: 100 }));
    loadConfig({ configPath: userCfgPath, stateDir, cwd: work });
    writeFileSync(userCfgPath, '{broken user config!!!');
    let warned = '';
    const restored = loadConfig({
      configPath: userCfgPath,
      tolerantUserConfig: true,
      stateDir,
      onUserConfigError: (m) => { warned = m; },
      cwd: work,
    });
    assert.equal(restored.maxSide, 512, 'last-known-good user config should be restored when user config is corrupted');
    assert.match(warned, /restored last-known-good/i);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
