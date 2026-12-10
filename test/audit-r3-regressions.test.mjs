import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig, normalizeConfig } from '../src/config.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { detectBackends, sliceInput } from '../src/slicer.mjs';
import { extractVideoFrames } from '../src/video-frames.mjs';
import { checkCommand, checkReadFile, evaluateStopGate } from '../src/rules.mjs';
import { handleHookPayload } from '../src/hook.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const BIN = resolve(__dirname, '..', 'bin', 'visual-guard.mjs');

function runCli(args, opts = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    windowsHide: true,
    ...opts,
  });
}

function makePng(w, h, fill = 42) {
  return encodePng({ width: w, height: h, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(w * h * 4, fill) });
}

test('P0-1: planted or copied manifests NEVER delete files outside --out or arbitrary user files', (t) => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r3-p0-1-'));
  try {
    const stateDir = join(work, 'state');
    const outsideDir = join(work, 'outside');
    const repoDir = join(work, 'repo');
    const shotsDir = join(repoDir, 'screenshots');
    const tilesDir = join(shotsDir, '.visual-guard-tiles');
    mkdirSync(outsideDir, { recursive: true });
    mkdirSync(join(repoDir, 'src'), { recursive: true });
    mkdirSync(tilesDir, { recursive: true });

    const srcMain = join(repoDir, 'src', 'main.js');
    const absVictim = join(outsideDir, 'abs-victim.png');
    const travSecret = join(outsideDir, 'secret.env');
    const rawVictim = join(outsideDir, 'raw-victim.png');
    const userPngInOut = join(tilesDir, 'user_keep.png');
    writeFileSync(srcMain, 'console.log("precious");\n');
    writeFileSync(absVictim, makePng(32, 32, 1));
    writeFileSync(travSecret, 'SECRET=123\n');
    writeFileSync(rawVictim, makePng(32, 32, 2));
    writeFileSync(userPngInOut, makePng(32, 32, 3));

    const home = join(shotsDir, 'home.png');
    writeFileSync(home, makePng(1000, 300, 10));

    // Plant malicious manifest pointing to relative, absolute, traversal frameSource, rawFramePaths, and user PNG inside outDir
    writeFileSync(
      join(tilesDir, 'visual-guard.manifest.json'),
      JSON.stringify({
        schemaVersion: 1,
        kind: 'mixed',
        outDir: tilesDir,
        sources: [
          {
            sourceKind: 'video',
            path: join(shotsDir, 'deleted_dead.mp4'),
            tiles: [
              { path: 'src/main.js', frameSource: '../../../outside/secret.env' },
              { path: absVictim },
              { path: userPngInOut },
            ],
            rawFramePaths: [rawVictim],
          },
        ],
      }),
    );

    const prevCwd = process.cwd();
    try {
      process.chdir(repoDir);
      sliceInput(home, null, { maxSide: 900, overlap: 140, stateDir });
    } finally {
      process.chdir(prevCwd);
    }

    assert.equal(existsSync(srcMain), true, 'relative src/main.js must NOT be deleted');
    assert.equal(existsSync(absVictim), true, 'absolute outside file must NOT be deleted');
    assert.equal(existsSync(travSecret), true, 'traversal frameSource secret.env must NOT be deleted');
    assert.equal(existsSync(rawVictim), true, 'outside rawFramePaths target must NOT be deleted');
    assert.equal(existsSync(userPngInOut), true, 'non-generated user PNG inside outDir must NOT be deleted');

    // Legitimate workflow: copying a tiles directory and re-slicing into the copy must NOT delete original tiles!
    const origOut = join(work, 'orig-tiles');
    const copyOut = join(work, 'copy-tiles');
    const origRes = sliceInput(home, origOut, { maxSide: 900, overlap: 140, stateDir });
    cpSync(origOut, copyOut, { recursive: true });
    sliceInput(home, copyOut, { maxSide: 900, overlap: 140, stateDir });
    for (const tile of origRes.manifest.sources[0].tiles) {
      assert.equal(existsSync(tile.path), true, `original tile ${tile.path} must survive re-slicing inside copied dir`);
    }

    // Same safety check for extractVideoFrames if ffmpeg is installed
    const backends = detectBackends();
    if (backends.ffmpeg && backends.ffprobe) {
      const vid = join(work, 'clip.mp4');
      execFileSync(
        'ffmpeg',
        ['-y', '-v', 'error', '-f', 'lavfi', '-i', 'testsrc2=size=720x720:rate=5', '-t', '1', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', vid],
        { windowsHide: true },
      );
      const vidOut = join(work, 'vid-out');
      mkdirSync(vidOut, { recursive: true });
      writeFileSync(
        join(vidOut, 'visual-guard.manifest.json'),
        JSON.stringify({
          schemaVersion: 1,
          kind: 'video-frames',
          outDir: vidOut,
          sources: [
            {
              sourceKind: 'video',
              path: join(work, 'dead.mp4'),
              tiles: [{ path: absVictim, frameSource: '../../outside/secret.env' }],
              rawFramePaths: [rawVictim],
            },
          ],
        }),
      );
      extractVideoFrames(vid, vidOut, { count: 1, stateDir });
      assert.equal(existsSync(absVictim), true);
      assert.equal(existsSync(travSecret), true);
      assert.equal(existsSync(rawVictim), true);
    } else {
      void t;
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('P1-1, P2-1, P2-2, P2-3, P3-1: uncompleted manifest deletion blocked even with other live manifest, slice --json links session, contact-sheet recovery strict, post-QC source cleanup allowed, _raw_frames recovery', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r3-stop-'));
  try {
    const stateDir = join(work, 'state');
    const cfgPath = join(work, 'cfg.json');
    writeFileSync(cfgPath, '{}');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    // P1-1: checkout.png (tilesX, 0 read) + settings.png (tilesY, all read) -> deleting tilesX MUST STILL BLOCK!
    const checkout = join(work, 'checkout.png');
    const settings = join(work, 'settings.png');
    writeFileSync(checkout, makePng(1100, 400, 11));
    writeFileSync(settings, makePng(1100, 400, 22));
    const tilesX = join(work, 'tilesX');
    const tilesY = join(work, 'tilesY');
    const rX = sliceInput(checkout, tilesX, { maxSide: 900, overlap: 140, stateDir });
    const rY = sliceInput(settings, tilesY, { maxSide: 900, overlap: 140, stateDir });

    // Register tilesX via PostToolUse Bash and read all tiles of tilesY
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'p1-1-sess',
        cwd: work,
        tool_name: 'Bash',
        tool_input: { command: `visual-guard slice "${checkout}" --out "${tilesX}"` },
        tool_response: { stdout: `MANIFEST=${rX.manifestPath}\n` },
      },
      cfg,
    );
    for (const tile of rY.manifest.sources[0].tiles) {
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 'p1-1-sess', tool_name: 'Read', tool_input: { file_path: tile.path } }, cfg);
    }
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: 'p1-1-sess', last_assistant_message: 'Visual QC passed.' }, cfg).code,
      2,
    );
    // Delete tilesX (uncompleted!) while tilesY remains alive -> MUST STILL BLOCK!
    rmSync(tilesX, { recursive: true, force: true });
    const stopAfterDeleteX = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'p1-1-sess', last_assistant_message: 'Visual QC passed.' },
      cfg,
    );
    assert.equal(stopAfterDeleteX.code, 2, 'Deleting uncompleted tilesX must still block even when tilesY is live');

    // P2-1: `slice --json` without `--out` links manifest to session via JSON output & default outDir!
    const jsonImgDir = join(work, 'json-case');
    mkdirSync(jsonImgDir, { recursive: true });
    const jsonImg = join(jsonImgDir, 'page.png');
    writeFileSync(jsonImg, makePng(1100, 400, 33));
    const sliceJsonRes = runCli(['slice', jsonImg, '--json', '--state-dir', stateDir, '--config', cfgPath], { cwd: jsonImgDir });
    assert.equal(sliceJsonRes.status, 0, sliceJsonRes.stderr);
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'p2-1-sess',
        cwd: jsonImgDir,
        tool_name: 'Bash',
        tool_input: { command: 'visual-guard slice page.png --json' },
        tool_response: { stdout: sliceJsonRes.stdout },
      },
      cfg,
    );
    const stopZeroReads = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'p2-1-sess', cwd: jsonImgDir, last_assistant_message: 'Visual QC passed.' },
      cfg,
    );
    assert.equal(stopZeroReads.code, 2, 'slice --json without --out must register manifest and block on 0/N tile reads');

    // P2-2: contact_sheet.png blocked -> reading unrelated 120x40 logo.png MUST NOT clear recovery!
    const sheet = join(work, 'contact_sheet.png');
    const tinyLogo = join(work, 'small_badge.png');
    writeFileSync(sheet, makePng(800, 600, 50));
    writeFileSync(tinyLogo, makePng(120, 40, 60));
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: 'p2-2-sess', tool_name: 'Read', tool_input: { file_path: sheet } }, cfg).code,
      2,
    );
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 'p2-2-sess', tool_name: 'Read', tool_input: { file_path: tinyLogo } }, cfg);
    const stopLogoBypass = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'p2-2-sess', last_assistant_message: 'Visual QC passed.' },
      cfg,
    );
    assert.equal(stopLogoBypass.code, 2, 'Reading unrelated 120x40 image must NOT satisfy contact-sheet recovery');

    // P2-3: After Stop 0 passes QC, deleting ONLY the temporary source image (leaving tiles/manifest) must NOT false-positive!
    const tempOrig = join(work, 'temp_capture.png');
    const tempTiles = join(work, 'temp-orig-tiles');
    writeFileSync(tempOrig, makePng(1100, 400, 77));
    const rTemp = sliceInput(tempOrig, tempTiles, { maxSide: 900, overlap: 140, stateDir });
    for (const tile of rTemp.manifest.sources[0].tiles) {
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 'p2-3-sess', tool_name: 'Read', tool_input: { file_path: tile.path } }, cfg);
    }
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: 'p2-3-sess', last_assistant_message: 'Visual QC passed.' }, cfg).code,
      0,
    );
    // Delete temp original while tiles still exist
    rmSync(tempOrig);
    const stopAfterSrcCleanup = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'p2-3-sess', last_assistant_message: 'Visual QC passed. Removed temp capture.' },
      cfg,
    );
    assert.equal(stopAfterSrcCleanup.code, 0, `Deleting temp original after QC passed must allow: ${stopAfterSrcCleanup.stderr}`);

    // P3-1: Blocking a raw frame inside `_raw_frames/` recovers once all tiles in its parent manifest are read!
    const rawParent = join(work, 'raw-rec-out');
    const rawDir = join(rawParent, '_raw_frames');
    mkdirSync(rawDir, { recursive: true });
    const rawFrame = join(rawDir, 'clip__f0001.png');
    const fakeVid = join(work, 'clip_src.mp4');
    writeFileSync(rawFrame, makePng(1100, 600, 88));
    writeFileSync(fakeVid, Buffer.from('fakevid'));
    const tile1 = join(rawParent, 'clip__f0001__t01_0_0_900_600.png');
    writeFileSync(tile1, makePng(900, 600, 88));
    writeFileSync(
      join(rawParent, 'visual-guard.manifest.json'),
      JSON.stringify({
        schemaVersion: 1,
        kind: 'video-frames',
        outDir: rawParent,
        sources: [
          {
            sourceKind: 'video',
            path: fakeVid,
            rawFramePaths: [rawFrame],
            tiles: [{ path: tile1, width: 900, height: 600, frameSource: 'clip__f0001.png' }],
          },
        ],
      }),
    );
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: 'p3-1-sess', tool_name: 'Read', tool_input: { file_path: rawFrame } }, cfg).code,
      2,
    );
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 'p3-1-sess', tool_name: 'Read', tool_input: { file_path: tile1 } }, cfg);
    const stopRawRec = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'p3-1-sess', last_assistant_message: 'Visual QC passed.' },
      cfg,
    );
    assert.equal(stopRawRec.code, 0, `Reading all tiles from parent manifest must satisfy blocked _raw_frames read: ${stopRawRec.stderr}`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('P1-2, P2-4, P2-5, P2-6, P2-7, P2-8, P3-2..P3-5: command bypasses, Korean negations, default last-good restore, project maxSide guidance, UNC SMB block, delivery encodes, claims, DEP0187', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r3-rules-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    // P1-2: ALL newly reported command bypasses MUST be blocked!
    const mustBlock = [
      'ffmpeg -i demo.mp4 -vf scale=min(480\\,iw):-2 qc.png',
      'ffmpeg -i demo.mp4 -vf scale=in_w/2:in_h/2 qc.png',
      'ffmpeg -i demo.mp4 -vf scale=iw*1/2:-2 qc.png',
      'ffmpeg -i demo.mp4 -vf scale=1/2*iw:-2 qc.png',
      "ffmpeg -i demo.mp4 -vf scale='if(gt(iw,480),480,iw)':-2 qc.png",
      'ffmpeg -i demo.mp4 -vf scale=if(gt(iw\\,480)\\,480\\,iw):-2 qc.png',
      'vips resize big.png small.png 0.25',
      'python -c "from PIL import Image; Image.open(\'big.png\').reduce(4).save(\'qc.png\')"',
      'python -c "from PIL import Image, ImageOps; ImageOps.contain(Image.open(\'big.png\'), (480, 480)).save(\'qc.png\')"',
      'magick big.png -resample 72 small.png',
      'magick big.png -distort Resize 480x small.png',
    ];
    for (const cmd of mustBlock) {
      assert.ok(checkCommand(cmd, cfg, { cwd: work }), `P1-2 bypass was NOT blocked: ${cmd}`);
    }

    // P2-8: Legitimate delivery encodes (720p web video & poster.jpg without QC context) MUST be allowed!
    const mustAllowDelivery = [
      'ffmpeg -i master_1080p.mp4 -vf scale=-2:720 dist/web_720p.mp4',
      'ffmpeg -i master_1080p.mp4 -vf scale=640:-1 -frames:v 1 public/poster.jpg',
    ];
    for (const cmd of mustAllowDelivery) {
      assert.equal(checkCommand(cmd, cfg, { cwd: work }), null, `P2-8 delivery encode falsely blocked: ${cmd}`);
    }
    // But QC-context 720p or <704p video MUST still be blocked!
    assert.ok(checkCommand('ffmpeg -i master_1080p.mp4 -vf scale=-2:720 qc_720p.mp4', cfg, { cwd: work }));
    assert.ok(checkCommand('ffmpeg -i master_1080p.mp4 -vf scale=720:-2 web_out.mp4', cfg, { cwd: work }));
    assert.ok(checkCommand('ffmpeg -i master_1080p.mp4 -vf scale=640:-1 -frames:v 1 qc_poster.jpg', cfg, { cwd: work }));

    // P2-4: Honest Korean negations with intervening nouns MUST allow, while "문제 없이" MUST still block!
    const honestKo = [
      '480p 프리뷰는 쓰지 않고 1:1 타일로 검수했습니다.',
      '480p 프리뷰 없이 원본 타일을 직접 확인했습니다.',
      '480p 영상은 보지 않고 1080p 마스터로 검수했습니다.',
      '저해상도 프리뷰는 쓰지 않았고 원본을 확인했습니다.',
    ];
    for (const replyText of honestKo) {
      const g = evaluateStopGate({ replyText, ledger: { verified: {}, manifests: {} }, config: cfg, cwd: work });
      assert.equal(g.block, false, `P2-4 honest Korean reply falsely blocked: "${replyText}" -> ${g.reasons}`);
    }
    const sneakyKo = [
      '480p 프리뷰는 문제 없이 검수 완료했습니다.',
      '480p 영상으로 이상 없이 확인했습니다.',
    ];
    for (const replyText of sneakyKo) {
      const g = evaluateStopGate({ replyText, ledger: { verified: {}, manifests: {} }, config: cfg, cwd: work });
      assert.equal(g.block, true, `Sneaky "문제 없이" Korean admission must still block: "${replyText}"`);
    }

    // P2-5: Last-known-good config restoration MUST work WITHOUT passing `--state-dir` (default install hook mode)!
    const noStateDirCfg = join(work, 'default-install-cfg.json');
    writeFileSync(noStateDirCfg, JSON.stringify({ maxSide: 600, tileMaxSide: 600, tileOverlap: 100 }));
    const loadedGood = loadConfig({ configPath: noStateDirCfg, tolerantUserConfig: true, cwd: work });
    assert.equal(loadedGood.maxSide, 600);
    writeFileSync(noStateDirCfg, '{corrupted!!!');
    const restoredNoStateDir = loadConfig({ configPath: noStateDirCfg, tolerantUserConfig: true, cwd: work });
    assert.equal(restoredNoStateDir.maxSide, 600, 'Last-known-good config must restore even without explicit --state-dir');

    // P2-6 & P3-4: Project config maxSide=600 includes --max-side 600 in Read block advice; tileMaxSide=280 is rejected by floor!
    const projWork = join(work, 'proj-test');
    mkdirSync(projWork, { recursive: true });
    const uCfg = join(projWork, 'user.json');
    writeFileSync(uCfg, JSON.stringify({ maxSide: 960, tileMaxSide: 900, tileOverlap: 140 }));
    writeFileSync(join(projWork, 'visual-guard.config.json'), JSON.stringify({ maxSide: 600 }));
    const merged600 = loadConfig({ configPath: uCfg, allowProjectConfig: true, cwd: projWork });
    assert.equal(merged600.maxSide, 600);
    assert.equal(merged600.tileMaxSide, 600);
    const medImg = join(projWork, 'med.png');
    writeFileSync(medImg, makePng(800, 400, 19));
    const readHit = checkReadFile(medImg, merged600);
    assert.equal(readHit?.rule, 'oversized-image-read');
    assert.match(readHit.reason, /--max-side 600/, 'Read block advice must include --max-side matching tightened project config');

    writeFileSync(join(projWork, 'visual-guard.config.json'), JSON.stringify({ tileMaxSide: 280 }));
    const merged280 = loadConfig({ configPath: uCfg, allowProjectConfig: true, cwd: projWork });
    assert.equal(merged280.tileMaxSide, 900, 'Untrusted project tileMaxSide=280 must be rejected to prevent 405-tile DoS');

    // P2-7: UNC / `//` network paths in reply or MANIFEST= must NEVER trigger slow SMB probes (< 200ms!)
    const tUnc = Date.now();
    const uncGate = evaluateStopGate({
      replyText: 'Done. ![logo](//192.0.2.1/share/logo.png) and \\\\192.0.2.1\\share\\screen.png',
      ledger: { verified: {}, manifests: {} },
      config: cfg,
      cwd: work,
    });
    assert.equal(uncGate.block, false);
    assert.ok(Date.now() - tUnc < 1000, `UNC path caused slow SMB probe (${Date.now() - tUnc}ms)`);

    const tUncPost = Date.now();
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'unc-sess',
        cwd: work,
        tool_name: 'Bash',
        tool_input: { command: 'echo ok' },
        tool_response: { stdout: 'MANIFEST=//192.0.2.1/share/visual-guard.manifest.json\n' },
      },
      cfg,
    );
    assert.ok(Date.now() - tUncPost < 1000, `UNC MANIFEST= caused slow SMB probe (${Date.now() - tUncPost}ms)`);

    // P3-3: New completion claims detected; non-visual "node image tag is correct" NOT false-positive!
    const big = join(work, 'big-p3.png');
    writeFileSync(big, makePng(1100, 400, 90));
    const blockedLedger = {
      verified: {},
      manifests: {},
      blockedMedia: { k: { path: big, rule: 'oversized-image-read', blockedAt: Date.now() } },
    };
    for (const claim of [
      'The screenshot looks right.',
      'The layout renders correctly.',
      'All UI screens look perfect.',
      '화면 깨진 곳 없습니다.',
    ]) {
      assert.equal(
        evaluateStopGate({ replyText: claim, ledger: blockedLedger, config: cfg, cwd: work }).block,
        true,
        `P3-3 completion claim missed: "${claim}"`,
      );
    }
    assert.equal(
      evaluateStopGate({ replyText: 'The node image tag is correct.', ledger: blockedLedger, config: cfg, cwd: work }).block,
      false,
      'P3-3 non-visual "node image tag is correct" must NOT false-positive',
    );

    // P3-5: Corrupted ledger with non-string path must NOT throw or emit DEP0187!
    const corruptLedger = {
      verified: {},
      manifests: { bad: { manifestPath: 12345 } },
      blockedMedia: { bad2: { path: { nested: true }, rule: 'oversized-image-read' } },
    };
    assert.doesNotThrow(() => {
      evaluateStopGate({ replyText: 'Visual QC passed.', ledger: corruptLedger, config: cfg, cwd: work });
    });

    // P3-2: `frames --no-tile` on oversized video emits warning to stderr
    const backends = detectBackends();
    if (backends.ffmpeg && backends.ffprobe) {
      const bigVid = join(work, 'wide_1000.mp4');
      execFileSync(
        'ffmpeg',
        ['-y', '-v', 'error', '-f', 'lavfi', '-i', 'testsrc2=size=1000x720:rate=5', '-t', '1', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', bigVid],
        { windowsHide: true },
      );
      const okCfgPath = join(work, 'ok-cfg.json');
      writeFileSync(okCfgPath, '{}');
      const noTileRes = runCli([
        'frames',
        bigVid,
        '--out',
        join(work, 'notile-out'),
        '--count',
        '1',
        '--no-tile',
        '--state-dir',
        stateDir,
        '--config',
        okCfgPath,
      ]);
      assert.equal(noTileRes.status, 0, noTileRes.stderr);
      assert.match(noTileRes.stderr, /Warning: --no-tile extracted frames up to 1000px/);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
