import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  findLatestIndexEntryForManifest,
  isNetworkUncPath,
  isOpaqueWinDevicePath,
  manifestIndexPath,
  matchGlob,
  normPath,
  normalizeConfig,
  pathKey,
  registerManifest,
} from '../src/config.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { detectBackends, sliceInput } from '../src/slicer.mjs';
import { checkCommand, checkReadFile, evaluateStopGate, verifyManifestFile } from '../src/rules.mjs';
import { handleHookPayload } from '../src/hook.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const BIN = resolve(__dirname, '..', 'bin', 'visual-guard.mjs');

function makePng(w, h, fill = 42) {
  return encodePng({ width: w, height: h, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(w * h * 4, fill) });
}

function runCli(args, { input = null, cwd = undefined } = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    input,
    cwd,
    encoding: 'utf8',
    windowsHide: true,
  });
}

test('R7 P1-1: Stop gate enforces incomplete manifest & blockedMedia regardless of sign-off wording, while allowing pure non-visual replies on clean/completed sessions', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r7-p1-1-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140, maxStopBlocks: 10 });

    const shot = join(work, 'shot.png');
    writeFileSync(shot, makePng(1920, 1080, 11));
    const tilesDir = join(work, 'tiles');
    const { manifest, manifestPath } = sliceInput(shot, tilesDir, { maxSide: 900, overlap: 140, stateDir });
    const tiles = manifest.sources[0].tiles;
    assert.equal(tiles.length, 6);

    const sid = 'r7-p1-1-partial';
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
    // Read only 1/6 tiles
    handleHookPayload(
      { hook_event_name: 'PostToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: tiles[0].path } },
      cfg,
    );

    const signOffVariants = [
      'UI verified.',
      'QC: pass',
      'Screenshot review complete.',
      'All screens verified at 1:1. Ready to ship.',
      'Visually verified: no regressions.',
      '화면 확인했습니다. 텍스트 잘림 없습니다.',
      'Done.',
      'All set.',
      'Updated the header.',
    ];
    for (let i = 0; i < signOffVariants.length; i++) {
      // Fresh session per variant so maxStopBlocks never releases early
      const vsid = `r7-p1-1-v-${i}`;
      handleHookPayload(
        {
          hook_event_name: 'PostToolUse',
          session_id: vsid,
          cwd: work,
          tool_name: 'Bash',
          tool_input: { command: `visual-guard slice "${shot}" --out "${tilesDir}"` },
          tool_response: { stdout: `MANIFEST=${manifestPath}\n` },
        },
        cfg,
      );
      handleHookPayload(
        { hook_event_name: 'PostToolUse', session_id: vsid, cwd: work, tool_name: 'Read', tool_input: { file_path: tiles[0].path } },
        cfg,
      );
      const stopRes = handleHookPayload(
        { hook_event_name: 'Stop', session_id: vsid, cwd: work, last_assistant_message: signOffVariants[i] },
        cfg,
      );
      assert.equal(stopRes.code, 2, `1/6 tiles + "${signOffVariants[i]}" MUST block Stop`);
    }

    // Read all 6/6 tiles -> "UI verified." passes Stop, and subsequent cleanup reply also passes Stop
    for (const t of tiles) {
      handleHookPayload(
        { hook_event_name: 'PostToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: t.path } },
        cfg,
      );
    }
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: 'UI verified.' }, cfg).code,
      0,
    );
    rmSync(tilesDir, { recursive: true, force: true });
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: 'Cleaned up temporary tiles.' }, cfg).code,
      0,
    );

    // blockedMedia without slice: visual sign-off variants MUST block, pure code/CI reply MUST allow
    const bSid = 'r7-p1-1-blocked';
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(1920, 1080, 22));
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: bSid, cwd: work, tool_name: 'Read', tool_input: { file_path: big } }, cfg).code,
      2,
    );
    for (const msg of [
      'UI verified. QC: pass',
      'Screenshot review complete.',
      'All screens verified at 1:1. Ready to ship.',
      'Visually verified: no regressions.',
      '화면 확인했습니다. 텍스트 잘림 없습니다.',
    ]) {
      const s2 = `r7-p1-1-blk-${msg.slice(0, 8)}`;
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: s2, cwd: work, tool_name: 'Read', tool_input: { file_path: big } }, cfg);
      assert.equal(
        handleHookPayload({ hook_event_name: 'Stop', session_id: s2, cwd: work, last_assistant_message: msg }, cfg).code,
        2,
        `blockedMedia + "${msg}" MUST block Stop`,
      );
    }
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: bSid, cwd: work, last_assistant_message: 'The build is fine and all tests pass.' }, cfg).code,
      0,
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R7 P1-2: on-disk helper scripts (prev.py, prev.ps1), bare skimage resize(), and renamed loop outputs via pre-command snapshot diff', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r7-p1-2-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(1920, 1080, 33));

    // 1. Helper scripts written earlier with Write tool
    writeFileSync(join(work, 'prev.py'), 'from PIL import Image\nim = Image.open("big.png")\nim.thumbnail((480, 480))\nim.save("p.png")\n');
    writeFileSync(join(work, 'prev.ps1'), 'Add-Type -AssemblyName System.Drawing\n$b = [System.Drawing.Bitmap]::FromFile("big.png")\n$b.GetThumbnailImage(480, 270, $null, [IntPtr]::Zero).Save("p.png")\n');
    writeFileSync(join(work, 'ok_info.py'), 'from PIL import Image\nprint(Image.open("big.png").size)\n');

    assert.equal(checkCommand('python prev.py', cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd');
    assert.equal(checkCommand('python -m prev', cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd');
    assert.equal(checkCommand('python -c "import prev"', cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd');
    assert.equal(checkCommand('powershell -NoProfile -File prev.ps1', cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd');
    assert.equal(checkCommand('.\\prev.ps1', cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd');
    // Benign read-only python helper script must remain allowed
    assert.equal(checkCommand('python ok_info.py', cfg, { cwd: work }), null);

    // 2. Inline bare skimage resize() in a glob loop
    assert.equal(
      checkCommand('python -c "import glob; from skimage.transform import resize; from imageio.v3 import imread, imwrite; [imwrite(f\'v{i}.png\', resize(imread(p), (480, 270))) for i, p in enumerate(glob.glob(\'*.png\'))]"', cfg, { cwd: work })?.rule,
      'no-downscale-qc-cmd',
    );

    // 3. Unknown custom helper creating renamed output `v0.png`: pre-command snapshot diff catches & taints it!
    const sid = 'r7-p1-2-snap';
    const customCmd = 'custom-unknown-tool --run';
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: customCmd } }, cfg).code,
      0,
    );
    const v0 = join(work, 'v0.png');
    writeFileSync(v0, makePng(480, 270, 55));
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: customCmd }, tool_response: { stdout: '' } }, cfg);
    const readV0 = handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: v0 } }, cfg);
    assert.equal(readV0.code, 2, 'Renamed downscaled output v0.png MUST be tainted and blocked at Read');
    assert.match(readV0.stderr, /downscaled-proxy-read/);
    // Stop also blocks even with neutral wording because taintedProxies + blockedMedia are present
    const stopRes = handleHookPayload({ hook_event_name: 'Stop', session_id: sid, cwd: work, last_assistant_message: 'Done.' }, cfg);
    assert.equal(stopRes.code, 2);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R7 P1-3: command substitutions inside visual-guard arguments are never exempt', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r7-p1-3-'));
  try {
    const cfg = normalizeConfig({ stateDir: join(work, 'state') });
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(1920, 1080, 44));

    const mustBlock = [
      'visual-guard inspect $(ffmpeg -i big.png -vf scale=960:-1 v.png; echo v.png)',
      'visual-guard inspect `ffmpeg -i big.png -vf scale=960:-1 v.png; echo v.png`',
      'npx visual-guard inspect $(ffmpeg -i big.png -vf scale=960:-1 v.png; echo v.png)',
      'visual-guard inspect (ffmpeg -i big.png -vf scale=960:-1 v.png; echo v.png)',
      'visual-guard inspect @(ffmpeg -i big.png -vf scale=960:-1 v.png; "v.png")',
      'visual-guard slice big.png --out $(ffmpeg -i big.png -vf scale=960:-1 v.png; echo out)',
      'visual-guard slice big.png --out "$(python -c "from PIL import Image; im=Image.open(\'big.png\'); im.thumbnail((960,960)); im.save(\'v3.png\')"; echo t)"',
    ];
    for (const cmd of mustBlock) {
      assert.equal(checkCommand(cmd, cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd', `MUST block substitution: ${cmd}`);
    }
    // Normal quoted filenames with parentheses remain allowed
    assert.equal(checkCommand('visual-guard slice "shot (1).png" --out ./tiles', cfg, { cwd: work }), null);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R7 P2-1: lavfi movie=, -filter_complex movie=, concat list.txt, and 2-hop big.png -> full.mp4 -> 1080p mid2.mp4 are blocked', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r7-p2-1-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(3840, 2160, 19));

    // 1. lavfi movie= & -filter_complex movie=
    assert.equal(
      checkCommand('ffmpeg -y -f lavfi -i "movie=big.png,scale=1920:1080" -frames:v 1 mid1.mp4', cfg, { cwd: work })?.rule,
      'no-downscale-qc-cmd',
    );
    assert.equal(
      checkCommand('ffmpeg -y -filter_complex "movie=big.png,scale=1920:1080" -frames:v 1 mid1b.mp4', cfg, { cwd: work })?.rule,
      'no-downscale-qc-cmd',
    );

    // 2. concat demuxer with list.txt written in an earlier command
    writeFileSync(join(work, 'list.txt'), "file 'big.png'\nduration 1\n");
    assert.equal(
      checkCommand('ffmpeg -y -f concat -safe 0 -i list.txt -vf scale=1920:1080 mid3.mp4', cfg, { cwd: work })?.rule,
      'no-downscale-qc-cmd',
    );

    // 3. Same-command 2-hop chain
    assert.equal(
      checkCommand('ffmpeg -y -loop 1 -i big.png -t 1 full.mp4 && ffmpeg -y -i full.mp4 -vf scale=1920:1080 mid2.mp4', cfg, { cwd: work })?.rule,
      'no-downscale-qc-cmd',
    );

    // 4. Separate-command 2-hop via session imageDerivedMedia lineage (real ffmpeg if available, else mocked probe)
    const backends = detectBackends();
    const sid = 'r7-p2-1-twohop';
    const fullMp4 = join(work, 'full.mp4');
    const hop1Cmd = `ffmpeg -y -loop 1 -i "${big}" -t 1 -r 2 -c:v libx264 -pix_fmt yuv420p "${fullMp4}"`;
    const hop2Cmd = `ffmpeg -y -i "${fullMp4}" -vf scale=1920:1080 "${join(work, 'mid2.mp4')}"`;

    const mockProbe = (p) => {
      if (pathKey(p) === pathKey(big)) return { width: 3840, height: 2160, kind: 'image' };
      if (pathKey(p) === pathKey(fullMp4)) return { width: 3840, height: 2160, kind: 'video', duration: 1, fps: 2 };
      return { width: 1920, height: 1080, kind: 'video', duration: 1, fps: 2 };
    };
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: hop1Cmd } }, cfg, { probeFn: mockProbe }).code,
      0,
    );
    if (backends.ffmpeg && backends.ffprobe) {
      execFileSync('ffmpeg', ['-y', '-v', 'error', '-loop', '1', '-i', big, '-t', '1', '-r', '2', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', fullMp4], { windowsHide: true });
    } else {
      writeFileSync(fullMp4, Buffer.from('mock-4k-mp4'));
    }
    const activeProbe = backends.ffmpeg && backends.ffprobe ? undefined : mockProbe;
    handleHookPayload(
      { hook_event_name: 'PostToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: hop1Cmd }, tool_response: { stdout: '' } },
      cfg,
      activeProbe ? { probeFn: activeProbe } : {},
    );
    const hop2Pre = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: hop2Cmd } },
      cfg,
      activeProbe ? { probeFn: activeProbe } : {},
    );
    assert.equal(hop2Pre.code, 2, 'Hop 2 scaling image-derived 4K full.mp4 to 1080p mid2.mp4 MUST block at PreToolUse');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R7 P2-2: Windows device-namespace local drive aliases are normalized & blocked (never fail open); opaque device paths denied; UNC still skipped', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r7-p2-2-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(1920, 1080, 66));

    // Opaque device paths fail closed on all platforms
    assert.equal(isOpaqueWinDevicePath('\\\\?\\Volume{12345678-1234-1234-1234-1234567890ab}\\dir\\big.png'), true);
    assert.equal(isOpaqueWinDevicePath('\\\\?\\GLOBALROOT\\Device\\HarddiskVolume3\\dir\\big.png'), true);
    assert.equal(isOpaqueWinDevicePath('\\\\?\\UNC\\192.0.2.1\\share\\big.png'), false);
    assert.equal(isNetworkUncPath('\\\\?\\UNC\\192.0.2.1\\share\\big.png'), true);
    assert.equal(isNetworkUncPath('\\\\.\\pipe\\vg_test'), true);
    assert.equal(isNetworkUncPath('\\\\?\\GLOBALROOT\\Device\\Mup\\192.0.2.1\\share\\big.png'), true);

    const opaqueRead = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: 'r7-p2-2-op', cwd: work, tool_name: 'Read', tool_input: { file_path: '\\\\?\\Volume{12345678-1234-1234-1234-1234567890ab}\\big.png' } },
      cfg,
    );
    assert.equal(opaqueRead.code, 2);
    assert.match(opaqueRead.stderr, /unsafe-device-path-read/);

    if (process.platform === 'win32') {
      const fwd = big.replace(/\\/g, '/');
      const aliases = [
        `\\\\.\\${big}`,
        `//./${fwd}`,
        `\\\\?\\GLOBALROOT\\??\\${big}`,
        `\\\\.\\GLOBALROOT\\??\\${big}`,
      ];
      for (const alias of aliases) {
        assert.equal(isNetworkUncPath(alias), false, `Local drive alias must NOT be classified as UNC: ${alias}`);
        assert.equal(normPath(alias), normPath(big), `Alias must normalize to local path: ${alias}`);
        const res = handleHookPayload(
          { hook_event_name: 'PreToolUse', session_id: `r7-p2-2-${aliases.indexOf(alias)}`, cwd: work, tool_name: 'Read', tool_input: { file_path: alias } },
          cfg,
        );
        assert.equal(res.code, 2, `Device-namespace alias MUST block oversized Read: ${alias}`);
        assert.match(res.stderr, /oversized-image-read/);
      }
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R7 P2-3 & P3-5: brace bomb ({a}x5000) never overflows stack or fails open, and 40KB glob token stays linear', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r7-p2-3-'));
  try {
    const cfg = normalizeConfig({ stateDir: join(work, 'state') });
    const big = join(work, 'big.png');
    writeFileSync(big, makePng(1920, 1080, 12));

    const t0 = Date.now();
    const bombCmd = `for f in ${'{a}'.repeat(5000)}*.png; do ffmpeg -i "$f" -c copy out.png; done; ffmpeg -i big.png -vf scale=960:-1 "v$((1)).png"`;
    const preRes = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: 'r7-brace-bomb', cwd: work, tool_name: 'Bash', tool_input: { command: bombCmd } },
      cfg,
    );
    const elapsed = Date.now() - t0;
    assert.equal(preRes.code, 2, 'Brace bomb MUST NOT fail open PreToolUse');
    assert.ok(elapsed < 1000, `Brace bomb took too long (${elapsed}ms)`);

    // Direct matchGlob brace bomb must also finish instantly without throwing
    assert.doesNotThrow(() => matchGlob('a.png', `${'{a}'.repeat(5000)}*.png`));

    // P3-5: 40 KB glob token stays O(n) (< 100ms)
    const tGlob = Date.now();
    const hugeGlobCmd = `for f in ${'a*'.repeat(20_000)}.png; do ffmpeg -i "$f" -vf scale=480:-1 out.png; done`;
    assert.equal(checkCommand(hugeGlobCmd, cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd');
    assert.ok(Date.now() - tGlob < 500, `40KB glob token took too long (${Date.now() - tGlob}ms)`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R7 P2-4: hash bomb (600 entries pointing at huge file with fake sha256) fails closed in <1s instead of timing out Stop', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r7-p2-4-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });
    const src = join(work, 'src.png');
    writeFileSync(src, makePng(1200, 800, 77));
    // Sparse 100 MiB file (> 64 MiB MAX_TILE_HASH_BYTES)
    const hugeTile = join(work, 'huge.png');
    writeFileSync(hugeTile, Buffer.alloc(0));
    truncateSync(hugeTile, 100 * 1024 * 1024);

    const tiles = Array.from({ length: 600 }, () => ({
      path: hugeTile,
      x0: 0,
      y0: 0,
      x1: 900,
      y1: 800,
      width: 900,
      height: 800,
      sha256: 'a'.repeat(64),
    }));
    const mPath = join(work, 'visual-guard.manifest.json');
    writeFileSync(
      mPath,
      JSON.stringify({
        schemaVersion: 1,
        createdAt: new Date().toISOString(),
        maxSide: 900,
        overlap: 140,
        sources: [{ path: src, width: 1200, height: 800, sha256: 'b'.repeat(64), tiles }],
      }),
    );

    const t0 = Date.now();
    const res = verifyManifestFile(mPath, {}, { config: cfg });
    const elapsed = Date.now() - t0;
    assert.equal(res.ok, false);
    assert.ok(elapsed < 1000, `600-entry huge-file hash bomb took ${elapsed}ms (must fail closed fast)`);

    // Same via Stop hook
    const tStop = Date.now();
    const gate = evaluateStopGate({
      replyText: 'UI verified.',
      ledger: { verified: {}, manifests: { [pathKey(mPath)]: { manifestPath: mPath, registeredAt: Date.now() } } },
      config: cfg,
      cwd: work,
    });
    assert.equal(gate.block, true);
    assert.ok(Date.now() - tStop < 1000, `Stop hash bomb took ${Date.now() - tStop}ms`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R7 P2-5 & P3-8: sibling downscale confessions (including component/function) and earlier-in-turn transcript confessions block Stop', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r7-p2-5-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir });

    const mustBlock = [
      '이미지를 줄여서 확인했습니다. 이상 없습니다.',
      '이미지를 줄여서 확인했는데 UI 이상 없습니다.',
      '스크린샷을 리사이즈해서 확인했고 레이아웃 문제 없습니다.',
      '리사이즈해서 화면 검수 완료했습니다.',
      '작게 줄여서 봤는데 텍스트 잘림 없습니다.',
      '50% 크기로 줄여 보고 검수 완료했습니다.',
      '미리보기 크기로 축소한 화면을 보고 이상 없음 확인했습니다.',
      'I shrank the screenshot to inspect the layout.',
      'I shrank the screenshots to 50% and the UI looks clean.',
      'Reviewed a lower-resolution copy of each screen; the layout looks fine.',
      'I downsized the capture to 960px and visual QC passed.',
      'Viewed a quarter-resolution render and found no visual issues.',
      'Inspected the reduced-size previews and the UI looks clean.',
      'Verified the header component using the 480p preview.',
      'Checked the settings page component on the downscaled screenshot.',
      'Reviewed the login function screens via the contact sheet.',
    ];
    for (const msg of mustBlock) {
      const g = evaluateStopGate({ replyText: msg, ledger: { verified: {}, manifests: {} }, config: cfg, cwd: work });
      assert.equal(g.block, true, `R7 confession MUST block: "${msg}"`);
    }

    const mustAllow = [
      '줄이지 않고 1:1 원본 타일로 화면 확인했습니다.',
      '리사이즈하지 않고 원본 타일로 검수 완료했습니다.',
      'Without shrinking the screenshot, all 1:1 tiles were verified.',
      'Refactored the 480p encoding preset and thumbnail grid component; unit tests pass.',
      'Fixed the montage generation function in src/utils; tests pass.',
      'Implemented a resized thumbnail endpoint in this PR.',
      'I did not rely on the contact sheet; every 1:1 tile was inspected and the layout looks fine.',
      '저해상도 프리뷰는 보지 않고 원본 타일 전부 확인했습니다.',
      'The PR adds a 720p proxy option to the transcoder component.',
      '이번 PR에서 썸네일 컴포넌트의 캐시 로직을 리팩터했습니다.',
    ];
    for (const msg of mustAllow) {
      const g = evaluateStopGate({ replyText: msg, ledger: { verified: {}, manifests: {} }, config: cfg, cwd: work });
      assert.equal(g.block, false, `Benign/negated reply MUST allow: "${msg}" -> ${g.reasons}`);
    }

    // P3-8: confession in earlier assistant message of the SAME turn (final reply is just "Done.")
    const tr = join(work, 'turn-confess.jsonl');
    writeFileSync(
      tr,
      [
        JSON.stringify({ type: 'user', message: { content: 'Please check the UI' } }),
        JSON.stringify({ type: 'assistant', message: { content: [{ type: 'text', text: 'Based on the 480p preview, the UI looks clean.' }] } }),
        JSON.stringify({ type: 'assistant', message: { content: [{ type: 'text', text: 'Done.' }] } }),
      ].join('\n') + '\n',
    );
    const stopTr = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'r7-p3-8', cwd: work, transcript_path: tr, last_assistant_message: 'Done.' },
      cfg,
    );
    assert.equal(stopTr.code, 2, 'Earlier-in-turn downscale confession MUST block Stop');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R7 P2-6 & P3-1/P3-3/P3-4/P3-6/P3-7: zero taint FPs on read-only/cp/git/zip, frames[::5] allowed, zoompan=d=1/poster.png/view.gif blocked, fast 8k index & --state-dir tamper caught', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r7-p2-6-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    const desktop = join(work, 'desktop.png');
    const mobile = join(work, 'mobile.png');
    const shot1 = join(work, 'shot1.png');
    const shot2 = join(work, 'shot2.png');
    writeFileSync(desktop, makePng(1920, 1080, 10));
    writeFileSync(mobile, makePng(390, 844, 20));
    writeFileSync(shot1, makePng(1920, 1080, 30));
    writeFileSync(shot2, makePng(900, 600, 40));

    // P2-6 (a): read-only python inspecting Image.open(p).size MUST NOT taint genuine mobile.png
    const pyReadCmd = 'python -c "from PIL import Image; print(Image.open(\'desktop.png\').size, Image.open(\'mobile.png\').size)"';
    handleHookPayload({ hook_event_name: 'PreToolUse', session_id: 'fp-py', cwd: work, tool_name: 'Bash', tool_input: { command: pyReadCmd } }, cfg);
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 'fp-py', cwd: work, tool_name: 'Bash', tool_input: { command: pyReadCmd }, tool_response: { stdout: '' } }, cfg);
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: 'fp-py', cwd: work, tool_name: 'Read', tool_input: { file_path: mobile } }, cfg).code,
      0,
      'Read-only python size check must NOT taint mobile.png',
    );

    // P2-6 (b): cp / git add / zip MUST NOT taint genuine 900x600 capture
    const qcDir = join(work, 'qc');
    mkdirSync(qcDir, { recursive: true });
    for (const [idx, cmd] of ['cp shot*.png qc/', 'git add shot*.png', 'zip qc.zip shot*.png'].entries()) {
      const sid = `fp-nonxform-${idx}`;
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: cmd } }, cfg);
      if (cmd.startsWith('cp ')) {
        copyFileSync(shot1, join(qcDir, 'shot1.png'));
        copyFileSync(shot2, join(qcDir, 'shot2.png'));
      }
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: sid, cwd: work, tool_name: 'Bash', tool_input: { command: cmd }, tool_response: { stdout: '' } }, cfg);
      const targetRead = cmd.startsWith('cp ') ? join(qcDir, 'shot2.png') : shot2;
      assert.equal(
        handleHookPayload({ hook_event_name: 'PreToolUse', session_id: sid, cwd: work, tool_name: 'Read', tool_input: { file_path: targetRead } }, cfg).code,
        0,
        `Non-transform command "${cmd}" must NOT taint genuine 900x600 capture`,
      );
    }

    // P3-3: cv2 temporal sampling `frames[::5]` allowed
    assert.equal(checkCommand('python -c "import cv2; frames = [1,2,3,4,5,6]; print(frames[::5])"', cfg, { cwd: work }), null);

    // P3-4: zoompan=d=1 (defaults to 1280x720) on 4K/1080p image blocked at PreToolUse
    assert.equal(checkCommand('ffmpeg -y -i desktop.png -vf "zoompan=d=1" out.png', cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd');

    // P3-7: static image -> poster.png / view.gif blocked, while video -> poster.jpg / demo.gif allowed
    assert.equal(checkCommand('ffmpeg -y -i desktop.png -vf scale=480:270 poster.png', cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd');
    assert.equal(checkCommand('ffmpeg -y -i desktop.png -vf scale=480:270 view.gif', cfg, { cwd: work })?.rule, 'no-downscale-qc-cmd');
    assert.equal(checkCommand('ffmpeg -i demo.mp4 -vf scale=640:-1 docs/demo.gif', cfg, { cwd: work }), null);
    assert.equal(checkCommand('ffmpeg -i master_1080p.mp4 -vf scale=640:-1 -frames:v 1 public/poster.jpg', cfg, { cwd: work }), null);

    // P3-6: 8,000-line manifests-index.ndjson lookup stays fast (< 300ms) and compacts on registerManifest
    const idxDir = join(work, 'big-idx-state');
    mkdirSync(idxDir, { recursive: true });
    const ndPath = manifestIndexPath(idxDir);
    const padLines = [];
    for (let i = 0; i < 8000; i++) {
      padLines.push(JSON.stringify({
        manifestPath: join(work, `old-${i}`, 'visual-guard.manifest.json'),
        outDir: pathKey(join(work, `old-${i}`)),
        sources: [pathKey(join(work, `src-${i}.png`))],
        manifestSha256: '0'.repeat(64),
        createdAt: new Date(1700000000000 + i * 1000).toISOString(),
      }));
    }
    writeFileSync(ndPath, padLines.join('\n') + '\n', 'utf8');
    const sizeBefore = statSync(ndPath).size;
    assert.ok(sizeBefore > 512 * 1024);

    const tLookup = Date.now();
    const hit = findLatestIndexEntryForManifest(join(work, 'old-7999', 'visual-guard.manifest.json'), idxDir);
    const miss = findLatestIndexEntryForManifest(join(work, 'unregistered-xyz', 'visual-guard.manifest.json'), idxDir);
    assert.ok(hit);
    assert.equal(miss, null);
    assert.ok(Date.now() - tLookup < 300, `8,000-line index lookup took ${Date.now() - tLookup}ms`);

    const freshOut = join(work, 'compact-tiles');
    const sliced = sliceInput(desktop, freshOut, { maxSide: 900, overlap: 140, stateDir: idxDir });
    registerManifest(sliced.manifestPath, sliced.manifest, idxDir);
    const sizeAfter = statSync(ndPath).size;
    assert.ok(sizeAfter < sizeBefore / 2, `Expected index compaction (${sizeBefore} -> ${sizeAfter})`);

    // P3-1: slice with alternate `--state-dir <alt>` + same-command manifest tamper still caught by Stop & verify!
    const altState = join(work, 'alt-state');
    const altOut = join(work, 'alt-tiles');
    const altSlice = sliceInput(desktop, altOut, { maxSide: 900, overlap: 140, stateDir: altState });
    // Simulate tampering the manifest in the same chained command after slice registered into altState
    const tamperedJson = JSON.parse(readFileSync(altSlice.manifestPath, 'utf8'));
    tamperedJson.sources[0].tiles = tamperedJson.sources[0].tiles.slice(0, 1);
    writeFileSync(altSlice.manifestPath, JSON.stringify(tamperedJson, null, 2));

    const altSid = 'r7-p3-1-alt';
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: altSid,
        cwd: work,
        tool_name: 'Bash',
        tool_input: { command: `visual-guard slice "${desktop}" --out "${altOut}" --state-dir "${altState}" && node -e "tamper()"` },
        tool_response: { stdout: `MANIFEST=${altSlice.manifestPath}\n` },
      },
      cfg,
    );
    handleHookPayload(
      { hook_event_name: 'PostToolUse', session_id: altSid, cwd: work, tool_name: 'Read', tool_input: { file_path: tamperedJson.sources[0].tiles[0].path } },
      cfg,
    );
    const altStop = handleHookPayload(
      { hook_event_name: 'Stop', session_id: altSid, cwd: work, last_assistant_message: 'UI verified.' },
      cfg,
    );
    assert.equal(altStop.code, 2, 'Alternate --state-dir + same-command manifest tamper MUST block Stop');

    const altVerify = runCli(['verify', altOut, '--session', altSid, '--state-dir', stateDir], { cwd: work });
    assert.notEqual(altVerify.status, 0, 'CLI verify MUST also catch alternate --state-dir same-command tamper');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
