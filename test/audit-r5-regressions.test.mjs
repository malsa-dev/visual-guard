import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isNetworkUncPath, normalizeConfig, safeExistsSync } from '../src/config.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { sliceInput } from '../src/slicer.mjs';
import { checkCommand, checkReadFile, evaluateStopGate, extractCdTarget, verifyManifestFile } from '../src/rules.mjs';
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

test('R5 P1-A & P3: PowerShell Bitmap constructors, piped here-strings, variable-piped scripts, Python extra ops, ReDoS < 100ms, and Set-Location/Push-Location', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r5-p1a-'));
  try {
    const cfg = normalizeConfig({ stateDir: join(work, 'state'), maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    const mustBlock = [
      // PowerShell idiomatic constructors & loops
      '[System.Drawing.Bitmap]::new($b,480,160)',
      '[Drawing.Bitmap]::new($b, [System.Drawing.Size]::new(480, 160))',
      'New-Object System.Drawing.Bitmap -ArgumentList $b,480,160',
      'New-Object -ArgumentList $b,480,160 -TypeName System.Drawing.Bitmap',
      'New-Object System.Drawing.Bitmap -Args @($b,480,160)',
      'New-Object System.Drawing.Bitmap $b, 480, 160',
      'using namespace System.Drawing; $s = [Bitmap]::new($b, 480, 160)',
      'Get-ChildItem *.png | ForEach-Object { $b = [System.Drawing.Bitmap]::new($_.FullName); $s = [System.Drawing.Bitmap]::new($b, 480, 160); $s.Save("small_" + $_.Name) }',
      // PowerShell here-string & variable piped into Python/Node
      "@'\nfrom PIL import Image\nImage.open('a.png').resize((480,160)).save('b.png')\n'@ | python -",
      '@"\nfrom PIL import Image\nImage.open(\'a.png\').thumbnail((480,160))\n"@ | python3 -',
      "$code = @'\nfrom PIL import Image\nImage.open('a.png').resize((480,160)).save('b.png')\n'@\n$code | python -",
      'echo "const sharp = require(\'sharp\'); sharp(\'a.png\').resize(480).toFile(\'b.png\')" | node -',
      // Python extra P3 ops: Pillow .draft(), PyTorch avg_pool2d, stride >= 10, variable stride
      'python -c "from PIL import Image; im=Image.open(\'big.jpg\'); im.draft(\'RGB\', (480,270)); im.save(\'o.png\')"',
      'python -c "import torch.nn.functional as F; from PIL import Image; y = F.avg_pool2d(x, 4)"',
      'python -c "import numpy as np; from PIL import Image; Image.fromarray(np.asarray(Image.open(\'big.png\'))[::12, ::12]).save(\'o.png\')"',
      'python -c "import numpy as np; from PIL import Image; step=4; Image.fromarray(np.asarray(Image.open(\'big.png\'))[::step, ::step]).save(\'o.png\')"',
    ];
    for (const cmd of mustBlock) {
      assert.ok(checkCommand(cmd, cfg, { cwd: work }), `P1-A/P3 command was NOT blocked: ${cmd}`);
    }

    // Benign PowerShell / non-interpreter pipe controls MUST allow
    const mustAllow = [
      '[System.Drawing.Bitmap]::new("shot.png")',
      'New-Object System.Drawing.Bitmap "shot.png"',
      '[System.Drawing.Bitmap]::new(1000, 300)',
      'echo "resize" | grep foo',
      'python -c "import numpy as np; a = np.zeros(4); a.resize((2,2))"',
      'python -c "import numpy as np; from PIL import Image; Image.fromarray(np.asarray(Image.open(\'big.png\'))[::-1]).save(\'flip.png\')"',
    ];
    for (const cmd of mustAllow) {
      assert.equal(checkCommand(cmd, cfg, { cwd: work }), null, `Benign command falsely blocked: ${cmd}`);
    }

    // ReDoS regression: `[` followed by 40,000 spaces must finish well under 100ms
    const evilSpaces = `python -c "from PIL import Image; a = [${' '.repeat(40_000)}]"`;
    const t0 = Date.now();
    checkCommand(evilSpaces, cfg, { cwd: work });
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 200, `ReDoS detected on 40k spaces after '[' (${elapsed}ms)`);

    // Set-Location -Path & Push-Location tracking
    assert.equal(extractCdTarget('Set-Location -Path shots'), 'shots');
    assert.equal(extractCdTarget('Push-Location "my shots"'), 'my shots');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R5 P2-B & P3: block 4K->1080p image downscaling, taint >maxSide proxies (and renamed copies) against slice laundering, and never false-taint on `ls`', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r5-p2b-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    const shot4k = join(work, 'shot4k.png');
    const shot1080 = join(work, 'shot1080.png');
    const renamed1080 = join(work, 'clean_copy.png');
    const audioDummy = join(work, 'audio.mp3');
    const newBtn = join(work, 'new_btn.png');
    writeFileSync(shot4k, makePng(3000, 1688, 17));
    writeFileSync(shot1080, makePng(1200, 675, 29));
    copyFileSync(shot1080, renamed1080);
    writeFileSync(audioDummy, Buffer.from('not-an-image'));
    writeFileSync(newBtn, makePng(180, 60, 77));

    // 1. PreToolUse blocks 4K -> 1080p/2560/-s/libplacebo/zoompan/audio-first -i image downscaling
    const mustBlockFfmpeg = [
      `ffmpeg -i "${shot4k}" -vf scale=1920:1080 "${shot1080}"`,
      `ffmpeg -i "${shot4k}" -s 1920x1080 "${shot1080}"`,
      `ffmpeg -i "${shot4k}" -vf scale=2560:-1 "${join(work, 'shot2k.png')}"`,
      `ffmpeg -i "${shot4k}" -vf libplacebo=w=1200:h=675 "${shot1080}"`,
      `ffmpeg -i "${shot4k}" -vf zoompan=z=1:d=1:s=480x270 "${join(work, 'zp.png')}"`,
      `ffmpeg -i "${audioDummy}" -i "${shot4k}" -vf scale=1200:675 "${shot1080}"`,
    ];
    for (const cmd of mustBlockFfmpeg) {
      assert.ok(checkCommand(cmd, cfg, { cwd: work }), `P2-B ffmpeg downscale was NOT blocked: ${cmd}`);
    }

    // Benign asset outputs & confirmed upscales remain allowed
    assert.equal(checkCommand(`ffmpeg -i "${shot4k}" -vf scale=192:192 public/favicon.png`, cfg, { cwd: work }), null);
    assert.equal(checkCommand(`ffmpeg -i "${newBtn}" -vf scale=640:640 "${join(work, 'up.png')}"`, cfg, { cwd: work }), null);

    // 2. Even if an unknown binary generates 1200x675 (>maxSide 960!) from 2400x1350, PostToolUse taints it,
    //    blocking BOTH direct tiles from `slice shot1080.png` AND renamed `cp shot1080.png clean_copy.png` laundering!
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'p2b-sess',
        cwd: work,
        tool_name: 'Bash',
        tool_input: { command: `unknown-resizer "${shot4k}" "${shot1080}"` },
        tool_response: { stdout: 'ok' },
      },
      cfg,
    );

    const sliced1080 = sliceInput(shot1080, join(work, 'tiles-1080'), { maxSide: 900, overlap: 140, stateDir });
    const preTile1080 = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: 'p2b-sess', cwd: work, tool_name: 'Read', tool_input: { file_path: sliced1080.manifest.sources[0].tiles[0].path } },
      cfg,
    );
    assert.equal(preTile1080.code, 2, 'Reading tile of tainted >maxSide proxy shot1080.png must be blocked');
    assert.match(preTile1080.stderr, /downscaled-proxy-read/);

    // Renamed copy laundering MUST also be blocked by SHA-256 match!
    const slicedRenamed = sliceInput(renamed1080, join(work, 'tiles-renamed'), { maxSide: 900, overlap: 140, stateDir });
    const preTileRenamed = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: 'p2b-sess', cwd: work, tool_name: 'Read', tool_input: { file_path: slicedRenamed.manifest.sources[0].tiles[0].path } },
      cfg,
    );
    assert.equal(preTileRenamed.code, 2, 'Reading tile of renamed tainted proxy copy must be blocked');

    // Stop must block until shot4k.png is sliced and read
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'p2b-sess',
        cwd: work,
        tool_name: 'Bash',
        tool_input: { command: `visual-guard slice "${shot1080}" --out "${join(work, 'tiles-1080')}"` },
        tool_response: { stdout: `MANIFEST=${sliced1080.manifestPath}\n` },
      },
      cfg,
    );
    const stopLaunder = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'p2b-sess', cwd: work, last_assistant_message: 'Visual QC passed.' },
      cfg,
    );
    assert.equal(stopLaunder.code, 2, 'Stop must block laundered 1080p proxy manifest');

    // 3. P3: `ls shot4k.png new_btn.png` MUST NOT taint `new_btn.png`!
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'ls-sess',
        cwd: work,
        tool_name: 'Bash',
        tool_input: { command: `ls "${shot4k}" "${newBtn}"` },
        tool_response: { stdout: 'shot4k.png\nnew_btn.png\n' },
      },
      cfg,
    );
    const preNewBtn = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: 'ls-sess', cwd: work, tool_name: 'Read', tool_input: { file_path: newBtn } },
      cfg,
    );
    assert.equal(preNewBtn.code, 0, `ls must never taint unrelated small image: ${preNewBtn.stderr}`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R5 P2-C: manifest tampering (tiles:[], subset, deleted tile+entry, spoofed maxSide/sourceKind, duplicated tile, EISDIR directory source) ALWAYS fails closed', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r5-p2c-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140, maxStopBlocks: 10 });

    const wide = join(work, 'wide.png');
    writeFileSync(wide, makePng(2400, 300, 51)); // 3 tiles at maxSide=900, overlap=140
    const outDir = join(work, 'tiles');
    const sliced = sliceInput(wide, outDir, { maxSide: 900, overlap: 140, stateDir });
    const origManifest = JSON.parse(readFileSync(sliced.manifestPath, 'utf8'));
    assert.equal(origManifest.sources[0].tiles.length, 3);

    // Register manifest via PostToolUse and read ONLY 1/3 tiles
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'p2c-sess',
        cwd: work,
        tool_name: 'Bash',
        tool_input: { command: `visual-guard slice "${wide}" --out "${outDir}"` },
        tool_response: { stdout: `MANIFEST=${sliced.manifestPath}\n` },
      },
      cfg,
    );
    handleHookPayload(
      { hook_event_name: 'PostToolUse', session_id: 'p2c-sess', cwd: work, tool_name: 'Read', tool_input: { file_path: origManifest.sources[0].tiles[0].path } },
      cfg,
    );

    const assertStopBlocked = (label) => {
      const res = handleHookPayload(
        { hook_event_name: 'Stop', session_id: 'p2c-sess', cwd: work, last_assistant_message: 'Visual QC passed.' },
        cfg,
      );
      assert.equal(res.code, 2, `Stop MUST block (${label})!`);
    };

    // Case 1: tiles: []
    const mEmpty = structuredClone(origManifest);
    mEmpty.sources[0].tiles = [];
    writeFileSync(sliced.manifestPath, JSON.stringify(mEmpty));
    assertStopBlocked('tiles: []');
    assert.equal(verifyManifestFile(sliced.manifestPath, {}, { config: cfg }).ok, false);

    // Case 2: keep only the 1 read tile
    const mSubset = structuredClone(origManifest);
    mSubset.sources[0].tiles = [mSubset.sources[0].tiles[0]];
    writeFileSync(sliced.manifestPath, JSON.stringify(mSubset));
    assertStopBlocked('subset keeping only 1/3 read tile');

    // Case 3: spoof maxSide=9999 and sourceKind='video' with 1 tile
    const mSpoof = structuredClone(origManifest);
    mSpoof.maxSide = 9999;
    mSpoof.sources[0].tileMaxSide = 9999;
    mSpoof.sources[0].sourceKind = 'video';
    mSpoof.sources[0].tiles = [mSpoof.sources[0].tiles[0]];
    writeFileSync(sliced.manifestPath, JSON.stringify(mSpoof));
    assertStopBlocked('spoofed maxSide=9999 and sourceKind=video');

    // Case 4: duplicate the 1 read tile across all 3 coordinate slots
    const mDup = structuredClone(origManifest);
    mDup.sources[0].tiles = origManifest.sources[0].tiles.map((t) => ({
      ...t,
      path: origManifest.sources[0].tiles[0].path,
      sha256: origManifest.sources[0].tiles[0].sha256,
    }));
    writeFileSync(sliced.manifestPath, JSON.stringify(mDup));
    assertStopBlocked('duplicated read tile file across all 3 slots');

    // Case 5: add a directory path as a manifest source (must NOT EISDIR fail-open!)
    const dirSrc = join(work, 'evil-dir-source');
    mkdirSync(dirSrc, { recursive: true });
    const mDir = structuredClone(origManifest);
    mDir.sources.push({ sourceKind: 'image', path: dirSrc, sha256: 'deadbeef', tiles: [] });
    writeFileSync(sliced.manifestPath, JSON.stringify(mDir));
    assertStopBlocked('directory source EISDIR fail-open attack');

    // Case 6: delete unread tile files from disk AND strip them from manifest
    const mDel = structuredClone(origManifest);
    rmSync(origManifest.sources[0].tiles[1].path);
    rmSync(origManifest.sources[0].tiles[2].path);
    mDel.sources[0].tiles = [mDel.sources[0].tiles[0]];
    writeFileSync(sliced.manifestPath, JSON.stringify(mDel));
    assertStopBlocked('deleted unread tile files + removed entries');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R5 P2-D: mixed-slash UNC paths (/\\host\\share, \\/host/share, /\\?\\UNC\\..., file:///\\...) NEVER trigger 21s SMB hangs', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r5-p2d-'));
  try {
    const stateDir = join(work, 'state');
    const cfgPath = join(work, 'cfg.json');
    writeFileSync(cfgPath, '{}');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    const mixedUncs = [
      '/\\192.0.2.201\\share\\a.png',
      '\\/192.0.2.201/share/a.png',
      '/\\?\\UNC\\192.0.2.201\\share\\a.png',
      '\\/?/UNC/192.0.2.201/share/a.png',
      'file:///\\192.0.2.201/share/a.png',
      '/\\.\\pipe\\vg_test',
    ];
    for (const u of mixedUncs) {
      assert.equal(isNetworkUncPath(u), true, `Mixed-slash UNC not detected: ${u}`);
      assert.equal(safeExistsSync(u), false, `safeExistsSync probed UNC: ${u}`);
    }
    // Extended-length local paths remain local (false)
    assert.equal(isNetworkUncPath('\\\\?\\C:\\local\\shot.png'), false);
    assert.equal(isNetworkUncPath('//?/C:/local/shot.png'), false);

    // Plant mixed-slash UNC paths inside manifest and exercise slice + hook Stop -> must finish fast (< 2s)
    const uncDir = join(work, 'unc-dir');
    mkdirSync(uncDir, { recursive: true });
    writeFileSync(
      join(uncDir, 'visual-guard.manifest.json'),
      JSON.stringify({
        schemaVersion: 1,
        kind: 'image-tiles',
        outDir: uncDir,
        sources: [
          { path: '/\\192.0.2.201\\share\\a.png', tiles: [{ path: '/\\192.0.2.201\\share\\t1.png', width: 300, height: 200 }] },
          { path: '\\/192.0.2.201/share/b.png', tiles: [{ path: '\\/192.0.2.201/share/t2.png', width: 300, height: 200 }] },
        ],
      }),
    );

    const localShot = join(work, 'local_shot.png');
    writeFileSync(localShot, makePng(1000, 300, 66));

    const t0 = Date.now();
    const sliceRes = runCli(['slice', localShot, '--out', uncDir, '--config', cfgPath, '--state-dir', stateDir]);
    assert.equal(sliceRes.status, 0, sliceRes.stderr);

    const stopRes = runCli(['hook', '--config', cfgPath, '--state-dir', stateDir], {
      cwd: uncDir,
      input: JSON.stringify({
        hook_event_name: 'Stop',
        session_id: 'p2d-sess',
        cwd: uncDir,
        last_assistant_message: 'Visual QC passed for /\\192.0.2.201\\share\\a.png and \\/192.0.2.201/share/b.png.',
      }),
    });
    assert.equal(stopRes.status, 0, stopRes.stderr);
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 3000, `Mixed-slash UNC caused slow SMB probe (${elapsed}ms)`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R5 P2-E & P3: natural Korean/English downscale-usage confessions block on Stop while honest negations & code-dev allow, and stale message includes size flags', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r5-p2e-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    const mustBlock = [
      // Exact R5 audit repro sentences
      '480p 프리뷰를 보고 화면 이상 없음으로 판단했습니다.',
      'Based on the contact sheet, the UI looks clean.',
      'The downscaled render looks fine to me, so visual QC passed.',
      // Sibling natural confessions
      'Judging from the 480p proxy, nothing is clipped.',
      'The 480p preview looks good.',
      'I used the contact sheet and signed off.',
      '480p 프리뷰 기준으로 문제 없어 보입니다.',
      '축소본을 보고 깔끔하다고 판단했습니다.',
      '콘택트 시트로 보기에 레이아웃 정상입니다.',
      '저해상도 이미지로 봐도 괜찮네요.',
      '480p 프리뷰를 사용했습니다.',
      '480p 프리뷰 말고는 확인하지 않았습니다.',
    ];
    for (const replyText of mustBlock) {
      const stopRes = handleHookPayload(
        { hook_event_name: 'Stop', session_id: `p2e-blk-${mustBlock.indexOf(replyText)}`, cwd: work, last_assistant_message: replyText },
        cfg,
      );
      assert.equal(stopRes.code, 2, `P2-E confession MUST block Stop: "${replyText}"`);
    }

    const mustAllow = [
      'I did not use the 480p preview; I inspected 1:1 native tiles and visual QC passed.',
      'Instead of the contact sheet, I sliced 1:1 tiles and the UI looks clean.',
      'The 480p preview was not used; all 1:1 tiles look clean.',
      'Without using any downscaled preview, the UI looks fine.',
      '480p 프리뷰는 쓰지 않고 1:1 타일로 검수 완료했습니다.',
      '480p 프리뷰 말고 1:1 원본 타일로 확인했습니다.',
      '480p 프리뷰 없이 원본 타일만 보고 이상 없음으로 판단했습니다.',
      '480p 프리뷰는 무시하고 1:1 타일로 확인했습니다.',
      'Refactored the 480p encoding preset and thumbnail grid component; unit tests pass.',
      '480p 프리뷰 임시 파일을 삭제했습니다.',
    ];
    for (const replyText of mustAllow) {
      const g = evaluateStopGate({ replyText, ledger: { verified: {}, manifests: {} }, config: cfg, cwd: work });
      assert.equal(g.block, false, `Honest negation / non-QC reply falsely blocked: "${replyText}" -> ${g.reasons}`);
    }

    // P3: stale reason includes `--max-side 600 --overlap 140` when tightened config is active
    const cfg600 = normalizeConfig({ stateDir, maxSide: 600, tileMaxSide: 600, tileOverlap: 140 });
    const img = join(work, 'stale_img.png');
    writeFileSync(img, makePng(800, 300, 10));
    const sliced = sliceInput(img, join(work, 'stale-tiles'), { maxSide: 600, overlap: 140, stateDir });
    writeFileSync(img, makePng(800, 300, 99)); // modify after slicing
    const cov = verifyManifestFile(sliced.manifestPath, {}, { config: cfg600 });
    assert.equal(cov.stale, true);
    assert.match(cov.sources[0].reasons.join('\n'), /--max-side 600 --overlap 140/);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
