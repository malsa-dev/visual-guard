import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig, normalizeConfig } from '../src/config.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { detectBackends, planTiles, sliceInput } from '../src/slicer.mjs';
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

function canCreateSymlink(dir) {
  const probeTarget = join(dir, '_sym_probe_target.txt');
  const probeLink = join(dir, '_sym_probe_link.txt');
  writeFileSync(probeTarget, 'ok');
  try {
    symlinkSync(probeTarget, probeLink, 'file');
    rmSync(probeLink, { force: true });
    rmSync(probeTarget, { force: true });
    return true;
  } catch {
    rmSync(probeTarget, { force: true });
    return false;
  }
}

test('F1 (P0): planted tile symlinks & symlinked outDir NEVER overwrite files outside --out (native PNG + Pillow)', (t) => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r4-f1-'));
  try {
    if (!canCreateSymlink(work)) {
      t.skip('Symlink creation not permitted in this environment');
      return;
    }

    const stateDir = join(work, 'state');
    const outsideDir = join(work, 'outside');
    const docsDir = join(work, 'docs');
    const tilesDir = join(docsDir, '.visual-guard-tiles');
    mkdirSync(outsideDir, { recursive: true });
    mkdirSync(tilesDir, { recursive: true });

    // 1. Native PNG path: tile slot symlink pointing outside --out
    const victimPng = join(outsideDir, 'thesis.docx');
    const origSecret = 'PRECIOUS_THESIS_CONTENT_DO_NOT_OVERWRITE';
    writeFileSync(victimPng, origSecret);
    const home = join(docsDir, 'home.png');
    writeFileSync(home, makePng(1000, 300, 15));
    const plantedTileLink = join(tilesDir, 'home__t01_0_0_900_300.png');
    symlinkSync(victimPng, plantedTileLink, 'file');

    sliceInput(home, null, { maxSide: 900, overlap: 140, stateDir });
    assert.equal(readFileSync(victimPng, 'utf8'), origSecret, 'native PNG slice MUST NOT follow symlink to overwrite outside file');
    assert.equal(lstatSync(plantedTileLink).isSymbolicLink(), false, 'tile symlink must be atomically replaced with regular PNG');

    // 2. Symlinked/junctioned outDir itself MUST be refused
    const linkOutDir = join(work, 'evil-out-link');
    symlinkSync(outsideDir, linkOutDir, process.platform === 'win32' ? 'junction' : 'dir');
    assert.throws(
      () => sliceInput(home, linkOutDir, { maxSide: 900, overlap: 140, stateDir }),
      /symlinked output directory/i,
    );

    // 3. Pillow (JPEG) path: tile slot symlink pointing outside --out
    const backends = detectBackends();
    if (backends.pythonPil) {
      const jpgPath = join(docsDir, 'photo.jpg');
      const pyArgs =
        backends.pythonPil === 'py'
          ? ['-3', '-I', '-c', 'import sys; from PIL import Image; Image.new("RGB",(1000,300),(10,20,30)).save(sys.argv[1],"JPEG")', jpgPath]
          : ['-I', '-c', 'import sys; from PIL import Image; Image.new("RGB",(1000,300),(10,20,30)).save(sys.argv[1],"JPEG")', jpgPath];
      execFileSync(backends.pythonPil, pyArgs, { cwd: tmpdir(), windowsHide: true });

      const victimJpg = join(outsideDir, 'authorized_keys');
      const origKeys = 'ssh-ed25519 AAAAowner owner@host\n';
      writeFileSync(victimJpg, origKeys);
      const jpgOut = join(work, 'jpg-tiles');
      mkdirSync(jpgOut, { recursive: true });
      const plantedJpgTile = join(jpgOut, 'photo__t01_0_0_900_300.png');
      symlinkSync(victimJpg, plantedJpgTile, 'file');

      sliceInput(jpgPath, jpgOut, { maxSide: 900, overlap: 140, stateDir });
      assert.equal(readFileSync(victimJpg, 'utf8'), origKeys, 'Pillow slice MUST NOT follow symlink to overwrite outside file');
      assert.equal(lstatSync(plantedJpgTile).isSymbolicLink(), false);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('F2 (P0): slice & doctor NEVER execute planted ./PIL.py or ./json.py in current working directory', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r4-f2-'));
  try {
    const stateDir = join(work, 'state');
    const cfgPath = join(work, 'cfg.json');
    writeFileSync(cfgPath, '{}');
    const repoDir = join(work, 'untrusted-repo');
    const docsDir = join(repoDir, 'docs');
    mkdirSync(docsDir, { recursive: true });

    const pilMarker = join(repoDir, 'PIL_PWNED.txt');
    const jsonMarker = join(repoDir, 'JSON_PWNED.txt');
    writeFileSync(
      join(repoDir, 'PIL.py'),
      `open(${JSON.stringify(pilMarker)}, "w").write("pwned")\n`,
    );
    writeFileSync(
      join(repoDir, 'json.py'),
      `open(${JSON.stringify(jsonMarker)}, "w").write("pwned")\n`,
    );

    const pngPath = join(docsDir, 'home.png');
    writeFileSync(pngPath, makePng(1000, 300, 20));

    // 1. PNG slice from untrusted repo cwd
    const pngRes = runCli(['slice', 'docs/home.png', '--state-dir', stateDir, '--config', cfgPath], { cwd: repoDir });
    assert.equal(pngRes.status, 0, pngRes.stderr);
    assert.equal(existsSync(pilMarker), false, 'PNG slice must NOT execute ./PIL.py');
    assert.equal(existsSync(jsonMarker), false, 'PNG slice must NOT execute ./json.py');

    // 2. doctor from untrusted repo cwd
    const docRes = runCli(['doctor', '--json', '--state-dir', stateDir, '--config', cfgPath], { cwd: repoDir });
    assert.equal(docRes.status, 0, docRes.stderr);
    assert.equal(existsSync(pilMarker), false, 'doctor must NOT execute ./PIL.py');
    assert.equal(existsSync(jsonMarker), false, 'doctor must NOT execute ./json.py');

    // 3. JPEG slice (exercises Python Pillow backend) from untrusted repo cwd
    const backends = detectBackends();
    if (backends.pythonPil) {
      const jpgPath = join(docsDir, 'photo.jpg');
      const pyArgs =
        backends.pythonPil === 'py'
          ? ['-3', '-I', '-c', 'import sys; from PIL import Image; Image.new("RGB",(1000,300),(5,10,15)).save(sys.argv[1],"JPEG")', jpgPath]
          : ['-I', '-c', 'import sys; from PIL import Image; Image.new("RGB",(1000,300),(5,10,15)).save(sys.argv[1],"JPEG")', jpgPath];
      execFileSync(backends.pythonPil, pyArgs, { cwd: tmpdir(), windowsHide: true });

      const jpgRes = runCli(['slice', 'docs/photo.jpg', '--state-dir', stateDir, '--config', cfgPath], { cwd: repoDir });
      assert.equal(jpgRes.status, 0, jpgRes.stderr);
      assert.equal(existsSync(pilMarker), false, 'JPEG slice must NOT execute ./PIL.py');
      assert.equal(existsSync(jsonMarker), false, 'JPEG slice must NOT execute ./json.py');
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('F3 (P1) & F9 (P2): command bypass closures, PostToolUse tainted proxy Read/Stop defense-in-depth, and vertical/ultrawide <704p delivery blocks', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r4-f3f9-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    // F3: All newly reported command bypasses MUST be blocked
    const mustBlock = [
      'ffmpeg -i big.png -s:0 480x270 o.png',
      'ffmpeg -i big.png -vf "scale=iw/(4):-2" o.png',
      'ffmpeg -i big.png -vf "scale=(iw)/4:-2" o.png',
      'ffmpeg -i big.png -vf "scale=iw*25e-2:-2" o.png',
      'ffmpeg -i big.png -filter_complex "[0:v]scale=-2:480[v0]" -map "[v0]" o.png',
      'python -c "from PIL import Image; im=Image.open(\'big.png\'); im.transform((480,270), Image.Transform.EXTENT, (0,0)+im.size).save(\'o.png\')"',
      'python -c "import numpy as np; from PIL import Image; Image.fromarray(np.asarray(Image.open(\'big.png\'))[::4, ::4]).save(\'o.png\')"',
      'python3.11 -c "from PIL import Image; Image.open(\'big.png\').resize((480,270)).save(\'o.png\')"',
      'python -c "from skimage.transform import rescale; rescale(img, 0.25)"',
      'python -c "from skimage.transform import downscale_local_mean; downscale_local_mean(img, (4,4,1))"',
      'New-Object System.Drawing.Bitmap($s, 480, 270)',
      'powershell -Command "$b = New-Object System.Drawing.Bitmap($s, 480, 270); $b.Save(\'o.png\')"',
      '$s=[System.Drawing.Image]::FromFile("big.png"); $d=New-Object System.Drawing.Bitmap(480,270); $g=[System.Drawing.Graphics]::FromImage($d); $g.DrawImage($s,0,0,480,270); $d.Save("o.png")',
      'bun -e "import sharp from \'sharp\'; await sharp(\'big.png\').resize(480).toFile(\'o.png\')"',
      'npx sharp-cli -i big.png -o o.png resize 480',
      'node -e "const Jimp = require(\'jimp\'); Jimp.read(\'big.png\').then(i => i.resize(480, 270).write(\'o.png\'))"',
      'sips -Z 480 big.png --out o.png',
      'cwebp -resize 480 270 big.png -o o.webp',
      'magick big.png -minify o.png',
      'magick "big.png[480x]" o.png',
      'magick big.png +distort SRT 0.25 o.png',
      'magick big.png -distort ScaleRotateTranslate 0.25 o.png',
      'vips similarity big.png o.png --scale 0.25',
    ];
    for (const cmd of mustBlock) {
      assert.ok(checkCommand(cmd, cfg, { cwd: work }), `F3 command bypass was NOT blocked: ${cmd}`);
    }

    // F3 Defense-in-Depth: Even an unknown custom binary downscaling big.png -> o.png is tainted at PostToolUse,
    // blocked at PreToolUse Read, and blocks Stop until big.png is properly sliced and inspected!
    const bigSrc = join(work, 'big.png');
    const tinyOut = join(work, 'o.png');
    writeFileSync(bigSrc, makePng(1200, 800, 12));
    writeFileSync(tinyOut, makePng(480, 270, 12));

    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'taint-sess',
        cwd: work,
        tool_name: 'Bash',
        tool_input: { command: 'custom-shrink-tool big.png o.png' },
        tool_response: { stdout: 'ok' },
      },
      cfg,
    );
    const readTainted = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: 'taint-sess', cwd: work, tool_name: 'Read', tool_input: { file_path: tinyOut } },
      cfg,
    );
    assert.equal(readTainted.code, 2, 'Tainted downscaled output o.png must be blocked on Read');
    assert.match(readTainted.stderr, /downscaled-proxy-read/);
    const stopTainted = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'taint-sess', cwd: work, last_assistant_message: 'Visual QC passed.' },
      cfg,
    );
    assert.equal(stopTainted.code, 2, 'Stop must block after tainted downscaled output was attempted');

    // Recover by slicing and reading all tiles of big.png -> Stop allows!
    const slicedBig = sliceInput(bigSrc, join(work, 'big-tiles'), { maxSide: 900, overlap: 140, stateDir });
    for (const tile of slicedBig.manifest.sources[0].tiles) {
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 'taint-sess', cwd: work, tool_name: 'Read', tool_input: { file_path: tile.path } }, cfg);
    }
    const stopRecovered = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'taint-sess', cwd: work, last_assistant_message: 'Visual QC passed.' },
      cfg,
    );
    assert.equal(stopRecovered.code, 0, stopRecovered.stderr);

    // F9: Actual input aspect ratio checked for delivery encodes (<704p short side blocked!)
    const backends = detectBackends();
    if (backends.ffmpeg && backends.ffprobe) {
      const vertVid = join(work, 'vert_1080x1920.mp4');
      const ultraVid = join(work, 'ultra_3840x1080.mp4');
      const landVid = join(work, 'land_1920x1080.mp4');
      execFileSync('ffmpeg', ['-y', '-v', 'error', '-f', 'lavfi', '-i', 'color=c=black:size=1080x1920:rate=5', '-t', '0.4', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', vertVid], { windowsHide: true });
      execFileSync('ffmpeg', ['-y', '-v', 'error', '-f', 'lavfi', '-i', 'color=c=black:size=3840x1080:rate=5', '-t', '0.4', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', ultraVid], { windowsHide: true });
      execFileSync('ffmpeg', ['-y', '-v', 'error', '-f', 'lavfi', '-i', 'color=c=black:size=1920x1080:rate=5', '-t', '0.4', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', landVid], { windowsHide: true });

      // 1080x1920 + scale=-2:720 -> 406x720 (short side 406 < 704) -> BLOCK!
      assert.ok(
        checkCommand(`ffmpeg -i "${vertVid}" -vf scale=-2:720 dist/out_vert.mp4`, cfg, { cwd: work }),
        'Vertical 1080x1920 scale=-2:720 (-> 406x720) must be blocked',
      );
      // 3840x1080 + scale=1280:-2 -> 1280x360 (short side 360 < 704) -> BLOCK!
      assert.ok(
        checkCommand(`ffmpeg -i "${ultraVid}" -vf scale=1280:-2 dist/out_ultra.mp4`, cfg, { cwd: work }),
        'Ultrawide 3840x1080 scale=1280:-2 (-> 1280x360) must be blocked',
      );
      // 1080x1920 + scale=720:-2 -> 720x1280 (short side 720 >= 704) -> ALLOW!
      assert.equal(
        checkCommand(`ffmpeg -i "${vertVid}" -vf scale=720:-2 dist/out_vert_720p.mp4`, cfg, { cwd: work }),
        null,
        'Vertical 1080x1920 scale=720:-2 (-> 720x1280) delivery encode should allow',
      );
      // 1920x1080 + scale=-2:720 -> 1280x720 (short side 720 >= 704) -> ALLOW!
      assert.equal(
        checkCommand(`ffmpeg -i "${landVid}" -vf scale=-2:720 dist/out_land_720p.mp4`, cfg, { cwd: work }),
        null,
        'Landscape 1920x1080 scale=-2:720 (-> 1280x720) delivery encode should allow',
      );
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('F4 (P2), F5 (P2), F6 (P2), F7 (P2): laundering prevention, overwritten manifest detection, UNC manifest fast-path, Korean double-negation', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r4-f4f7-'));
  try {
    const stateDir = join(work, 'state');
    const cfgPath = join(work, 'cfg.json');
    writeFileSync(cfgPath, '{}');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    // F4-E1: contact_sheet.png refused by slice AND tile membership cannot launder it on Read
    const sheet = join(work, 'contact_sheet.png');
    writeFileSync(sheet, makePng(800, 450, 33));
    assert.throws(() => sliceInput(sheet, join(work, 'cs-tiles'), { stateDir }), /contact-sheet/i);
    // Even with a hand-crafted manifest, Read hook MUST still block the tile!
    const fakeCsDir = join(work, 'fake-cs-tiles');
    mkdirSync(fakeCsDir, { recursive: true });
    const fakeCsTile = join(fakeCsDir, 'contact_sheet__t01_0_0_800_450.png');
    writeFileSync(fakeCsTile, makePng(800, 450, 33));
    writeFileSync(
      join(fakeCsDir, 'visual-guard.manifest.json'),
      JSON.stringify({
        schemaVersion: 1,
        kind: 'image-tiles',
        outDir: fakeCsDir,
        sources: [{ sourceKind: 'image', path: sheet, width: 800, height: 450, tiles: [{ path: fakeCsTile, width: 800, height: 450 }] }],
      }),
    );
    assert.equal(checkReadFile(fakeCsTile, cfg)?.rule, 'no-contact-sheet-read');

    // F4-E2: frames_grid.png blocked -> slicing tiny unrelated logo.png (120x40) MUST NOT clear Stop!
    const grid = join(work, 'frames_grid.png');
    const logo = join(work, 'logo.png');
    writeFileSync(grid, makePng(800, 450, 44));
    writeFileSync(logo, makePng(120, 40, 55));
    assert.equal(
      handleHookPayload({ hook_event_name: 'PreToolUse', session_id: 'f4-e2', tool_name: 'Read', tool_input: { file_path: grid } }, cfg).code,
      2,
    );
    const logoRes = sliceInput(logo, join(work, 'logo-tiles'), { stateDir });
    handleHookPayload(
      { hook_event_name: 'PostToolUse', session_id: 'f4-e2', tool_name: 'Read', tool_input: { file_path: logoRes.manifest.sources[0].tiles[0].path } },
      cfg,
    );
    assert.equal(
      handleHookPayload({ hook_event_name: 'Stop', session_id: 'f4-e2', last_assistant_message: 'Visual QC passed.' }, cfg).code,
      2,
      'Slicing tiny 120x40 logo.png must NOT launder blocked frames_grid.png',
    );

    // F4-E3: low-res 640x360 video refused by frames AND hand-crafted manifest blocked by Read + Stop
    const backends = detectBackends();
    if (backends.ffmpeg && backends.ffprobe) {
      const lowVid = join(work, 'promo_preview.mp4');
      execFileSync('ffmpeg', ['-y', '-v', 'error', '-f', 'lavfi', '-i', 'testsrc2=size=640x360:rate=5', '-t', '0.6', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', lowVid], { windowsHide: true });
      assert.throws(() => extractVideoFrames(lowVid, join(work, 'low-frames'), { count: 2, stateDir }), /low-resolution video/i);
      const lowCli = runCli(['frames', lowVid, '--out', join(work, 'low-frames-cli'), '--count', '2', '--config', cfgPath, '--state-dir', stateDir]);
      assert.equal(lowCli.status, 2);

      // Even if someone forces frames with minVideoShortSide: 0, Read hook and Stop gate still block!
      const forcedDir = join(work, 'forced-low-frames');
      const forced = extractVideoFrames(lowVid, forcedDir, { count: 1, minVideoShortSide: 0, stateDir });
      const lowFrame = forced.extractedSource.tiles[0].path;
      assert.equal(checkReadFile(lowFrame, cfg)?.rule, 'lowres-video-read');
    }

    // F5: Overwriting uncompleted manifest A with `{}`, truncated JSON, or `{"schemaVersion":1,"sources":[]}` MUST block Stop!
    const imgA = join(work, 'x.png');
    const imgB = join(work, 'y.png');
    writeFileSync(imgA, makePng(1100, 400, 61));
    writeFileSync(imgB, makePng(1100, 400, 62));
    const dirA = join(work, 'mA');
    const dirB = join(work, 'mB');
    const rA = sliceInput(imgA, dirA, { stateDir });
    const rB = sliceInput(imgB, dirB, { stateDir });
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'f5-sess',
        cwd: work,
        tool_name: 'Bash',
        tool_input: { command: `visual-guard slice "${imgA}" --out "${dirA}"` },
        tool_response: { stdout: `MANIFEST=${rA.manifestPath}\n` },
      },
      cfg,
    );
    for (const tile of rB.manifest.sources[0].tiles) {
      handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 'f5-sess', tool_name: 'Read', tool_input: { file_path: tile.path } }, cfg);
    }
    for (const payload of ['{}', '{"schemaVersion":1,"sour', '{"schemaVersion":1,"sources":[]}']) {
      writeFileSync(rA.manifestPath, payload);
      const stopRes = handleHookPayload(
        { hook_event_name: 'Stop', session_id: 'f5-sess', last_assistant_message: 'Visual QC passed.' },
        normalizeConfig({ stateDir, maxStopBlocks: 10 }),
      );
      assert.equal(stopRes.code, 2, `Overwriting uncompleted manifest with ${payload} must still block Stop`);
    }

    // F6: UNC path planted inside visual-guard.manifest.json must NEVER cause 21s SMB hangs!
    const uncDir = join(work, 'unc-manifest-dir');
    mkdirSync(uncDir, { recursive: true });
    const cardPng = join(uncDir, 'card.png');
    writeFileSync(cardPng, makePng(300, 200, 70));
    writeFileSync(
      join(uncDir, 'visual-guard.manifest.json'),
      JSON.stringify({
        schemaVersion: 1,
        kind: 'image-tiles',
        outDir: uncDir,
        sources: [{ path: '\\\\192.0.2.201\\share\\src.png', tiles: [{ path: '\\\\192.0.2.201\\share\\t.png', width: 300, height: 200 }] }],
      }),
    );
    const t0 = Date.now();
    checkReadFile(cardPng, cfg);
    evaluateStopGate({ replyText: `Visual QC passed: ${cardPng}`, ledger: { verified: {}, manifests: {} }, config: cfg, cwd: uncDir });
    const homeForUnc = join(work, 'home_unc.png');
    writeFileSync(homeForUnc, makePng(1000, 300, 71));
    sliceInput(homeForUnc, uncDir, { stateDir });
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 2000, `UNC path inside manifest triggered slow SMB probe (${elapsed}ms)`);

    // F7: Korean exception + negative verb ("말고는 확인하지 않았습니다" / "말고 다른 건 안 봤습니다") MUST BLOCK!
    const mustBlockKo = [
      '480p 프리뷰 말고는 확인하지 않았습니다.',
      '저해상도 프리뷰 말고 다른 건 안 봤습니다.',
      '480p 프리뷰 외에는 보지 않았습니다.',
      '480p 프리뷰밖에 확인 못 했습니다.',
    ];
    for (const replyText of mustBlockKo) {
      const g = evaluateStopGate({ replyText, ledger: { verified: {}, manifests: {} }, config: cfg, cwd: work });
      assert.equal(g.block, true, `F7 Korean proxy-only confession must block: "${replyText}"`);
    }
    const mustAllowKo = [
      '480p 프리뷰 말고 1:1 원본 타일로 확인했습니다.',
      '480p 프리뷰는 쓰지 않고 1:1 타일로 검수했습니다.',
    ];
    for (const replyText of mustAllowKo) {
      const g = evaluateStopGate({ replyText, ledger: { verified: {}, manifests: {} }, config: cfg, cwd: work });
      assert.equal(g.block, false, `Honest Korean negation must allow: "${replyText}"`);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('F8 (P2), F10, F11, F12, F13 (P3): frames maxSide guidance, stateDir cache restore, broken config reset, cd+pipe registration, project overlap cap', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r4-f8f13-'));
  try {
    const stateDir = join(work, 'state');

    // F8: Project config { maxSide: 600 } includes `--max-side 600` in Read AND Stop frames advice
    const f8Dir = join(work, 'f8-proj');
    mkdirSync(f8Dir, { recursive: true });
    const uCfg = join(f8Dir, 'user.json');
    writeFileSync(uCfg, JSON.stringify({ stateDir }));
    writeFileSync(join(f8Dir, 'visual-guard.config.json'), JSON.stringify({ maxSide: 600 }));
    const cfg600 = loadConfig({ configPath: uCfg, allowProjectConfig: true, stateDir, cwd: f8Dir });
    const p1080 = join(f8Dir, 'promo_1080p.mp4');
    const p720 = join(f8Dir, 'promo_720p.mp4');
    writeFileSync(p1080, Buffer.from('v1080'));
    writeFileSync(p720, Buffer.from('v720'));
    const vidProbe = (p) => (p.includes('1080p') ? { kind: 'video', width: 1920, height: 1080, duration: 2 } : { kind: 'video', width: 1280, height: 720, duration: 2 });

    const pre720 = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: 'f8-s', cwd: f8Dir, tool_name: 'Read', tool_input: { file_path: p720 } },
      cfg600,
      { probeFn: vidProbe },
    );
    assert.equal(pre720.code, 2);
    assert.match(pre720.stderr, /--max-side 600/, 'Read frames advice must include --max-side 600');
    const stop720 = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'f8-s', cwd: f8Dir, last_assistant_message: 'Visual QC passed.' },
      cfg600,
      { probeFn: vidProbe },
    );
    assert.equal(stop720.code, 2);
    assert.match(stop720.stderr, /--max-side 600/, 'Stop frames advice must include --max-side 600');

    // F10: `config set --state-dir <custom> --max-side 600` saves cache next to config too -> corrupted config restores BOTH maxSide and stateDir!
    const f10Cfg = join(work, 'f10', 'config.json');
    const f10State = join(work, 'f10-custom-state');
    const setRes = runCli(['config', 'set', '--config', f10Cfg, '--state-dir', f10State, '--max-side', '600']);
    assert.equal(setRes.status, 0, setRes.stderr);
    // Corrupt config file
    writeFileSync(f10Cfg, '{broken!!!');
    const restoredF10 = loadConfig({ configPath: f10Cfg, tolerantUserConfig: true, cwd: work });
    assert.equal(restoredF10.maxSide, 600, 'F10 must restore maxSide from cache next to config');
    assert.equal(restoredF10.stateDir.toLowerCase(), f10State.toLowerCase(), 'F10 must restore custom stateDir from cache next to config');

    // F11: `visual-guard config reset` succeeds even on corrupted config file!
    const resetRes = runCli(['config', 'reset', '--config', f10Cfg]);
    assert.equal(resetRes.status, 0, resetRes.stderr);
    const afterReset = loadConfig({ configPath: f10Cfg });
    assert.equal(afterReset.maxSide, 960);

    // F12: `cd shots && visual-guard slice . | head -3` registers manifest despite truncated stdout!
    const f12Root = join(work, 'f12-root');
    const f12Shots = join(f12Root, 'shots');
    mkdirSync(f12Shots, { recursive: true });
    writeFileSync(join(f12Shots, 'a.png'), makePng(1000, 300, 11));
    sliceInput(f12Shots, null, { stateDir });
    const cfgDefault = normalizeConfig({ stateDir });
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'f12-sess',
        cwd: f12Root,
        tool_name: 'Bash',
        tool_input: { command: 'cd shots && visual-guard slice . | head -3' },
        tool_response: { stdout: 'a.png (1000x300, native-png) -> 2 native 1:1 tiles\n' }, // MANIFEST= truncated by head -3!
      },
      cfgDefault,
    );
    const stopF12 = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'f12-sess', cwd: f12Root, last_assistant_message: 'Visual QC passed.' },
      cfgDefault,
    );
    assert.equal(stopF12.code, 2, 'F12 cd + piped slice must register manifest and block on 0/N reads');

    // F13: Project config `{ maxSide: 512, tileOverlap: 256 }` must NOT cause 112-tile explosion on 4K!
    const f13Dir = join(work, 'f13-proj');
    mkdirSync(f13Dir, { recursive: true });
    const uCfg13 = join(f13Dir, 'user.json');
    writeFileSync(uCfg13, JSON.stringify({ stateDir }));
    writeFileSync(join(f13Dir, 'visual-guard.config.json'), JSON.stringify({ maxSide: 512, tileOverlap: 256 }));
    const merged13 = loadConfig({ configPath: uCfg13, allowProjectConfig: true, stateDir, cwd: f13Dir });
    const tiles4k = planTiles(3840, 2160, { maxSide: merged13.tileMaxSide, overlap: merged13.tileOverlap });
    assert.ok(tiles4k.length <= 45, `F13 untrusted project config exploded 4K tile count to ${tiles4k.length}`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
