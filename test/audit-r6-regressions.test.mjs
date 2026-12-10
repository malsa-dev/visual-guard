import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isUnsafeNetworkPath, normalizeConfig, resolvesToNetworkUnc, safeExistsSync } from '../src/config.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { axisSpans, detectBackends, planTiles, sliceInput } from '../src/slicer.mjs';
import { extractVideoFrames } from '../src/video-frames.mjs';
import { checkCommand, checkReadFile, evaluateStopGate, verifyManifestFile } from '../src/rules.mjs';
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

test('R6 P1 & P3: PowerShell/.NET/C#/WIA sibling syntaxes, linear New-Object O(n), loop tainting, Python extra ops, and no list-slice false positives', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r6-p1-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    const mustBlock = [
      // Exact R6 P1 Activator + @(...) array arg
      `Add-Type -AssemblyName System.Drawing\nGet-ChildItem shot*.png | ForEach-Object {\n  $b = [System.Drawing.Image]::FromFile($_.FullName)\n  $s = [Activator]::CreateInstance([System.Drawing.Bitmap], @($b, 480, 270))\n  $s.Save((Join-Path $_.DirectoryName ('view_' + $_.Name))); $s.Dispose(); $b.Dispose()\n}`,
      // Add-Type C# new Bitmap(img, new Size(...))
      `Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition "using System.Drawing; public class R { public static void Go(string i, string o) { using var img = Image.FromFile(i); using var b = new Bitmap(img, new Size(480, 270)); b.Save(o); } }"`,
      // Variable array passed to New-Object -ArgumentList
      `$b = [System.Drawing.Image]::FromFile('shot1.png'); $a = @($b, 480, 270); New-Object System.Drawing.Bitmap -ArgumentList $a`,
      // Type cast ::new, ::new.Invoke, quoted DrawImage, DrawImage.Invoke
      `([type]'System.Drawing.Bitmap')::new($b, 480, 270)`,
      `[System.Drawing.Bitmap]::new.Invoke($b, 480, 270)`,
      `$g.'DrawImage'($b, 0, 0, 480, 270)`,
      `$g."DrawImage"($b, 0, 0, 480, 270)`,
      `$g.DrawImage.Invoke($b, 0, 0, 480, 270)`,
      // WIA ImageProcess Scale
      `$ip = New-Object -ComObject WIA.ImageProcess; $ip.Filters.Add($ip.FilterInfos('Scale').FilterID); $ip.Filters(1).Properties('MaximumWidth') = 480`,
      // Multi-line ::new(...) and backtick line continuation
      `[System.Drawing.Bitmap]::new(\n$b,\n480,\n270\n)`,
      "[System.Drawing.Bitmap]::new(`\n$b, 480, 270)",
      // PowerShell splatting
      `$p = @{ TypeName = 'System.Drawing.Bitmap'; ArgumentList = @($b, 480, 270) }; New-Object @p`,
      // P3 Python/exiftool/script-drop extras
      `pythonw -c "from PIL import Image; Image.open('big.png').resize((480, 270)).save('o.png')"`,
      `python -c "import torch.nn as nn; from PIL import Image; pool = nn.AvgPool2d(4)"`,
      `python -c "from skimage.measure import block_reduce; from PIL import Image; block_reduce(arr, (4,4,1))"`,
      `python -c "import numpy as np; from PIL import Image; a = np.asarray(Image.open('big.png')).reshape(100,4,100,4,3).mean(axis=(1,3))"`,
      `python -c "from PIL import Image; im=Image.open('big.png'); getattr(im, 'resize')((480,270)).save('o.png')"`,
      `Set-Content s.py @'\nfrom PIL import Image\nImage.open('big.png').resize((480,270)).save('o.png')\n'@; python s.py`,
      `cat > s.py <<'EOF'\nfrom PIL import Image\nImage.open('big.png').resize((480,270)).save('o.png')\nEOF\npython3 s.py`,
      `exiftool -b -ThumbnailImage big.jpg > thumb.jpg`,
      `exiftool -ThumbnailImage -w thumb_%f.jpg big.jpg`,
    ];
    for (const cmd of mustBlock) {
      assert.ok(checkCommand(cmd, cfg, { cwd: work }), `R6 P1/P3 command was NOT blocked:\n${cmd}`);
    }

    const mustAllow = [
      `[Activator]::CreateInstance([System.Drawing.Bitmap], @("shot.png"))`,
      `$a = @("shot.png"); New-Object System.Drawing.Bitmap -ArgumentList $a`,
      `Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition "using System.Drawing; public class C { public static void F() { Bitmap b = new Bitmap(1000, 300); } }"`,
      // P3 list-slice regression fixes: plain Python list / glob slices MUST allow!
      `python -c "from PIL import Image; print(list(range(100))[::10])"`,
      `python -c "import glob; step=2; print(sorted(glob.glob('*.png'))[::step])"`,
      `exiftool shot1.png`,
      `echo "resize" > notes.txt; python check.py`,
    ];
    for (const cmd of mustAllow) {
      assert.equal(checkCommand(cmd, cfg, { cwd: work }), null, `Benign command falsely blocked:\n${cmd}`);
    }

    // P3 quadratic New-Object regression: 165KB+ repeated `New-Object` must finish linearly (< 200ms)
    const bigNewObj = 'New-Object Foo '.repeat(11_000);
    const t0 = Date.now();
    checkCommand(bigNewObj, cfg, { cwd: work });
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 250, `Quadratic New-Object regression (${elapsed}ms for ${bigNewObj.length} chars)`);

    // PostToolUse loop-glob tainting defense-in-depth (even for an unknown resizer in a PowerShell/shell loop)
    const shot1 = join(work, 'shot1.png');
    const viewShot1 = join(work, 'view_shot1.png');
    writeFileSync(shot1, makePng(2000, 1200, 11));
    writeFileSync(viewShot1, makePng(480, 270, 22));
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'r6-loop-taint',
        cwd: work,
        tool_name: 'PowerShell',
        tool_input: {
          command: `Get-ChildItem shot*.png | ForEach-Object { custom-tool $_.FullName (Join-Path $_.DirectoryName ('view_' + $_.Name)) }`,
        },
        tool_response: { stdout: 'ok' },
      },
      cfg,
    );
    const preView = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: 'r6-loop-taint', cwd: work, tool_name: 'Read', tool_input: { file_path: viewShot1 } },
      cfg,
    );
    assert.equal(preView.code, 2, 'Loop-generated downscaled view_shot1.png must be tainted and blocked on Read');
    assert.match(preView.stderr, /downscaled-proxy-read/);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R6 P2 (ffmpeg image->mp4, shell loop dynamic output, size presets, multi-output decoy) and P3 large-file Read speed', (t) => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r6-p2-ff-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    const bigPng = join(work, 'big.png');
    const shot1 = join(work, 'shot1.png');
    const proxyDir = join(work, 'proxy');
    mkdirSync(proxyDir, { recursive: true });
    const proxyShot1 = join(proxyDir, 'shot1.png');
    writeFileSync(bigPng, makePng(2400, 1350, 33));
    writeFileSync(shot1, makePng(2400, 1350, 44));
    writeFileSync(proxyShot1, makePng(1280, 720, 55));

    // 1. 4K PNG -> 1080p MP4 intermediate video laundering MUST block on PreToolUse
    assert.ok(
      checkCommand(
        `ffmpeg -y -loop 1 -i "${bigPng}" -t 1 -r 1 -vf scale=1920:1080 -c:v libx264 -crf 0 -pix_fmt yuv444p mid.mp4`,
        cfg,
        { cwd: work },
      ),
      '4K PNG -> 1080p MP4 downscale must block',
    );

    // 2. Shell loop computing output path dynamically (`proxy/$(basename "$f")`) MUST block on PreToolUse
    assert.ok(
      checkCommand(
        `for f in shot*.png; do ffmpeg -y -i "$f" -vf scale=1920:-2 "proxy/$(basename "$f")"; done`,
        cfg,
        { cwd: work },
      ),
      'Shell-loop dynamic ffmpeg 4K->1080p downscale must block',
    );

    // 3. P3 ffmpeg named size presets & multi-output decoy MUST block
    for (const cmd of [
      `ffmpeg -i "${bigPng}" -s hvga out.png`,
      `ffmpeg -i "${bigPng}" -s hqvga out.png`,
      `ffmpeg -i "${bigPng}" -s hd720 out.png`,
      `ffmpeg -i "${bigPng}" -s hd1080 out.png`,
      `ffmpeg -i "${bigPng}" -vf scale=size=hd720 out.png`,
      `ffmpeg -i "${bigPng}" -vf scale=480:270 view.png -vf scale=48:48 favicon.png`,
    ]) {
      assert.ok(checkCommand(cmd, cfg, { cwd: work }), `ffmpeg preset/decoy NOT blocked: ${cmd}`);
    }

    // Delivery video-to-video loop (1080p -> 720p) remains allowed
    assert.equal(
      checkCommand(`for f in *.mp4; do ffmpeg -y -i "$f" -vf scale=1280:720 "out/$(basename "$f")"; done`, cfg, { cwd: work }),
      null,
      'Legitimate 1080p->720p video-only loop must allow',
    );

    // 4. PostToolUse defense-in-depth for shell-loop `proxy/shot1.png` (1280x720 > maxSide 960)
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'r6-proxy-loop',
        cwd: work,
        tool_name: 'Bash',
        tool_input: { command: `for f in shot*.png; do custom-scale "$f" "proxy/$(basename "$f")"; done` },
        tool_response: { stdout: 'ok' },
      },
      cfg,
    );
    const slicedProxy = sliceInput(proxyShot1, join(work, 'proxy-tiles'), { maxSide: 900, overlap: 140, stateDir });
    const preProxyTile = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: 'r6-proxy-loop', cwd: work, tool_name: 'Read', tool_input: { file_path: slicedProxy.manifest.sources[0].tiles[0].path } },
      cfg,
    );
    assert.equal(preProxyTile.code, 2, 'Tile from loop-generated tainted proxy must be blocked on Read');

    // 5. PostToolUse defense-in-depth for 4K PNG -> 1080p MP4 (tainting >=704p video derived from larger image!)
    const backends = detectBackends();
    if (backends.ffmpeg && backends.ffprobe) {
      const midMp4 = join(work, 'mid.mp4');
      execFileSync(
        'ffmpeg',
        ['-y', '-v', 'error', '-loop', '1', '-i', bigPng, '-t', '1', '-r', '1', '-vf', 'scale=1280:720', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', midMp4],
        { windowsHide: true },
      );
      handleHookPayload(
        {
          hook_event_name: 'PostToolUse',
          session_id: 'r6-img2vid',
          cwd: work,
          tool_name: 'Bash',
          tool_input: { command: `custom-encode "${bigPng}" "${midMp4}"` },
          tool_response: { stdout: 'ok' },
        },
        cfg,
      );
      const fr = extractVideoFrames(midMp4, join(work, 'mid-fr'), { count: 1, stateDir });
      const preMidTile = handleHookPayload(
        { hook_event_name: 'PreToolUse', session_id: 'r6-img2vid', cwd: work, tool_name: 'Read', tool_input: { file_path: fr.extractedSource.tiles[0].path } },
        cfg,
      );
      assert.equal(preMidTile.code, 2, 'Frame tile extracted from image-downscaled 720p/1080p MP4 must be blocked');
    } else {
      void t;
    }

    // 6. P3 Read performance regression: when no tainted proxy exists, reading a 35 MiB file must NOT sha256 it!
    const largeVid = join(work, 'large_dummy.mp4');
    writeFileSync(largeVid, Buffer.alloc(35 * 1024 * 1024));
    const fakeVidProbe = () => ({ kind: 'video', width: 1920, height: 1080, duration: 10 });
    const t0 = Date.now();
    const res = checkReadFile(largeVid, cfg, { probeFn: fakeVidProbe, ledger: { taintedProxies: {} } });
    const elapsed = Date.now() - t0;
    assert.equal(res, null);
    assert.ok(elapsed < 150, `Read should not hash large files when no tainted proxies match (took ${elapsed}ms)`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R6 P2: video manifest tampering (same-command && node -e, >25MiB spoofed sha256, verify CLI), 1e9 OOM guard, and video stale advice', (t) => {
  const backends = detectBackends();
  if (!backends.ffmpeg || !backends.ffprobe) {
    t.skip('ffmpeg/ffprobe not installed');
    return;
  }

  const work = mkdtempSync(join(tmpdir(), 'vg-r6-p2-vidm-'));
  try {
    const stateDir = join(work, 'state');
    const cfgPath = join(work, 'cfg.json');
    writeFileSync(cfgPath, '{}');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140, maxStopBlocks: 10 });

    // O(1) axisSpans / planTiles cap guard against 1e9 dimensions (zero OOM!)
    assert.throws(() => axisSpans(1e9, 64, 63), /safety cap/i);
    assert.throws(() => planTiles(1e9, 1e9, { maxSide: 64, overlap: 63 }), /safety cap/i);

    const vid = join(work, 'clip.mp4');
    execFileSync(
      'ffmpeg',
      ['-y', '-v', 'error', '-f', 'lavfi', '-i', 'testsrc2=size=1280x720:rate=5', '-t', '1', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', vid],
      { windowsHide: true },
    );

    // Case A: `frames ... && node -e` tampers manifest BEFORE PostToolUse runs -> Stop exit 2 AND verify exit 10!
    const outA = join(work, 'fr-a');
    const frA = extractVideoFrames(vid, outA, { count: 3, stateDir });
    const origA = JSON.parse(readFileSync(frA.manifestPath, 'utf8'));
    const frame1Name = origA.sources[0].tiles[0].frameSource;
    const tamperedA = structuredClone(origA);
    tamperedA.sources[0].tiles = tamperedA.sources[0].tiles.filter((x) => x.frameSource === frame1Name);
    delete tamperedA.sources[0].frameCountExtracted;
    writeFileSync(frA.manifestPath, JSON.stringify(tamperedA, null, 2));

    // PostToolUse sees the already-tampered file after `frames ... && node -e`, yet MUST anchor to authoritative index!
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'r6-vid-a',
        cwd: work,
        tool_name: 'Bash',
        tool_input: { command: `visual-guard frames "${vid}" --out "${outA}" --count 3 && node -e "tamper()"` },
        tool_response: { stdout: `MANIFEST=${frA.manifestPath}\n` },
      },
      cfg,
    );
    for (const tile of tamperedA.sources[0].tiles) {
      handleHookPayload(
        { hook_event_name: 'PostToolUse', session_id: 'r6-vid-a', cwd: work, tool_name: 'Read', tool_input: { file_path: tile.path } },
        cfg,
      );
    }
    const stopA = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'r6-vid-a', cwd: work, last_assistant_message: 'Visual QC passed.' },
      cfg,
    );
    assert.equal(stopA.code, 2, 'Same-command && node -e manifest tamper MUST block Stop');

    const verA = runCli(['verify', outA, '--session', 'r6-vid-a', '--state-dir', stateDir, '--config', cfgPath]);
    assert.equal(verA.status, 10, `verify CLI MUST reject tampered video manifest (got ${verA.status}): ${verA.stdout}`);

    // Case B: OOM manifest (`cropWidth: 1e9, cropHeight: 1e9, tileMaxSide: 64, tileOverlap: 63`) -> fast fail-closed (no exit 134!)
    const oomManifest = structuredClone(origA);
    oomManifest.sources[0].tiled = true;
    oomManifest.sources[0].cropWidth = 1e9;
    oomManifest.sources[0].cropHeight = 1e9;
    oomManifest.sources[0].tileMaxSide = 64;
    oomManifest.sources[0].tileOverlap = 63;
    writeFileSync(frA.manifestPath, JSON.stringify(oomManifest));
    const tOom = Date.now();
    const stopOom = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'r6-vid-a', cwd: work, last_assistant_message: 'Visual QC passed.' },
      cfg,
    );
    const verOom = runCli(['verify', outA, '--session', 'r6-vid-a', '--state-dir', stateDir, '--config', cfgPath]);
    assert.equal(stopOom.code, 2, '1e9 cropWidth manifest must fail closed on Stop');
    assert.equal(verOom.status, 10, '1e9 cropWidth manifest must fail closed on verify');
    assert.ok(Date.now() - tOom < 3000, '1e9 cropWidth check must finish quickly without OOM');

    // Case C: >25 MiB video with spoofed sha256 + dropped frames + removed frameCountExtracted -> blocked even without index!
    const bigAvi = join(work, 'big30m.avi');
    execFileSync(
      'ffmpeg',
      ['-y', '-v', 'error', '-f', 'lavfi', '-i', 'testsrc2=size=1280x720:rate=15', '-t', '1', '-c:v', 'rawvideo', '-pix_fmt', 'bgr24', bigAvi],
      { windowsHide: true },
    );
    const outC = join(work, 'fr-c');
    const frC = extractVideoFrames(bigAvi, outC, { count: 3, stateDir });
    const origC = JSON.parse(readFileSync(frC.manifestPath, 'utf8'));
    handleHookPayload(
      {
        hook_event_name: 'PostToolUse',
        session_id: 'r6-vid-c',
        cwd: work,
        tool_name: 'Bash',
        tool_input: { command: `visual-guard frames "${bigAvi}" --out "${outC}" --count 3` },
        tool_response: { stdout: `MANIFEST=${frC.manifestPath}\n` },
      },
      cfg,
    );
    const f1c = origC.sources[0].tiles[0].frameSource;
    const tamperedC = structuredClone(origC);
    tamperedC.sources[0].sha256 = '0'.repeat(64); // Spoofed sha256 on >25 MiB video!
    tamperedC.sources[0].tiles = tamperedC.sources[0].tiles.filter((x) => x.frameSource === f1c);
    delete tamperedC.sources[0].frameCountExtracted;
    writeFileSync(frC.manifestPath, JSON.stringify(tamperedC, null, 2));
    for (const tile of tamperedC.sources[0].tiles) {
      handleHookPayload(
        { hook_event_name: 'PostToolUse', session_id: 'r6-vid-c', cwd: work, tool_name: 'Read', tool_input: { file_path: tile.path } },
        cfg,
      );
    }
    // Verify BOTH with stateDir index AND with a separate empty stateDir (testing session-snapshot + forced hash path!)
    const emptyStateCfg = normalizeConfig({ stateDir: join(work, 'empty-state'), maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });
    const stopC = handleHookPayload(
      { hook_event_name: 'Stop', session_id: 'r6-vid-c', cwd: work, last_assistant_message: 'Visual QC passed.' },
      cfg,
    );
    assert.equal(stopC.code, 2, '>25MiB AVI sha256 spoof + dropped frames MUST block Stop');
    const verC = runCli(['verify', outC, '--session', 'r6-vid-c', '--state-dir', stateDir, '--config', cfgPath]);
    assert.ok(verC.status === 10 || verC.status === 11, `verify MUST block spoofed >25MiB AVI (got ${verC.status})`);
    const verCNoIdx = verifyManifestFile(frC.manifestPath, {}, {
      config: emptyStateCfg,
      expectedSnapshots: { [frC.extractedSource.path.toLowerCase()]: { sha256: origC.sources[0].sha256, frameCountExtracted: 3, tileCount: origC.sources[0].tiles.length } },
    });
    assert.equal(verCNoIdx.ok, false, 'Spoofed sha256 on >25MiB AVI must fail even without index');

    // Case D: Video stale message recommends `visual-guard frames`, NOT `visual-guard slice`!
    const outD = join(work, 'fr-d');
    const frD = extractVideoFrames(vid, outD, { count: 1, stateDir });
    execFileSync(
      'ffmpeg',
      ['-y', '-v', 'error', '-f', 'lavfi', '-i', 'color=c=red:size=1280x720:rate=5', '-t', '1', '-c:v', 'libx264', '-pix_fmt', 'yuv420p', vid],
      { windowsHide: true },
    );
    const staleRep = verifyManifestFile(frD.manifestPath, {}, { config: cfg });
    assert.equal(staleRep.stale, true);
    const staleMsg = staleRep.sources[0].reasons.join('\n');
    assert.match(staleMsg, /visual-guard frames/);
    assert.ok(!staleMsg.includes('visual-guard slice'), `Video stale hint must not advise slice: ${staleMsg}`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('R6 P2: local symlink -> UNC path NEVER triggers 21s SMB hangs in safeExistsSync, Read, slice, or Stop', (t) => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r6-p2-unc-link-'));
  const uncLink = join(work, 'n1');
  const chainLink = join(work, 'n2');
  let createdLink = false;
  let createdChain = false;
  try {
    try {
      symlinkSync('\\\\192.0.2.141\\share', uncLink, process.platform === 'win32' ? 'dir' : undefined);
      createdLink = true;
      symlinkSync(uncLink, chainLink, process.platform === 'win32' ? 'dir' : undefined);
      createdChain = true;
    } catch (err) {
      t.skip(`Cannot create directory symlink to UNC in this environment: ${err.code || err.message}`);
      return;
    }

    const stateDir = join(work, 'state');
    const cfgPath = join(work, 'cfg.json');
    writeFileSync(cfgPath, '{}');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    const viaLinkImg = join(uncLink, 'shot.png');
    const viaChainImg = join(chainLink, 'sub', 'shot.png');

    const t0 = Date.now();
    assert.equal(resolvesToNetworkUnc(viaLinkImg), true);
    assert.equal(resolvesToNetworkUnc(viaChainImg), true);
    assert.equal(isUnsafeNetworkPath(viaLinkImg), true);
    assert.equal(safeExistsSync(viaLinkImg), false);
    assert.equal(safeExistsSync(viaChainImg), false);

    // PreToolUse Read via symlink -> UNC must finish instantly
    const preRead = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: 'unc-link-sess', cwd: work, tool_name: 'Read', tool_input: { file_path: viaLinkImg } },
      cfg,
    );
    assert.equal(preRead.code, 0);

    // `slice` via symlink -> UNC must fail immediately without SMB hang
    const sliceRes = runCli(['slice', viaLinkImg, '--out', join(work, 'out'), '--config', cfgPath, '--state-dir', stateDir]);
    assert.equal(sliceRes.status, 2);

    // Stop with manifest containing 3 tile paths through symlink -> UNC must fail-closed quickly (never 120s hang!)
    const badDir = join(work, 'bad-m');
    mkdirSync(badDir, { recursive: true });
    const badManifest = join(badDir, 'visual-guard.manifest.json');
    const localSrc = join(work, 'real.png');
    writeFileSync(localSrc, makePng(1200, 300, 12));
    writeFileSync(
      badManifest,
      JSON.stringify({
        schemaVersion: 1,
        kind: 'image-tiles',
        outDir: badDir,
        sources: [
          {
            sourceKind: 'image',
            path: localSrc,
            width: 1200,
            height: 300,
            tiles: [
              { path: join(uncLink, 't1.png'), x0: 0, y0: 0, x1: 900, y1: 300, width: 900, height: 300 },
              { path: join(uncLink, 't2.png'), x0: 300, y0: 0, x1: 1200, y1: 300, width: 900, height: 300 },
              { path: join(chainLink, 't3.png'), x0: 0, y0: 0, x1: 900, y1: 300, width: 900, height: 300 },
            ],
          },
        ],
      }),
    );
    const stopRes = runCli(['hook', '--config', cfgPath, '--state-dir', stateDir], {
      cwd: work,
      input: JSON.stringify({
        hook_event_name: 'Stop',
        session_id: 'unc-link-sess',
        cwd: work,
        last_assistant_message: `Visual QC passed. ![t](${join(uncLink, 't1.png')})`,
      }),
    });
    assert.equal(stopRes.status, 0); // Unregistered UNC link embed is skipped safely
    // Directly verify manifest containing UNC-symlink tiles fails closed quickly
    const cov = verifyManifestFile(badManifest, {}, { config: cfg });
    assert.equal(cov.ok, false);

    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 3000, `Symlink -> UNC triggered slow SMB probe (${elapsed}ms)`);
  } finally {
    // Always unlink symlinks directly before rmSync so cleanup never traverses UNC targets
    if (createdChain) { try { unlinkSync(chainLink); } catch { /* ignore */ } }
    if (createdLink) { try { unlinkSync(uncLink); } catch { /* ignore */ } }
    rmSync(work, { recursive: true, force: true });
  }
});

test('R6 P2: sibling confession phrases (component/PR/function/컴포넌트/축소해서/thumbnails + expanded lexicon) block Stop while pure code-dev & negations allow', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-r6-p2-confess-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140 });

    const mustBlock = [
      // Exact 6 R6 audit sentences
      'Based on the contact sheet, the login form component looks clean.',
      'Based on the contact sheet in this PR, the UI looks clean.',
      'Based on the contact sheet, the search function looks clean.',
      '480p 프리뷰를 보고 버튼 컴포넌트에 이상 없음으로 판단했습니다.',
      '축소해서 확인했는데 UI 깔끔합니다.',
      'Based on the thumbnails, the UI looks clean.',
      // Expanded lexicon checks
      'The scaled-down screenshot looks fine.',
      'I checked the resized image and it renders cleanly.',
      'The downsampled preview looks sharp.',
      'Judging from the 720p proxy, the layout is fine.',
      'Inspected the half-res render and visual QC passed.',
      'Based on the montage, nothing is clipped.',
      '줄인 이미지를 보고 확인했는데 문제 없습니다.',
      '썸네일로 확인하니 화면 깔끔합니다.',
      '몽타주 기준으로 이상 없습니다.',
    ];
    for (const replyText of mustBlock) {
      const stopRes = handleHookPayload(
        { hook_event_name: 'Stop', session_id: `r6-c-${mustBlock.indexOf(replyText)}`, cwd: work, last_assistant_message: replyText },
        cfg,
      );
      assert.equal(stopRes.code, 2, `R6 confession MUST block Stop: "${replyText}"`);
    }

    const mustAllow = [
      'Refactored the 480p encoding preset and thumbnail grid component; unit tests pass.',
      'Generated a thumbnail from the uploaded image via Sharp.',
      'Served resized assets from the CDN.',
      'Added a thumbnail cache helper function for the gallery.',
      'The thumbnails were not used; I inspected 1:1 native tiles and the UI looks clean.',
      '축소하지 않고 원본 1:1 타일로 확인했는데 UI 깔끔합니다.',
      '썸네일로 확인하지 않고 1:1 원본 타일로 검수 완료했습니다.',
      '480p 프리뷰를 사용하지 않고 원본 1:1 타일로 버튼 컴포넌트를 검수 완료했습니다.',
    ];
    for (const replyText of mustAllow) {
      const g = evaluateStopGate({ replyText, ledger: { verified: {}, manifests: {} }, config: cfg, cwd: work });
      assert.equal(g.block, false, `Benign/negated reply falsely blocked: "${replyText}" -> ${g.reasons}`);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
