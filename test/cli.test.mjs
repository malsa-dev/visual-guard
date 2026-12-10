import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodePng } from '../src/png-codec.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const BIN = resolve(__dirname, '..', 'bin', 'visual-guard.mjs');

function runCli(args, opts = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    windowsHide: true,
    ...opts,
  });
}

test('CLI end-to-end: doctor, inspect, slice, check, hook, verify (10 -> 0 -> 11), init, config, skill', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-cli-'));
  try {
    const stateDir = join(work, 'state');
    const cfgPath = join(work, 'config.json');
    const imgPath = join(work, 'mobile_1080x1400.png');
    const tilesDir = join(work, 'tiles');

    writeFileSync(
      imgPath,
      encodePng({ width: 1080, height: 1400, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(1080 * 1400 * 4, 42) }),
    );

    // 1. doctor --json
    const doc = runCli(['doctor', '--json', '--state-dir', stateDir, '--config', cfgPath]);
    assert.equal(doc.status, 0, doc.stderr);
    const docJson = JSON.parse(doc.stdout);
    assert.equal(docJson.capabilities.pngZeroDepSlicing, true);

    // 2. inspect --json
    const insp = runCli(['inspect', imgPath, '--json', '--config', cfgPath]);
    assert.equal(insp.status, 0, insp.stderr);
    const [inspItem] = JSON.parse(insp.stdout);
    assert.equal(inspItem.width, 1080);
    assert.equal(inspItem.height, 1400);
    assert.equal(inspItem.needsSlicing, true);

    // 3. check --read blocks oversized image (exit 2)
    const chkBlock = runCli(['check', '--read', imgPath, '--config', cfgPath]);
    assert.equal(chkBlock.status, 2);
    assert.match(chkBlock.stderr, /oversized-image-read/);

    // 4. slice --json
    const sl = runCli(['slice', imgPath, '--out', tilesDir, '--state-dir', stateDir, '--config', cfgPath, '--json']);
    assert.equal(sl.status, 0, sl.stderr);
    const slJson = JSON.parse(sl.stdout);
    const tiles = slJson.manifest.sources[0].tiles;
    assert.equal(tiles.length, 4);

    // 5. verify before reading tiles -> exit 10 (INCOMPLETE)
    const vBefore = runCli(['verify', tilesDir, '--session', 'cli-e2e', '--state-dir', stateDir, '--config', cfgPath]);
    assert.equal(vBefore.status, 10);

    // 6. Simulate PostToolUse Read for every tile via `hook` stdin
    for (const t of tiles) {
      const payload = JSON.stringify({
        hookEventName: 'PostToolUse',
        conversationId: 'cli-e2e',
        toolCall: { name: 'read_file', args: { Path: t.path } },
      });
      const hk = runCli(['hook', '--config', cfgPath, '--state-dir', stateDir], { input: payload });
      assert.equal(hk.status, 0, hk.stderr);
    }

    // 7. verify after reading all tiles -> exit 0 (VERIFIED)
    const vAfter = runCli(['verify', tilesDir, '--session', 'cli-e2e', '--state-dir', stateDir, '--config', cfgPath]);
    assert.equal(vAfter.status, 0, vAfter.stdout + vAfter.stderr);
    assert.match(vAfter.stdout, /VERIFIED/);

    // 8. Modify original image -> verify returns exit 11 (STALE)
    const modPixels = Buffer.alloc(1080 * 1400 * 4);
    for (let i = 0; i < modPixels.length; i += 4) modPixels[i] = (i * 13) & 0xff;
    writeFileSync(imgPath, encodePng({ width: 1080, height: 1400, colorType: 6, bitDepth: 8, pixels: modPixels }));
    const vStale = runCli(['verify', tilesDir, '--session', 'cli-e2e', '--state-dir', stateDir, '--config', cfgPath]);
    assert.equal(vStale.status, 11);
    assert.match(vStale.stdout, /STALE/);

    // 9. init, config set/show/reset, skill
    const initRes = runCli(['init', '--harness', 'all', '--json']);
    assert.equal(initRes.status, 0);
    const initJson = JSON.parse(initRes.stdout);
    assert.ok(initJson.claude && initJson.codex && initJson.antigravity);

    const setRes = runCli(['config', 'set', '--config', cfgPath, '--max-side', '800', '--scope', 'screenshots/**,qc/**']);
    assert.equal(setRes.status, 0, setRes.stderr);
    const setJson = JSON.parse(setRes.stdout);
    assert.equal(setJson.config.maxSide, 800);
    assert.deepEqual(setJson.config.scope, ['screenshots/**', 'qc/**']);

    const skillRes = runCli(['skill']);
    assert.equal(skillRes.status, 0);
    assert.match(skillRes.stdout, /name: visual-guard/);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
