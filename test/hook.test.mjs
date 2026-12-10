import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { normalizeConfig } from '../src/config.mjs';
import { encodePng } from '../src/png-codec.mjs';
import { sliceInput } from '../src/slicer.mjs';
import { handleHookPayload, handleHookStdin } from '../src/hook.mjs';

test('Antigravity, Claude Code, and Codex PreToolUse + PostToolUse + Stop full lifecycle', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-hook-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140, maxStopBlocks: 2 });

    const bigImg = join(work, 'ui_capture.png');
    writeFileSync(bigImg, encodePng({ width: 1080, height: 1200, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(1080 * 1200 * 4) }));
    const tilesDir = join(work, 'tiles');

    // 1. PreToolUse denies oversized image across all 3 harnesses with their native schemas
    const agyDeny = handleHookPayload(
      { hookEventName: 'PreToolUse', conversationId: 'conv-1', toolCall: { name: 'read_file', args: { Path: bigImg } } },
      cfg,
    );
    assert.equal(agyDeny.code, 0);
    assert.equal(JSON.parse(agyDeny.stdout).decision, 'deny');

    const claudeDeny = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: 'sess-1', tool_name: 'Read', tool_input: { file_path: bigImg } },
      cfg,
    );
    assert.equal(claudeDeny.code, 2);
    assert.match(claudeDeny.stderr, /oversized-image-read/);

    const codexDeny = handleHookPayload(
      { hook_event_name: 'PreToolUse', session_id: 'codex-1', turn_id: 't1', tool_name: 'Read', tool_input: { file_path: bigImg } },
      cfg,
    );
    assert.equal(codexDeny.code, 0);
    assert.equal(JSON.parse(codexDeny.stdout).hookSpecificOutput.permissionDecision, 'deny');

    // 2. Agent slices the image; PostToolUse auto-registers manifest from command
    const { manifest, manifestPath } = sliceInput(bigImg, tilesDir, { maxSide: 900, overlap: 140, stateDir });
    const tiles = manifest.sources[0].tiles;
    assert.equal(tiles.length, 4); // 2x2

    handleHookPayload(
      {
        hookEventName: 'PostToolUse',
        conversationId: 'conv-1',
        toolCall: { name: 'run_command', args: { CommandLine: `visual-guard slice "${bigImg}" --out "${tilesDir}"` } },
        toolResult: { output: `MANIFEST=${manifestPath}` },
      },
      cfg,
    );

    // 3. Failed PostToolUse read MUST NOT count toward coverage
    handleHookPayload(
      {
        hookEventName: 'PostToolUse',
        conversationId: 'conv-1',
        error: 'EIO read error',
        toolCall: { name: 'read_file', args: { Path: tiles[0].path } },
      },
      cfg,
    );

    // Stop gate blocks when 0/4 tiles are read (Antigravity returns decision: 'continue')
    const stop1 = handleHookPayload(
      {
        hookEventName: 'Stop',
        conversationId: 'conv-1',
        terminationReason: 'NO_TOOL_CALL',
        last_assistant_message: 'Visual QC passed, no clipping!',
      },
      cfg,
    );
    assert.equal(JSON.parse(stop1.stdout).decision, 'continue');
    assert.match(JSON.parse(stop1.stdout).reason, /0\/4 tiles/);

    // 4. Read all 4 tiles successfully via PostToolUse -> Stop allows!
    for (const t of tiles) {
      const pre = handleHookPayload(
        { hookEventName: 'PreToolUse', conversationId: 'conv-1', toolCall: { name: 'read_file', args: { Path: t.path } } },
        cfg,
      );
      assert.equal(JSON.parse(pre.stdout).decision, 'allow');

      handleHookPayload(
        { hookEventName: 'PostToolUse', conversationId: 'conv-1', toolCall: { name: 'read_file', args: { Path: t.path } } },
        cfg,
      );
    }

    const stopOk = handleHookPayload(
      {
        hookEventName: 'Stop',
        conversationId: 'conv-1',
        terminationReason: 'NO_TOOL_CALL',
        last_assistant_message: 'Visual QC passed, zero defects found!',
      },
      cfg,
    );
    assert.equal(JSON.parse(stopOk.stdout).decision, 'allow');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('PostToolUse rejects tampered tile whose SHA-256 no longer matches manifest, and maxStopBlocks caps repeated blocks', () => {
  const work = mkdtempSync(join(tmpdir(), 'vg-tamper-'));
  try {
    const stateDir = join(work, 'state');
    const cfg = normalizeConfig({ stateDir, maxSide: 960, tileMaxSide: 900, tileOverlap: 140, maxStopBlocks: 2 });

    const bigImg = join(work, 'screen.png');
    writeFileSync(bigImg, encodePng({ width: 1000, height: 800, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(1000 * 800 * 4) }));
    const tilesDir = join(work, 'tiles');
    const { manifest, manifestPath } = sliceInput(bigImg, tilesDir, { maxSide: 900, overlap: 140, stateDir });
    const [t1, t2] = manifest.sources[0].tiles;

    // Tamper with t1 after slicing
    writeFileSync(t1.path, encodePng({ width: 400, height: 400, colorType: 6, bitDepth: 8, pixels: Buffer.alloc(400 * 400 * 4, 7) }));

    // PostToolUse tries to record both t1 (tampered) and t2 (intact)
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 's-tamper', tool_name: 'Read', tool_input: { file_path: t1.path } }, cfg);
    handleHookPayload({ hook_event_name: 'PostToolUse', session_id: 's-tamper', tool_name: 'Read', tool_input: { file_path: t2.path } }, cfg);
    handleHookPayload({
      hook_event_name: 'PostToolUse',
      session_id: 's-tamper',
      tool_name: 'Bash',
      tool_input: { command: `visual-guard slice "${bigImg}" --out "${tilesDir}"` },
      tool_response: { stdout: `MANIFEST=${manifestPath}` },
    }, cfg);

    // Block #1 and #2 (Codex format)
    const b1 = handleHookPayload({ hook_event_name: 'Stop', session_id: 's-tamper', turn_id: '1', last_assistant_message: 'Visual QC passed!' }, cfg);
    assert.equal(JSON.parse(b1.stdout).decision, 'block');
    const b2 = handleHookPayload({ hook_event_name: 'Stop', session_id: 's-tamper', turn_id: '2', last_assistant_message: 'Visual QC passed!' }, cfg);
    assert.equal(JSON.parse(b2.stdout).decision, 'block');
    // Safety cap releases on 3rd consecutive stop
    const b3 = handleHookPayload({ hook_event_name: 'Stop', session_id: 's-tamper', turn_id: '3', last_assistant_message: 'Visual QC passed!' }, cfg);
    assert.equal(b3.stdout, undefined);
    assert.equal(b3.code, 0);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('handleHookStdin fails open gracefully on malformed JSON and parses BOM-prefixed UTF-8', () => {
  const cfg = normalizeConfig();
  const bad = handleHookStdin('{not valid json', cfg);
  assert.equal(bad.code, 0);

  const bomAgy = '\uFEFF' + JSON.stringify({ hookEventName: 'PreToolUse', toolCall: { name: 'run_command', args: { CommandLine: 'ffmpeg -i a.mp4 -vf tile=2x2 b.png' } } });
  const res = handleHookStdin(bomAgy, cfg);
  assert.equal(JSON.parse(res.stdout).decision, 'deny');
});
