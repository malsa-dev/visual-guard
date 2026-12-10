#!/usr/bin/env node
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_CONFIG,
  MANIFEST_FILENAME,
  defaultConfigPath,
  isOpaqueWinDevicePath,
  isUnsafeNetworkPath,
  loadConfig,
  normPath,
  normalizeConfig,
  pathKey,
  safeExistsSync,
  saveConfig,
} from '../src/config.mjs';
import { MEDIA_EXT_RE, PDF_EXT_RE, probeMedia } from '../src/image-probe.mjs';
import { detectBackends, planTiles, sliceInput } from '../src/slicer.mjs';
import { extractVideoFrames } from '../src/video-frames.mjs';
import { checkCommand, checkReadFile, verifyManifestFile } from '../src/rules.mjs';
import {
  findBestSessionLedgerForManifest,
  getSessionKey,
  handleHookPayload,
  loadLedger,
  resolveSessionKey,
} from '../src/hook.mjs';

const BIN_PATH = fileURLToPath(import.meta.url);
const PKG_DIR = dirname(dirname(BIN_PATH));
const PKG = JSON.parse(readFileSync(join(PKG_DIR, 'package.json'), 'utf8'));

const HELP = `visual-guard v${PKG.version} — 1:1 native-pixel visual QC slicer & coding-agent guardrail

Usage:
  visual-guard slice <image|dir> [--out <dir>] [--max-side <px>] [--overlap <px>] [--state-dir <dir>] [--json]
      Slice oversized images into 1:1 native-pixel PNG tiles (zero downscaling) and write/merge visual-guard.manifest.json.

  visual-guard frames <video> --out <dir> [--start <sec>] [--duration <sec>] [--count <n>] [--every <n>]
                      [--box x0,y0,x1,y1] [--ref <imgPath>] [--tile|--no-tile] [--max-side <px>] [--overlap <px>] [--json]
      Extract 1:1 native-resolution video frames with zero downscaling (requires ffmpeg/ffprobe).
      Frames larger than --max-side (and oversized --ref images) are auto-tiled at 1:1 unless --no-tile is passed.

  visual-guard inspect <file|dir...> [--max-side <px>] [--overlap <px>] [--json]
      Probe true pixel dimensions (EXIF/rotation-aware) and report whether 1:1 slicing is required.

  visual-guard verify <manifest|dir> [--session <key>] [--state-dir <dir>] [--json]
      Check whether every tile in a manifest has been read at current source SHA-256.
      When --session is omitted, auto-detects the latest matching session ledger.
      Exit codes: 0 verified | 10 incomplete tiles | 11 stale source.

  visual-guard check --read <filePath> [--config <path>] [--allow-project-config] [--json]
  visual-guard check --command <shellCmd> [--config <path>] [--allow-project-config] [--json]
      Dry-run PreToolUse rules. Exit 2 if blocked, 0 if allowed.

  visual-guard hook [--config <path>] [--allow-project-config] [--harness auto|claude|codex|antigravity]
      Read a PreToolUse / PostToolUse / Stop hook payload from stdin.

  visual-guard init [--harness all|claude|codex|antigravity] [--command <cmd>]
      Print ready-to-paste hook configuration snippets for Claude Code, Codex, and Antigravity.

  visual-guard config show|set|reset|path [--config <path>] [--json] [options]
      Inspect or update visual-guard configuration.

  visual-guard skill
      Print the built-in 1:1 Visual QC SKILL.md for coding agents.

  visual-guard doctor [--json]
      Check Node.js, zero-dep PNG codec, ffmpeg/ffprobe, and Python Pillow availability.

Options:
  -h, --help                 Show this help message
  -v, --version              Show version number
  --allow-project-config     Opt-in to strictly tightening project ./visual-guard.config.json overrides`;

const VALUE_FLAGS = new Set([
  '--out',
  '--max-side',
  '--tile-max-side',
  '--overlap',
  '--min-video-short-side',
  '--start',
  '--duration',
  '--count',
  '--every',
  '--box',
  '--ref',
  '--session',
  '--state-dir',
  '--read',
  '--command',
  '--config',
  '--harness',
  '--scope',
  '--ignore',
  '--max-stop-blocks',
  '--block-downscale',
  '--block-oversized',
  '--block-contact-sheets',
  '--enforce-stop-gate',
]);

const BOOL_FLAGS = new Set([
  '--json',
  '--tile',
  '--no-tile',
  '--allow-project-config',
  '--help',
  '-h',
  '--version',
  '-v',
]);

function parseArgs(argv) {
  const flags = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      flags._.push(...argv.slice(i + 1));
      break;
    }
    const eq = a.indexOf('=');
    const key = eq !== -1 && a.startsWith('--') ? a.slice(0, eq) : a;
    if (BOOL_FLAGS.has(key)) {
      if (eq !== -1) throw new Error(`Flag ${key} does not take a value`);
      flags[key] = true;
      continue;
    }
    if (VALUE_FLAGS.has(key)) {
      const val = eq !== -1 ? a.slice(eq + 1) : argv[++i];
      if (val === undefined || val === '') throw new Error(`Missing value for ${key}`);
      if (key === '--scope' || key === '--ignore') {
        if (!Array.isArray(flags[key])) flags[key] = [];
        flags[key].push(...val.split(',').map((s) => s.trim()).filter(Boolean));
      } else {
        flags[key] = val;
      }
      continue;
    }
    if (a.startsWith('-')) {
      throw new Error(`Unknown option "${a}". Run "visual-guard --help".`);
    }
    flags._.push(a);
  }
  return flags;
}

function parseIntOption(name, raw, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const s = String(raw).trim();
  if (!/^-?\d+$/.test(s)) {
    throw new Error(`Invalid ${name} "${raw}" (expected integer between ${min} and ${max})`);
  }
  const n = Number.parseInt(s, 10);
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`Invalid ${name} "${raw}" (expected integer between ${min} and ${max})`);
  }
  return n;
}

function parseFloatOption(name, raw, { min = 0, max = Number.MAX_SAFE_INTEGER, exclusiveMin = false } = {}) {
  const s = String(raw).trim();
  if (!/^-?\d+(?:\.\d+)?$/.test(s)) {
    throw new Error(`Invalid ${name} "${raw}" (expected number)`);
  }
  const n = Number(s);
  if (!Number.isFinite(n) || (exclusiveMin ? n <= min : n < min) || n > max) {
    throw new Error(`Invalid ${name} "${raw}" (out of range)`);
  }
  return n;
}

function parseBool(v) {
  const s = String(v).trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(s)) return true;
  if (['0', 'false', 'no', 'off'].includes(s)) return false;
  throw new Error(`Invalid boolean "${v}"`);
}

function parseBox(raw) {
  const parts = String(raw).split(',').map((s) => s.trim());
  if (parts.length !== 4 || parts.some((p) => !/^-?\d+$/.test(p))) {
    throw new Error(`Invalid --box "${raw}". Expected four integers: x0,y0,x1,y1`);
  }
  return parts.map((p) => Number.parseInt(p, 10));
}

function readAllStdin() {
  return new Promise((resolvePromise) => {
    let raw = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => { raw += chunk; });
    process.stdin.on('end', () => resolvePromise(raw));
  });
}

function defaultHookCommand() {
  const normalizedBin = BIN_PATH.replace(/\\/g, '/');
  return `node "${normalizedBin}" hook`;
}

function buildInitSnippets(harness, hookCmd) {
  const claude = {
    hooks: {
      PreToolUse: [
        { matcher: 'Bash|PowerShell|Read|Agent', hooks: [{ type: 'command', command: hookCmd }] },
      ],
      PostToolUse: [
        { matcher: 'Bash|PowerShell|Read', hooks: [{ type: 'command', command: hookCmd }] },
      ],
      Stop: [
        { hooks: [{ type: 'command', command: hookCmd }] },
      ],
    },
  };
  const codex = {
    hooks: {
      PreToolUse: [
        { matcher: 'Shell|Bash|Read|view_image', hooks: [{ type: 'command', command: `${hookCmd} --harness codex` }] },
      ],
      PostToolUse: [
        { matcher: 'Shell|Bash|Read|view_image', hooks: [{ type: 'command', command: `${hookCmd} --harness codex` }] },
      ],
      Stop: [
        { hooks: [{ type: 'command', command: `${hookCmd} --harness codex` }] },
      ],
    },
  };
  // Antigravity ~/.gemini/config/hooks.json schema: top-level hook events, Stop is a flat handler array
  const antigravity = {
    PreToolUse: [
      { matcher: 'run_command|read_file|invoke_subagent', hooks: [{ type: 'command', command: `${hookCmd} --harness antigravity` }] },
    ],
    PostToolUse: [
      { matcher: 'run_command|read_file', hooks: [{ type: 'command', command: `${hookCmd} --harness antigravity` }] },
    ],
    Stop: [
      { type: 'command', command: `${hookCmd} --harness antigravity` },
    ],
  };

  if (harness === 'claude') return { claude };
  if (harness === 'codex') return { codex };
  if (harness === 'antigravity' || harness === 'agy') return { antigravity };
  return { claude, codex, antigravity };
}

async function main() {
  const rawArgs = process.argv.slice(2);
  if (rawArgs.length === 0 || rawArgs[0] === '-h' || rawArgs[0] === '--help') {
    console.log(HELP);
    return;
  }
  if (rawArgs[0] === '-v' || rawArgs[0] === '--version') {
    console.log(PKG.version);
    return;
  }

  const cmd = rawArgs[0];
  const flags = parseArgs(rawArgs.slice(1));
  if (flags['--help'] || flags['-h']) {
    console.log(HELP);
    return;
  }
  if (flags['--version'] || flags['-v']) {
    console.log(PKG.version);
    return;
  }

  // Handle `hook` before eager config load so we use the payload's `cwd` (crucial for Antigravity)
  // AND ALWAYS fail-open on internal errors so a corrupt manifest/config can never cause an infinite exit-2 lockout!
  if (cmd === 'hook') {
    const raw = await readAllStdin();
    const cleaned = String(raw ?? '').replace(/^\uFEFF/, '');
    const looksAgy = flags['--harness'] === 'antigravity' || /"hookEventName"|"toolCall"/.test(cleaned);
    try {
      let parsedInput;
      try {
        parsedInput = JSON.parse(cleaned);
      } catch {
        if (looksAgy) process.stdout.write(JSON.stringify({ decision: 'allow' }));
        process.exitCode = 0;
        return;
      }
      const hookCwd =
        parsedInput && typeof parsedInput === 'object' && typeof parsedInput.cwd === 'string' && parsedInput.cwd.trim()
          ? parsedInput.cwd
          : process.cwd();
      const config = loadConfig({
        configPath: flags['--config'],
        allowProjectConfig: Boolean(flags['--allow-project-config']),
        tolerantProjectConfig: true,
        tolerantUserConfig: true,
        stateDir: flags['--state-dir'] || null,
        onUserConfigError: (msg) => { console.error(`[visual-guard] Warning: ${msg}`); },
        cwd: hookCwd,
      });
      if (flags['--state-dir']) config.stateDir = normPath(flags['--state-dir'], hookCwd);

      const res = handleHookPayload(parsedInput, config, { harness: flags['--harness'] || 'auto' });
      if (res.stdout) process.stdout.write(res.stdout);
      if (res.stderr) process.stderr.write(res.stderr);
      process.exitCode = res.code ?? 0;
    } catch {
      if (looksAgy) process.stdout.write(JSON.stringify({ decision: 'allow' }));
      process.exitCode = 0;
    }
    return;
  }

  if (cmd === 'init') {
    const harness = (flags['--harness'] || 'all').toLowerCase();
    const hookCmd = flags['--command'] || defaultHookCommand();
    const snippets = buildInitSnippets(harness, hookCmd);
    if (flags['--json']) {
      console.log(JSON.stringify(snippets, null, 2));
    } else {
      for (const [name, obj] of Object.entries(snippets)) {
        console.log(`=== ${name} ===`);
        console.log(JSON.stringify(obj, null, 2));
      }
    }
    return;
  }

  if (cmd === 'skill') {
    const skillPath = join(PKG_DIR, 'skills', 'visual-guard', 'SKILL.md');
    console.log(readFileSync(skillPath, 'utf8'));
    return;
  }

  // Allow `config path` and `config reset` to succeed even when the existing config file is corrupted JSON
  if (cmd === 'config') {
    const subEarly = flags._[0] || 'show';
    const cfgPathEarly = flags['--config'] ? normPath(flags['--config']) : defaultConfigPath();
    if (subEarly === 'path') {
      console.log(cfgPathEarly);
      return;
    }
    if (subEarly === 'reset') {
      saveConfig(DEFAULT_CONFIG, cfgPathEarly);
      console.log(`Reset config to defaults at ${cfgPathEarly}`);
      return;
    }
  }

  const config = loadConfig({
    configPath: flags['--config'],
    allowProjectConfig: Boolean(flags['--allow-project-config']),
  });
  if (flags['--state-dir']) config.stateDir = normPath(flags['--state-dir']);

  if (cmd === 'slice') {
    const input = flags._[0];
    if (!input) throw new Error('Usage: visual-guard slice <image|dir> [--out <dir>]');
    const maxSide = flags['--max-side'] != null
      ? parseIntOption('--max-side', flags['--max-side'], { min: 64, max: 4096 })
      : config.tileMaxSide;
    const overlap = flags['--overlap'] != null
      ? parseIntOption('--overlap', flags['--overlap'], { min: 0, max: maxSide - 1 })
      : Math.min(config.tileOverlap, Math.max(0, maxSide - 1));
    if (maxSide > config.maxSide) {
      console.warn(`Warning: --max-side (${maxSide}) exceeds guard config.maxSide (${config.maxSide}); generated tiles > ${config.maxSide}px may be blocked by Read hooks.`);
    }
    const result = sliceInput(input, flags['--out'], { maxSide, overlap, stateDir: config.stateDir });
    if (flags['--json']) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      for (const s of result.slicedSources || result.manifest.sources) {
        console.log(`${basename(s.path)} (${s.width}x${s.height}, ${s.backend}) -> ${s.tiles.length} native 1:1 tiles`);
      }
      console.log(`TOTAL_TILES=${result.manifest.totalTiles} in ${result.manifest.outDir}`);
      console.log(`MANIFEST=${result.manifestPath}`);
    }
    return;
  }

  if (cmd === 'frames') {
    const video = flags._[0];
    if (!video || !flags['--out']) {
      throw new Error('Usage: visual-guard frames <video> --out <dir> [--start 0] [--duration <sec>] [--count <n>] [--every <n>] [--box x0,y0,x1,y1] [--ref <imgPath>] [--tile|--no-tile]');
    }
    const maxSide = flags['--max-side'] != null
      ? parseIntOption('--max-side', flags['--max-side'], { min: 64, max: 4096 })
      : config.tileMaxSide;
    const overlap = flags['--overlap'] != null
      ? parseIntOption('--overlap', flags['--overlap'], { min: 0, max: maxSide - 1 })
      : Math.min(config.tileOverlap, Math.max(0, maxSide - 1));
    const tileMode = flags['--no-tile'] ? false : (flags['--tile'] ? true : 'auto');
    if (maxSide > config.maxSide) {
      console.warn(`Warning: --max-side (${maxSide}) exceeds guard config.maxSide (${config.maxSide}); generated tiles > ${config.maxSide}px may be blocked by Read hooks.`);
    }

    const result = extractVideoFrames(video, flags['--out'], {
      startSec: flags['--start'] != null ? parseFloatOption('--start', flags['--start'], { min: 0 }) : 0,
      durationSec: flags['--duration'] != null ? parseFloatOption('--duration', flags['--duration'], { min: 0, exclusiveMin: true }) : null,
      count: flags['--count'] != null ? parseIntOption('--count', flags['--count'], { min: 1, max: 10_000 }) : null,
      every: flags['--every'] != null ? parseIntOption('--every', flags['--every'], { min: 1, max: 100_000 }) : 1,
      box: flags['--box'] ? parseBox(flags['--box']) : null,
      refPath: flags['--ref'] || null,
      tile: tileMode,
      maxSide,
      overlap,
      minVideoShortSide: config.minVideoShortSide,
      stateDir: config.stateDir,
    });
    const extractedSrc = result.extractedSource || result.manifest.sources[result.manifest.sources.length - 1];
    if (tileMode === false && extractedSrc && Array.isArray(extractedSrc.tiles)) {
      const maxFrameSide = extractedSrc.tiles.reduce(
        (m, t) => Math.max(m, Number(t?.width) || 0, Number(t?.height) || 0),
        0,
      );
      if (maxFrameSide > config.maxSide) {
        console.warn(
          `Warning: --no-tile extracted frames up to ${maxFrameSide}px (> guard config.maxSide ${config.maxSide}px); Read hooks will block them. Re-run without --no-tile (or with --tile) to auto-tile at 1:1.`,
        );
      }
    }
    if (flags['--json']) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(`${basename(extractedSrc.path)} (${extractedSrc.width}x${extractedSrc.height}, ${extractedSrc.frameCountExtracted} frames${extractedSrc.tiled ? ', 1:1 tiled' : ''}) -> ${extractedSrc.tiles.length} native 1:1 images (manifest total: ${result.manifest.totalTiles})`);
      console.log(`MANIFEST=${result.manifestPath}`);
    }
    return;
  }

  if (cmd === 'inspect') {
    if (flags._.length === 0) throw new Error('Usage: visual-guard inspect <file|dir...>');
    const maxSide = flags['--max-side'] != null
      ? parseIntOption('--max-side', flags['--max-side'], { min: 64, max: 4096 })
      : config.maxSide;
    const tileSide = Math.min(config.tileMaxSide, maxSide);
    const overlap = flags['--overlap'] != null
      ? parseIntOption('--overlap', flags['--overlap'], { min: 0, max: tileSide - 1 })
      : Math.min(config.tileOverlap, Math.max(0, tileSide - 1));

    // Expand directory arguments into supported media files
    const targetFiles = [];
    for (const raw of flags._) {
      if (isUnsafeNetworkPath(raw)) {
        targetFiles.push(raw);
        continue;
      }
      const p = normPath(raw);
      if (safeExistsSync(p) && statSync(p).isDirectory()) {
        const entries = readdirSync(p, { withFileTypes: true })
          .filter((e) => e.isFile() && MEDIA_EXT_RE.test(e.name) && e.name !== MANIFEST_FILENAME)
          .map((e) => normPath(join(p, e.name)))
          .sort();
        if (entries.length === 0) {
          targetFiles.push(p); // Will surface explicit error below
        } else {
          targetFiles.push(...entries);
        }
      } else {
        targetFiles.push(p);
      }
    }

    const reports = targetFiles.map((p) => {
      const info = probeMedia(p);
      if (!info) return { path: p, ok: false, error: 'Unreadable or unsupported media' };
      const longSide = Math.max(info.width, info.height);
      const needsSlicing = info.kind === 'image' && longSide > maxSide;
      const tileCount = info.kind === 'image' ? planTiles(info.width, info.height, { maxSide: tileSide, overlap }).length : 0;
      return {
        path: p,
        ok: true,
        ...info,
        longSide,
        maxSide,
        needsSlicing,
        plannedTiles: tileCount,
      };
    });
    if (flags['--json']) {
      console.log(JSON.stringify(reports, null, 2));
    } else {
      for (const r of reports) {
        if (!r.ok) {
          console.log(`${basename(r.path)}: ERROR (${r.error})`);
        } else if (r.kind === 'image') {
          const tag = r.needsSlicing ? `NEEDS_SLICE (${r.plannedTiles} tiles @ <=${tileSide}px)` : 'OK_1TO1';
          console.log(`${basename(r.path)}: ${r.width}x${r.height} ${r.format.toUpperCase()} — ${tag}`);
        } else {
          console.log(`${basename(r.path)}: ${r.width}x${r.height} video (${r.duration.toFixed(1)}s, ${r.fps.toFixed(1)}fps)`);
        }
      }
    }
    if (reports.some((r) => !r.ok)) process.exitCode = 2;
    return;
  }

  if (cmd === 'verify') {
    const target = flags._[0];
    if (!target) throw new Error('Usage: visual-guard verify <manifest|dir> [--session <key>]');
    if (isUnsafeNetworkPath(target)) {
      throw new Error(`Refusing to verify network/device path: ${target}`);
    }
    const absTarget = normPath(target);
    const manifestFile = safeExistsSync(absTarget) && statSync(absTarget).isDirectory()
      ? join(absTarget, MANIFEST_FILENAME)
      : absTarget;
    if (!safeExistsSync(manifestFile)) throw new Error(`Manifest not found: ${manifestFile}`);
    const manifestData = JSON.parse(readFileSync(manifestFile, 'utf8'));

    let ledger;
    let resolvedSession = null;
    if (flags['--session']) {
      const sk = resolveSessionKey(flags['--session'], config.stateDir);
      ledger = loadLedger(sk, config.stateDir);
      resolvedSession = sk;
    } else {
      const auto = findBestSessionLedgerForManifest(manifestData, config.stateDir);
      if (auto) {
        ledger = auto.ledger;
        resolvedSession = auto.sessionKey;
      } else {
        const fallbackKey = getSessionKey({ cwd: process.cwd() });
        ledger = loadLedger(fallbackKey, config.stateDir);
        resolvedSession = fallbackKey;
      }
    }

    const mk = pathKey(manifestFile);
    const ledgerManifest = ledger?.manifests?.[mk] || null;
    const report = verifyManifestFile(manifestFile, ledger.verified, {
      config,
      expectedSnapshots: ledgerManifest?.sourceSnapshots || null,
      expectedManifestSha256: ledgerManifest?.manifestSha256 || null,
    });
    if (flags['--json']) {
      console.log(JSON.stringify({ ...report, sessionKey: resolvedSession }, null, 2));
    } else {
      for (const s of report.sources) {
        const status = s.ok ? 'VERIFIED' : (s.stale ? 'STALE' : 'INCOMPLETE');
        console.log(`${basename(s.sourcePath)}: ${status} (${s.readCount}/${s.totalTiles} tiles)`);
        for (const r of s.reasons) console.log(`  - ${r}`);
      }
    }
    if (!report.ok) {
      process.exitCode = report.stale ? 11 : 10;
    }
    return;
  }

  if (cmd === 'check') {
    let hit = null;
    if (flags['--read']) {
      const rawRead = String(flags['--read']);
      const cleanRead = rawRead.replace(/::\$DATA$/i, '');
      if (isOpaqueWinDevicePath(rawRead) && (MEDIA_EXT_RE.test(cleanRead) || PDF_EXT_RE.test(cleanRead))) {
        hit = {
          rule: 'unsafe-device-path-read',
          reason: `Reading media via opaque Windows device-namespace path "${rawRead}" is blocked. Use a normal local path and slice with \`visual-guard slice\` if oversized.`,
        };
      } else {
        hit = checkReadFile(normPath(rawRead), config);
      }
    } else if (flags['--command']) {
      hit = checkCommand(flags['--command'], config);
    } else {
      throw new Error('Usage: visual-guard check --read <filePath> | --command <shellCmd>');
    }
    if (flags['--json']) {
      console.log(JSON.stringify({ blocked: Boolean(hit), hit }, null, 2));
    } else if (hit) {
      console.error(`[visual-guard:${hit.rule}] ${hit.reason}`);
    } else {
      console.log('ALLOWED');
    }
    if (hit) process.exitCode = 2;
    return;
  }

  if (cmd === 'config') {
    const sub = flags._[0] || 'show';
    const cfgPath = flags['--config'] ? normPath(flags['--config']) : defaultConfigPath();
    if (sub === 'path') {
      console.log(cfgPath);
      return;
    }
    if (sub === 'show') {
      console.log(JSON.stringify({ path: cfgPath, exists: existsSync(cfgPath), config }, null, 2));
      return;
    }
    if (sub === 'reset') {
      saveConfig(DEFAULT_CONFIG, cfgPath);
      console.log(`Reset config to defaults at ${cfgPath}`);
      return;
    }
    if (sub === 'set') {
      const next = { ...config };
      if (flags['--max-side'] != null) next.maxSide = parseIntOption('--max-side', flags['--max-side'], { min: 128, max: 4096 });
      if (flags['--tile-max-side'] != null) next.tileMaxSide = parseIntOption('--tile-max-side', flags['--tile-max-side'], { min: 128, max: 4096 });
      if (flags['--overlap'] != null) next.tileOverlap = parseIntOption('--overlap', flags['--overlap'], { min: 0, max: 2048 });
      if (flags['--min-video-short-side'] != null) next.minVideoShortSide = parseIntOption('--min-video-short-side', flags['--min-video-short-side'], { min: 120, max: 4320 });
      if (flags['--scope'] != null) next.scope = flags['--scope'][0] === 'off' ? [] : flags['--scope'];
      if (flags['--ignore'] != null) next.ignore = flags['--ignore'][0] === 'off' ? [] : flags['--ignore'];
      if (flags['--max-stop-blocks'] != null) next.maxStopBlocks = parseIntOption('--max-stop-blocks', flags['--max-stop-blocks'], { min: 1, max: 10 });
      if (flags['--block-downscale'] != null) next.blockDownscaleCommands = parseBool(flags['--block-downscale']);
      if (flags['--block-oversized'] != null) next.blockOversizedReads = parseBool(flags['--block-oversized']);
      if (flags['--block-contact-sheets'] != null) next.blockContactSheetReads = parseBool(flags['--block-contact-sheets']);
      if (flags['--enforce-stop-gate'] != null) next.enforceStopGate = parseBool(flags['--enforce-stop-gate']);
      const normalized = normalizeConfig(next);
      saveConfig(normalized, cfgPath);
      console.log(JSON.stringify({ saved: cfgPath, config: normalized }, null, 2));
      return;
    }
    throw new Error(`Unknown config subcommand "${sub}". Use show|set|reset|path.`);
  }

  if (cmd === 'doctor') {
    const backends = detectBackends();
    const report = {
      version: PKG.version,
      node: process.version,
      platform: process.platform,
      configPath: defaultConfigPath(),
      stateDir: config.stateDir,
      backends,
      capabilities: {
        pngZeroDepSlicing: true,
        jpegWebpSlicing: Boolean(backends.pythonPil || backends.ffmpeg),
        videoFrameExtraction: Boolean(backends.ffmpeg && backends.ffprobe),
      },
    };
    if (flags['--json']) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`visual-guard v${report.version} (Node ${report.node}, ${report.platform})`);
      console.log(`  Zero-dep PNG 1:1 slicer : READY`);
      console.log(`  JPEG/WebP fallback      : ${report.capabilities.jpegWebpSlicing ? `READY (${backends.pythonPil ? `python PIL: ${backends.pythonPil}` : 'ffmpeg'})` : 'UNAVAILABLE (install ffmpeg or Pillow)'}`);
      console.log(`  Video 1:1 frame extract : ${report.capabilities.videoFrameExtraction ? 'READY (ffmpeg + ffprobe)' : 'UNAVAILABLE (install ffmpeg)'}`);
      console.log(`  Config path             : ${report.configPath}`);
      console.log(`  State dir               : ${report.stateDir}`);
    }
    return;
  }

  throw new Error(`Unknown command "${cmd}". Run "visual-guard --help".`);
}

main().catch((err) => {
  console.error(`visual-guard error: ${err.message}`);
  process.exitCode = 2;
});
