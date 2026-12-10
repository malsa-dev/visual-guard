import { createHash } from 'node:crypto';
import { appendFileSync, closeSync, existsSync, fstatSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, statSync, unlinkSync } from 'node:fs';
import { builtinModules } from 'node:module';
import { homedir, platform, tmpdir } from 'node:os';
import { basename, dirname, extname, join } from 'node:path';
import { MessageChannel, receiveMessageOnPort, Worker } from 'node:worker_threads';
import {
  MANIFEST_FILENAME,
  atomicWriteJson,
  childPathKey,
  extractSourceSnapshots,
  findLatestIndexEntryForManifest,
  findManifestForTile,
  inspectPathNetworkSafety,
  isInScope,
  isNetworkUncPath,
  isOpaqueWinDevicePath,
  isUnsafeNetworkPath,
  matchGlob,
  normPath,
  pathKey,
  readManifestIfPresent,
  safeExistsSync,
  scopedMemo,
  withPathSafetyCache,
} from './config.mjs';
import { IMAGE_EXT_RE, MEDIA_EXT_RE, PDF_EXT_RE, VIDEO_EXT_RE, probeImageDims, probeMedia, probePdfImageWrapper, sha256File } from './image-probe.mjs';
import {
  buildTileSizeFlags,
  checkCommand,
  checkReadFile,
  checkSubagentPrompt,
  canonicalizePyAliases,
  classifyPipeInterpreter,
  classifyServerStage,
  createRunnerContext,
  decodeUrlRepeated,
  evaluateStopGate,
  expandTaskRunnerCommands,
  extractCdTarget,
  extractBalancedParens,
  extractCommandSubstitutions,
  extractConcatListPaths,
  extractExecutedLocalScripts,
  extractFfmpegInputTokens,
  extractLaunchedCommands,
  extractMediaGlobTokens,
  extractPathsFromText,
  extractPsEncodedCommands,
  hasUnprovenEval,
  inspectBrowserInputForLocalMedia,
  inspectLocalHtmlForMedia,
  isBenignAssetPath,
  isPureLosslessFfmpegCropStage,
  isVisualGuardInvocationSegment,
  LOOPBACK_URL_RE,
  processSubstitutionLeftRunning,
  splitShellPipelines,
  splitTopLevelArgs,
  timestampSlackMs,
  splitShellSegments,
  withPipedScriptFeed,
} from './rules.mjs';
import { dataKind, decodeDataBuffer, decodeDataChunk, MAX_CONTAINER_BYTES } from './data-decode.mjs';

export function getSessionKey(input) {
  const safe = input && typeof input === 'object' ? input : {};
  const raw =
    safe.conversationId ||
    safe.session_id ||
    safe.transcriptPath ||
    safe.transcript_path ||
    (typeof safe.cwd === 'string' && safe.cwd) ||
    'default';
  return createHash('sha1').update(String(raw)).digest('hex').slice(0, 16);
}

export function resolveSessionKey(rawSession, stateDir) {
  const s = String(rawSession || '').trim();
  if (!s) return getSessionKey({});
  const hashed = getSessionKey({ conversationId: s });
  if (
    stateDir &&
    /^[0-9a-f]{16}$/i.test(s) &&
    !existsSync(ledgerLogPath(hashed, stateDir)) &&
    !existsSync(ledgerPath(hashed, stateDir))
  ) {
    const low = s.toLowerCase();
    if (existsSync(ledgerLogPath(low, stateDir)) || existsSync(ledgerPath(low, stateDir))) {
      return low;
    }
  }
  return hashed;
}

export function ledgerPath(sessionKey, stateDir) {
  return join(stateDir, 'sessions', `${sessionKey}.json`);
}

export function ledgerLogPath(sessionKey, stateDir) {
  return join(stateDir, 'sessions', `${sessionKey}.ndjson`);
}

// Finished commands and still-open background jobs are capped separately, so a run of later commands cannot evict a
// background job whose outputs have not been written yet.
const MAX_LEDGER_MEDIA_COMMANDS = 256;
const MAX_LEDGER_OPEN_MEDIA_COMMANDS = 32;

function emptyLedger() {
  return {
    verified: {},
    manifests: {},
    completedManifests: {},
    completedSources: {},
    blockedMedia: {},
    taintedProxies: {},
    imageDerivedMedia: {},
    mediaCommands: [],
    openMediaCommands: [],
    stopBlockCount: 0,
  };
}

function applyLedgerEvent(ledger, ev) {
  if (!ev || typeof ev !== 'object') return;
  if (ev.type === 'read' && ev.key && ev.record) {
    const prev = ledger.verified[ev.key];
    if (!prev || (ev.record.verifiedAt || 0) >= (prev.verifiedAt || 0)) {
      ledger.verified[ev.key] = ev.record;
    }
  } else if (ev.type === 'manifest' && ev.key && ev.record) {
    const prev = ledger.manifests[ev.key];
    const mergedSources = Array.isArray(ev.record.sources) && ev.record.sources.length > 0
      ? ev.record.sources
      : (Array.isArray(prev?.sources) ? prev.sources : undefined);
    // Preserve registered sourceSnapshots & manifestSha256 unless a fresh authoritative visual-guard slice/frames event updates them
    const mergedSnapshots =
      ev.record.authoritative && ev.record.sourceSnapshots && typeof ev.record.sourceSnapshots === 'object'
        ? ev.record.sourceSnapshots
        : (prev?.sourceSnapshots || ev.record.sourceSnapshots || undefined);
    const mergedManifestSha =
      ev.record.authoritative && typeof ev.record.manifestSha256 === 'string'
        ? ev.record.manifestSha256
        : (prev?.manifestSha256 || ev.record.manifestSha256 || undefined);
    ledger.manifests[ev.key] = {
      ...ev.record,
      ...(mergedSources ? { sources: mergedSources } : {}),
      ...(mergedSnapshots ? { sourceSnapshots: mergedSnapshots } : {}),
      ...(mergedManifestSha ? { manifestSha256: mergedManifestSha } : {}),
    };
  } else if (ev.type === 'manifest_completed') {
    const at = Number(ev.completedAt) || Number(ev.ts) || Date.now();
    if (Array.isArray(ev.keys)) {
      for (const mk of ev.keys) {
        if (typeof mk === 'string' && mk) {
          ledger.completedManifests[mk] = Math.max(ledger.completedManifests[mk] || 0, at);
        }
      }
    }
    if (Array.isArray(ev.completedSources)) {
      for (const cs of ev.completedSources) {
        if (cs && typeof cs.key === 'string' && cs.key) {
          const prev = ledger.completedSources[cs.key];
          if (!prev || at >= (prev.completedAt || 0)) {
            ledger.completedSources[cs.key] = {
              path: cs.path || prev?.path || null,
              sha256: cs.sha256 || null,
              size: typeof cs.size === 'number' ? cs.size : (prev?.size ?? null),
              mtimeMs: typeof cs.mtimeMs === 'number' ? cs.mtimeMs : (prev?.mtimeMs ?? null),
              sourceKind: cs.sourceKind || prev?.sourceKind || null,
              slicedAt: cs.slicedAt || null,
              completedAt: at,
            };
          }
        }
      }
    }
  } else if (ev.type === 'blocked' && ev.key && ev.record) {
    ledger.blockedMedia[ev.key] = ev.record;
  } else if (ev.type === 'blocked_cleared' && ev.key && ledger.blockedMedia[ev.key]?.pending) {
    delete ledger.blockedMedia[ev.key];
  } else if (ev.type === 'tainted_proxy' && ev.key && ev.record) {
    ledger.taintedProxies[ev.key] = ev.record;
  } else if (ev.type === 'image_derived' && ev.key && ev.record) {
    ledger.imageDerivedMedia[ev.key] = ev.record;
  } else if (ev.type === 'media_cmd' && ev.record && Array.isArray(ev.record.sources)) {
    const open = ev.record.endedAt === null;
    const list = open ? ledger.openMediaCommands : ledger.mediaCommands;
    list.push(ev.record);
    if (list.length > (open ? MAX_LEDGER_OPEN_MEDIA_COMMANDS : MAX_LEDGER_MEDIA_COMMANDS)) list.shift();
  } else if (ev.type === 'stop_block') {
    ledger.stopBlockCount = (ledger.stopBlockCount || 0) + 1;
  } else if (ev.type === 'stop_reset') {
    ledger.stopBlockCount = 0;
  }
}

/**
 * Append a single atomic event line to the session's NDJSON log (`O_APPEND`).
 * Eliminates lost-update races when coding agents invoke 3..20+ parallel `Read` hooks simultaneously!
 */
export function appendLedgerEvent(sessionKey, event, stateDir) {
  try {
    const p = ledgerLogPath(sessionKey, stateDir);
    mkdirSync(dirname(p), { recursive: true });
    appendFileSync(p, JSON.stringify({ ...event, ts: Date.now() }) + '\n', 'utf8');
  } catch { /* non-fatal */ }
}

export function loadLedger(sessionKey, stateDir) {
  const ledger = emptyLedger();
  const legacyPath = ledgerPath(sessionKey, stateDir);
  if (existsSync(legacyPath)) {
    try {
      const parsed = JSON.parse(readFileSync(legacyPath, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        if (parsed.verified && typeof parsed.verified === 'object') ledger.verified = { ...parsed.verified };
        if (parsed.manifests && typeof parsed.manifests === 'object') ledger.manifests = { ...parsed.manifests };
        if (parsed.completedManifests && typeof parsed.completedManifests === 'object') {
          ledger.completedManifests = { ...parsed.completedManifests };
        }
        if (parsed.completedSources && typeof parsed.completedSources === 'object') {
          ledger.completedSources = { ...parsed.completedSources };
        }
        if (parsed.blockedMedia && typeof parsed.blockedMedia === 'object') ledger.blockedMedia = { ...parsed.blockedMedia };
        if (parsed.taintedProxies && typeof parsed.taintedProxies === 'object') ledger.taintedProxies = { ...parsed.taintedProxies };
        if (parsed.imageDerivedMedia && typeof parsed.imageDerivedMedia === 'object') ledger.imageDerivedMedia = { ...parsed.imageDerivedMedia };
        ledger.stopBlockCount = Number(parsed.stopBlockCount) || 0;
      }
    } catch { /* recover */ }
  }

  const ndPath = ledgerLogPath(sessionKey, stateDir);
  if (existsSync(ndPath)) {
    try {
      const lines = readFileSync(ndPath, 'utf8').split(/\r?\n/);
      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          applyLedgerEvent(ledger, JSON.parse(line));
        } catch { /* ignore truncated line */ }
      }
    } catch { /* ignore */ }
  }

  return ledger;
}

export function saveLedger(sessionKey, ledger, stateDir) {
  try {
    atomicWriteJson(ledgerPath(sessionKey, stateDir), ledger);
  } catch { /* non-fatal */ }
}

/**
 * Auto-detect the best matching session ledger for a manifest when `verify` is invoked without `--session`.
 * Prefers the most recently updated session that recorded at least one tile from this manifest.
 */
export function findBestSessionLedgerForManifest(manifestData, stateDir) {
  const sessionsDir = join(stateDir, 'sessions');
  if (!existsSync(sessionsDir)) return null;

  const tileExpected = new Map();
  for (const src of Array.isArray(manifestData?.sources) ? manifestData.sources : []) {
    if (!src || typeof src !== 'object' || !Array.isArray(src.tiles)) continue;
    for (const t of src.tiles) {
      if (t && typeof t === 'object' && typeof t.path === 'string') {
        tileExpected.set(pathKey(t.path), t.sha256 || null);
      }
    }
  }

  const keys = new Set();
  for (const f of readdirSync(sessionsDir)) {
    if (f.endsWith('.ndjson')) keys.add(f.slice(0, -7));
    else if (f.endsWith('.json')) keys.add(f.slice(0, -5));
  }

  let best = null;
  for (const key of keys) {
    const ledger = loadLedger(key, stateDir);
    let hashHits = 0;
    let pathHits = 0;
    let latestHashTs = 0;
    let latestPathTs = 0;
    for (const [tk, expectedSha] of tileExpected.entries()) {
      const rec = ledger.verified[tk];
      if (rec && rec.nativeOk) {
        pathHits++;
        if ((rec.verifiedAt || 0) > latestPathTs) latestPathTs = rec.verifiedAt || 0;
        const hashOk = expectedSha ? rec.sha256 === expectedSha : true;
        if (hashOk) {
          hashHits++;
          if ((rec.verifiedAt || 0) > latestHashTs) latestHashTs = rec.verifiedAt || 0;
        }
      }
    }
    if (hashHits > 0 || pathHits > 0) {
      const better =
        !best ||
        hashHits > best.hashHits ||
        (hashHits === best.hashHits && latestHashTs > best.latestHashTs) ||
        (hashHits === best.hashHits && latestHashTs === best.latestHashTs && pathHits > best.pathHits) ||
        (hashHits === best.hashHits && latestHashTs === best.latestHashTs && pathHits === best.pathHits && latestPathTs > best.latestPathTs);
      if (better) {
        best = { sessionKey: key, ledger, hits: hashHits, hashHits, pathHits, latestHashTs, latestPathTs, latestTs: latestHashTs || latestPathTs };
      }
    }
  }
  return best;
}

function unquoteArg(v) {
  if (typeof v !== 'string') return '';
  let s = v.trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    try { s = JSON.parse(s); } catch { s = s.slice(1, -1); }
  }
  return s;
}

function isErrorToolOutput(output) {
  if (typeof output === 'string') {
    return /^(?:error:|failed:|enoent|eacces|permission denied)/i.test(output.trim());
  }
  if (output && typeof output === 'object') {
    return Boolean(output.is_error || output.error);
  }
  return false;
}

function parseTimestampMs(raw) {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0) return raw;
  if (typeof raw === 'string' && raw.trim()) {
    const ms = Date.parse(raw);
    if (Number.isFinite(ms)) return ms;
  }
  return null;
}

/**
 * Parse Antigravity, Claude Code, or Codex rollout JSONL transcripts to sync verified media reads
 * and final reply. Only completed, non-error tool calls with matching tool results are accepted.
 */
export function parseTranscript(transcriptPath, cwd) {
  const out = { lastReply: '', turnRepliesText: '', readPaths: [] };
  if (!transcriptPath || !existsSync(transcriptPath)) return out;
  let lines;
  try {
    lines = readFileSync(transcriptPath, 'utf8').trimEnd().split(/\r?\n/);
  } catch {
    return out;
  }

  // Track tool_use / function_call by call ID so ONLY completed non-error tool results count as verified reads
  const orderedReads = [];
  const byCallId = new Map();
  let turnReplies = [];

  const registerCandidate = (callId, p, at) => {
    if (!p || !MEDIA_EXT_RE.test(p)) return;
    if (!callId || typeof callId !== 'string') return;
    const item = { path: p, at, confirmed: false, failed: false };
    orderedReads.push(item);
    byCallId.set(callId, item);
  };

  for (const line of lines) {
    if (!line.trim()) continue;
    let entry;
    try { entry = JSON.parse(line); } catch { continue; }
    if (!entry || typeof entry !== 'object') continue;

    // 1. Antigravity transcript format
    if (entry.type === 'USER_MESSAGE' || entry.type === 'USER_INPUT') {
      turnReplies = [];
      continue;
    }
    if (entry.type === 'PLANNER_RESPONSE') {
      const entryTs = parseTimestampMs(entry.created_at ?? entry.timestamp);
      if (Array.isArray(entry.tool_calls)) {
        for (const tc of entry.tool_calls) {
          if (!tc || typeof tc !== 'object') continue;
          if (tc.name === 'read_file' && tc.args && typeof tc.args === 'object' && tc.args.Path) {
            const p = normPath(unquoteArg(tc.args.Path), cwd);
            registerCandidate(tc.id || tc.call_id || null, p, entryTs);
          }
        }
      }
      if (typeof entry.content === 'string' && entry.content.trim()) {
        turnReplies.push(entry.content.trim());
        if (!entry.tool_calls || entry.tool_calls.length === 0) {
          out.lastReply = entry.content;
        }
      }
      continue;
    }
    if (entry.type === 'TOOL_RESULT') {
      const target = byCallId.get(entry.tool_call_id || entry.call_id || entry.id);
      if (target) {
        if (entry.error || entry.is_error || isErrorToolOutput(entry.output ?? entry.result)) {
          target.failed = true;
        } else {
          target.confirmed = true;
          const resTs = parseTimestampMs(entry.created_at ?? entry.timestamp);
          if (resTs !== null) target.at = resTs;
        }
      }
      continue;
    }

    // 2. Claude Code JSONL format
    if (entry.type === 'assistant' && Array.isArray(entry.message?.content)) {
      const entryTs = parseTimestampMs(entry.timestamp);
      const texts = [];
      for (const c of entry.message.content) {
        if (!c || typeof c !== 'object') continue;
        if (c.type === 'text' && typeof c.text === 'string' && c.text) texts.push(c.text);
        if (c.type === 'tool_use' && (c.name === 'Read' || c.name === 'read_file' || c.name === 'view_image')) {
          const inp = c.input && typeof c.input === 'object' ? c.input : {};
          const fp = inp.file_path || inp.Path || inp.path || inp.image_path;
          if (typeof fp === 'string' && fp.trim()) {
            const p = normPath(fp, cwd);
            registerCandidate(c.id || null, p, entryTs);
          }
        }
      }
      const joined = texts.join('\n').trim();
      if (joined) {
        out.lastReply = joined;
        turnReplies.push(joined);
      }
      continue;
    }

    if (entry.type === 'user' && Array.isArray(entry.message?.content)) {
      const entryTs = parseTimestampMs(entry.timestamp);
      let hasToolResult = false;
      let hasHumanText = false;
      for (const c of entry.message.content) {
        if (!c || typeof c !== 'object') continue;
        if (c.type === 'text' && typeof c.text === 'string' && c.text.trim()) hasHumanText = true;
        if (c.type === 'tool_result' && typeof c.tool_use_id === 'string') {
          hasToolResult = true;
          const target = byCallId.get(c.tool_use_id);
          if (target) {
            if (c.is_error === true || isErrorToolOutput(c.content)) {
              target.failed = true;
            } else {
              target.confirmed = true;
              if (entryTs !== null) target.at = entryTs;
            }
          }
        }
      }
      if (hasHumanText && !hasToolResult) turnReplies = [];
      continue;
    }
    if (entry.type === 'user' && typeof entry.message?.content === 'string' && entry.message.content.trim()) {
      turnReplies = [];
      continue;
    }

    // 3. Codex rollout JSONL format (`type: "response_item"`)
    if (entry.type === 'response_item' && entry.payload && typeof entry.payload === 'object') {
      const entryTs = parseTimestampMs(entry.timestamp);
      const pl = entry.payload;
      if (pl.type === 'message' && pl.role === 'user') {
        turnReplies = [];
      } else if (pl.type === 'function_call' && (pl.name === 'view_image' || pl.name === 'Read' || pl.name === 'read_file')) {
        let fnArgs = pl.arguments;
        if (typeof fnArgs === 'string') {
          try { fnArgs = JSON.parse(fnArgs); } catch { fnArgs = {}; }
        }
        const safeArgs = fnArgs && typeof fnArgs === 'object' ? fnArgs : {};
        const fp = safeArgs.path || safeArgs.file_path || safeArgs.image_path || safeArgs.Path;
        if (typeof fp === 'string' && fp.trim()) {
          const p = normPath(fp, cwd);
          registerCandidate(pl.call_id || pl.id || null, p, entryTs);
        }
      } else if (pl.type === 'function_call_output' && typeof pl.call_id === 'string') {
        const target = byCallId.get(pl.call_id);
        if (target) {
          if (pl.is_error === true || isErrorToolOutput(pl.output)) {
            target.failed = true;
          } else {
            target.confirmed = true;
            if (entryTs !== null) target.at = entryTs;
          }
        }
      } else if (pl.type === 'message' && pl.role === 'assistant' && Array.isArray(pl.content)) {
        const texts = pl.content
          .filter((c) => c && typeof c === 'object' && (c.type === 'output_text' || c.type === 'text') && typeof c.text === 'string')
          .map((c) => c.text);
        const joined = texts.join('\n').trim();
        if (joined) {
          out.lastReply = joined;
          turnReplies.push(joined);
        }
      }
      continue;
    }

    if (entry.type === 'event_msg' && entry.payload && typeof entry.payload === 'object' && entry.payload.type === 'agent_message' && typeof entry.payload.message === 'string') {
      const msg = entry.payload.message.trim();
      if (msg) {
        out.lastReply = msg;
        turnReplies.push(msg);
      }
      continue;
    }
  }

  for (const item of orderedReads) {
    if (!item.failed && item.confirmed) out.readPaths.push({ path: item.path, at: item.at });
  }
  out.turnRepliesText = turnReplies.join('\n');
  return out;
}

function extractSourcesFromManifestData(data) {
  if (!data || typeof data !== 'object' || !Array.isArray(data.sources)) return [];
  return data.sources
    .filter((s) => s && typeof s === 'object' && typeof s.path === 'string' && s.path.trim() && !isUnsafeNetworkPath(s.path))
    .map((s) => pathKey(s.path));
}

function buildAuthoritativeManifestRecord(manifestPath, parsed, rawBuf, stateDirs) {
  const normMp = normPath(manifestPath);
  const diskSha = rawBuf ? createHash('sha256').update(rawBuf).digest('hex') : null;
  const dirsToCheck = Array.isArray(stateDirs) ? stateDirs : (stateDirs ? [stateDirs] : []);
  let idxEntry = null;
  for (const sd of dirsToCheck) {
    if (!sd || isUnsafeNetworkPath(sd)) continue;
    const hit = findLatestIndexEntryForManifest(normMp, sd);
    if (hit) {
      if (!idxEntry || (hit.manifestSha256 && diskSha && hit.manifestSha256 !== diskSha)) {
        idxEntry = hit;
        if (hit.manifestSha256 && diskSha && hit.manifestSha256 !== diskSha) break;
      }
    }
  }
  if (idxEntry && idxEntry.manifestSha256 && diskSha && idxEntry.manifestSha256 !== diskSha) {
    // Disk manifest was tampered AFTER `visual-guard` registered it (e.g. `frames ... && node -e "tamper"`,
    // even when `--state-dir <elsewhere>` was passed!): preserve pre-tamper authoritative snapshot & hash!
    return {
      manifestPath: normMp,
      sources: Array.isArray(idxEntry.sources) && idxEntry.sources.length > 0 ? idxEntry.sources : extractSourcesFromManifestData(parsed),
      sourceSnapshots: idxEntry.sourceSnapshots || extractSourceSnapshots(parsed),
      manifestSha256: idxEntry.manifestSha256,
    };
  }
  return {
    manifestPath: normMp,
    sources: extractSourcesFromManifestData(parsed),
    sourceSnapshots: extractSourceSnapshots(parsed),
    manifestSha256: diskSha,
  };
}

function validateManifestFile(mp, stateDirs = null) {
  if (typeof mp !== 'string' || !mp.trim() || isUnsafeNetworkPath(mp)) return null;
  if (!safeExistsSync(mp)) return null;
  try {
    const rawBuf = readFileSync(mp);
    const parsed = JSON.parse(rawBuf.toString('utf8'));
    if (parsed && typeof parsed === 'object' && parsed.schemaVersion === 1 && Array.isArray(parsed.sources)) {
      return buildAuthoritativeManifestRecord(mp, parsed, rawBuf, stateDirs);
    }
  } catch { /* ignore invalid */ }
  return null;
}

/** Extract any explicit `--state-dir <path>` arguments passed to `visual-guard` inside a command. */
function extractCmdStateDirs(str, cwd) {
  const dirs = [];
  const seen = new Set();
  let effectiveCwd = cwd;
  for (const seg of splitShellSegments(str)) {
    const cdDir = extractCdTarget(seg);
    if (cdDir) {
      if (!isUnsafeNetworkPath(cdDir, effectiveCwd)) effectiveCwd = normPath(cdDir, effectiveCwd);
      continue;
    }
    if (!/\bvisual-guard\b/.test(seg)) continue;
    const sdRe = /--state-dir(?:=|\s+)(?:"([^"]+)"|'([^']+)'|([^\s;|&]+))/g;
    let m;
    while ((m = sdRe.exec(seg)) !== null) {
      const raw = m[1] || m[2] || m[3];
      if (!raw || isUnsafeNetworkPath(raw, effectiveCwd)) continue;
      const abs = normPath(raw, effectiveCwd);
      if (abs && !isUnsafeNetworkPath(abs)) {
        const k = pathKey(abs);
        if (!seen.has(k)) {
          seen.add(k);
          dirs.push(abs);
        }
      }
    }
  }
  return dirs;
}

/**
 * Extract manifest(s) produced by a visual-guard slice/frames command:
 * - Tracks `cd` / `pushd` / `Set-Location` / `Push-Location` across chained commands
 * - Explicit `--out <dir>` and any alternate `--state-dir <dir>`
 * - Default `<inputDir>/.visual-guard-tiles` when `visual-guard slice <input>` is invoked without `--out`
 */
function extractManifestsFromCommand(cmd, cwd, stateDir = null) {
  const out = [];
  const seen = new Set();
  const str = String(cmd ?? '');
  if (!/\bvisual-guard\b/.test(str)) return out;
  const allStateDirs = [...(stateDir ? [stateDir] : []), ...extractCmdStateDirs(str, cwd)];

  const pushValidDir = (rawDir, baseCwd) => {
    if (!rawDir || isUnsafeNetworkPath(rawDir, baseCwd)) return;
    const dir = normPath(rawDir, baseCwd);
    if (!dir || isUnsafeNetworkPath(dir)) return;
    const valid = validateManifestFile(join(dir, MANIFEST_FILENAME), allStateDirs);
    if (valid) {
      const k = pathKey(valid.manifestPath);
      if (!seen.has(k)) {
        seen.add(k);
        out.push(valid);
      }
    }
  };

  let effectiveCwd = cwd;
  for (const seg of splitShellSegments(str)) {
    const cdDir = extractCdTarget(seg);
    if (cdDir) {
      if (!isUnsafeNetworkPath(cdDir, effectiveCwd)) effectiveCwd = normPath(cdDir, effectiveCwd);
      continue;
    }
    if (!/\bvisual-guard\b/.test(seg)) continue;

    const outRe = /--out(?:=|\s+)(?:"([^"]+)"|'([^']+)'|([^\s;|&]+))/g;
    let m;
    let sawExplicitOut = false;
    while ((m = outRe.exec(seg)) !== null) {
      const raw = m[1] || m[2] || m[3];
      if (!raw) continue;
      sawExplicitOut = true;
      pushValidDir(raw, effectiveCwd);
    }

    // Also resolve default `.visual-guard-tiles` for `visual-guard slice <input>` without `--out`
    if (!sawExplicitOut) {
      const sliceRe =
        /\bslice\s+(?:(?:--[a-z-]+(?:=(?:"[^"]*"|'[^']*'|[^\s;|&]+)|\s+(?:"[^"]*"|'[^']*'|[^\s;|&]+))|--json)\s+)*(?:"([^"]+)"|'([^']+)'|([^\s;|&-]+[^\s;|&]*))/gi;
      while ((m = sliceRe.exec(seg)) !== null) {
        const rawIn = m[1] || m[2] || m[3];
        if (!rawIn || rawIn.startsWith('-') || isUnsafeNetworkPath(rawIn, effectiveCwd)) continue;
        const absIn = normPath(rawIn, effectiveCwd);
        if (!safeExistsSync(absIn)) continue;
        try {
          const isDir = statSync(absIn).isDirectory();
          const defOut = join(isDir ? absIn : dirname(absIn), '.visual-guard-tiles');
          pushValidDir(defOut, effectiveCwd);
        } catch { /* ignore */ }
      }
    }
  }

  return out;
}

function isReadOnlyInlineScriptSegment(seg) {
  const trimmed = String(seg ?? '').trim();
  if (!trimmed || /[<>]/.test(trimmed)) return false;
  // Pure inline `python -c` / `node -e` that only inspects metadata (e.g. `Image.open(p).size`)
  // and contains ZERO write/save/export/plot/PDF/render/subprocess/dynamic-eval primitives,
  // and NEVER references 2+ distinct media/PDF paths (input + output).
  const isInlinePy = /^(?:pythonw?(?:\d+(?:\.\d+)*)?|pypy3?|py)(?:\.exe)?\s+(?:-[A-Za-z0-9]+\s+)*-c\s+/i.test(trimmed);
  const isInlineNode = /^(?:node|bun|deno)(?:\.exe)?\s+(?:-[A-Za-z0-9]+\s+)*(?:-e|--eval)\s+/i.test(trimmed);
  if (!isInlinePy && !isInlineNode) return false;
  if (extractPathsFromText(trimmed, { includeRelative: true, includePdf: true }).length >= 2) return false;
  const hasWriteOrExecOp =
    /(?:(?:save|savefig|imsave|imwrite|write|dump|export|render|drawImage|insert_image|to_file|toFile|to_image|to_png|to_jpg|to_jpeg|to_webp|to_pdf|output|createWriteStream|writeFile|writeFileSync|write_bytes|write_text|mkdir|makedirs|unlink|remove|rename|replace|copy|copyfile|copy2|move)\s*\(|\bopen\s*\([^)]*['"][wax+]|\b(?:shutil|subprocess|child_process|matplotlib|pyplot|plt|pylab|reportlab|fitz|PdfPages|canvas|img2pdf|fpdf)\b|\b(?:os\.system|os\.popen|exec\s*\(|eval\s*\(|__import__|importlib|fs\.write|fs\.copy|fs\.rename))/i.test(
      trimmed,
    );
  return !hasWriteOrExecOp;
}

function isNonTransformSegment(seg) {
  const trimmed = String(seg ?? '').trim();
  if (!trimmed) return true;
  if (extractCommandSubstitutions(trimmed).length > 0) return false;
  if (isReadOnlyInlineScriptSegment(trimmed)) return true;
  if (/[<>]/.test(trimmed)) return false;
  // Read-only inspection commands AND pure file-copy/VCS/archive commands that cannot pixel-downscale media
  // (copied tainted proxies are still caught via SHA-256 content matching in checkReadFile & evaluateStopGate!)
  if (
    /^(?:ls|ll|la|dir|stat|file|du|wc|md5sum|sha1sum|sha256sum|shasum|ffprobe|identify|mediainfo|Get-Item|Get-ChildItem|gci|Test-Path|Resolve-Path|Measure-Object|Format-Table|Format-List|echo|printf|Write-Output|cp|copy|mv|move|Copy-Item|Move-Item|cpi|mi|rsync|xcopy|robocopy|git|zip|unzip|tar|7z|7za|gzip|gunzip|bzip2|xz|Compress-Archive|Expand-Archive|mkdir|md|New-Item|rm|del|rmdir|Remove-Item|chmod|chown|touch|ln)\b/i.test(
      trimmed,
    )
  ) {
    return true;
  }
  // `exiftool` without `-b`/`-w` extraction flags is pure metadata read
  if (/^exiftool(?:\.exe)?\b/i.test(trimmed) && !/(?:^|\s)-(?:b|w)(?:\s|=|$)/i.test(trimmed)) {
    return true;
  }
  // Waiting for a process started earlier (`$p.WaitForExit()`, `Wait-Process -Id $id`, `Start-Sleep 2`) runs nothing new
  return /^(?:(?:Wait-Process|Wait-Job|Receive-Job|Start-Sleep|sleep)(?:\s(?:[^`$()]|\$[\w:.]+)*)?|\$[\w:]+\.WaitForExit\s*\([^()]*\))$/i.test(trimmed);
}

const MAX_TAINT_HASH_BYTES = 25 * 1024 * 1024;
const PRE_CMD_SNAP_TTL_MS = 5 * 60 * 1000;

function preCmdSnapshotPath(sessionKey, stateDir, cmdText) {
  const cmdHash = createHash('sha1').update(String(cmdText ?? '')).digest('hex').slice(0, 12);
  return join(stateDir, 'sessions', `${sessionKey}.pre-${cmdHash}.json`);
}

const SKIP_SCAN_DIRS = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  '.visual-guard-tiles',
  '.visual-guard-frames',
  '__pycache__',
  '.venv',
  'venv',
  '.tox',
  '.mypy_cache',
  '.pytest_cache',
  '.next',
  '.nuxt',
  'appdata',
  '.vscode',
  '.npm',
  '.cargo',
  '.rustup',
  '.gradle',
  '.m2',
  'library',
  '$recycle.bin',
  'system volume information',
]);

let _cachedBroadRoots = null;
function getBroadRootSets() {
  if (_cachedBroadRoots) return _cachedBroadRoots;
  const exactOnly = new Set();
  const treePrefixes = [];
  const addExact = (p) => {
    if (!p) return;
    const n = normPath(p);
    if (n) exactOnly.add(platform() === 'win32' ? n.toLowerCase() : n);
  };
  const addTree = (p) => {
    if (!p) return;
    const n = normPath(p);
    if (!n) return;
    const low = platform() === 'win32' ? n.toLowerCase().replace(/\\+$/, '') : n.replace(/\/+$/, '');
    if (low) treePrefixes.push(low);
  };
  try { addExact(homedir()); } catch { /* ignore */ }
  try { addExact(tmpdir()); } catch { /* ignore */ }
  if (platform() === 'win32') {
    const sysDrive = (process.env.SystemDrive || 'C:').replace(/\\+$/, '');
    addTree(process.env.SystemRoot || `${sysDrive}\\Windows`);
    addTree(process.env.ProgramFiles || `${sysDrive}\\Program Files`);
    addTree(process.env['ProgramFiles(x86)'] || `${sysDrive}\\Program Files (x86)`);
    addTree(process.env.ProgramData || `${sysDrive}\\ProgramData`);
  } else {
    for (const p of ['/usr', '/etc', '/var', '/opt', '/proc', '/sys', '/dev']) addTree(p);
    addExact('/tmp');
  }
  _cachedBroadRoots = { exactOnly, treePrefixes };
  return _cachedBroadRoots;
}

function isSystemTreeDir(dirPath) {
  const n = normPath(dirPath);
  if (!n) return false;
  const { treePrefixes } = getBroadRootSets();
  const cmp = platform() === 'win32' ? n.toLowerCase().replace(/\\+$/, '') : n.replace(/\/+$/, '');
  const sep = platform() === 'win32' ? '\\' : '/';
  return treePrefixes.some((pref) => cmp === pref || cmp.startsWith(pref + sep));
}

function isBroadRootDir(dirPath) {
  const n = normPath(dirPath);
  if (!n) return false;
  if (dirname(n) === n) return true; // Drive root (`A:\`, `C:\`, `/`)
  const cmp = platform() === 'win32' ? n.toLowerCase().replace(/\\+$/, '') : n.replace(/\/+$/, '');
  const { exactOnly } = getBroadRootSets();
  if (exactOnly.has(cmp)) return true;
  return isSystemTreeDir(n);
}

const SYNTHETIC_LAVFI_SRC_RE =
  /^(?:color|testsrc2?|smptebars|smptehdbars|rgbtestsrc|yuvtestsrc|pal75bars|pal100bars|mandelbrot|life|cellauto|gradients|nullsrc|anullsrc|sine|aevalsrc|haldclutsrc|allrgb|allyuv|sierpinski|zoneplate)(?:=|$)/i;

// Calls that load pixels of an existing file, or run code that could. Directory listings are not in this list: they
// only choose files (see DIR_LISTING_API_RE).
const DIRECT_MEDIA_READ_API_RE =
  /(?:Image\.open\b|\bimread\b|\bimopen\b|FromFile\b|FromStream\b|Jimp\.read\b|\bsharp\s*\(|\bpyvips\b|\bwand\.|ImageMagick|WIA\.ImageFile|\bBitmap\s*\(\s*['"]|\bLoadFile\b|\b(?:createReadStream|openSync|readSync|urlopen|urlretrieve|ZipFile|FileIO|fromfile|memmap|loadImage|createImageBitmap|VideoCapture|imdecode|read_image|decode_image|ImageFolder|run_path|run_module|SourceFileLoader|exec_module|runInNewContext|runInThisContext|compileFunction)\b|\bnew\s+(?:Function|Worker|Image|vm\s*\.\s*Script)\s*\(|\bPhotoImage\s*\([^)]*\bfile\s*=|\bpygame\s*\.\s*image\s*\.\s*load\b|\bQ(?:Image|Pixmap)\s*\(\s*[^\s)]|\b(?:subprocess|os\.system|os\.popen|child_process|exec\s*\(|eval\s*\(|__import__|importlib|runpy|Invoke-Expression|iex\b|Start-Process)\b)/i;
// Programs that resample images when shell code runs them by name
const MEDIA_PROGRAM_RE = /\b(?:ffmpeg|magick|convert|mogrify|vips|vipsthumbnail|sips|cwebp)\b/i;
const DIR_LISTING_API_RE = /\b(?:r?glob|iglob|listdir|scandir|walk|readdir(?:Sync)?|opendir(?:Sync)?|Get-ChildItem|gci)\b/i;

const NON_MEDIA_TEXT_EXT_RE =
  /\.(?:json|ya?ml|toml|ini|cfg|conf|txt|md|csv|tsv|xml|html?|css|scss|less|js|mjs|cjs|ts|tsx|jsx|py|sql|env|log|lock|svg|sh|ps1|bat|cmd)$/i;

/** Check whether script/command code can read existing media files (ignoring plain text/JSON/CSV config reads like `open("viewports.json")` or `Path("viewports.csv").open()`). */
function hasExistingMediaReadPrimitive(code, { shell = true } = {}) {
  const s = String(code ?? '');
  if (!s) return false;
  if (DIRECT_MEDIA_READ_API_RE.test(s) || (shell && MEDIA_PROGRAM_RE.test(s))) return true;

  // Inspect generic file-open calls (`open(...)`, `Path(...).open(...)`, `readFile[Sync](...)`, `read_bytes(...)`)
  const openRe = /\b(?:open|readFile(?:Sync)?|read_bytes)\s*\(([^)\r\n]{0,200})\)/gi;
  let m;
  while ((m = openRe.exec(s)) !== null) {
    const args = m[1] || '';
    // Write-only open modes (`'w'`, `'wb'`, `'a'`, `'x'`) do not read existing media
    if (/(?:,\s*|\bmode\s*=\s*|^\s*)['"][wax][bt]?['"]/i.test(args) && !/\+/.test(args)) continue;
    const isBinaryRead = /(?:,\s*|\bmode\s*=\s*|^\s*)['"]rb['"]|\bread_bytes\b/i.test(m[0]);
    const litM = args.match(/^\s*(?:["']([^"'\r\n]+)["'])/);
    if (litM && !isBinaryRead) {
      const litPath = litM[1].trim();
      if (NON_MEDIA_TEXT_EXT_RE.test(litPath)) continue;
    }
    // Check `Path('viewports.csv').open(...)` receiver literal immediately preceding `.open(`
    if (!isBinaryRead && m.index > 0 && s[m.index - 1] === '.') {
      const before = s.slice(Math.max(0, m.index - 120), m.index - 1);
      const pathRecvM = before.match(/\bPath\s*\(\s*["']([^"'\r\n]+)["']\s*\)\s*$/);
      if (pathRecvM && NON_MEDIA_TEXT_EXT_RE.test(pathRecvM[1].trim())) continue;
    }
    return true;
  }
  return false;
}

/** True when a shell stage is a browser/viewport screenshot capture command whose inputs are web/HTML without local raster media wrappers. */
function isPureBrowserCaptureStage(seg, cwd = process.cwd(), maxSide = 0) {
  const s = String(seg ?? '').trim();
  if (!s) return false;
  const isBrowserCap =
    /(?:^|[\s"'\\/])(?:playwright(?:\.cmd|\.exe)?\s+screenshot\b|pythonw?(?:\d+(?:\.\d+)*)?(?:\.exe)?\s+[^\n;|&]*?-m\s+playwright\s+screenshot\b)/i.test(s) ||
    (/(?:^|[\s"'\\/])(?:chrome|chromium|chromium-browser|google-chrome|msedge|brave|firefox)(?:\.exe)?(?:["'\s]|$)/i.test(s) &&
      /--screenshot(?:=|\s|$)/i.test(s)) ||
    /(?:^|[\s"'\\/])(?:wkhtmltoimage|shot-scraper|pageres|capture-website)(?:\.(?:exe|cmd|bat))?(?:["'\s]|$)/i.test(s);
  // Not a pure capture when an input URL/file is a local raster image larger than maxSide (including percent-encoded
  // `%2E` and loopback URLs) or a local HTML/SVG wrapper page displaying one; small logos do not count.
  return isBrowserCap && !inspectBrowserInputForLocalMedia(s, cwd, { maxSide }).hasOversizedMedia;
}

const PLAYWRIGHT_TEST_STAGE_RE = /(?:^|[\s"'\\/])playwright(?:\.cmd|\.exe)?\s+test\b/i;
const SPEC_FILE_RE = /\.(?:spec|test|e2e|setup|teardown)\.[cm]?[jt]sx?$/i;
const SPEC_CODE_RE = /\.[cm]?[jt]sx?$/i;
const SPEC_CONFIG_NAMES = ['playwright.config.ts', 'playwright.config.js', 'playwright.config.mjs', 'playwright.config.cjs', 'playwright.config.mts', 'playwright.config.cts'];
const SPEC_SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', 'test-results', 'playwright-report', '.next', '.nuxt']);
// Ways a spec shows local files: file URLs, injected markup, uploads, routes fulfilled from disk
const SPEC_SHOWS_LOCAL_RE =
  /\bpathToFileURL\s*\(|['"\x60]file:|\bfile:\/\/|\b(?:setContent|setInputFiles|routeFromHAR)\s*\(|\bfulfill\s*\(\s*\{[^}]*\bpath\s*:/;
// Filesystem reads: what they return may become a navigation target
const SPEC_FS_READ_RE =
  /\bfs(?:\/promises|Promises|Extra)?\s*\.\s*\w+\s*\(|\b(?:readFile|readFileSync|readdir|readdirSync|opendir|opendirSync|createReadStream|readJson|readJsonSync|globSync)\s*\(/;
// Local path construction: harmless unless a non-literal navigation target could be built from it
const SPEC_PATH_BUILD_RE = /\b(?:join|resolve|normalize|relative|dirname)\s*\(|__dirname|__filename|import\.meta\.(?:url|dirname|filename)|process\.cwd\s*\(/;
const SPEC_IMPORT_RE = /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire(?:\.resolve)?\s*\(\s*|^\s*import\s+)(['"\x60])([^'"\x60\n]+)\1/gm;
const SPEC_NAV_RE = /\.\s*goto\s*\(|\bbaseURL\s*:/g;
const SPEC_GLOBAL_HOOK_RE = /\bglobal(?:Setup|Teardown)\s*:\s*/g;
// webServer `command` / `cwd`: the directories a local server it starts may serve
const SPEC_SERVER_RE = /\b(?:command|cwd)\s*:\s*(?:'([^'\n]*)'|"([^"\n]*)"|\x60([^\x60$]*)\x60)/g;
const SPEC_ENV_REF_RE = /\bprocess\.env(?:\.([A-Za-z_]\w*)|\[\s*['"\x60]([A-Za-z_]\w*)['"\x60]\s*\])/g;
const SPEC_ENV_SET_RE = /\bprocess\.env(?:\.([A-Za-z_]\w*)|\[\s*['"\x60]([A-Za-z_]\w*)['"\x60]\s*\])\s*(?:\?\?|\|\|)?=(?!=)\s*([^;\n]*)/g;
const SPEC_STRING_RE = /'([^'\n]*)'|"([^"\n]*)"|\x60([^\x60$]*)\x60/g;
// Literals that may name a page: URLs, absolute or explicitly relative routes, HTML/SVG files
const SPEC_ROUTE_LIKE_RE = /^(?:https?:\/\/|file:|\/(?![/*])|\.{1,2}[\\/])|\.(?:x?html?|svg)(?:[?#]|$)/i;
const MEDIA_ROUTE_RE = /\.(?:png|jpe?g|gif|webp|avif|bmp|tiff?|heic|svg|pdf|mp4|mov|webm|mkv|avi)(?:[?#]|$)/i;
// `NAME=v cmd`, `export NAME=v`, `set NAME=v`, `$env:NAME = 'v'`: environment values a command gives what it runs
const CMD_ENV_ASSIGN_RE = /(?:^|[\s;&|(])(?:export\s+|set\s+)?([A-Za-z_]\w*)=("[^"\n]*"|'[^'\n]*'|[^\s;&|"']*)|\$env:([A-Za-z_]\w*)\s*=\s*("[^"\n]*"|'[^'\n]*'|[^\s;&|]+)/gi;
const SPEC_MAX_FILES = 200;
const SPEC_MAX_ANALYZED = 48;
const SPEC_MAX_TARGETS = 96;
// `const NAME = <value>` (also let/var, with a type annotation): the value's source text
const SPEC_BINDING_RE = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=;\n]{1,60})?=(?![=>])\s*([^;\n]{1,400})/g;
// Calls that start a program (`spawn('npx', ['http-server', 'site'])`, `exec('npm run serve')`)
const SPEC_SPAWN_CALL_RE = /\b(?:spawn|spawnSync|exec|execSync|execFile|execFileSync|execa|execaSync|execaCommand|execaCommandSync|fork)\s*\(/g;
// Programs that serve a directory as it is on disk
const STATIC_SERVER_PROGRAM_RE =
  /(?:^|[\s"'\\/])(?:http-server|serve|live-server|sirv(?:-cli)?|static-server|local-web-server|ws|five-server|lite-server|(?:python3?|py)(?:\.exe)?\s+-m\s+(?:http\.server|SimpleHTTPServer)|php\s+-S)(?=[\s"']|$)/i;
// Server code handing a folder to a static handler: `express.static('site')`, `serveStatic('site')`,
// `SimpleHTTPRequestHandler` with `directory='site'`, Flask `static_folder='site'`, `root: 'site'`
const STATIC_DIR_CODE_RE =
  /\b(?:express\s*\.\s*static|serveStatic|sirv|fastifyStatic)\s*\(\s*(?:'([^'\n]+)'|"([^"\n]+)")|\b(?:directory|static_folder|root)\s*[=:]\s*(?:'([^'\n]+)'|"([^"\n]+)")/g;
const PAGE_OR_MEDIA_TAIL_RE = /\.(?:x?html?|xht|svg|png|jpe?g|gif|webp|avif|bmp|tiff?|pdf)(?:[?#]|$)/i;
const MAX_RESOLVED_VALUES = 16;

/** `expr` split at top-level occurrences of `ops` (outside strings, templates and brackets). */
function splitJsTopLevel(expr, ops) {
  const out = [];
  let depth = 0;
  let quote = null;
  let last = 0;
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (quote) {
      if (ch === '\\') i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '\x60') quote = ch;
    else if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) depth--;
    else if (depth === 0) {
      const op = ops.find((o) => expr.startsWith(o, i));
      if (op) {
        out.push(expr.slice(last, i));
        i += op.length - 1;
        last = i + 1;
      }
    }
  }
  out.push(expr.slice(last));
  return out.map((x) => x.trim());
}

/**
 * A template literal body as alternating static text and `${...}` parts, each part given the values `resolve` finds
 * for it. `values` lists every string it can be (at most MAX_RESOLVED_VALUES), or is null when a part stays computed;
 * `chunks` is its static text around the computed parts (null for each computed part).
 */
function resolveTemplateBody(body, resolve) {
  let acc = [''];
  let full = true;
  const chunks = [''];
  let last = 0;
  for (let i = body.indexOf('${'); i !== -1; i = body.indexOf('${', last)) {
    let depth = 0;
    let j = i + 1;
    for (; j < body.length; j++) {
      if (body[j] === '{') depth++;
      else if (body[j] === '}' && --depth === 0) break;
    }
    if (j >= body.length) break;
    const text = body.slice(last, i);
    acc = acc.map((a) => a + text);
    chunks[chunks.length - 1] += text;
    const v = resolve(body.slice(i + 2, j));
    if (v && v.length === 1) chunks[chunks.length - 1] += v[0];
    else chunks.push(null, '');
    if (v) acc = acc.flatMap((a) => v.map((x) => a + x)).slice(0, MAX_RESOLVED_VALUES);
    else full = false;
    last = j + 1;
  }
  const tail = body.slice(last);
  acc = acc.map((a) => a + tail);
  chunks[chunks.length - 1] += tail;
  return { values: full ? acc : null, chunks: chunks.filter((c) => c !== '') };
}

/**
 * The string values a JavaScript expression can have, from literals, numbers, template literals, `+` concatenation,
 * `a ?? b` / `a || b` alternatives, `process.env.X` (the values `env` knows) and names bound by `const NAME = ...`
 * (`bindings`); null when any part is computed in another way.
 */
function resolveJsStringValue(raw, { bindings, env, depth = 0 }) {
  let e = String(raw ?? '').trim().replace(/\s+as\s+const\s*$/, '').replace(/[,;]\s*$/, '').trim();
  for (let p = e.startsWith('(') ? extractBalancedParens(e, 0, 4096) : null; p && p.endIdx === e.length - 1; p = e.startsWith('(') ? extractBalancedParens(e, 0, 4096) : null) e = p.inner.trim();
  if (!e || depth > 4) return null;
  const sub = (x) => resolveJsStringValue(x, { bindings, env, depth: depth + 1 });
  let m;
  if ((m = /^(?:'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)")$/.exec(e))) return [m[1] ?? m[2]];
  if (/^-?\d+(?:\.\d+)?$/.test(e)) return [e];
  if ((m = /^\x60((?:[^\x60\\]|\\[\s\S])*)\x60$/.exec(e))) return resolveTemplateBody(m[1], sub).values;
  if (/^[A-Za-z_$][\w$]*$/.test(e)) {
    const srcs = bindings?.get(e);
    if (!srcs) return null;
    const out = [];
    for (const src of srcs) {
      const v = sub(src);
      if (!v) return null;
      out.push(...v);
    }
    return out.slice(0, MAX_RESOLVED_VALUES);
  }
  if ((m = /^process\.env(?:\.([A-Za-z_]\w*)|\[\s*['"\x60]([A-Za-z_]\w*)['"\x60]\s*\])$/.exec(e))) {
    const vals = [...(env?.get(m[1] ?? m[2]) || [])];
    return vals.length > 0 ? vals.slice(0, MAX_RESOLVED_VALUES) : null;
  }
  const alts = splitJsTopLevel(e, ['??', '||']);
  if (alts.length > 1) {
    const out = alts.flatMap((a) => sub(a) || []);
    return out.length > 0 ? out.slice(0, MAX_RESOLVED_VALUES) : null;
  }
  const parts = splitJsTopLevel(e, ['+']);
  if (parts.length > 1) {
    let acc = [''];
    for (const part of parts) {
      const v = sub(part);
      if (!v) return null;
      acc = acc.flatMap((a) => v.map((x) => a + x)).slice(0, MAX_RESOLVED_VALUES);
    }
    return acc;
  }
  return null;
}

/** One JavaScript string literal for `v`, or null when no plain quoting holds it. */
const quoteJsLiteral = (v) => (/[\r\n]/.test(v) ? null : !v.includes("'") ? `'${v}'` : !v.includes('"') ? `"${v}"` : null);
/** Literals for every value of a list: `'a'`, or `('a' || 'b')`; null when one cannot be quoted. */
function quoteJsAlternatives(vals) {
  const q = vals.map(quoteJsLiteral);
  if (q.length === 0 || q.some((x) => x === null)) return null;
  return q.length === 1 ? q[0] : `(${q.join(' || ')})`;
}

/**
 * Source text with each template literal written out: as the literal(s) of its values when every `${...}` resolves,
 * otherwise as its static text in literals around a computed marker (`'http://127.0.0.1:' + __vg_computed__ +
 * '/view.html'`), so its static path is still seen.
 */
function expandJsTemplates(src, resolve) {
  const s = String(src ?? '');
  if (!s.includes('${')) return s;
  return s.replace(/\x60((?:[^\x60\\]|\\[\s\S])*)\x60/g, (whole, body) => {
    if (!body.includes('${')) return whole;
    const r = resolveTemplateBody(body, resolve);
    const lits = r.values ? quoteJsAlternatives(r.values) : null;
    if (lits) return lits;
    return r.chunks.map((c) => (c === null ? '__vg_computed__' : quoteJsLiteral(c) ?? '__vg_computed__')).join(' + ') || '__vg_computed__';
  });
}

/** An expression with each bare name bound to string values replaced by their literals (`goto(URL)` -> `goto('http://...')`). */
function substituteJsBindings(expr, resolve) {
  return String(expr ?? '').replace(
    /'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|\x60(?:[^\x60\\]|\\[\s\S])*\x60|(?<![\w$.])([A-Za-z_$][\w$]*)(?![\w$]|\s*[(.])/g,
    (whole, id) => {
      if (!id) return whole;
      const v = resolve(id);
      return (v && quoteJsAlternatives(v)) || whole;
    },
  );
}

const isDirSafe = (p) => {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
};

/** Resolve a relative import of a spec or helper file to an existing file (with the usual extensions). */
function resolveSpecImport(spec, fromDir) {
  const base = normPath(spec, fromDir);
  if (!base || isUnsafeNetworkPath(base)) return null;
  for (const cand of [base, ...['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts'].map((e) => base + e), ...['index.ts', 'index.js', 'index.mjs'].map((f) => join(base, f))]) {
    try {
      if (statSync(cand).isFile()) return cand;
    } catch { /* try next */ }
  }
  return null;
}

/** `baseUrl` and `paths` of the tsconfig.json / jsconfig.json in `dir` (comments and trailing commas allowed). */
function readTsPaths(dir) {
  for (const name of ['tsconfig.json', 'jsconfig.json']) {
    let text;
    try {
      const file = join(dir, name);
      if (statSync(file).size > 256 * 1024) continue;
      text = readFileSync(file, 'utf8');
    } catch {
      continue;
    }
    try {
      const co = JSON.parse(text.replace(/("(?:[^"\\\n]|\\.)*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (m, str) => str ?? '').replace(/,(\s*[}\]])/g, '$1'))?.compilerOptions || {};
      const hasBase = typeof co.baseUrl === 'string';
      return { base: normPath(hasBase ? co.baseUrl : '.', dir), hasBase, paths: co.paths && typeof co.paths === 'object' ? co.paths : {} };
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * The file a spec, helper or config module imports: a path, '' for builtins and installed packages (not inspected), or
 * null when it cannot be found (relative imports, tsconfig/jsconfig `paths` aliases and `baseUrl` lookups are followed).
 */
function resolveSpecModule(spec, fromDir, ts) {
  const s = spec.trim();
  if (s.startsWith('node:') || JS_BUILTIN_MODULES.has(s)) return '';
  if (/^(?:\.{1,2}[\\/]|[\\/]|[A-Za-z]:[\\/])/.test(s)) return resolveSpecImport(s, fromDir);
  for (const [pattern, targets] of Object.entries(ts?.paths || {})) {
    const star = pattern.indexOf('*');
    const head = star < 0 ? pattern : pattern.slice(0, star);
    const tail = star < 0 ? '' : pattern.slice(star + 1);
    if (star < 0 ? s !== pattern : !(s.startsWith(head) && s.endsWith(tail) && s.length >= head.length + tail.length)) continue;
    const hit = star < 0 ? '' : s.slice(head.length, s.length - tail.length);
    for (const t of Array.isArray(targets) ? targets : []) {
      const file = typeof t === 'string' ? resolveSpecImport(t.replace('*', hit), ts.base) : null;
      if (file) return file;
    }
    return null;
  }
  if (ts?.hasBase) {
    const file = resolveSpecImport(s, ts.base);
    if (file) return file;
  }
  const pkg = s.startsWith('@') ? s.split('/').slice(0, 2).join('/') : s.split('/')[0];
  for (let dir = fromDir, i = 0; dir && i < 8; i++) {
    if (safeExistsSync(join(dir, 'node_modules', pkg))) return '';
    const up = dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return null;
}

/** Environment values a command line sets and the `.env` files in `dir` hold, by name. */
function knownEnvValues(cmdText, dir) {
  const env = new Map();
  const add = (k, v) => {
    if (!env.has(k)) env.set(k, new Set());
    env.get(k).add(String(v ?? '').trim().replace(/^(['"])([\s\S]*)\1$/, '$2'));
  };
  for (const m of String(cmdText ?? '').matchAll(CMD_ENV_ASSIGN_RE)) add(m[1] ?? m[3], m[2] ?? m[4]);
  let names = [];
  try {
    names = readdirSync(dir).filter((n) => /^\.env(?:\.[\w.-]+)?$/i.test(n)).slice(0, 8);
  } catch { /* no listing */ }
  for (const n of names) {
    try {
      const file = join(dir, n);
      if (statSync(file).size > 64 * 1024) continue;
      for (const m of readFileSync(file, 'utf8').matchAll(/^[ \t]*(?:export[ \t]+)?([A-Za-z_]\w*)[ \t]*=[ \t]*("[^"\n]*"|'[^'\n]*'|[^#\n]*)/gm)) add(m[1], m[2]);
    } catch { /* unreadable */ }
  }
  return env;
}

/**
 * What a `playwright test` stage screenshots. 'web': provably web pages only. 'local': a page it opens shows a local
 * file (a file URL, injected markup, an upload, a route fulfilled from disk, or a local server route to an oversized
 * image or to a wrapper page displaying one). 'unknown': no proof either way.
 * The proof covers the spec files (positional arguments, every config `testDir`, or every spec under the config's
 * directory), the Playwright config, its globalSetup/globalTeardown modules, and every local module they import.
 * Navigation targets are `goto` arguments, `baseURL` values, the environment values the command, `.env` files or code
 * give the variables they read, and every URL-like literal of that code; routes map onto the working dir and the
 * directories the config's webServer serves. A computed target next to local path building, an unresolved import, an
 * environment target with no known value, or a scan over its bounds is no proof.
 */
function playwrightTestShows(seg, cwd, { maxSide = 0, cmdText = '' } = {}) {
  const deadline = Date.now() + 150;
  const toks = seg.replace(/^[\s\S]*?playwright(?:\.cmd|\.exe)?\s+test\b/i, '').match(/"[^"]+"|'[^']+'|[^\s"']+/g) || [];
  const unq = (t) => String(t ?? '').replace(/^["']|["']$/g, '');
  const configs = [];
  const specRoots = [];
  for (let i = 0; i < toks.length; i++) {
    const t = unq(toks[i]);
    const cfgFlag = /^(?:-c|--config)(?:=(.*))?$/.exec(t);
    if (cfgFlag) {
      const abs = normPath(unq(cfgFlag[1] ?? toks[++i]), cwd);
      if (!abs || isUnsafeNetworkPath(abs)) return 'unknown';
      const found = isDirSafe(abs) ? SPEC_CONFIG_NAMES.map((n) => join(abs, n)).find((f) => safeExistsSync(f)) : safeExistsSync(abs) && abs;
      if (!found) return 'unknown';
      configs.push(found);
      continue;
    }
    if (!t || t.startsWith('-') || isNetworkUncPath(t)) continue;
    const abs = normPath(t, cwd);
    if (abs && !isUnsafeNetworkPath(abs) && safeExistsSync(abs)) specRoots.push(abs);
  }
  if (configs.length === 0) configs.push(...SPEC_CONFIG_NAMES.map((n) => join(cwd, n)).filter((f) => safeExistsSync(f)));
  const testDirs = [];
  let anyCodeIsSpec = false;
  for (const cfg of configs) {
    let text;
    try {
      text = readFileSync(cfg, 'utf8');
    } catch {
      return 'unknown';
    }
    if (/\btestMatch\s*:/.test(text)) anyCodeIsSpec = true;
    for (const td of text.matchAll(/\btestDir\s*:\s*(?:'([^'\n]+)'|"([^"\n]+)"|([^,}\n]+))/g)) {
      if (td[3] !== undefined) return 'unknown';
      const dir = normPath(td[1] ?? td[2], dirname(cfg));
      if (!dir || isUnsafeNetworkPath(dir)) return 'unknown';
      testDirs.push(dir);
    }
  }
  const roots = specRoots.length > 0 ? specRoots : testDirs.length > 0 ? testDirs : [configs.length > 0 ? dirname(configs[0]) : cwd];
  const specs = [];
  const queue = roots.map((dir) => ({ dir, depth: 0 }));
  while (queue.length > 0) {
    if (Date.now() > deadline || specs.length >= SPEC_MAX_FILES) return 'unknown';
    const { dir, depth } = queue.shift();
    let st;
    try {
      st = statSync(dir);
    } catch {
      continue;
    }
    if (st.isFile()) {
      specs.push(dir);
      continue;
    }
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (ent.isSymbolicLink()) continue;
      if (ent.isDirectory()) {
        if (depth < 4 && !SPEC_SKIP_DIRS.has(ent.name.toLowerCase()) && !ent.name.startsWith('.')) queue.push({ dir: join(dir, ent.name), depth: depth + 1 });
      } else if (ent.isFile() && (anyCodeIsSpec ? SPEC_CODE_RE : SPEC_FILE_RE).test(ent.name)) {
        specs.push(join(dir, ent.name));
      }
    }
  }
  if (specs.length === 0) return 'unknown';

  const ts = readTsPaths(cwd);
  const serverRoots = [cwd];
  const navTargets = [];
  const literals = [];
  const envRefs = [];
  const bases = [];
  const codeEnv = [];
  const opaqueEnv = new Set();
  const bindings = new Map();
  const analyzed = [];
  const dynamicTails = [];
  let unknown = false;
  let dynamic = false;
  let buildsPaths = false;
  let usesEnv = false;
  // The directories a server command serves: its directory arguments, those of the package scripts it runs
  // (`npm run serve` -> `http-server site`), and the folders the local server script it runs hands to a static handler
  const rCtx = createRunnerContext(64);
  const addServerCommand = (cmdLine, baseDir, depth = 0) => {
    if (!cmdLine || depth > 3 || serverRoots.length > 32) return;
    for (const tok of String(cmdLine).split(/\s+/)) {
      if (!tok || tok.startsWith('-') || isNetworkUncPath(tok)) continue;
      const abs = normPath(unq(tok), baseDir);
      if (!abs || isUnsafeNetworkPath(abs)) continue;
      if (isDirSafe(abs)) serverRoots.push(abs);
      else if (/\.(?:[cm]?[jt]s|py)$/i.test(abs)) {
        try {
          if (statSync(abs).size <= 256 * 1024) {
            for (const d of readFileSync(abs, 'utf8').matchAll(STATIC_DIR_CODE_RE)) {
              const dir = normPath(d[1] ?? d[2] ?? d[3] ?? d[4], dirname(abs));
              if (dir && !isUnsafeNetworkPath(dir) && isDirSafe(dir)) serverRoots.push(dir);
            }
          }
        } catch { /* unreadable */ }
      }
    }
    for (const item of expandTaskRunnerCommands(cmdLine, baseDir, rCtx)) addServerCommand(item.cmd, item.cwd || baseDir, depth + 1);
  };
  const todo = [...specs, ...configs];
  const seen = new Set();
  while (todo.length > 0) {
    const file = todo.shift();
    const k = pathKey(file);
    if (seen.has(k)) continue;
    seen.add(k);
    if (seen.size > SPEC_MAX_ANALYZED || Date.now() > deadline) return 'unknown';
    if (!SPEC_CODE_RE.test(file) && !/\.json$/i.test(file)) {
      // A spec importing an image or another non-code asset shows it
      if (MEDIA_ROUTE_RE.test(file)) unknown = true;
      continue;
    }
    let text;
    try {
      if (statSync(file).size > 512 * 1024) return 'unknown';
      text = readFileSync(file, 'utf8');
    } catch {
      return 'unknown';
    }
    if (SPEC_SHOWS_LOCAL_RE.test(text)) return 'local';
    if (SPEC_FS_READ_RE.test(text)) unknown = true;
    const code = text.replace(/^\s*import\b[^;\n]*;?|\brequire\s*\([^)]*\)/gm, '');
    if (SPEC_PATH_BUILD_RE.test(code)) buildsPaths = true;
    if (/\bprocess\.env\b|\bdotenv\b/.test(text)) usesEnv = true;
    // Navigation targets and literals are read once every file's `const NAME = ...` bindings are known
    analyzed.push({ text, code });
    for (const b of code.matchAll(SPEC_BINDING_RE)) {
      if (!bindings.has(b[1])) bindings.set(b[1], []);
      if (bindings.get(b[1]).length < 8) bindings.get(b[1]).push(b[2].trim());
    }
    let m;
    for (const a of code.matchAll(SPEC_ENV_SET_RE)) {
      const v = /^\s*(?:'([^'\n]*)'|"([^"\n]*)"|\x60([^\x60$]*)\x60)\s*$/.exec(a[3]);
      if (v) codeEnv.push([a[1] ?? a[2], v[1] ?? v[2] ?? v[3]]);
      else opaqueEnv.add(a[1] ?? a[2]);
    }
    SPEC_GLOBAL_HOOK_RE.lastIndex = 0;
    while ((m = SPEC_GLOBAL_HOOK_RE.exec(code)) !== null) {
      const v = (/^(\[[^\]]*\]|[^,}\n]+)/.exec(code.slice(m.index + m[0].length)) || [])[1] || '';
      const mods = [...v.matchAll(SPEC_STRING_RE)].map((x) => x[1] ?? x[2] ?? x[3]);
      if (mods.length === 0 || v.replace(SPEC_STRING_RE, '').replace(/\brequire\.resolve\b|[\s()[\],]/g, '')) {
        unknown = true;
        continue;
      }
      for (const mod of mods) {
        const dep = resolveSpecImport(mod, dirname(file));
        if (dep) todo.push(dep);
        else unknown = true;
      }
    }
    for (const sv of code.matchAll(SPEC_SERVER_RE)) addServerCommand(sv[1] ?? sv[2] ?? sv[3], cwd);
    // A server that global setup or a helper starts itself (`spawn('npx', ['http-server', 'site'])`)
    for (const call of code.matchAll(SPEC_SPAWN_CALL_RE)) {
      const p = extractBalancedParens(code, call.index + call[0].length - 1, 4096);
      const line = p ? [...p.inner.matchAll(SPEC_STRING_RE)].map((x) => x[1] ?? x[2] ?? x[3]).join(' ') : '';
      if (STATIC_SERVER_PROGRAM_RE.test(line) || /^\s*(?:npm|pnpm|yarn|bun|npx|pnpx|bunx)\b/i.test(line)) addServerCommand(line, cwd);
    }
    SPEC_IMPORT_RE.lastIndex = 0;
    while ((m = SPEC_IMPORT_RE.exec(text)) !== null) {
      const dep = resolveSpecModule(m[2], dirname(file), ts);
      if (dep === null) unknown = true;
      else if (dep) todo.push(dep);
    }
  }

  const env = knownEnvValues(cmdText, cwd);
  for (const [name, v] of codeEnv) {
    if (!env.has(name)) env.set(name, new Set());
    env.get(name).add(v);
  }
  // Template literals and constants are written out with the values their bindings give them (`${PORT}` with
  // `const PORT = 8080`); a part no binding resolves stays computed, and its literal parts are still route candidates
  const resolveSpecValue = (expr, depth = 0) => resolveJsStringValue(expr, { bindings, env, depth });
  const expandSpecText = (src) => expandJsTemplates(src, resolveSpecValue);
  for (const { text, code } of analyzed) {
    const textX = expandSpecText(text);
    let m;
    SPEC_NAV_RE.lastIndex = 0;
    while ((m = SPEC_NAV_RE.exec(textX)) !== null) {
      const isBase = !m[0].endsWith('(');
      let arg;
      if (isBase) {
        arg = (/^\s*('[^'\n]*'|"[^"\n]*"|\x60[^\x60]*\x60|\((?:[^()\n]|\([^()\n]*\))*\)|[^,}\n]+)/.exec(textX.slice(m.index + m[0].length)) || [])[1] || '';
      } else {
        const parsed = extractBalancedParens(textX, m.index + m[0].length - 1, 4096);
        if (!parsed) return 'unknown';
        arg = splitTopLevelArgs(parsed.inner)[0] || '';
      }
      arg = substituteJsBindings(arg, resolveSpecValue);
      // A target built only from literals and environment variables can be enumerated; anything else is computed
      const names = [...arg.matchAll(SPEC_ENV_REF_RE)].map((x) => x[1] ?? x[2]);
      const stripped = arg.replace(SPEC_ENV_REF_RE, '').replace(/\$\{\s*\}/g, '');
      const lits = [...stripped.matchAll(SPEC_STRING_RE)].map((x) => x[1] ?? x[2] ?? x[3]);
      if (stripped.replace(SPEC_STRING_RE, '').replace(/[\s()!?:|&+,]/g, '')) {
        dynamic = true;
        // A computed URL ending in a page or media file names that file whatever host part it gets
        dynamicTails.push(...lits.filter((l) => PAGE_OR_MEDIA_TAIL_RE.test(l)));
        continue;
      }
      navTargets.push(...lits);
      if (isBase) bases.push(...lits);
      if (names.length > 0) envRefs.push({ names, hasLiteral: lits.length > 0, isBase });
    }
    for (const lit of expandSpecText(code).matchAll(SPEC_STRING_RE)) {
      const v = (lit[1] ?? lit[2] ?? lit[3]).trim();
      if (literals.length < SPEC_MAX_TARGETS && SPEC_ROUTE_LIKE_RE.test(v)) literals.push(v);
    }
  }
  for (const ref of envRefs) {
    if (ref.names.some((n) => opaqueEnv.has(n))) unknown = true;
    const vals = ref.names.flatMap((n) => [...(env.get(n) || [])]);
    if (vals.length === 0 && !ref.hasLiteral) unknown = true;
    navTargets.push(...vals);
    if (ref.isBase) bases.push(...vals);
  }
  if (dynamic && usesEnv) for (const vals of env.values()) navTargets.push(...vals);
  if (dynamic && buildsPaths) unknown = true;

  // Routes go to a local server unless every base URL is remote; relative routes also resolve under a loopback base path
  const isRemote = (u) => /^https?:\/\//i.test(u) && !LOOPBACK_URL_RE.test(u);
  const routesAreLocal = !(bases.length > 0 && bases.every(isRemote));
  const routeRoots = [...serverRoots];
  for (const b of bases) {
    const p = decodeUrlRepeated((LOOPBACK_URL_RE.exec(b) || [])[1] || '').replace(/^\/+/, '');
    if (p) for (const root of serverRoots) routeRoots.push(normPath(p, root));
  }
  const mediaOversized = (abs) => {
    try {
      if (!safeExistsSync(abs) || !statSync(abs).isFile()) return false;
    } catch {
      return false;
    }
    if (VIDEO_EXT_RE.test(abs)) return true;
    const dims = probeImageDims(abs);
    return dims && dims.width ? Math.max(dims.width, dims.height) > maxSide : true;
  };
  const wrapperShowsOversized = (route, root) => inspectLocalHtmlForMedia(`http://127.0.0.1/${route}`, root, { maxSide, serverRoot: root }).hasOversizedMedia;
  const routeShowsLocal = (route, absolute) => {
    const rel = route.replace(/[?#].*$/, '').replace(/^[\\/]+/, '');
    for (const root of absolute ? serverRoots : routeRoots) {
      const abs = normPath(rel || '.', root);
      if (!abs || isUnsafeNetworkPath(abs)) continue;
      if (MEDIA_ROUTE_RE.test(rel) && !/\.svg$/i.test(rel)) {
        if (mediaOversized(abs)) return true;
        continue;
      }
      const cands = !rel || /[\\/]$/.test(rel) ? [rel] : [rel, `${rel}.html`, `${rel}/`];
      if (cands.some((c) => wrapperShowsOversized(c, root))) return true;
      // A computed target may name any page of a directory a literal points at
      if (dynamic && isDirSafe(abs)) {
        let names = [];
        try {
          names = readdirSync(abs).filter((n) => /\.(?:x?html?|svg)$/i.test(n)).slice(0, 32);
        } catch { /* no listing */ }
        const dirRel = rel && !/[\\/]$/.test(rel) ? `${rel}/` : rel;
        if (names.some((n) => wrapperShowsOversized(`${dirRel}${n}`, root))) return true;
      }
    }
    return false;
  };
  const classify = (raw, nav) => {
    const t = String(raw ?? '').trim();
    if (!t || /^(?:about|data|blob|javascript):|^#/i.test(t)) return 'web';
    if (/^file:/i.test(t) || (nav && /^(?:[A-Za-z]:[\\/]|\\\\)/.test(t))) return 'local';
    const loop = LOOPBACK_URL_RE.exec(t);
    if (loop) return routeShowsLocal(decodeUrlRepeated(loop[1] || '/'), true) ? 'local' : 'web';
    if (/^[a-z][\w+.-]*:/i.test(t)) return nav && (MEDIA_ROUTE_RE.test(t) || !/^https?:\/\//i.test(t)) ? 'unknown' : 'web';
    if (!routesAreLocal) return 'web';
    return routeShowsLocal(t, /^[\\/]/.test(t)) ? 'local' : 'web';
  };
  for (const [list, nav] of [[navTargets, true], [literals, false]]) {
    for (const t of list.slice(0, SPEC_MAX_TARGETS)) {
      if (Date.now() > deadline) return 'unknown';
      const v = classify(t, nav);
      if (v === 'local') return 'local';
      if (v === 'unknown') unknown = true;
    }
  }
  // The page or media file a computed URL ends in is no proof of a web page unless it is found as a page that shows
  // no oversized media (a wrapper would have been reported above)
  for (const tail of dynamicTails.slice(0, SPEC_MAX_TARGETS)) {
    const rel = tail.replace(/^[a-z][\w+.-]*:\/\/[^/]*/i, '').replace(/[?#].*$/, '').replace(/^[\\/]+/, '');
    if (!routeRoots.some((root) => safeExistsSync(normPath(rel, root)))) unknown = true;
  }
  return unknown ? 'unknown' : 'web';
}

// Config and data files a command or its code names (`qc.json`, `--config job.yaml`, `open('paths.txt')`)
const DATA_FILE_EXTS =
  'jsonl|ndjson|json5?|jsonc|ya?ml|toml|ini|cfg|conf|env|txt|csv|tsv|psv|lst|list|properties|xml|db|sqlite3?|parquet|feather|arrow|pkl|pickle|gz|zst|zip|xz|bz2|tgz|tar';
const DATA_FILE_REF_RE = new RegExp(
  String.raw`(?:["'\x60]|(?<=[\s=(,:]))((?:[A-Za-z]:[\\/]|[\\/]|\.{1,2}[\\/])?[^"'\x60\s<>|;&(){}*?]{0,260}?[^"'\x60\s<>|;&(){}*?.\\/]\.(?:${DATA_FILE_EXTS}))(?=["'\x60\s;,)|&]|$)`,
  'gi',
);
// Cheap test for a data-file extension, so texts that name none skip the reference scan
const DATA_FILE_EXT_HINT_RE = new RegExp(String.raw`\.(?:${DATA_FILE_EXTS})\b`, 'i');
// A data file name built at run time (`f'{NAME}.json'`, `name + '.yaml'`, `'%s.json' % n`, `${name}.json`): any data
// file of that type in the workspace may be the one read
const DYNAMIC_DATA_NAME_RE = new RegExp(String.raw`(?:\}|%[sd]|['"\x60])\.(${DATA_FILE_EXTS})\b`, 'gi');
// A file read by a literal name, whatever its extension (`open('SOURCES')`, `Path("jobs.lst").read_text()`,
// `readFileSync('list')`, `pd.read_csv('rows')`)
const READ_CALL_NAME_RE =
  /\b(?:open|Path|PurePath|readFileSync|readFile|readTextFile|createReadStream|loadtxt|genfromtxt|load|read_csv|read_json|read_table|read_parquet|read_feather|read_pickle|read_excel|read_orc|ParquetFile|fromfile|connect|Database|ZipFile|TarFile)\s*\(\s*[rbuRBU]{0,2}(['"\x60])([^'"\x60\n{}$*?]{1,260})\1/g;
// A folder whose files the code lists (`os.listdir('jobs')`, `os.walk('jobs')`, `readdirSync('jobs')`, `Path('jobs').iterdir()`)
const LISTED_DIR_RE =
  /\b(?:listdir|scandir|walk|readdirSync|readdir|opendirSync|opendir)\s*\(\s*(['"\x60])([^'"\x60\n{}$*?]{1,260})\1|\bPath\s*\(\s*(['"\x60])([^'"\x60\n{}$*?]{1,260})\3\s*\)\s*\.\s*(iterdir|glob|rglob)\s*\(\s*(?:(['"\x60])([^'"\x60\n{}$]{1,260})\6)?/g;
const STRING_LITERAL_RE = /(['"\x60])([^'"\x60\n{}$]{1,260})\1/g;
// Paths code builds from parts or names through a constant (see derivedDataRefs)
const ASSIGNED_LITERAL_RE =
  /^[ \t]*(?:(?:export[ \t]+)?(?:const|let|var|final)[ \t]+)?([A-Za-z_]\w*)(?:[ \t]*:[ \t]*[\w.[\], |]+)?[ \t]*=[ \t]*[rbuRBU]{0,2}(['"\x60])([^'"\x60\n{}$]{1,260})\2[ \t]*;?[ \t]*(?:(?:#|\/\/).*)?$/gm;
const PATH_LITERAL_SRC = String.raw`[rbuRBUfF]{0,2}(?:'[^'\n]{0,260}'|"[^"\n]{0,260}"|\x60[^\x60\n]{0,260}\x60)`;
const PATH_CLASS_SRC = 'Path|PurePath|PurePosixPath|PureWindowsPath|PosixPath|WindowsPath';
const PATH_CALL_RE = new RegExp(String.raw`\b(?:join|joinpath|resolve|${PATH_CLASS_SRC})\s*\(([^()\n]{1,600})\)`, 'g');
const PATH_CHAIN_RE = new RegExp(
  String.raw`(?:\b(?:${PATH_CLASS_SRC})\s*\([^()\n]{0,300}\)(?:\s*\.\s*\w+(?:\s*\(\s*\))?)*|${PATH_LITERAL_SRC}|\b[A-Za-z_][\w.]*)(?:\s*\/\s*(?:${PATH_LITERAL_SRC}|\b[A-Za-z_]\w*)){1,16}`,
  'g',
);
const PATH_CONCAT_RE = new RegExp(String.raw`(?:${PATH_LITERAL_SRC}|\b[A-Za-z_][\w.]*)(?:\s*\+\s*(?:${PATH_LITERAL_SRC}|\b[A-Za-z_][\w.]*)){1,16}`, 'g');
// The literal tail of a path built at run time: `f'{ROOT}/qc/home.json'`, `'%s/qc/home.json'`, `base() + '/qc/home.json'`
const FORMAT_TAIL_RE = new RegExp(
  String.raw`(?:(?:\}|%[sd])|\+\s*[rbuRBU]{0,2}['"\x60])[\\/]([^'"\x60\s<>|;&(){}*?%]{0,260}?\.(?:${DATA_FILE_EXTS}))(?=['"\x60])`,
  'gi',
);
const READ_CALL_CONST_RE =
  /\b(open|Path|PurePath|readFileSync|readFile|readTextFile|createReadStream|loadtxt|genfromtxt|load|read_csv|read_json|read_table|read_parquet|read_feather|read_pickle|read_excel|read_orc|ParquetFile|fromfile|connect|Database|ZipFile|TarFile|listdir|scandir|walk|readdirSync|readdir)\s*\(\s*([A-Za-z_]\w*)\s*[,)]/g;

/** Splits `s` at `sep` outside quotes and brackets. */
function splitOutside(s, sep) {
  const out = [];
  let cur = '';
  let quote = '';
  let depth = 0;
  for (const ch of s) {
    if (quote) {
      if (ch === quote) quote = '';
    } else if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === sep && depth === 0) {
      out.push(cur);
      cur = '';
      continue;
    }
    cur += ch;
  }
  out.push(cur);
  return out;
}

/** One part of a built path: a literal's text ('{}' for each run-time piece of a template), a constant's value, or null. */
function pathPart(expr, bindings) {
  const e = expr.trim();
  const lit = /^([rbuRBUfF]{0,2})(['"\x60])(.*)\2$/s.exec(e);
  if (lit) return /[fF]/.test(lit[1]) || lit[2] === '`' ? lit[3].replace(/\$?\{[^{}]*\}/g, '{}') : lit[3];
  return /^[A-Za-z_]\w*$/.test(e) && bindings.has(e) ? bindings.get(e)[0] : null;
}

/** The path the parts after the last unknown one make (joined with `sep`), relative when a base folder stood in front. */
function builtPath(parts, sep) {
  const k = parts.lastIndexOf(null);
  const tail = parts.slice(k + 1);
  if (tail.length < (k >= 0 ? 1 : 2)) return '';
  const p = tail.join(sep).replace(/[\\/]{2,}/g, '/');
  return k >= 0 ? p.replace(/^[\\/]+/, '') : p;
}

/**
 * The paths a piece of code builds or names through a constant, as literals the reference scans read like any other:
 * `os.path.join('qc', 'configs', 'home.json')`, `path.join(__dirname, 'qc', 'home.json')`, `Path('qc') / 'home.json'`,
 * `__dirname + '/qc/home.json'`, `f'{ROOT}/qc/home.json'` (also searched for below the working folders), and
 * `MANIFEST = 'screens.lst'` ... `open(MANIFEST)`. A run-time piece stays `{}`, so a name built at run time inside
 * literal folders (`os.path.join('runs', 'exp1', f'{NAME}.json')`) is searched for in those folders.
 */
function derivedDataRefs(s) {
  if (!/[(+/]/.test(s)) return '';
  const bindings = new Map();
  for (const m of s.matchAll(ASSIGNED_LITERAL_RE)) {
    if (bindings.size >= 512) break;
    const list = bindings.get(m[1]);
    if (!list) bindings.set(m[1], [m[3]]);
    else if (list.length < 8 && !list.includes(m[3])) list.push(m[3]);
  }
  const out = [];
  const add = (p) => {
    if (p && out.length < 512 && !/['"\x60\n]/.test(p)) out.push(`'${p}'`);
  };
  for (const m of s.matchAll(PATH_CALL_RE)) add(builtPath(splitOutside(m[1], ',').map((a) => pathPart(a, bindings)), '/'));
  if (s.includes('/')) {
    for (const m of s.matchAll(PATH_CHAIN_RE)) {
      const [head, ...rest] = splitOutside(m[0], '/');
      const call = new RegExp(String.raw`^\s*(?:${PATH_CLASS_SRC})\s*\(([^()]*)\)\s*$`).exec(head);
      const headParts = call ? splitOutside(call[1], ',').map((a) => pathPart(a, bindings)) : [pathPart(head, bindings)];
      add(builtPath([...headParts, ...rest.map((x) => pathPart(x, bindings))], '/'));
    }
  }
  if (s.includes('+')) for (const m of s.matchAll(PATH_CONCAT_RE)) add(builtPath(splitOutside(m[0], '+').map((x) => pathPart(x, bindings)), ''));
  for (const m of s.matchAll(FORMAT_TAIL_RE)) {
    add(m[1]);
    add(`**/${m[1]}`);
  }
  if (bindings.size > 0) {
    for (const m of s.matchAll(READ_CALL_CONST_RE)) for (const v of bindings.get(m[2]) || []) if (!/['"\x60\n]/.test(v)) out.push(`${m[1]}('${v}')`);
  }
  return out.length > 0 ? `\n${out.join('\n')}` : '';
}
// Files that hold no list of names in plain text
const NOT_DATA_EXT_RE =
  /\.(?:png|jpe?g|webp|gif|bmp|tiff?|avif|ico|psd|pdf|mp4|mov|mkv|webm|avi|m4v|mp3|wav|flac|ogg|m4a|whl|jar|exe|dll|so|dylib|node|pyc|class|pt|pth|ckpt|safetensors|onnx|gguf|woff2?|ttf|otf|eot)$/i;
// A string that is a path pattern rather than a regular expression or prose
const NOT_GLOB_RE = /\s|[+^|()]|\\[dwsbDWSB.]/;
const MAX_DATA_FILES = 256;
const MAX_DEFERRED_DATA = 512;
const DATA_SCAN_MAX_BYTES = 24 * 1024 * 1024;
const DATA_SCAN_BUDGET_MS = 80;
const MAX_DATA_SCAN_ENTRIES = 20000;
const DATA_SCAN_DEPTH = 16;
const DATA_CHUNK_BYTES = 16 * 1024 * 1024;

// Media and PDF names, found from their extension
const MEDIA_NAME_END_SRC = String.raw`\.(?:png|jpe?g|webp|gif|bmp|pdf|mp4|mov|mkv|webm|avi|m4v)(?![\w])`;
const MEDIA_OR_PDF_NAME_RE = /\.(?:png|jpe?g|webp|gif|bmp|pdf|mp4|mov|mkv|webm|avi|m4v)$/i;
const NAME_STOP = new Uint8Array(128);
for (const c of '"\'\x60\n\r\t<>|;()[]{}=,\0') NAME_STOP[c.charCodeAt(0)] = 1;
const IS_WIN32 = platform() === 'win32';
const isDirSep = (c) => c === 47 || (IS_WIN32 && c === 92);

/** Scan state of the media and PDF names in a text: the names found so far, grouped by folder part. Kept for the hook run. */
function namedMediaScan(text) {
  const s = String(text ?? '');
  return scopedMemo('namedMedia', s, () => ({ s, groups: new Map(), seen: new Set(), re: new RegExp(MEDIA_NAME_END_SRC, 'gi'), complete: false }));
}

/**
 * Advances a name scan until its text is read (true) or `deadline` passes (false; the next call resumes). Names are
 * located from their extension (one regex pass, then a short walk back to where each name starts), so megabytes of
 * data cost milliseconds. Quoted names keep their spaces; URLs and network paths are left out.
 */
function advanceNamedMediaScan(st, deadline) {
  const { s, groups, seen, re } = st;
  let n = 0;
  for (let m = re.exec(s); m !== null; m = re.exec(s)) {
    if ((++n & 255) === 0 && Date.now() > deadline) {
      re.lastIndex = m.index;
      return false;
    }
    const end = m.index + m[0].length;
    const lo = Math.max(-1, m.index - 513);
    let i = m.index - 1;
    let space = -1;
    for (; i > lo; i--) {
      const c = s.charCodeAt(i);
      if (c < 128 && NAME_STOP[c]) break;
      if (c === 32 && space < 0) space = i;
    }
    if (i === lo && lo >= 0) continue;
    const q = i >= 0 ? s.charCodeAt(i) : 0;
    const quoted = (q === 34 || q === 39 || q === 96) && s.charCodeAt(end) === q;
    const start = !quoted && space >= 0 ? space + 1 : i + 1;
    if (end - start <= m[0].length) continue;
    let name = s.slice(start, end);
    if (seen.has(name)) continue;
    seen.add(name);
    if (name.includes('*') || name.includes('?')) continue;
    const colon = name.indexOf(':');
    if (colon > 1 && (/^data:/i.test(name) || (/^[a-z][\w+.-]+:\/\//i.test(name) && !/^file:/i.test(name)))) continue;
    if (name.includes('\\u')) {
      try {
        name = JSON.parse(`"${name}"`);
      } catch { /* not a JSON escape */ }
    }
    if ((colon > 1 && /^file:/i.test(name)) || (isDirSep(name.charCodeAt(0)) && isDirSep(name.charCodeAt(1)))) {
      if (isNetworkUncPath(name)) continue;
      name = normPath(name);
      if (!name || isNetworkUncPath(name)) continue;
    }
    const cut = IS_WIN32 ? Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\')) : name.lastIndexOf('/');
    let dir = cut < 0 ? '' : cut === 0 ? name[0] : name.slice(0, cut);
    if (IS_WIN32 && dir.length === 2 && dir[1] === ':') dir += '/';
    let files = groups.get(dir);
    if (!files) {
      files = [];
      groups.set(dir, files);
    }
    files.push(name.slice(cut + 1));
  }
  st.complete = true;
  return true;
}

/** Non-empty folder names in `p` after index `from`. */
function countDirSegments(p, from) {
  let n = 0;
  for (let i = from; i < p.length; i++) if (!isDirSep(p.charCodeAt(i)) && (i === from || isDirSep(p.charCodeAt(i - 1)))) n++;
  return n;
}

/**
 * Resolves the folder part of named paths against a base, one lookup per folder prefix from the top down: a missing
 * folder settles every name below it, so thousands of names in thousands of missing folders cost a few lookups.
 * Returns [deepest existing folder, folder levels missing below it]; the folder is '' when not even the base (or the
 * root of an absolute path) exists. One resolver serves a whole hook run.
 */
function folderResolver() {
  return scopedMemo('folderResolver', '', () => {
    const exists = new Map();
    const resolved = new Map();
    const check = (key, raw, base) => {
      let v = exists.get(key);
      if (v === undefined) {
        const abs = normPath(raw, base);
        v = abs && !isUnsafeNetworkPath(abs) && isDirSafe(abs) ? abs : '';
        exists.set(key, v);
      }
      return v;
    };
    return (rawDir, base) => {
      const isAbs = IS_WIN32 ? /^(?:[A-Za-z]:)?[\\/]/.test(rawDir) : rawDir.startsWith('/');
      const tag = isAbs ? '\0' : `${base}\0`;
      const rk = tag + rawDir;
      const hit = resolved.get(rk);
      if (hit) return hit;
      let i = 0;
      let last;
      if (isAbs) {
        while (i < rawDir.length && !isDirSep(rawDir.charCodeAt(i))) i++;
        const root = rawDir.slice(0, i + 1);
        last = check(`\0${root}`, root, base);
        i++;
      } else {
        last = check(tag, '.', base);
      }
      let out = null;
      while (!out && i < rawDir.length) {
        let j = i;
        while (j < rawDir.length && !isDirSep(rawDir.charCodeAt(j))) j++;
        if (j > i) {
          if (!last) out = ['', 1 + countDirSegments(rawDir, j)];
          else {
            const prefix = rawDir.slice(0, j);
            const v = check(tag + prefix, prefix, base);
            if (v) last = v;
            else out = [last, 1 + countDirSegments(rawDir, j)];
          }
        }
        i = j + 1;
      }
      out ??= [last, last ? 0 : 1];
      resolved.set(rk, out);
      return out;
    };
  });
}

/**
 * Calls `visit(dir, missing, files)` for each folder part of the media and PDF names in `text`: `dir` is the deepest
 * existing folder of that path under the first base where the whole folder exists (else the last base), `missing` the
 * folder levels below `dir` that do not exist, `files` the names in that folder. A visit returning false stops the walk.
 * Returns false when `deadline` passed (or a visit stopped it) before every name was seen.
 */
function forEachNamedFolder(text, bases, deadline, visit) {
  const st = namedMediaScan(text);
  const complete = st.complete || advanceNamedMediaScan(st, deadline);
  const resolveFolder = folderResolver();
  let n = 0;
  for (const [rawDir, files] of st.groups) {
    if ((++n & 63) === 0 && Date.now() > deadline) return false;
    let best = null;
    for (const base of bases) {
      best = resolveFolder(rawDir, base);
      if (best[1] === 0 && best[0]) break;
    }
    if (best?.[0] && visit(best[0], best[1], files) === false) return false;
  }
  return complete;
}

/** Pending entries `[key, path, -1, -1, -1]` for the named images and videos of `text` whose folders exist. False past `deadline`. */
function addNamedMediaEntries(text, bases, deadline, out, seen) {
  return forEachNamedFolder(text, bases, deadline, (dir, missing, files) => {
    if (missing !== 0) return true;
    const dk = pathKey(dir);
    for (let i = 0; i < files.length; i++) {
      if ((i & 1023) === 1023 && Date.now() > deadline) return false;
      const file = files[i];
      if (!IMAGE_EXT_RE.test(file) && !VIDEO_EXT_RE.test(file)) continue;
      const key = childPathKey(dk, file);
      if (seen.has(key)) continue;
      seen.add(key);
      out.push([key, join(dir, file), -1, -1, -1]);
    }
    return true;
  });
}

const dataExtMatchers = new Map();
/** Whether a data file name matches a listing matcher: `e:json|yaml` (extensions), `g:<glob>`, or `a:` (any data file). */
function dataNameMatches(match, name, rel) {
  if (typeof match !== 'string' || NOT_DATA_EXT_RE.test(name)) return false;
  if (match.startsWith('e:')) {
    let re = dataExtMatchers.get(match);
    if (!re) {
      re = /^[a-z|]+$/.test(match.slice(2)) ? new RegExp(String.raw`\.(?:${match.slice(2)})$`, 'i') : /(?!)/;
      dataExtMatchers.set(match, re);
    }
    return re.test(name);
  }
  if (match.startsWith('g:')) return matchGlob(rel, match.slice(2));
  return match === 'a:';
}

/**
 * Lists one folder for data files: matches go to `onFile`, subfolders (while `depthLeft` > 0) to `onDir`. At most
 * `limit` entries are visited per call, in name order: `rest` is the item that resumes the folder after the last name
 * visited (its fifth field), or null once it is done. `visited` counts the entries.
 */
function listDataDir([dir, depthLeft, match, rel = '', after = ''], onFile, onDir, limit = Infinity) {
  if (typeof dir !== 'string' || !dir || isUnsafeNetworkPath(dir)) return { visited: 0, rest: null };
  let list;
  try {
    list = readdirSync(dir, { withFileTypes: true });
  } catch {
    return { visited: 0, rest: null };
  }
  if (after || list.length > limit) {
    list.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    if (after) {
      let lo = 0;
      for (let hi = list.length; lo < hi; ) {
        const mid = (lo + hi) >>> 1;
        if (list[mid].name <= after) lo = mid + 1;
        else hi = mid;
      }
      list = list.slice(lo);
    }
  }
  const n = Math.min(list.length, limit);
  for (let i = 0; i < n; i++) {
    const ent = list[i];
    if (ent.isSymbolicLink()) continue;
    const r = rel ? `${rel}/${ent.name}` : ent.name;
    if (ent.isDirectory()) {
      if (depthLeft > 0 && !SPEC_SKIP_DIRS.has(ent.name.toLowerCase()) && !ent.name.startsWith('.')) onDir([join(dir, ent.name), depthLeft - 1, match, r]);
    } else if (ent.isFile() && dataNameMatches(match, ent.name, r)) {
      onFile(join(dir, ent.name));
    }
  }
  return { visited: n, rest: n < list.length ? [dir, depthLeft, match, rel, list[n - 1].name] : null };
}

/**
 * Config and data files that the command or its scripts read, for the media paths they list: a job whose code names no
 * image can still read one through `json.load(open('qc.json'))['src']`. Followed: data-file names, any file a read call
 * names (`open('SOURCES')`), files a path pattern or folder listing selects (`glob('jobs/*.json')`, `os.listdir('jobs')`),
 * and for a name built at run time (`f'{NAME}.json'`) every data file of that type under the folders the code names
 * and the working dirs, DATA_SCAN_DEPTH levels down. What the time and size budget leaves unread is returned in
 * `deferred` (files, as `[path, offset]`) and `deferredDirs` (folders not listed yet), for Read-time completion.
 */
function collectReferencedDataFiles(texts, bases) {
  const files = [];
  const deferred = [];
  const deferredDirs = [];
  const opaque = [];
  const seen = new Set();
  const deadline = Date.now() + DATA_SCAN_BUDGET_MS;
  let total = 0;
  // Set when a file could not even be deferred: the folder it was listed from is listed again at Read time
  let dropped = false;
  const overBudget = () => files.length >= MAX_DATA_FILES || Date.now() > deadline;
  // Names met past the budget are deferred unchecked (each working-dir reading of them), and past the deferral cap
  // their folders are, so the scan never stats more than its budget allows
  const lateNames = new Set();
  const lateDirs = new Set();
  const defer = (abs) => {
    if (deferred.length < MAX_DEFERRED_DATA) deferred.push([abs, 0]);
    else {
      dropped = true;
      lateDirs.add(dirname(abs));
    }
  };
  // Reads one data file, or defers it past the budget; false when it is not a file (so the next base is tried)
  const take = (abs) => {
    if (!abs || NOT_DATA_EXT_RE.test(abs)) return false;
    if (overBudget()) {
      if (!lateNames.has(abs)) {
        lateNames.add(abs);
        defer(abs);
      }
      return false;
    }
    if (isUnsafeNetworkPath(abs)) return false;
    let st;
    try {
      st = statSync(abs);
    } catch {
      return false;
    }
    if (!st.isFile()) return false;
    const k = pathKey(abs);
    if (seen.has(k)) return true;
    seen.add(k);
    if (total + st.size > DATA_SCAN_MAX_BYTES) {
      defer(abs);
      return true;
    }
    let data = null;
    try {
      data = decodeWholeDataFile(abs, readFileSync(abs));
    } catch { /* unreadable */ }
    if (data) {
      files.push({ path: abs, content: data.text });
      total += st.size;
      if (data.opaque && opaque.length < 8) opaque.push({ path: abs, why: data.opaque });
    }
    return true;
  };
  // Past the budget and the deferral cap only the folder part of a name is kept, resolved once per distinct part
  const lateParts = new Set();
  const takeName = (raw) => {
    if (!raw) return;
    if (deferred.length >= MAX_DEFERRED_DATA && overBudget()) {
      if (!NOT_DATA_EXT_RE.test(raw)) lateParts.add(raw.slice(0, Math.max(raw.lastIndexOf('/'), raw.lastIndexOf('\\')) + 1));
      return;
    }
    if (isNetworkUncPath(raw)) return;
    for (const base of bases) if (take(normPath(raw, base))) break;
  };
  // An existing folder a literal names (a broad root such as a drive or the home folder is never searched)
  const firstDir = (raw) => {
    if (!raw || isNetworkUncPath(raw)) return '';
    for (const base of bases) {
      const abs = normPath(raw, base);
      if (abs && !isUnsafeNetworkPath(abs) && isDirSafe(abs)) return isBroadRootDir(abs) ? '' : abs;
    }
    return '';
  };
  const depthFor = (dir, depth) => (isBroadRootDir(dir) ? 0 : depth);
  const roots = [];
  const dynamicExts = new Set();
  const dynamicDirs = [];
  for (const text of texts) {
    const code = String(text ?? '');
    const s = code + derivedDataRefs(code);
    if (DATA_FILE_EXT_HINT_RE.test(s)) {
      for (const m of s.matchAll(DATA_FILE_REF_RE)) takeName(m[1]);
      for (const m of s.matchAll(DYNAMIC_DATA_NAME_RE)) {
        dynamicExts.add(m[1].toLowerCase());
        // The literal folder in front of the run-time part (`f'qc/{NAME}.json'` -> qc) is searched first
        const line = s.slice(s.lastIndexOf('\n', m.index) + 1, m.index);
        const lit = /(['"\x60])([^'"\x60{%$]*)[^'"\x60]*$/.exec(line)?.[2] ?? '';
        const cut = Math.max(lit.lastIndexOf('/'), lit.lastIndexOf('\\'));
        if (cut > 0) dynamicDirs.push(lit.slice(0, cut));
      }
    }
    for (const m of s.matchAll(READ_CALL_NAME_RE)) takeName(m[2]);
    for (const m of s.matchAll(LISTED_DIR_RE)) {
      const dir = firstDir(m[2] ?? m[4]);
      if (!dir) continue;
      if (m[2]) roots.push([dir, /^walk\b/.test(m[0]) ? depthFor(dir, DATA_SCAN_DEPTH) : 0, 'a:']);
      else roots.push([dir, m[5] === 'iterdir' ? 0 : depthFor(dir, DATA_SCAN_DEPTH), m[7] && !NOT_GLOB_RE.test(m[7]) ? `g:${m[7]}` : 'a:']);
    }
    // Path patterns (`glob.glob('jobs/*.json')`): the folders in front of the first wildcard, listed down to the pattern
    for (const m of s.matchAll(STRING_LITERAL_RE)) {
      const pat = m[2];
      if (!/[*?]/.test(pat) || NOT_GLOB_RE.test(pat) || !/[./\\]/.test(pat.replace(/^\*+$/, '')) || NOT_DATA_EXT_RE.test(pat)) continue;
      const segs = pat.split(/[\\/]+/);
      const w = segs.findIndex((x) => /[*?]/.test(x));
      const dir = w > 0 ? firstDir(segs.slice(0, w).join('/') || '/') : bases.find((b) => !isUnsafeNetworkPath(b) && isDirSafe(b));
      if (!dir) continue;
      const depth = pat.includes('**') ? DATA_SCAN_DEPTH : Math.min(DATA_SCAN_DEPTH, segs.length - w - 1);
      roots.push([dir, depthFor(dir, depth), `g:${segs.slice(w).join('/')}`]);
    }
  }
  if (dynamicExts.size > 0) {
    const match = `e:${[...dynamicExts].join('|')}`;
    const named = dynamicDirs.map(firstDir);
    // Folders the code names by literal (`JOBS = 'D:/jobs'`) may hold the run-time name
    let checked = 0;
    for (const text of texts) {
      for (const m of String(text ?? '').matchAll(STRING_LITERAL_RE)) {
        if (++checked > 256 || named.length >= 32) break;
        if (!/[*?]/.test(m[2]) && !DATA_FILE_EXT_HINT_RE.test(m[2]) && !NOT_DATA_EXT_RE.test(m[2])) named.push(firstDir(m[2]));
      }
    }
    for (const dir of [...named.filter(Boolean), ...bases]) roots.push([dir, depthFor(dir, DATA_SCAN_DEPTH), match]);
  }
  const queue = roots.filter(([d]) => d && !isUnsafeNetworkPath(d));
  const listed = new Set();
  let entries = 0;
  while (queue.length > 0) {
    // Folders past the budget are listed at Read time: every one of them, since any may hold the file read
    if (overBudget() || entries >= MAX_DATA_SCAN_ENTRIES || deferred.length >= MAX_DEFERRED_DATA) {
      deferredDirs.push(...queue.splice(0));
      break;
    }
    const item = queue.shift();
    const lk = `${pathKey(item[0])}\0${item[2]}`;
    if (listed.has(lk)) continue;
    listed.add(lk);
    dropped = false;
    const { visited, rest } = listDataDir(item, take, (sub) => queue.push(sub), MAX_DATA_SCAN_ENTRIES - entries);
    entries += visited;
    if (dropped) {
      deferredDirs.push(item);
      lateDirs.delete(item[0]);
    } else if (rest) deferredDirs.push(rest);
  }
  for (const part of lateParts) {
    if (isNetworkUncPath(part)) continue;
    for (const base of bases) lateDirs.add(normPath(part || '.', base));
  }
  for (const dir of lateDirs) if (dir && !isUnsafeNetworkPath(dir)) deferredDirs.push([dir, 0, 'a:']);
  return { files, deferred, deferredDirs, opaque };
}

/**
 * decodeDataBuffer on a whole data file's bytes, with a SQLite database's write-ahead log when it has one (a log too
 * large to open leaves the newest records unread, so the file counts as opaque).
 */
function decodeWholeDataFile(abs, buf) {
  let wal = null;
  if (buf.length >= 16 && buf.toString('latin1', 0, 16) === 'SQLite format 3\0') {
    let size = -1;
    try {
      size = statSync(`${abs}-wal`).size;
    } catch { /* no write-ahead log */ }
    if (size > MAX_CONTAINER_BYTES) return { text: decodeDataBuffer(buf).text, opaque: 'SQLite write-ahead log larger than visual-guard opens' };
    if (size > 0) {
      try {
        wal = readFileSync(`${abs}-wal`);
      } catch { /* unreadable */ }
    }
  }
  return decodeDataBuffer(buf, wal);
}

/**
 * Everything a command runs: scripts (and their local imports), decoded PowerShell payloads, and the commands its stages
 * expand to (task-runner scripts, strings handed to `bash -c` / `powershell -Command` / `cmd /c`, programs started by
 * `Start-Process` / `Process.Start` / `start`), inspected the same way down to a few levels, shell script bodies
 * included. Stages that expanded go to `runnerSegs`: the commands they expand to are stages of their own. `background`
 * says whether any of it leaves a program running after the command returns.
 */
function collectExecutedScriptsForCmd(cmdText, cwd) {
  const scripts = [];
  const seen = new Set();
  const decodedPs = [];
  const expandedRunnerCmds = [];
  const runnerSegs = new Set();
  const extraDirs = [];
  const seenRunners = new Set();
  const rCtx = createRunnerContext();
  let hasUnresolvedLocalImports = false;
  let opaqueDynamic = false;
  let background = false;
  const noteBackground = (text, shell) => {
    if (!background && isBackgroundCommand(text, { shell })) background = true;
  };
  const inspectText = (text, baseCwd, depth = 0) => {
    if (!text || depth > 3) return;
    // `cat launch.sh | bash` runs launch.sh like `bash < launch.sh` does
    const segs = splitShellPipelines(text).flatMap((pl) => pl.map((seg, j) => withPipedScriptFeed(seg, pl[j - 1])));
    for (const seg of segs) {
      const cdDir = extractCdTarget(seg);
      if (cdDir && !isUnsafeNetworkPath(cdDir, baseCwd)) {
        baseCwd = normPath(cdDir, baseCwd);
        extraDirs.push(baseCwd);
        continue;
      }
      for (const dec of extractPsEncodedCommands(seg)) {
        decodedPs.push(dec);
        noteBackground(dec, 'ps');
        inspectText(dec, baseCwd, depth + 1);
      }
      const runnerItems = expandTaskRunnerCommands(seg, baseCwd, rCtx);
      if (runnerItems.length > 0) runnerSegs.add(seg.trim());
      for (const runnerItem of runnerItems) {
        if (seenRunners.has(runnerItem.id)) continue;
        if (rCtx.expandedCount >= rCtx.maxExpanded || Date.now() > rCtx.deadlineMs) {
          rCtx.truncated = true;
          hasUnresolvedLocalImports = true;
          break;
        }
        rCtx.expandedCount++;
        seenRunners.add(runnerItem.id);
        expandedRunnerCmds.push(runnerItem.cmd);
        noteBackground(runnerItem.cmd, 'sh');
        if (runnerItem.cwd) extraDirs.push(runnerItem.cwd);
        inspectText(runnerItem.cmd, runnerItem.cwd, depth + 1);
      }
      if (rCtx.truncated) hasUnresolvedLocalImports = true;
      // The parent text's background check already looked into these, so they only add stages and scripts
      const launched = depth < 3 ? extractLaunchedCommands(seg) : [];
      if (launched.length > 0) runnerSegs.add(seg.trim());
      for (const l of launched) {
        expandedRunnerCmds.push(l.cmd);
        const lCwd = l.cwd && !isUnsafeNetworkPath(l.cwd, baseCwd) ? normPath(l.cwd, baseCwd) : baseCwd;
        if (lCwd !== baseCwd) extraDirs.push(lCwd);
        inspectText(l.cmd, lCwd, depth + 1);
      }
      const interp = classifyPipeInterpreter(seg);
      const res = extractExecutedLocalScripts(seg, baseCwd, interp, { fullCmd: text, returnMeta: true });
      if (res.hasUnresolvedLocalImports) hasUnresolvedLocalImports = true;
      if (res.opaqueDynamic) opaqueDynamic = true;
      for (const nested of res.nestedCommands || []) {
        noteBackground(nested, 'sh');
        inspectText(nested, baseCwd, depth + 1);
      }
      for (const sc of res.scripts) {
        const k = pathKey(sc.path);
        if (seen.has(k)) continue;
        seen.add(k);
        scripts.push(sc);
        if (sc.runtime === 'shell') {
          // A wrapper script is commands too (`bash launch.sh` -> `nohup python job.py &`)
          noteBackground(sc.content, scriptShell(sc.path));
          inspectText(sc.content, baseCwd, depth + 1);
        } else if (!background && launchesDetachedProcess(sc.content)) {
          background = true;
        }
      }
    }
  };
  inspectText(cmdText, cwd, 0);
  const data = collectCommandDataFiles(cmdText, cwd, { scripts, decodedPs, expandedRunnerCmds, extraDirs });
  return {
    scripts,
    decodedPs,
    expandedRunnerCmds,
    runnerSegs,
    extraDirs,
    hasUnresolvedLocalImports,
    opaqueDynamic,
    dataFiles: data.files,
    dataDeferred: data.deferred,
    dataDeferredDirs: data.deferredDirs,
    dataOpaque: data.opaque,
    background,
  };
}

/** Data files the command and the scripts it runs read (see collectReferencedDataFiles). */
function collectCommandDataFiles(cmdText, cwd, { scripts = [], decodedPs = [], expandedRunnerCmds = [], extraDirs = [] }) {
  return collectReferencedDataFiles(
    [cmdText, ...decodedPs, ...expandedRunnerCmds, ...scripts.map((sc) => sc.content)],
    [...new Set([cwd, ...extraDirs, ...scripts.map((sc) => dirname(sc.path))])],
  );
}

const MAX_DIR_HINT_TOKENS = 512;

function collectCmdSearchDirs(cmdText, cwd, preCollected = null) {
  const priorityDirs = [];
  const baseDirs = [];
  const seen = new Set();
  const addDir = (d, { isCwd = false, priority = false } = {}) => {
    if (!d || priorityDirs.length + baseDirs.length >= 24 || isUnsafeNetworkPath(d)) return;
    const norm = normPath(d);
    if (!norm || isUnsafeNetworkPath(norm)) return;
    // Never follow arbitrary OS system directories hinted in command args (e.g. `C:\Windows\Temp`, `C:\Program Files`)
    if (!isCwd && isSystemTreeDir(norm)) return;
    const k = pathKey(norm);
    if (seen.has(k)) return;
    if (!safeExistsSync(norm)) return;
    try {
      const st = statSync(norm);
      if (st.isDirectory()) {
        seen.add(k);
        (priority ? priorityDirs : baseDirs).push(norm);
      } else if (st.isFile()) {
        addDir(dirname(norm), { isCwd: false, priority });
      }
    } catch { /* ignore */ }
  };

  const seenParents = new Set();
  const addPathOrNearestParent = (rawP, baseCwd) => {
    if (!rawP || isNetworkUncPath(rawP)) return;
    const abs = normPath(rawP, baseCwd);
    if (!abs || isUnsafeNetworkPath(abs)) return;
    const parent = dirname(abs);
    if (parent && parent !== abs) {
      // Data files can name thousands of files in a few folders: each folder is looked up once
      const pk = pathKey(parent);
      if (seenParents.has(pk)) return;
      seenParents.add(pk);
      if (safeExistsSync(parent)) {
        addDir(parent, { priority: true });
        return;
      }
      const grand = dirname(parent);
      if (grand && grand !== parent && !isBroadRootDir(grand) && safeExistsSync(grand)) {
        addDir(grand, { priority: true });
      }
    }
  };

  const collected = preCollected || collectExecutedScriptsForCmd(cmdText, cwd);
  const { scripts = [], decodedPs = [], expandedRunnerCmds = [], extraDirs = [] } = collected;
  // checkCommand's collection at PreToolUse reads no data files: the snapshot reads them here
  const dataFiles = collected.dataFiles ?? collectCommandDataFiles(cmdText, cwd, collected).files;
  const codeText = [cmdText, ...decodedPs, ...expandedRunnerCmds, ...scripts.map((s) => s.content)].join('\n');
  const isFull = () => priorityDirs.length + baseDirs.length >= 24;

  let effectiveCwd = cwd;
  for (const ed of extraDirs) addDir(ed, { priority: true });

  const allCmdLines = [cmdText, ...decodedPs, ...expandedRunnerCmds].join('\n');
  for (const seg of splitShellSegments(allCmdLines)) {
    const cdDir = extractCdTarget(seg);
    if (cdDir && !isUnsafeNetworkPath(cdDir, effectiveCwd)) {
      effectiveCwd = normPath(cdDir, effectiveCwd);
      addDir(effectiveCwd, { isCwd: true, priority: true });
      continue;
    }
    const browserMedia = inspectBrowserInputForLocalMedia(seg, effectiveCwd);
    for (const mp of browserMedia.mediaPaths) addPathOrNearestParent(mp, effectiveCwd);
  }

  const searchBases = [effectiveCwd, ...extraDirs].filter(Boolean);
  // Extract explicit media/PDF file paths from the command & executed scripts and prioritize their parent directories
  // (ensures `Desktop/shots/home.png` and `Desktop/qc/home.png` are always scanned even when `cwd` is a broad root like homedir!).
  for (const base of searchBases.slice(0, 4)) {
    for (const mp of extractPathsFromText(codeText, { includeRelative: true, cwd: base, includePdf: true })) {
      addPathOrNearestParent(mp, base);
    }
  }
  // Media that data files name: their folders, or the existing folder above a missing one (an output folder the command
  // creates). Names are located from their extension and each folder is looked up once, so megabytes of data stay cheap.
  const dataDeadline = Date.now() + NAMED_MEDIA_BUDGET_MS / 3;
  const dataDirsSeen = new Set();
  for (const df of dataFiles) {
    if (isFull() || Date.now() > dataDeadline) break;
    forEachNamedFolder(df.content, [effectiveCwd, dirname(df.path)], dataDeadline, (dir, missing) => {
      if (isFull()) return false;
      if (missing > 1 || dataDirsSeen.has(dir)) return true;
      dataDirsSeen.add(dir);
      if (missing === 0 || !isBroadRootDir(dir)) addDir(dir, { priority: true });
      return true;
    });
  }
  const dataTexts = dataFiles.map((d) => d.content);
  for (const pat of [codeText, ...dataTexts.filter((t) => t.includes('*') || t.includes('?'))].flatMap((t) => extractMediaGlobTokens(t))) {
    if (!pat || isNetworkUncPath(pat)) continue;
    const dPart = dirname(pat);
    if (dPart && dPart !== '.') {
      for (const base of searchBases.slice(0, 3)) addDir(normPath(dPart, base), { priority: true });
    }
  }
  // Match directory hints (relative OR absolute) even when they appear as the final argument (`python script.py shots previews`)
  const dirHintRe = /(?:"|'|(?<=[\s=(]))((?:[A-Za-z]:[\\/]|[\\/])?[A-Za-z0-9._-]+(?:[\\/][A-Za-z0-9._-]+)*)(?=[\\/]|["'\s;)|]|$)/g;
  const seenHints = new Set();
  // Paths in JSON data are escaped (`"C:\\out"`)
  const hintText = [codeText, ...dataTexts.map((t) => (t.includes('\\\\') ? t.replace(/\\\\/g, '\\') : t))].join('\n');
  const hintDeadline = Date.now() + NAMED_MEDIA_BUDGET_MS / 3;
  let m;
  let hintSteps = 0;
  while ((m = dirHintRe.exec(hintText)) !== null && !isFull() && seenHints.size < MAX_DIR_HINT_TOKENS) {
    if ((++hintSteps & 1023) === 0 && Date.now() > hintDeadline) break;
    const raw = m[1];
    // Media and PDF file names were placed above (their folders); the hints left are folder names
    if (!raw || raw.length > 160 || MEDIA_OR_PDF_NAME_RE.test(raw) || isNetworkUncPath(raw) || seenHints.has(raw)) continue;
    seenHints.add(raw);
    for (const base of searchBases.slice(0, 2)) {
      const abs = normPath(raw, base);
      if (abs && !isUnsafeNetworkPath(abs)) {
        if (safeExistsSync(abs)) {
          addDir(abs, { priority: true });
        } else if (/[\\/]/.test(raw)) {
          addPathOrNearestParent(abs, base);
        }
      }
    }
  }

  addDir(cwd, { isCwd: true, priority: false });
  return [...priorityDirs, ...baseDirs];
}

const SCAN_MAX_DEPTH = 5;

/**
 * Bounded breadth-first media snapshot. Listing names is cheap and statting is what costs, so the scan first lists every
 * media/PDF file name in the visited directories (up to maxFiles), then stats them until `maxMs` has passed since it
 * started: names `known` does not hold first (a command's outputs are new files), then the rest in listing order. Files
 * past that budget are recorded with size, mtimeMs and ctimeMs of -1 (not statted yet). Non-media entries never count
 * against a budget, so thousands of `.json` files or `.js` chunks cannot hide the images next to them. Directories whose
 * listing could not be finished go to `meta.truncatedDirs` as `[dir, depthLeft]`. Broad roots (`homedir()`, drive
 * roots) are listed without descending.
 */
function scanDirsMediaStats(
  dirs,
  { maxDepth = SCAN_MAX_DEPTH, maxFiles = 20000, maxDirs = 256, maxEntries = 200000, maxMs = 120, known = null } = {},
  meta = null,
) {
  const start = Date.now();
  const names = [];
  const visitedDirs = new Set();
  const queue = [];
  for (const dir of dirs) {
    if (!dir || isUnsafeNetworkPath(dir)) continue;
    queue.push({ dir, depth: 0, maxDepth: isBroadRootDir(dir) ? 0 : maxDepth });
  }
  let entriesSeen = 0;
  while (queue.length > 0) {
    if (names.length >= maxFiles || visitedDirs.size >= maxDirs || entriesSeen >= maxEntries || Date.now() > start + 3 * maxMs) {
      for (const q of queue) {
        if (q.depth <= q.maxDepth && !visitedDirs.has(pathKey(q.dir))) meta?.truncatedDirs.push([q.dir, q.maxDepth - q.depth]);
      }
      break;
    }
    const { dir, depth, maxDepth: dirMaxDepth } = queue.shift();
    if (depth > dirMaxDepth || isUnsafeNetworkPath(dir)) continue;
    const dk = pathKey(dir);
    if (visitedDirs.has(dk)) continue;
    visitedDirs.add(dk);

    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    entriesSeen += entries.length;

    // Subdirectories are queued before files are listed, so a large flat folder never hides nested ones
    if (depth < dirMaxDepth) {
      for (const ent of entries) {
        if (ent.isSymbolicLink() || !ent.isDirectory()) continue;
        if (SKIP_SCAN_DIRS.has(ent.name.toLowerCase())) continue;
        const sub = join(dir, ent.name);
        if (!isSystemTreeDir(sub)) queue.push({ dir: sub, depth: depth + 1, maxDepth: dirMaxDepth });
      }
    }

    for (const ent of entries) {
      if (ent.isSymbolicLink() || !ent.isFile()) continue;
      if (!MEDIA_EXT_RE.test(ent.name) && !PDF_EXT_RE.test(ent.name)) continue;
      if (names.length >= maxFiles) {
        meta?.truncatedDirs.push([dir, 0]);
        break;
      }
      names.push([childPathKey(dk, ent.name), normPath(join(dir, ent.name))]);
    }
  }

  const files = {};
  const order = known ? [...names.filter(([k]) => !Object.hasOwn(known, k)), ...names.filter(([k]) => Object.hasOwn(known, k))] : names;
  for (const [key, full] of order) {
    if (Date.now() > start + maxMs) {
      files[key] = { path: full, size: -1, mtimeMs: -1, ctimeMs: -1 };
      continue;
    }
    if (isUnsafeNetworkPath(full)) continue;
    try {
      const st = statSync(full);
      if (st.isFile()) files[key] = { path: full, size: st.size, mtimeMs: Math.trunc(st.mtimeMs), ctimeMs: Math.trunc(st.ctimeMs) };
    } catch { /* ignore */ }
  }
  return files;
}

// A program left running after the shell returns: nohup/setsid/disown, PowerShell jobs, Start-Process and scheduled
// tasks, cmd `start` (also behind `cmd /c` and with `/b`), WMI process creation, detached tmux/screen sessions. Tested
// per command segment, so `start` counts at the start of any statement.
const BACKGROUND_LAUNCHER_RE =
  /(?:^|[\s;&|({])(?:nohup|setsid|disown|daemonize|start-stop-daemon|systemd-run|coproc|Start-Job|sajb|Start-ThreadJob|Start-Process|saps|Register-ScheduledJob|Register-ScheduledTask|Start-ScheduledTask)\b|(?:^|[\s;&|({])(?:Invoke-Command|icm)\b(?=[^;\n|]*\s-AsJob\b)|(?:^|[;&|({]\s*)start(?:\.exe)?\s+(?:\/[A-Za-z]+\s+)*(?:"[^"]*"\s+)?[^\s/]|\bcmd(?:\.exe)?\s+(?:\/\/?[A-Za-z]+\s+)*\/\/?[ck]\s+["']?\s*start\b|(?:^|[;&|({]\s*)start(?:\.exe)?\s+(?:\/\/?[A-Za-z]+\s+)*\/\/?b\b|\bschtasks(?:\.exe)?\s+\/(?:run|create)\b|\bwmic(?:\.exe)?\s+process\s+call\s+create\b|\bscreen\s+(?:-\w+\s+)*-d?m\b|\btmux\s+new(?:-session)?\b[^\n;|]*\s-d\b/i;

// Process creation that leaves the child running, in a command or in the code it runs: Windows creation flags, new
// sessions, a detached or unref'd Node child, WMI/CIM Win32_Process creation, .NET Process.Start (also through
// `New-Object Diagnostics.Process`), the Win32 process APIs and posix_spawn, daemon contexts, asynchronous PowerShell
// invocations, os.startfile, and os.spawn* in any mode but P_WAIT
const DETACHED_SPAWN_RE =
  /\b(?:DETACHED_PROCESS|CREATE_NEW_PROCESS_GROUP|CREATE_NEW_CONSOLE|CREATE_BREAKAWAY_FROM_JOB)\b|\bcreationflags\s*=|\bstart_new_session\s*=\s*True\b|\bpreexec_fn\s*=\s*os\.setsid\b|\bos\.(?:setsid|fork|daemon)\s*\(|\bos\.spawn\w*\s*\(\s*(?!(?:os\.)?P_WAIT\b)|\bos\.startfile\s*\(|\b(?:spawn|exec|execFile|fork|child)\b[\s\S]{0,600}?\.unref\s*\(\s*\)|\b(?:spawn|exec|execFile|fork)\s*\([\s\S]{0,600}?\bdetached\s*:\s*(?:true|!0)\b|\bWin32_Process\b|\bProcess\]?\s*(?:::|\.)\s*Start\s*\(|\bNew-Object\s+(?:-TypeName\s+)?(?:System\.)?Diagnostics\.Process\b|\bwmic(?:\.exe)?\s+process\s+call\s+create\b|\b(?:CreateProcess(?:AsUser|WithLogon|WithToken)?[AW]?|ShellExecute(?:Ex)?[AW]?|WinExec|posix_spawnp?)\s*\(|\bDaemonContext\s*\(|\.BeginInvoke\s*\(/gi;
// Python process-creation flags only matter where nothing waits for the process they start
const PY_SPAWN_FLAG_RE = /^(?:DETACHED_PROCESS|CREATE_|creationflags|start_new_session|preexec_fn)/i;
// Python calls that wait for the process they start
const PY_SYNC_RUN_CALL_RE = /(?:^|\.)(?:run|call|check_call|check_output|getoutput|getstatusoutput)$/;
// A PowerShell wait given a time limit lets the process outlive it
const PS_WAIT_TIMEOUT_RE = /\s-t(?:i(?:m(?:e(?:o(?:u(?:t)?)?)?)?)?)?(?=[\s:]|$)/i;
// The waits a Win32 process handle or a posix_spawn pid has: a wait with no time limit, a POSIX wait for the child
const WIN32_INFINITE_WAIT_RE = /^(?:[\w.$[\],\s]+=\s*)?(?:[\w.]+\s*\.\s*)?WaitFor(?:Single|Multiple)Objects?(?:Ex)?\s*\(.*\b(?:INFINITE|0xFFFFFFFF|-1)\b/i;
const POSIX_CHILD_WAIT_RE = /^(?:[\w.,\s()[\]]+=\s*)?os\s*\.\s*wait(?:pid\s*\([^,()]+,\s*0\s*\)|\s*\(\s*\))/;
// Code written in Python: its waits are judged by indentation
const PY_CODE_RE = /^[ \t]*(?:import[ \t]+[\w.]+|from[ \t]+[\w.]+[ \t]+import\b)/m;
const PY_BLOCK_HEADER_RE = /^(if|elif|else|while|for|async\s+for|with|async\s+with|try|except|finally|def|async\s+def|class|match|case)\b/;
const escapeRe = (t) => String(t).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Name of the call whose argument list holds offset `i` (`subprocess.Popen` for a flag inside `Popen(...)`), or ''. */
function enclosingCallName(s, i) {
  let depth = 0;
  for (let k = i - 1; k >= Math.max(0, i - 4096); k--) {
    const ch = s[k];
    if (ch === ')') depth++;
    else if (ch === '(') {
      if (depth === 0) return (/([A-Za-z_][\w.]*)\s*$/.exec(s.slice(Math.max(0, k - 80), k)) || [])[1] || '';
      depth--;
    }
  }
  return '';
}

/**
 * A Python statement that waits, with no time limit, on process handle `v` (any handle when `v` is empty): `p.wait()`,
 * `out, err = p.communicate()`, `sys.exit(p.wait())`, `await p.wait()`, `while p.poll() is None:`, `os.waitpid(p.pid, 0)`.
 */
function pyWaitsOn(v) {
  const n = v ? escapeRe(v) : String.raw`[\w.[\]()'"]+`;
  const call = new RegExp(
    String.raw`^(?:(?:return|raise\s+SystemExit\s*\(|(?:sys\s*\.\s*)?exit\s*\()\s*|[\w.,\s()[\]]+=\s*)?(?:await\s+)?${n}\s*\.\s*(?:wait\s*\(\s*\)|communicate\s*\((?![^)]*\btimeout\b))`,
  );
  const poll = new RegExp(String.raw`^while\s+\(?\s*${n}\s*\.\s*(?:poll\s*\(\s*\)\s*is\s+None|returncode\s+is\s+None)`);
  const waitpid = new RegExp(String.raw`^(?:[\w.,\s()[\]]+=\s*)?os\s*\.\s*waitpid\s*\(\s*${n}\s*\.\s*pid\s*,\s*0\s*\)`);
  return (t) => call.test(t) || poll.test(t) || waitpid.test(t);
}

/** A Python statement binding name `v` again: `v = ...`, `a, v = ...`, `for v in ...:`, `with ... as v:`. */
function pyRebinds(v) {
  const n = escapeRe(v);
  const assign = new RegExp(String.raw`^(?:[\w.[\]]+\s*,\s*)*${n}\s*(?:,\s*[\w.[\]]+\s*)*(?::[^=]+)?=(?!=)`);
  const bind = new RegExp(String.raw`^(?:async\s+)?for\s+[\w\s,()]*?\b${n}\b[\w\s,()]*?\s+in\b|\bas\s+${n}\s*[:,)]`);
  return (t) => assign.test(t) || bind.test(t);
}

/** Offset of the `:` ending a Python compound statement's header (outside brackets and strings), or -1. */
function pyHeaderColon(text) {
  let depth = 0;
  let quote = '';
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\') i++;
      else if (ch === quote) quote = '';
    } else if (ch === '"' || ch === "'") quote = ch;
    else if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) depth--;
    else if (ch === ':' && depth === 0 && text[i + 1] !== '=') return i;
  }
  return -1;
}

/**
 * Whether Python code waits on the straight-line path after the call spanning `start`..`end`: a statement `waits`
 * accepts that runs whenever the call did, so not in an `if`, `else`, `while`, `except`, function or class opened after
 * it (`with`, `try` and `finally` bodies run, `if __name__ == '__main__'` does in a script, loops count only with
 * `loops`). The search ends at a statement `resets` accepts (the handle bound again) and, without `loops`, at the end of
 * a loop the call runs in: a wait after it covers only the last round.
 */
function pyWaitsAfter(s, start, end, waits, { resets = null, loops = false } = {}) {
  const indentOf = (line) => /^[ \t]*/.exec(line)[0].replace(/\t/g, '    ').length;
  const lineStart = s.lastIndexOf('\n', start - 1) + 1;
  const callIndent = indentOf(s.slice(lineStart, start));
  let inLoop = false;
  for (let k = lineStart - 1, n = 0; k > 0 && n < 400; n++) {
    const ls = s.lastIndexOf('\n', k - 1) + 1;
    const line = s.slice(ls, k);
    k = ls - 1;
    if (line.trim() && !/^\s*#/.test(line) && indentOf(line) < callIndent) {
      inLoop = /^\s*(?:async\s+)?(?:for|while)\b/.test(line);
      break;
    }
  }
  const check = (text, straight) => {
    for (const part of text.split(';')) {
      const t = part.trim();
      if (!t) continue;
      if (waits(t)) {
        if (straight) return true;
      } else if (resets?.(t)) return false;
    }
    return null;
  };
  const nl = s.indexOf('\n', end);
  const sameLine = check(s.slice(end, nl === -1 ? s.length : nl).replace(/\s#.*$/, '').split(';').slice(1).join(';'), true);
  if (sameLine !== null || nl === -1) return sameLine === true;
  const open = []; // blocks opened after the call: { indent, runs }
  for (const raw of s.slice(nl + 1).split('\n')) {
    const line = raw.replace(/(?:^|\s)#.*$/, '');
    if (!line.trim()) continue;
    const ind = indentOf(line);
    while (open.length > 0 && ind <= open[open.length - 1].indent) open.pop();
    if (ind < callIndent && inLoop && !loops) return false;
    const text = line.trim();
    let straight = open.every((b) => b.runs);
    const h = PY_BLOCK_HEADER_RE.exec(text);
    if (h) {
      const colon = pyHeaderColon(text);
      const kind = h[1].replace(/\s+/g, ' ');
      const cond = text.slice(h[0].length, colon === -1 ? text.length : colon).trim();
      const runs =
        /^(?:with|async with|try|finally)$/.test(kind) ||
        (kind === 'if' && /^__name__\s*==\s*['"]__main__['"]$/.test(cond)) ||
        (loops && /^(?:async )?for$/.test(kind));
      if (kind === 'while' && straight && waits(`while ${cond}`)) return true;
      if (resets?.(text)) return false;
      const body = colon === -1 ? '' : text.slice(colon + 1).trim();
      if (!body) {
        open.push({ indent: ind, runs });
        continue;
      }
      straight &&= runs;
      const r = check(body, straight);
      if (r !== null) return r;
      continue;
    }
    const r = check(text, straight);
    if (r !== null) return r;
  }
  return false;
}

/**
 * Whether a Python `Popen` (or asyncio subprocess) is left running: only an unbounded wait keeps it in the foreground
 * (a chained `.wait()` / `.communicate()`, a `with Popen(...)` block, or a wait on the name it is assigned to on the
 * straight-line path after it, before that name is bound again). `p.poll()` alone, `.wait(5)`, a wait under an `if`
 * and a wait on another handle do not. A handle kept somewhere else (a list, an attribute) counts as waited by a wait
 * on any handle after it, also from a loop over them.
 */
function pythonPopenLeftRunning(s) {
  const anyWait = pyWaitsOn('');
  for (const m of s.matchAll(/\b(?:Popen|create_subprocess_(?:exec|shell))\s*\(/g)) {
    const p = extractBalancedParens(s, m.index + m[0].length - 1, 16384);
    const end = p ? p.endIdx + 1 : m.index + m[0].length;
    if (/^\s*\.\s*(?:wait\s*\(\s*\)|communicate\s*\((?![^)]*\btimeout\b))/.test(s.slice(end, end + 200))) continue;
    const head = s.slice(Math.max(s.lastIndexOf('\n', m.index), s.lastIndexOf(';', m.index)) + 1, m.index);
    if (/^\s*(?:async\s+)?with\b/.test(head)) continue;
    const v = (/^\s*([A-Za-z_][\w.]*)\s*(?::[^=]+)?=\s*(?:await\s+)?(?:[A-Za-z_]\w*\s*\.\s*)?$/.exec(head) || [])[1] || '';
    const waited = v
      ? pyWaitsAfter(s, m.index, end, pyWaitsOn(v), { resets: pyRebinds(v) })
      : pyWaitsAfter(s, m.index, end, (t) => anyWait(t) || /\.\s*(?:wait\s*\(\s*\)|communicate\s*\((?![^)]*\btimeout\b))/.test(t), { loops: true });
    if (!waited) return true;
  }
  return false;
}

/**
 * `WScript.Shell` `.Run(cmd, style, wait)` without a true wait flag or `.Exec(cmd)` whose output is never read to the
 * end, or `Shell.Application` `.ShellExecute(...)`: they return at once.
 */
function shellObjectRunLeftRunning(s) {
  if (/Shell\.Application/i.test(s) && /\.ShellExecute\b/i.test(s)) return true;
  if (!/WScript\.Shell/i.test(s)) return false;
  if (/\.Exec\s*\(/.test(s) && !/\.StdOut\s*\.\s*ReadAll\s*\(|\.Status\s*(?:=|==|-eq)\s*0\b/i.test(s)) return true;
  for (const m of s.matchAll(/\.Run\b\s*(\(?)/gi)) {
    let args;
    if (m[1]) {
      const p = extractBalancedParens(s, m.index + m[0].length - 1, 8192);
      if (!p) return true;
      args = splitTopLevelArgs(p.inner);
    } else {
      args = splitTopLevelArgs(/^[^\r\n:]*/.exec(s.slice(m.index + m[0].length))[0]);
    }
    if (!/^(?:\$?true|1|-1|vbTrue)$/i.test(String(args[2] ?? '').trim())) return true;
  }
  return false;
}

/**
 * The code after offset `end`, split into statements at `;` and line ends outside brackets, quotes and `#` comments.
 * `piped` is the rest of the statement `end` is in, `inBlock` the statements after it inside the same block, `all`
 * every statement after it (a block it is inside ends at its closing bracket).
 */
function statementsAfter(s, end) {
  const out = [];
  let depth = 0;
  let quote = '';
  let cur = '';
  let blockEnd = -1;
  for (let i = end; i < s.length && i < end + 65536; i++) {
    const ch = s[i];
    if (quote) {
      cur += ch;
      if (ch === quote) quote = '';
      else if ((ch === '`' || ch === '\\') && quote === '"' && i + 1 < s.length) cur += s[++i];
      continue;
    }
    if (ch === '#' && (i === 0 || /\s/.test(s[i - 1]))) {
      const nl = s.indexOf('\n', i);
      i = (nl === -1 ? s.length : nl) - 1;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if ('({['.includes(ch)) depth++;
    else if (')}]'.includes(ch)) {
      if (depth === 0) {
        out.push(cur);
        cur = '';
        if (blockEnd === -1) blockEnd = out.length;
        continue;
      }
      depth--;
    } else if (depth === 0 && (ch === ';' || ch === '\n')) {
      out.push(cur);
      cur = '';
      continue;
    }
    cur += ch;
  }
  out.push(cur);
  const [piped = '', ...rest] = out.map((t) => t.trim());
  return { piped, inBlock: rest.slice(0, blockEnd === -1 ? rest.length : blockEnd - 1).filter(Boolean), all: rest.filter(Boolean) };
}

/** A statement without what does not change whether it waits: `[void]`, `$null =` or another assignment, `> $null`. */
const psBareStatement = (st) =>
  String(st ?? '')
    .trim()
    .replace(/^(?:\[void\]\s*|\$[\w:]+\s*=\s*)+/i, '')
    .replace(/\s*\d?>\s*\$null\s*$/i, '')
    .trim();

/**
 * Whether a statement, as a whole, waits with no time limit on handle `$v`: `$v.WaitForExit()`, `Wait-Process -Id $v.Id`,
 * `$v | Wait-Process`, `Wait-Job $v`, `$v | Wait-Job | Receive-Job`, `Receive-Job $v -Wait`. A wait inside `if`, `try`
 * or a loop is a statement of another kind and does not count.
 */
function psStatementWaitsOn(stmt, v, kind) {
  const st = psBareStatement(stmt);
  if (!st || PS_WAIT_TIMEOUT_RE.test(st) || /\s-Any\b/i.test(st)) return false;
  const ref = String.raw`\$?${escapeRe(v)}`;
  const target = String.raw`(?:${ref}(?:\.Id)?|\(\s*${ref}(?:\.Id)?\s*\))`;
  const sw = String.raw`(?:\s+-(?:Wait|AutoRemoveJob|Force|Keep|WriteEvents|WriteJobInResults|PassThru|ErrorAction\s+\w+|EA\s+\w+))*`;
  const cmd = kind === 'job' ? String.raw`(?:Wait-Job|Receive-Job(?=[^|]*\s-Wait\b))` : 'Wait-Process';
  const forms = [String.raw`${cmd}${sw}\s+(?:-(?:Job|Id|InputObject)\s+)?${target}${sw}`, String.raw`${target}\s*\|\s*${cmd}${sw}`];
  if (kind === 'process') forms.push(String.raw`${ref}\s*\.\s*WaitForExit\s*\(\s*(?:-1)?\s*\)`);
  return new RegExp(String.raw`^(?:${forms.join('|')})\s*(?:\||;|$)`, 'i').test(st);
}

/** Whether the statements after a launch wait on its handle `$v` before anything assigns `$v` again. */
function psHandleWaited(stmts, v, kind) {
  const n = escapeRe(v);
  const rebinds = new RegExp(String.raw`^(?:\[[^\]]+\]\s*|[A-Za-z_][\w.<>]*\s+)?\$?${n}\s*=(?!=)|^foreach\s*\(\s*\$${n}\s+in\b|-(?:OutVariable|ov)\s+['"]?${n}\b`, 'i');
  for (const st of stmts) {
    if (psStatementWaitsOn(st, v, kind)) return true;
    if (rebinds.test(st)) return false;
  }
  return false;
}

/** A statement that waits (no time limit) for every process named `prog`: `Wait-Process -Name python`, `Get-Process python | Wait-Process`. */
function psWaitsForProcessName(stmt, prog) {
  const st = psBareStatement(stmt);
  if (!prog || !st || PS_WAIT_TIMEOUT_RE.test(st)) return false;
  const name = String.raw`['"]?${escapeRe(prog)}(?:\.exe)?['"]?`;
  const list = String.raw`(?:[^\s,|]+\s*,\s*)*${name}(?:\s*,\s*[^\s,|]+)*`;
  const ea = String.raw`(?:\s+-(?:ErrorAction|EA)\s+\w+)*`;
  return new RegExp(String.raw`^(?:Wait-Process\s+(?:-Name\s+)?${list}${ea}|Get-Process\s+(?:-Name\s+)?${list}${ea}\s*\|\s*Wait-Process${ea})\s*(?:\||;|$)`, 'i').test(st);
}

/** A statement that waits (no time limit) for every job: `Get-Job | Wait-Job`, `Wait-Job *`. */
const psWaitsForAllJobs = (stmt) => {
  const st = psBareStatement(stmt);
  return !PS_WAIT_TIMEOUT_RE.test(st) && !/\s-Any\b/i.test(st) && /^(?:Get-Job\s*\|\s*(?:Wait-Job|Receive-Job\b[^|]*\s-Wait)\b|Wait-Job\s+(?:-Name\s+)?\*)/i.test(st);
};

/**
 * Whether the launch a statement makes is left running. A wait counts only for what that same launch started:
 * `-Wait` on the same `Start-Process` (a bare switch or `-Wait:$true`), `start /wait`, a pipe from the launch into a
 * wait, `(Start-Process ... -PassThru).WaitForExit()`, a wait statement on the variable it was assigned to in the same
 * block before anything assigns that variable again, `Wait-Process -Name` for the program it started, and for jobs a
 * wait on every job. A wait on another process, a conditional wait, or one with a time limit leaves it running.
 * `piped` are the stages the launch pipes into, `later` the statements after it (see statementsAfter).
 */
function launchLeftRunning(seg, piped, later) {
  const m = BACKGROUND_LAUNCHER_RE.exec(seg);
  if (!m) return false;
  const at = m.index + /^[\s;&|({]*/.exec(m[0])[0].length;
  const words = seg.slice(at);
  const handle = (/^\s*\$([\w:]+)\s*=/.exec(seg) || [])[1] || '';
  if (/^(?:Start-Process|saps)\b|^start\s+-[A-Za-z]/i.test(words)) {
    const sp = parseStartProcessLaunch(words);
    if (sp?.wait) return false;
    if (piped.length > 0 && /^\s*Wait-Process\b/i.test(piped[0]) && !PS_WAIT_TIMEOUT_RE.test(piped[0])) return false;
    const open = /^\s*\(/.exec(seg);
    const wrapped = open ? extractBalancedParens(seg, open[0].length - 1, 8192) : null;
    if (wrapped && /^\s*\.\s*WaitForExit\s*\(\s*(?:-1)?\s*\)\s*$/i.test(seg.slice(wrapped.endIdx + 1))) return false;
    if (handle && psHandleWaited(later.inBlock, handle, 'process')) return false;
    const prog = sp ? basename(String(sp.cmd).replace(/^"([^"]*)".*$|\s.*$/, '$1').replace(/\\/g, '/')).replace(/\.exe$/i, '') : '';
    return !later.all.some((st) => psWaitsForProcessName(st, prog));
  }
  if (/^(?:Start-Job|sajb|Start-ThreadJob|Invoke-Command|icm)\b/i.test(words)) {
    if (piped.length > 0 && /^\s*(?:Wait-Job\b|Receive-Job\b.*\s-Wait\b)/i.test(piped[0]) && !PS_WAIT_TIMEOUT_RE.test(piped[0]) && !/\s-Any\b/i.test(piped[0])) return false;
    if (handle && psHandleWaited(later.inBlock, handle, 'job')) return false;
    return !later.all.some(psWaitsForAllJobs);
  }
  if (/^start(?:\.exe)?\s/i.test(words)) return !/^start(?:\.exe)?\s+(?:(?:\/\/?[A-Za-z]+|"[^"]*")\s+)*?\/\/?wait\b/i.test(words);
  return true;
}

/** `Start-Process` parameters after the command word at the start of `words` (see parseStartProcess in rules). */
function parseStartProcessLaunch(words) {
  const launched = extractLaunchedCommands(words);
  return launched.find((l) => l.shell === 'exec') || null;
}

/** The variable a call at offset `idx` is assigned to (`$p = [Diagnostics.Process]::Start(`, `var p = Process.Start(`), or ''. */
function assignedName(s, idx) {
  const head = s.slice(Math.max(0, s.lastIndexOf('\n', idx) + 1, s.lastIndexOf(';', idx) + 1), idx);
  return (/(?:^|[\s(])\$?([A-Za-z_][\w:]*)\s*=\s*\[?[\w.\s]*\]?\s*:*\s*$/.exec(head) || [])[1] || '';
}

/** Whether a statement after the call spanning `start`..`end` waits (see pyWaitsAfter for Python, statementsAfter otherwise). */
function codeWaitsAfter(s, start, end, waits) {
  if (PY_CODE_RE.test(s)) return pyWaitsAfter(s, start, end, waits);
  return statementsAfter(s, end).inBlock.some((st) => waits(psBareStatement(st)));
}

/**
 * Whether a detached-spawn match is waited for by its own launch: Python flags inside a call that waits (`run`,
 * `check_call`) or inside a `Popen` (judged by its handle); .NET `Process.Start` with `.WaitForExit()` chained, piped
 * into `Wait-Process`, a wait statement on the variable it is assigned to, or a `Wait-Process -Name` for its program;
 * a `Diagnostics.Process` object waited by name; CreateProcess / ShellExecuteEx / posix_spawn followed by an unbounded
 * wait; `BeginInvoke` with an `EndInvoke`. ShellExecute, WinExec and the other matches have nothing to wait on.
 */
function detachedSpawnWaited(s, m) {
  const term = m[0];
  if (PY_SPAWN_FLAG_RE.test(term)) {
    const call = enclosingCallName(s, m.index);
    return PY_SYNC_RUN_CALL_RE.test(call) || /(?:^|\.)Popen$/.test(call);
  }
  const end = m.index + term.length;
  if (/^\.BeginInvoke/i.test(term)) return /\.EndInvoke\s*\(/i.test(s.slice(end));
  if (/^(?:CreateProcess|ShellExecuteEx|posix_spawn)/i.test(term)) {
    const p = extractBalancedParens(s, end - 1, 16384);
    const waitRe = /^posix/i.test(term) ? POSIX_CHILD_WAIT_RE : WIN32_INFINITE_WAIT_RE;
    return codeWaitsAfter(s, m.index, p ? p.endIdx + 1 : end, (t) => waitRe.test(t));
  }
  if (/^New-Object/i.test(term)) {
    const v = assignedName(s, m.index);
    return Boolean(v) && psHandleWaited(statementsAfter(s, end).inBlock, v, 'process');
  }
  if (!/Start\s*\($/i.test(term)) return false;
  const p = extractBalancedParens(s, end - 1, 8192);
  const callEnd = p ? p.endIdx + 1 : end;
  if (/^\s*\.\s*WaitForExit\s*\(\s*(?:-1)?\s*\)/i.test(s.slice(callEnd))) return true;
  const later = statementsAfter(s, callEnd);
  if (/^\|\s*Wait-Process\b/i.test(later.piped) && !PS_WAIT_TIMEOUT_RE.test(later.piped)) return true;
  const v = assignedName(s, m.index);
  if (v && psHandleWaited(later.inBlock, v, 'process')) return true;
  const lit = p ? /^\s*(?:'([^']+)'|"([^"$`]+)")/.exec(p.inner) : null;
  const prog = lit ? basename((lit[1] ?? lit[2]).replace(/\\/g, '/')).replace(/\.exe$/i, '') : '';
  return later.all.some((st) => psWaitsForProcessName(st, prog));
}

/**
 * Whether code starts a process it does not wait for until it exits, judged per launch: each detached spawn and each
 * Python `Popen` against waits on its own handle, and `WScript.Shell` `.Run` / `.Exec` without a wait.
 */
function launchesDetachedProcess(code) {
  const s = String(code ?? '');
  if (!s) return false;
  for (const m of s.matchAll(DETACHED_SPAWN_RE)) if (!detachedSpawnWaited(s, m)) return true;
  return (/\b(?:Popen|create_subprocess_(?:exec|shell))\s*\(/.test(s) && pythonPopenLeftRunning(s)) || shellObjectRunLeftRunning(s);
}

/**
 * Whether a command leaves a program running after it returns: a launcher in any statement that nothing waits on (see
 * launchLeftRunning), a detached spawn, `coproc`, `&` ending a command (not `&&`, `>&`, `&>`, PowerShell's `= & cmd`
 * call operator; cmd.exe chains commands with `&`), a bash process substitution that is no text filter, `eval` /
 * `Invoke-Expression` of code it cannot read, or any of these in a command it hands to another shell or starts
 * (`bash -c "job &"`, `powershell -Command "Start-Process ..."`, `cmd /c start ...`, a job's script block, `find -exec`).
 * `shell` is the language of `cmdText` ('sh', 'ps', 'cmd', or 'exec' for a program and its arguments).
 */
export function isBackgroundCommand(cmdText, { shell = 'sh', depth = 0 } = {}) {
  const s = String(cmdText ?? '');
  if (!s.trim()) return false;
  if (launchesDetachedProcess(s)) return true;
  const pipelines = splitShellPipelines(s);
  // Waits are looked up in the original text, where blocks keep their braces (the pipelines lose them)
  let cursor = 0;
  for (const pl of pipelines) {
    for (let j = 0; j < pl.length; j++) {
      const seg = pl[j];
      const at = s.indexOf(seg, cursor);
      const pre = at === -1 ? s.indexOf(seg.slice(0, 24), cursor) : at;
      const segEnd = at !== -1 ? at + seg.length : pre !== -1 ? pre + Math.min(24, seg.length) : -1;
      if (segEnd !== -1) cursor = segEnd;
      if (!BACKGROUND_LAUNCHER_RE.test(seg)) continue;
      if (launchLeftRunning(seg, pl.slice(j + 1), segEnd === -1 ? { inBlock: [], all: [] } : statementsAfter(s, segEnd))) return true;
    }
  }
  if (shell === 'sh' || shell === 'ps') {
    // Drop quoted text so `&` inside arguments or URLs never counts
    const bare = s.replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, '""');
    if (/[^\s;&|<>({=,]\s*&(?![&>])/.test(bare)) return true;
    if (hasUnprovenEval(s)) return true;
  }
  if (shell === 'sh' && processSubstitutionLeftRunning(s)) return true;
  return (
    depth < 3 &&
    pipelines.flat().some((seg) => extractLaunchedCommands(seg).some((l) => isBackgroundCommand(l.cmd, { shell: l.shell, depth: depth + 1 })))
  );
}

/** The language a shell script is written in, for `isBackgroundCommand`. */
const scriptShell = (path) => (/\.(?:cmd|bat)$/i.test(path) ? 'cmd' : /\.ps[dm]?1$/i.test(path) ? 'ps' : 'sh');

/// Libraries a web app imports to serve requests: they load no image files on their own
const WEB_SERVER_MODULE_RE = {
  python: /^(?:flask|fastapi|starlette|uvicorn|gunicorn|hypercorn|werkzeug|waitress|aiohttp|bottle|tornado|socketserver|wsgiref|markupsafe|itsdangerous|django|jinja2)$/,
  js: /^(?:express|fastify|koa|@koa\/[\w-]+|koa-[\w-]+|serve-static|serve-handler|sirv|polka|connect|cors|body-parser|morgan|compression|helmet|cookie-parser|finalhandler)$/,
};
// Image work: imaging libraries, decoders and encoders, page captures
const RASTER_WORK_RE =
  /\b(?:PIL|Pillow|cv2|imageio|skimage|matplotlib|tkinter|pyvips|wand|pygame|fitz|pymupdf|pdf2image|torchvision|zlib|struct\s*\.\s*pack|sharp|jimp|Jimp|pngjs|canvas|createCanvas|skia-canvas|gm|imagemagick|magick|ffmpeg|vips|puppeteer|playwright|selenium|screenshot|savefig|imwrite|imsave|imread|imdecode|decode_image|read_image|loadImage|createImageBitmap|VideoCapture)\b|Image\s*\.\s*open\b|\\x89PNG|\\211PNG/i;
// Work a process keeps doing on its own: threads, timers, process and thread pools, scheduled and background tasks
const BACKGROUND_WORK_RE =
  /\bthreading\b|\b(?:Thread|Timer)\s*\(\s*(?:target\s*=|group\s*=|[\d.]+\s*,)|\b_thread\b|\bmultiprocessing\b|\bconcurrent\s*\.\s*futures\b|\b(?:Thread|Process)PoolExecutor\b|\brun_in_executor\s*\(|\b(?:create_task|ensure_future|to_thread)\s*\(|\bBackgroundTasks?\b|\bapscheduler\b|\bschedule\s*\.\s*every\b|\bon_event\s*\(\s*['"]startup|\blifespan\s*=|\bbefore_(?:first_)?request\b|\bworker_threads\b|\bnew\s+Worker\s*\(|\bcluster\s*\.\s*fork\s*\(/;
// Code built, decoded or looked up at run time: what it does cannot be read here
const DYNAMIC_CODE_RE =
  /(?<![\w.])(?:exec|eval|compile)\s*\(|\b__import__\s*\(|\bimportlib\b|\bimport_module\s*\(|\brunpy\b|\bgetattr\s*\(|\b(?:globals|locals|vars)\s*\(\s*\)\s*\[|\bmarshal\s*\.\s*loads?\b|\bpickle\s*\.\s*loads?\b|\b(?:b64decode|b85decode|a85decode|b32decode|b16decode|decodebytes|unhexlify)\s*\(|\bbytes\s*\.\s*fromhex\s*\(|\bcodecs\s*\.\s*decode\s*\(|\bdecompress\s*\(|\bnew\s+Function\s*\(|(?<![\w.$])Function\s*\(|\brunIn(?:This|New)?Context\s*\(|\bcompileFunction\s*\(|\bimport\s*\(\s*[^'"`\s)]|\brequire\s*\(\s*[^'"`\s)]|\batob\s*\(|\bBuffer\s*\.\s*from\s*\([^)]*['"](?:base64|hex)['"]/;
// Calls that create or change files (not writes to sockets or stdout): open() for writing, save/imwrite/savefig,
// tkinter PhotoImage.write, fs write/copy/rename calls, sharp toFile, file copies and moves
const FILE_WRITE_CALL_RE =
  /\bopen\s*\([^)\n]*,\s*(?:mode\s*=\s*)?(?:[rbuf]*['"][^'"]*[wax+][^'"]*['"]|(?!['"])[A-Za-z_])|\.(?:save|write_bytes|write_text|tofile|to_file|savefig|imsave|imwrite|toFile|Save)\s*\(|\.write\s*\([^)\n]*\bformat\s*=|\b(?:imwrite|imsave|savefig|copyfile|copy2|copytree|writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|copyFile|copyFileSync|cpSync|renameSync|writeSync)\s*\(|\b(?:shutil\.(?:copy\w*|move)|os\.(?:rename|replace)|fs(?:\.promises)?\.(?:cp|rename|open|write))\s*\(|\bBun\.write\b|\bDeno\.write\w*\b|\b(?:Set-Content|Add-Content|Out-File|Copy-Item|Move-Item|Export-\w+)\b|\[IO\.File\]::Write/;
// Launching other programs: what they write cannot be seen from here
const CHILD_PROCESS_CALL_RE = /\b(?:subprocess|os\.system|os\.popen|os\.exec\w*|os\.spawn\w*|Popen|check_call|check_output|child_process|execSync|execFileSync|spawnSync|Start-Process|Invoke-Expression)\b|\b(?:spawn|exec|execFile|fork)\s*\(/;

/** Whether an interpreter stage runs script `path`: by its file name, or as a `-m` module (a package by its folder). */
function stageRunsScript(seg, path) {
  const stem = basename(path).replace(/\.[^.]+$/, '');
  const name = /^__(?:init|main)__$/.test(stem) ? basename(dirname(path)) : stem;
  return new RegExp(String.raw`(?:^|[\s"'./\\])${escapeRe(name)}(?:\.\w+)?(?=["'\s]|$)`).test(seg);
}

/**
 * Whether a background command may still write images after PostToolUse, judged on every piece of code it runs. Only
 * Python or JS code (a static server, a web app's modules) with no file writes, no image work, no launched programs,
 * no threads or background tasks, no code built at run time and no imports beyond what this hook reads or web
 * frameworks lets its window close; shell code runs programs this hook cannot see into.
 */
function backgroundMayWriteMedia(pieces) {
  return pieces.some(
    ({ code, runtime }) =>
      (runtime !== 'python' && runtime !== 'js') ||
      FILE_WRITE_CALL_RE.test(code) ||
      RASTER_WORK_RE.test(code) ||
      CHILD_PROCESS_CALL_RE.test(code) ||
      launchesDetachedProcess(code) ||
      BACKGROUND_WORK_RE.test(code) ||
      DYNAMIC_CODE_RE.test(code) ||
      importsUninspectedModule(code, runtime, WEB_SERVER_MODULE_RE[runtime]),
  );
}

function capturePreCommandSnapshot(sessionKey, cmdText, cwd, stateDir, preCollected = null) {
  try {
    const str = String(cmdText ?? '');
    if (!str.trim()) return;
    const pipelines = splitShellPipelines(str);
    const hasTransformStage = pipelines.some((pl) =>
      pl.some((seg) => !extractCdTarget(seg) && (!isVisualGuardInvocationSegment(seg) || extractCommandSubstitutions(seg).length > 0) && !isNonTransformSegment(seg)),
    );
    if (!hasTransformStage) return;
    const dirs = collectCmdSearchDirs(str, cwd, preCollected);
    const meta = { truncatedDirs: [] };
    const files = scanDirsMediaStats(dirs, {}, meta);
    atomicWriteJson(preCmdSnapshotPath(sessionKey, stateDir, str), {
      createdAt: Date.now(),
      dirs,
      files,
      truncatedDirs: meta.truncatedDirs,
    });
  } catch { /* non-fatal */ }
}

function consumePreCommandSnapshot(sessionKey, cmdText, stateDir) {
  const p = preCmdSnapshotPath(sessionKey, stateDir, cmdText);
  if (!existsSync(p)) return null;
  let data = null;
  try {
    data = JSON.parse(readFileSync(p, 'utf8'));
  } catch {
    data = null;
  }
  try { unlinkSync(p); } catch { /* ignore */ }
  if (!data || typeof data !== 'object' || Date.now() - (Number(data.createdAt) || 0) > PRE_CMD_SNAP_TTL_MS) {
    return null;
  }
  return data;
}

function extractLoopGlobCandidates(cmdText, cwd) {
  const matchedSources = [];
  const searchDirs = new Set();

  for (const pat of extractMediaGlobTokens(cmdText)) {
    if (!pat || isNetworkUncPath(pat)) continue;
    const dirPart = dirname(pat);
    const searchDir = dirPart && dirPart !== '.' ? normPath(dirPart, cwd) : normPath(cwd);
    if (!searchDir || isUnsafeNetworkPath(searchDir) || !safeExistsSync(searchDir)) continue;
    searchDirs.add(searchDir);
    const basePat = basename(pat);
    let entries;
    try {
      entries = readdirSync(searchDir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (matchedSources.length >= 64) break;
      if (!ent.isFile() || !MEDIA_EXT_RE.test(ent.name)) continue;
      if (!matchGlob(ent.name, basePat)) continue;
      matchedSources.push(normPath(join(searchDir, ent.name)));
    }
  }
  if (matchedSources.length === 0) return { matchedSources: [], derivedOutputs: [] };

  // Also inspect existing subdirectories hinted in the command (e.g. `"proxy/$(basename "$f")"` or trailing arg `previews`)
  const dirHintRe = /(?:"|'|(?<=[\s=(]))([A-Za-z0-9._-]+(?:[\\/][A-Za-z0-9._-]+)*)(?=[\\/]|["'\s;)|]|$)/g;
  let m;
  while ((m = dirHintRe.exec(cmdText)) !== null) {
    const raw = m[1];
    if (!raw || raw.length > 160 || isNetworkUncPath(raw)) continue;
    const candDir = normPath(raw, cwd);
    if (candDir && !isUnsafeNetworkPath(candDir) && safeExistsSync(candDir)) {
      try {
        if (statSync(candDir).isDirectory()) searchDirs.add(candDir);
      } catch { /* ignore */ }
    }
  }

  const srcMeta = matchedSources.map((p) => {
    const base = basename(p);
    const stem = basename(p, extname(p)).toLowerCase();
    return { path: p, key: pathKey(p), baseLower: base.toLowerCase(), stem };
  });
  const srcKeySet = new Set(srcMeta.map((s) => s.key));

  const derivedOutputs = [];
  for (const dir of searchDirs) {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    let scanned = 0;
    for (const ent of entries) {
      if (++scanned > 200) break;
      if (!ent.isFile() || !MEDIA_EXT_RE.test(ent.name)) continue;
      const full = normPath(join(dir, ent.name));
      const fk = pathKey(full);
      if (srcKeySet.has(fk)) continue;
      const lowerName = ent.name.toLowerCase();
      const lowerStem = basename(ent.name, extname(ent.name)).toLowerCase();
      const related = srcMeta.some(
        (s) => lowerName === s.baseLower || (s.stem.length >= 2 && lowerStem.includes(s.stem)),
      );
      if (related) derivedOutputs.push(full);
    }
  }

  return { matchedSources, derivedOutputs };
}

function snapshotMediaDirKeys(preSnapshotFiles) {
  return new Set(
    Object.values(preSnapshotFiles || {})
      .filter((f) => f && typeof f.path === 'string')
      .map((f) => pathKey(dirname(f.path))),
  );
}

/** Whether a command token names a directory that held media before the command ran. */
function isSnapshotMediaDir(raw, baseCwd, preDirKeys) {
  if (!raw || raw === '.' || raw === './' || raw === '.\\' || isNetworkUncPath(raw)) return false;
  const abs = normPath(raw, baseCwd);
  if (!abs || isUnsafeNetworkPath(abs) || !preDirKeys.has(pathKey(abs)) || !safeExistsSync(abs)) return false;
  try {
    return statSync(abs).isDirectory();
  } catch {
    return false;
  }
}

// Imports whose only ways to load an existing image are calls DIRECT_MEDIA_READ_API_RE or the generic open check see.
// Any other non-local import may load pixels in code this hook cannot inspect.
const PY_VISIBLE_READ_MODULE_RE =
  /^(?:__future__|os|sys|re|io|json|math|cmath|time|datetime|calendar|glob|fnmatch|pathlib|shutil|tempfile|argparse|getopt|collections|itertools|functools|operator|typing|types|dataclasses|enum|abc|copy|pprint|reprlib|struct|array|base64|binascii|hashlib|hmac|secrets|uuid|random|statistics|decimal|fractions|numbers|string|textwrap|unicodedata|locale|gettext|logging|warnings|traceback|contextlib|weakref|gc|inspect|platform|stat|errno|signal|threading|queue|sched|concurrent|asyncio|socket|ssl|select|selectors|http|urllib|email|html|xml|csv|configparser|tomllib|plistlib|sqlite3|zlib|gzip|bz2|lzma|zipfile|tarfile|unittest|doctest|colorsys|bisect|heapq|keyword|ast|timeit|PIL|numpy|pandas|polars|requests|httpx|pydantic|yaml|toml|dotenv|click|typer|rich|tqdm|jinja2|orjson|attrs|loguru|bs4|lxml|pytest|playwright|selenium|pyppeteer)$/;
// Python modules that can load an image file, and name lookups that hide which of their functions run
const PY_IMAGE_LIB_IMPORT_RE =
  /(?:^|[\n;])[ \t]*(?:from[ \t]+|import[ \t]+(?:[\w.]+(?:[ \t]+as[ \t]+\w+)?[ \t]*,[ \t]*)*)(?:PIL|cv2|imageio|skimage|matplotlib|tkinter|Tkinter|wx|PyQt[456]|PySide[26]?|pygame|pyvips|wand|scipy|torchvision|tensorflow|keras|pdf2image|fitz|pymupdf)\b/;
const PY_DYNAMIC_NAME_RE = /\b(?:getattr|globals|locals|vars|attrgetter|methodcaller)\s*\(|__dict__|(?:^|[\n;])[ \t]*from[ \t]+[\w.]+[ \t]+import[ \t]+\*/;
const JS_VISIBLE_READ_MODULE_RE =
  /^(?:playwright|playwright-core|@playwright\/test|puppeteer|puppeteer-core|selenium-webdriver|webdriverio|pngjs|canvas|@napi-rs\/canvas|skia-canvas|vitest|jest|@jest\/globals|mocha|chai|ava|uvu|tap)(?:\/.*)?$/;
const JS_BUILTIN_MODULES = new Set(builtinModules);
// Browser automation: a page it captures may show a local image, so file selection next to it counts as reading.
const CAPTURE_LIB_RE =
  /\b(?:sync_playwright|async_playwright|playwright|puppeteer|selenium|webdriver|pyppeteer)\b|\bnew\s+(?:Canvas)\b/i;

function importsUninspectedModule(code, runtime, alsoKnown = null) {
  const s = String(code ?? '');
  if (runtime === 'python') {
    const re = /(?:^|[\n;])[ \t]*(?:from[ \t]+([A-Za-z_][\w.]*)[ \t]+import\b|import[ \t]+([A-Za-z_][\w.]*(?:[ \t]+as[ \t]+\w+)?(?:[ \t]*,[ \t]*[A-Za-z_][\w.]*(?:[ \t]+as[ \t]+\w+)?)*))/g;
    let m;
    while ((m = re.exec(s)) !== null) {
      const mods = m[1] ? [m[1]] : m[2].split(',').map((x) => x.trim().split(/\s+/)[0]);
      if (mods.some((mod) => !PY_VISIBLE_READ_MODULE_RE.test(mod.split('.')[0]) && !alsoKnown?.test(mod.split('.')[0]))) return true;
    }
    return false;
  }
  if (runtime === 'js') {
    const re = /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*|^\s*import\s+)(['"\x60])([^'"\x60\n]+)\1/gm;
    let m;
    while ((m = re.exec(s)) !== null) {
      const spec = m[2].trim();
      // Local files are inspected (or flagged as unresolved) by the script collector
      if (/^(?:\.{1,2}\/|\/|file:|[A-Za-z]:[\\/])/.test(spec)) continue;
      if (spec.startsWith('node:') || JS_BUILTIN_MODULES.has(spec) || JS_VISIBLE_READ_MODULE_RE.test(spec) || alsoKnown?.test(spec)) continue;
      return true;
    }
    return false;
  }
  return false;
}

/**
 * How far a command's write stages can read pre-existing media.
 * 0: they cannot (synthetic generators, browser captures of web pages, inspected code with no read call and no
 *    uninspected import). 1: they might (unknown programs, calls into uninspected libraries). 2: they read media
 *    (read or decode calls, code that could not be fully inspected, or file selection next to a call that could load
 *    pixels). Level 2 commands are matched against any smaller output shape, and keep matching while they run in the
 *    background.
 */
function mediaReadLevel(
  activeWriteStages,
  scripts,
  decodedPs,
  preSnapshotFiles,
  { hasUnresolvedLocalImports = false, maxSide = 0, runnerSegs = new Set(), cmdText = '' } = {},
) {
  if (hasUnresolvedLocalImports || decodedPs.length > 0) return 2;
  const preDirKeys = snapshotMediaDirKeys(preSnapshotFiles);
  const isMediaDirToken = (raw, baseCwd) => isSnapshotMediaDir(raw, baseCwd, preDirKeys);
  const isHtmlMediaWrapper = (raw, baseCwd) =>
    Boolean(raw) && !isNetworkUncPath(raw) && /\.x?html?$/i.test(raw.replace(/[?#].*$/, '')) && inspectLocalHtmlForMedia(raw, baseCwd).hasLocalMedia;
  const tokRe = /"([^"\r\n]{1,200})"|'([^'\r\n]{1,200})'|([^\s"'=;|&()<>]{1,200})/g;
  const stageTokens = (seg) => {
    const out = [];
    let m;
    tokRe.lastIndex = 0;
    while ((m = tokRe.exec(seg)) !== null && out.length < 256) out.push((m[1] || m[2] || m[3] || '').trim());
    return out;
  };

  let level = 0;
  const codeStages = [];
  for (const stage of activeWriteStages) {
    const { seg, cwd: baseCwd } = stage;
    // A task runner stage (npm run x, npx tool) does its work through the commands it expands to, which are stages too
    if (runnerSegs.has(seg.trim())) continue;
    // A static server serves files as they are; an app server runs the inspected modules it names
    const server = classifyServerStage(seg, baseCwd, cmdText);
    if (server?.kind === 'static') continue;
    if (server?.kind === 'app' && !server.unresolved && scripts.length > 0) {
      codeStages.push({ ...stage, runtime: server.runtime });
      continue;
    }
    if (/(?:^|[\s"'\\/])ffmpeg(?:\.exe)?(?:["'\s]|$)/i.test(seg)) {
      const inputs = extractFfmpegInputTokens(seg);
      if (inputs.length > 0 && inputs.every((tok) => SYNTHETIC_LAVFI_SRC_RE.test(tok.trim()))) continue;
    }
    if (PLAYWRIGHT_TEST_STAGE_RE.test(seg)) {
      // A Playwright test run screenshots the pages its specs open; with no proof either way it is an unknown program
      const shows = playwrightTestShows(seg, baseCwd, { maxSide, cmdText });
      if (shows === 'local') return 2;
      if (shows === 'web') continue;
    } else if (isPureBrowserCaptureStage(seg, baseCwd, maxSide)) continue;
    const interp = classifyPipeInterpreter(seg);
    if (interp && (/\s(?:-c|-e|--eval|-Command)\s+/i.test(seg) || scripts.length > 0)) {
      codeStages.push({ ...stage, runtime: interp });
      continue;
    }
    // Unknown program: it may read media; it does when its arguments point at media
    const pointsAtMedia =
      extractMediaGlobTokens(seg).length > 0 ||
      extractPathsFromText(seg, { includeRelative: true, cwd: baseCwd, includePdf: false }).length > 0 ||
      stageTokens(seg).some((t) => isMediaDirToken(t, baseCwd) || isHtmlMediaWrapper(t, baseCwd));
    level = Math.max(level, pointsAtMedia ? 2 : 1);
    if (level === 2) return 2;
  }
  if (codeStages.length === 0) return level;

  const pieces = [
    ...codeStages.map((s) => ({ code: s.runtime === 'python' ? canonicalizePyAliases(s.seg) : s.seg, runtime: s.runtime, base: s.cwd, literals: false })),
    ...scripts.map((sc) => ({ code: sc.content, runtime: sc.runtime, base: dirname(sc.path), literals: true })),
  ];
  const combinedCode = pieces.map((p) => p.code).join('\n');
  if (pieces.some((p) => hasExistingMediaReadPrimitive(p.code, { shell: p.runtime !== 'python' && p.runtime !== 'js' }))) return 2;
  // An image library reached by name at run time (getattr, globals()[...], a star import) loads files no call shows
  if (pieces.some((p) => p.runtime === 'python' && PY_IMAGE_LIB_IMPORT_RE.test(p.code) && PY_DYNAMIC_NAME_RE.test(p.code))) return 2;

  const cwdBase = codeStages[0].cwd;
  const litRe = /"([^"\r\n]{1,180})"|'([^'\r\n]{1,180})'/g;
  let refsMediaDir = false;
  for (const p of pieces) {
    const toks = p.literals ? [] : stageTokens(p.code);
    if (p.literals) {
      let m;
      litRe.lastIndex = 0;
      while ((m = litRe.exec(p.code)) !== null && toks.length < 512) toks.push((m[1] || m[2] || '').trim());
    }
    for (const t of toks) {
      if (isHtmlMediaWrapper(t, cwdBase) || (p.base !== cwdBase && isHtmlMediaWrapper(t, p.base))) return 2;
      if (!refsMediaDir && (isMediaDirToken(t, cwdBase) || (p.base !== cwdBase && isMediaDirToken(t, p.base)))) refsMediaDir = true;
    }
  }
  const selectsFiles = refsMediaDir || DIR_LISTING_API_RE.test(combinedCode) || extractMediaGlobTokens(combinedCode).length > 0;
  const shellCode = pieces.some((p) => p.runtime !== 'python' && p.runtime !== 'js');
  const uninspected = pieces.some((p) => importsUninspectedModule(p.code, p.runtime));
  if (shellCode) {
    // Shell code runs programs this hook cannot see into
    if (selectsFiles) return 2;
    return Math.max(level, CAPTURE_LIB_RE.test(combinedCode) || /\b(?:Image\.new|ImageDraw|screenshot|createCanvas)\b/.test(combinedCode) ? 0 : 1);
  }
  if (uninspected || CAPTURE_LIB_RE.test(combinedCode)) {
    if (selectsFiles) return 2;
    if (uninspected) return Math.max(level, 1);
  }
  return level;
}

const SOURCE_PROBE_BUDGET_MS = 600;
const MAX_LINEAGE_SOURCES = 32;
const TEMP_SCAN_BUDGET_MS = 40;
const MAX_TEMP_SCAN_ENTRIES = 4000;
const TEMP_DIR_REF_RE =
  /\b(?:tempfile|gettempdir|mkstemp|mkdtemp|NamedTemporaryFile|TemporaryDirectory|SpooledTemporaryFile|tmpdir|tmpDir|TMPDIR|GetTempPath|GetTempFileName|tmp_path|tmp_path_factory)\b|\$env:(?:TEMP|TMP)\b|%(?:TEMP|TMP)%|\$\{?(?:TEMP|TMP)\b|\b(?:environ|getenv|env)\b[^\n]{0,24}['"](?:TEMP|TMP)['"]|process\.env\.(?:TEMP|TMP)\b|(?:^|[\s"'=(])\/tmp\//;

/** Name prefixes of a file (`home_thumb@2x.png` -> `home_thumb@2x`, `home_thumb`, `home`), lowercased, without extension. */
function lineageStemKeys(p) {
  const b = basename(String(p)).toLowerCase();
  const dot = b.lastIndexOf('.');
  const stem = dot > 0 ? b.slice(0, dot) : b;
  const keys = [stem];
  for (let i = stem.length - 1; i > 0; i--) if ('-_.@ '.includes(stem[i])) keys.push(stem.slice(0, i));
  return keys;
}

/**
 * Probe order for possible sources: files whose names share a prefix with one of `names` (an output usually keeps its
 * original's name) first, then the first and last name of each folder, then the largest files, then the rest from both
 * ends of each folder's sorted listing inward. Every item is in the order once, so probing it to the end covers them all.
 */
function orderForProbing(items, names, pathOf, sizeOf) {
  const wanted = new Set(names.flatMap(lineageStemKeys));
  const near = [];
  const byDir = new Map();
  for (const it of items) {
    if (lineageStemKeys(pathOf(it)).some((k) => wanted.has(k))) {
      near.push(it);
      continue;
    }
    const d = pathKey(dirname(pathOf(it)));
    if (!byDir.has(d)) byDir.set(d, []);
    byDir.get(d).push(it);
  }
  const ends = [];
  const rest = [];
  for (const list of byDir.values()) {
    list.sort((a, b) => (pathOf(a) < pathOf(b) ? -1 : pathOf(a) > pathOf(b) ? 1 : 0));
    const inward = [];
    for (let i = 0, j = list.length - 1; i <= j; i++, j--) {
      inward.push(list[i]);
      if (j !== i) inward.push(list[j]);
    }
    ends.push(...inward.slice(0, 2));
    rest.push(inward.slice(2));
  }
  const sized = rest.flat().filter((it) => sizeOf(it) >= 0).sort((a, b) => sizeOf(b) - sizeOf(a));
  const unsized = [];
  for (let k = 0; rest.some((l) => k < l.length); k++) {
    for (const l of rest) if (k < l.length && sizeOf(l[k]) < 0) unsized.push(l[k]);
  }
  return [...near, ...ends, ...sized, ...unsized];
}

/**
 * A pending entry (`[key, path, size, mtimeMs, ctimeMs]`) with its stat filled in when it was not statted yet (size -1).
 * Statted only now, it must still predate the command (one the command wrote is an output, not an original): otherwise,
 * or when it is gone, its size becomes -2 (never a source).
 */
function statPendingEntry(e, startedAt) {
  if (e[2] !== -1) return e;
  if (!isUnsafeNetworkPath(e[1])) {
    try {
      const st = statSync(e[1]);
      if (st.isFile() && st.mtimeMs < startedAt) return [e[0], e[1], st.size, Math.trunc(st.mtimeMs), Math.trunc(st.ctimeMs)];
    } catch { /* gone */ }
  }
  return [e[0], e[1], -2, -1, -1];
}

/** Stats `list` entries from `from` on until `deadline`: cheap next to probing, and it lets the probe order put the largest images first. */
function fillPendingStats(list, from, deadline, startedAt) {
  for (let i = from; i < list.length && Date.now() <= deadline; i++) list[i] = statPendingEntry(list[i], startedAt);
}

/** Width and height of the image a statted pending entry describes, through the session probe cache. */
function probeCached(cache, [fk, path, size, mtimeMs, ctimeMs]) {
  const hit = cache?.entries[fk];
  if (Array.isArray(hit) && hit[0] === size && hit[1] === mtimeMs && hit[2] === ctimeMs) return [hit[3] || 0, hit[4] || 0];
  const info = probeImageDims(path);
  const dims = [info?.width || 0, info?.height || 0];
  if (cache) {
    cache.entries[fk] = [size, mtimeMs, ctimeMs, ...dims];
    cache.dirty = true;
  }
  return dims;
}

/**
 * Oversized pre-existing media from the pre-command snapshot. Snapshot images are statted where the snapshot could not,
 * then header-probed in probe order (see orderForProbing) and kept when larger than `maxSide`. Images the time budget
 * left unprobed are returned as `unprobed` pending entries so Read-time lineage can finish the search. Videos are kept
 * for the video-proxy checks.
 */
function pickOversizedSnapshotSources(
  snapshotFiles,
  config,
  { budgetMs = SOURCE_PROBE_BUDGET_MS, cache = null, affinity = [], startedAt = Infinity } = {},
) {
  const deadline = Date.now() + budgetMs;
  const sources = [];
  const images = [];
  let videos = 0;
  for (const [fk, f] of Object.entries(snapshotFiles || {})) {
    if (!f || typeof f.path !== 'string') continue;
    if (VIDEO_EXT_RE.test(f.path)) {
      if (videos++ < 16) sources.push({ path: f.path, w: 0, h: 0 });
    } else if (IMAGE_EXT_RE.test(f.path)) {
      images.push([fk, f.path, f.size >= 0 ? f.size : -1, f.mtimeMs ?? -1, f.ctimeMs ?? -1]);
    }
  }
  fillPendingStats(images, 0, Date.now() + budgetMs / 2, startedAt);
  const unprobed = [];
  for (const entry of orderForProbing(images, affinity, (e) => e[1], (e) => e[2])) {
    if (Date.now() > deadline) {
      if (entry[2] !== -2) unprobed.push(entry);
      continue;
    }
    const e = statPendingEntry(entry, startedAt);
    if (e[2] < 0) continue;
    const [w, h] = probeCached(cache, e);
    if (w && h && Math.max(w, h) > config.maxSide) sources.push({ path: e[1], w, h, size: e[2], mtimeMs: e[3] });
  }
  return { sources, unprobed };
}

const NAMED_MEDIA_BUDGET_MS = 120;

/**
 * Oversized images among the named media entries (`[key, path, ...]`, from the command's scripts and data files) that
 * the snapshot did not list (outside the scanned dirs or past its limits). Only files that existed before the command
 * count as sources. Entries past the probe budget come back as `unprobed` pending entries.
 */
function namedOversizedSources(entries, known, startedAt, config) {
  const deadline = Date.now() + SOURCE_PROBE_BUDGET_MS / 3;
  const have = new Set(known.map((src) => pathKey(src.path)));
  const out = [];
  const unprobed = [];
  for (const e of entries) {
    const [k, p] = e;
    if (have.has(k) || !IMAGE_EXT_RE.test(p)) continue;
    have.add(k);
    if (out.length >= 16) break;
    if (Date.now() > deadline) {
      unprobed.push(e);
      continue;
    }
    if (!safeExistsSync(p)) continue;
    try {
      const st = statSync(p);
      if (!st.isFile() || st.mtimeMs >= startedAt) continue;
      const info = probeImageDims(p);
      if (info?.width && info?.height && Math.max(info.width, info.height) > config.maxSide) {
        out.push({ path: normPath(p), w: info.width, h: info.height, size: st.size, mtimeMs: Math.trunc(st.mtimeMs) });
      }
    } catch { /* unreadable */ }
  }
  return { sources: out, unprobed };
}

/**
 * Whether the snapshot may hold a source: a video, an image it could not stat, an image the probe cache does not show to
 * be at most maxSide, or a folder it could not finish listing.
 */
function snapshotMayHoldSources(snapshot, cache, config) {
  if (Array.isArray(snapshot?.truncatedDirs) && snapshot.truncatedDirs.length > 0) return true;
  for (const [fk, f] of Object.entries(snapshot?.files || {})) {
    if (!f || typeof f.path !== 'string') continue;
    if (VIDEO_EXT_RE.test(f.path)) return true;
    if (!IMAGE_EXT_RE.test(f.path)) continue;
    if (!(f.size >= 0)) return true;
    const hit = cache?.entries[fk];
    const known = Array.isArray(hit) && hit[0] === f.size && hit[1] === f.mtimeMs && hit[2] === f.ctimeMs;
    if (!known || Math.max(hit[3] || 0, hit[4] || 0) > config.maxSide) return true;
  }
  return false;
}

const PENDING_PROBE_BUDGET_MS = 1500;
const MAX_PENDING_FILES = 16;
const MAX_PENDING_ENTRIES = 50000;

/**
 * Saves what a command's PostToolUse could not finish in time: images not probed yet, folders the pre-command snapshot
 * could not finish listing, and data files (`data`, as `[path, offset]`) and data folders (`dataDirs`) whose named
 * media were not all looked up, with the folder their relative names start from (`base`). Returns the id its lineage
 * record refers to (also when saving failed: Read-time lineage then starts over from the record).
 */
function savePendingSources(sessionKey, stateDir, unprobed, startedAt, truncatedDirs, dataWork = null) {
  const dir = join(stateDir, 'sessions');
  const prefix = `${sessionKey}.pending-`;
  const keys = [...unprobed.map((u) => u[0]), ...truncatedDirs.map((d) => d[0]), ...(dataWork?.data || []).map((d) => d[0])];
  const id = `${Math.trunc(startedAt).toString(36)}-${createHash('sha1').update(keys.join('\n')).digest('hex').slice(0, 8)}`;
  try {
    atomicWriteJson(join(dir, `${prefix}${id}.json`), { files: unprobed, dirs: truncatedDirs, next: 0, ...(dataWork || {}) });
    const saved = readdirSync(dir).filter((f) => f.startsWith(prefix)).sort();
    for (const f of saved.slice(0, Math.max(0, saved.length - MAX_PENDING_FILES))) unlinkSync(join(dir, f));
  } catch { /* rebuilt from the record's folders when read */ }
  return id;
}

/** Images directly in `dir` as pending entries (sizes unknown yet); its subfolders, `depthLeft` levels down, go to `dirs`. */
function listPendingDir(dir, depthLeft, files, seen, dirs) {
  if (typeof dir !== 'string' || !dir || isUnsafeNetworkPath(dir)) return;
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  const dk = pathKey(dir);
  for (const ent of entries) {
    if (ent.isSymbolicLink()) continue;
    if (ent.isDirectory()) {
      const sub = join(dir, ent.name);
      if (depthLeft > 0 && !SKIP_SCAN_DIRS.has(ent.name.toLowerCase()) && !isSystemTreeDir(sub)) dirs.push([sub, depthLeft - 1]);
    } else if (ent.isFile() && IMAGE_EXT_RE.test(ent.name)) {
      const key = childPathKey(dk, ent.name);
      if (!seen.has(key)) {
        seen.add(key);
        files.push([key, normPath(join(dir, ent.name)), -1, -1, -1]);
      }
    }
  }
}

/**
 * Up to DATA_CHUNK_BYTES of a data file from `offset` as text (see decodeDataChunk), with where the next chunk starts;
 * null past its end. An archive or database is read whole, and `unopened` says why one could not be opened. `pre` is
 * what a parallel read already fetched: `[size, bytes from offset]`.
 */
function readDataChunk(path, offset, pre = null) {
  if (typeof path !== 'string' || !path || !(offset >= 0)) return null;
  // A link or a file the parallel read could not take is read here, after the full path check
  if (pre && pre[0] === -2) pre = null;
  if (!pre && isUnsafeNetworkPath(path)) return null;
  let size;
  let buf;
  if (pre) {
    [size, buf] = pre;
    if (!(size >= 0) || !buf) return null;
  } else {
    let fd;
    try {
      fd = openSync(path, 'r');
      size = fstatSync(fd).size;
      if (offset >= size) return null;
      buf = Buffer.allocUnsafe(Math.min(DATA_CHUNK_BYTES, size - offset));
      buf = buf.subarray(0, readSync(fd, buf, 0, buf.length, offset));
    } catch {
      return null;
    } finally {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch { /* closed */ }
      }
    }
  }
  if (offset >= size) return null;
  const eof = buf.length === 0 || offset + buf.length >= size;
  if (offset === 0) {
    const kind = dataKind(buf.subarray(0, 8192));
    if (kind === 'container' || kind === 'opaque') {
      let d;
      try {
        d =
          size > MAX_CONTAINER_BYTES
            ? { text: '', opaque: 'archive or database larger than visual-guard opens' }
            : decodeWholeDataFile(path, eof ? buf : readFileSync(path));
      } catch {
        return null;
      }
      return { text: d.text, unopened: d.opaque ? `${path} (${d.opaque})` : '', eof: true, next: size };
    }
  }
  // The next chunk starts a little before this one ends, so a name across the boundary is read whole
  return { text: decodeDataChunk(buf), unopened: '', eof, next: eof ? size : offset + buf.length - 1024 };
}

// Reads files on a worker thread, many at a time, while this thread waits: on Windows opening a file costs far more
// than reading a small one, and the thread pool overlaps the opens. One worker serves every batch of a hook run.
const PARALLEL_READ_SRC = `
const { parentPort, workerData } = require('node:worker_threads');
const { lstat, open } = require('node:fs/promises');
const { max, budget, flag, port } = workerData;
parentPort.on('message', async ({ items, deadline }) => {
  const out = new Array(items.length).fill(null);
  let next = 0;
  let total = 0;
  const one = async () => {
    while (next < items.length && total < budget && Date.now() < deadline) {
      const k = next++;
      let fh;
      try {
        const st = await lstat(items[k][0]);
        if (!st.isFile()) {
          out[k] = [-2, null];
          continue;
        }
        const size = st.size;
        fh = await open(items[k][0], 'r');
        const len = Math.max(0, Math.min(max, size - items[k][1]));
        total += len;
        const buf = Buffer.allocUnsafe(len);
        const { bytesRead } = len > 0 ? await fh.read(buf, 0, len, items[k][1]) : { bytesRead: 0 };
        out[k] = [size, buf.subarray(0, bytesRead)];
      } catch {
        out[k] = [-1, null];
      } finally {
        if (fh) await fh.close().catch(() => {});
      }
    }
  };
  await Promise.all(Array.from({ length: 32 }, one)).catch(() => {});
  port.postMessage(out);
  Atomics.store(flag, 0, 1);
  Atomics.notify(flag, 0);
});
`;
const PARALLEL_READ_MIN = 32;
const PARALLEL_READ_BYTES = 64 * 1024 * 1024;
let parallelReader = null;

/** `[size, bytes]` for each `[path, offset]` (null where it was not read before `deadline`), or null when no worker could run. */
function readFilesParallel(items, deadline) {
  try {
    if (!parallelReader) {
      const flag = new Int32Array(new SharedArrayBuffer(4));
      const { port1, port2 } = new MessageChannel();
      const worker = new Worker(PARALLEL_READ_SRC, {
        eval: true,
        workerData: { max: DATA_CHUNK_BYTES, budget: PARALLEL_READ_BYTES, flag, port: port2 },
        transferList: [port2],
      });
      worker.unref();
      port1.unref();
      parallelReader = { worker, port: port1, flag };
    }
    const { worker, port, flag } = parallelReader;
    Atomics.store(flag, 0, 0);
    worker.postMessage({ items, deadline });
    Atomics.wait(flag, 0, 0, Math.max(100, deadline - Date.now() + 500));
    const out = receiveMessageOnPort(port)?.message;
    if (!Array.isArray(out)) {
      // Stuck on a file: a new worker serves the next batch
      parallelReader = null;
      worker.terminate().catch(() => {});
      return null;
    }
    return out.map((r) => (r && r[1] ? [r[0], Buffer.from(r[1].buffer, r[1].byteOffset, r[1].length)] : r));
  } catch {
    parallelReader = null;
    return null;
  }
}

const dataQueueKey = (p) => (IS_WIN32 ? p.replace(/\\/g, '/').toLowerCase() : p);
// Entries of one folder listed per call at Read time (a larger folder resumes on the next call)
const PENDING_LIST_LIMIT = 50000;
const PENDING_READ_BATCH = 4096;

/**
 * Looks up the media named in the data files and folders a lineage record's command left unscanned, adding those whose
 * folder exists to `files` as pending images. Progress stays in `data` (cursor per file) and `dataDirs` (a folder's
 * cursor is the last name listed), and every call advances it by at least one folder and one file, however little
 * time is left. Files are read many at a time. Returns why a data file could not be opened ('' when all could be).
 */
function scanPendingData(work, files, deadline) {
  const seen = new Set(files.map((f) => f[0]));
  const queued = new Set(work.data.map((d) => dataQueueKey(d[0])));
  const localDirs = new Map();
  let unopened = '';
  for (let first = true; work.dataDirs.length > 0 && work.data.length < PENDING_READ_BATCH && (first || Date.now() <= deadline); first = false) {
    const { rest } = listDataDir(
      work.dataDirs.shift(),
      (p) => {
        const k = dataQueueKey(p);
        if (queued.has(k)) return;
        queued.add(k);
        work.data.push([p, 0]);
      },
      (sub) => work.dataDirs.push(sub),
      PENDING_LIST_LIMIT,
    );
    if (rest) work.dataDirs.unshift(rest);
  }
  for (let first = true; work.data.length > 0 && files.length < MAX_PENDING_ENTRIES && (first || Date.now() <= deadline); first = false) {
    const batch = work.data.slice(0, PENDING_READ_BATCH);
    // Only files in folders on a local disk are read in parallel (a link among them is read after its own check)
    const local = batch.length >= PARALLEL_READ_MIN && batch.every(([p]) => {
      const d = dirname(p);
      let ok = localDirs.get(d);
      if (ok === undefined) localDirs.set(d, (ok = !isUnsafeNetworkPath(d)));
      return ok;
    });
    const pre = local ? readFilesParallel(batch, deadline) : null;
    let done = 0;
    let partial = false;
    for (; done < batch.length; done++) {
      const [p, off] = batch[done];
      // The first file of a call gets time of its own (and is read here if the parallel read missed it), so a call
      // past its deadline still moves the queue on
      const own = first && done === 0;
      if (pre && !pre[done] && !own) break;
      const until = own ? Math.max(deadline, Date.now() + 500) : deadline;
      if (!own && Date.now() > until) break;
      const chunk = readDataChunk(p, off, pre?.[done] || null);
      if (!chunk) continue;
      if (chunk.unopened) unopened ||= chunk.unopened;
      const bases = [...(work.base ? [work.base] : []), dirname(p)];
      if (!addNamedMediaEntries(chunk.text, bases, until, files, seen)) break;
      // A file read in parts goes on from its next part
      if (!chunk.eof) {
        work.data[done] = [p, chunk.next];
        partial = true;
        break;
      }
    }
    work.data.splice(0, done);
    if (done < batch.length && !partial) break;
  }
  return unopened;
}

/** The data work of a pending state or a lineage record's copy of it, checked. */
function pendingDataWork(src) {
  const ok = src && typeof src === 'object';
  return {
    base: ok && typeof src.base === 'string' ? src.base : '',
    data: ok && Array.isArray(src.data) ? src.data.filter((d) => Array.isArray(d) && typeof d[0] === 'string').map((d) => [d[0], Number(d[1]) || 0]) : [],
    dataDirs: ok && Array.isArray(src.dataDirs) ? src.dataDirs.filter((d) => Array.isArray(d) && typeof d[0] === 'string') : [],
  };
}

/**
 * Read-time completion of a lineage record whose source search ran out of time. Data files and folders left unscanned
 * are scanned first (the media they name join the images to size), then folders the snapshot could not finish listing
 * are listed, then the images left are probed closest names to the file being read first, from where the last Read
 * stopped; the progress (cursors, stats, dimensions) is saved for the next Read, and images sized earlier are checked
 * against each file read. A state file that is gone is rebuilt from the record. Returns `{ source }`, or
 * `{ remaining }` with the count still unscanned or unsized: the gate stays shut until every image is sized or a larger
 * original turns up.
 */
function makePendingResolver(sessionKey, config) {
  let cache = null;
  return (record, readPath, fits) => {
    const file = join(config.stateDir, 'sessions', `${sessionKey}.pending-${record.pending}.json`);
    let state = null;
    try {
      state = JSON.parse(readFileSync(file, 'utf8'));
    } catch { /* evicted or never written */ }
    if (!state || !Array.isArray(state.files)) {
      const roots = Array.isArray(record.pendingDirs) ? record.pendingDirs.filter((d) => typeof d === 'string') : [];
      const rebuilt = pendingDataWork(record.pendingData);
      if (roots.length === 0 && rebuilt.data.length === 0 && rebuilt.dataDirs.length === 0) return null;
      state = { files: [], dirs: roots.map((d) => [d, isBroadRootDir(d) ? 0 : SCAN_MAX_DEPTH]), next: 0, ...rebuilt };
    }
    cache ??= loadProbeCache(sessionKey, config.stateDir);
    const startedAt = Number(record.startedAt) || 0;
    const deadline = Date.now() + PENDING_PROBE_BUDGET_MS;
    const files = state.files.filter(Array.isArray);
    const dirs = Array.isArray(state.dirs) ? state.dirs.filter((d) => Array.isArray(d) && typeof d[0] === 'string') : [];
    let next = Number.isInteger(state.next) ? Math.max(0, Math.min(state.next, files.length)) : 0;
    for (let i = 0; i < next; i++) {
      const [, path, , , , w, h] = files[i];
      if (w && h && Math.max(w, h) > config.maxSide && fits({ path, w, h })) return { source: { path, w, h } };
    }
    const work = pendingDataWork(state);
    let unopened = typeof state.unopened === 'string' ? state.unopened : '';
    if (work.data.length > 0 || work.dataDirs.length > 0) unopened ||= scanPendingData(work, files, Date.now() + (PENDING_PROBE_BUDGET_MS * 2) / 3);
    const dataLeft = work.data.length + work.dataDirs.length;
    if (dirs.length > 0) {
      const seen = new Set(files.map((f) => f[0]));
      while (dirs.length > 0 && files.length < MAX_PENDING_ENTRIES && Date.now() <= deadline) {
        const [dir, depthLeft] = dirs.shift();
        listPendingDir(dir, Number(depthLeft) || 0, files, seen, dirs);
      }
    }
    fillPendingStats(files, next, Date.now() + Math.max(0, deadline - Date.now()) / 2, startedAt);
    const list = files.slice(0, next).concat(orderForProbing(files.slice(next), [readPath], (it) => it[1], (it) => it[2]));
    let source = null;
    while (!source && next < list.length && Date.now() <= deadline) {
      const e = statPendingEntry(list[next], startedAt);
      const [w, h] = e[2] >= 0 ? probeCached(cache, e) : [0, 0];
      list[next++] = [e[0], e[1], e[2], e[3], e[4], w, h];
      if (w && h && Math.max(w, h) > config.maxSide && fits({ path: e[1], w, h })) source = { path: e[1], w, h };
    }
    // Once every image is sized only the oversized ones matter for later reads
    const done = next === list.length && dirs.length === 0 && dataLeft === 0;
    const kept = done ? list.filter((e) => Math.max(e[5] || 0, e[6] || 0) > config.maxSide) : list;
    try {
      atomicWriteJson(file, { files: kept, dirs, next: done ? kept.length : next, ...(dataLeft > 0 ? work : {}), ...(unopened ? { unopened } : {}) });
    } catch { /* redone by the next Read */ }
    saveProbeCache(cache);
    return source ? { source } : { remaining: list.length - next + dirs.length + dataLeft, unopened };
  };
}

const MAX_PROBE_CACHE_ENTRIES = 20000;

/** Image dimensions probed by earlier commands of a session, keyed by path and checked against size, mtime and ctime. */
function loadProbeCache(sessionKey, stateDir) {
  const path = join(stateDir, 'sessions', `${sessionKey}.probe.json`);
  let entries = {};
  try {
    const data = JSON.parse(readFileSync(path, 'utf8'));
    if (data && typeof data.entries === 'object' && data.entries) entries = data.entries;
  } catch { /* no cache yet */ }
  return { path, entries, dirty: false };
}

function saveProbeCache(cache) {
  if (!cache?.dirty) return;
  const keys = Object.keys(cache.entries);
  for (const k of keys.slice(0, Math.max(0, keys.length - MAX_PROBE_CACHE_ENTRIES))) delete cache.entries[k];
  try {
    atomicWriteJson(cache.path, { entries: cache.entries });
  } catch { /* non-fatal */ }
}

/**
 * Whether a file seen after the command was written by it. A file the pre-command snapshot never listed or could not
 * stat counts only when it was created or changed after the snapshot: ctime moves on every write and, unlike mtime,
 * cannot be set back with `utime`. A file this scan could not stat in time is left to Read-time lineage.
 */
function isWrittenSince(cur, prev, sinceMs) {
  if (!cur || !(cur.size >= 0)) return false;
  if (prev && prev.size >= 0) {
    return cur.size !== prev.size || cur.mtimeMs !== prev.mtimeMs || (cur.ctimeMs > 0 && prev.ctimeMs > 0 && cur.ctimeMs !== prev.ctimeMs);
  }
  return Math.max(cur.ctimeMs || 0, cur.mtimeMs || 0) >= sinceMs - timestampSlackMs(cur.mtimeMs || 0);
}

/**
 * Files the pre-command snapshot listed with timestamps inside the window's clock slack that the command left unchanged:
 * they existed before it started, so Read-time lineage must not take them for its outputs. Keyed by path, with the size
 * and mtime that identify the unchanged file.
 */
function recentUnchangedFiles(preFiles, postFiles, startedAt) {
  const out = {};
  let count = 0;
  for (const [fk, f] of Object.entries(preFiles || {})) {
    if (!f || typeof f.path !== 'string' || !(f.size >= 0)) continue;
    if (Math.max(f.ctimeMs || 0, f.mtimeMs || 0) < startedAt - timestampSlackMs(f.mtimeMs || 0)) continue;
    const cur = postFiles[fk];
    if (cur && isWrittenSince(cur, f, startedAt)) continue;
    out[pathKey(f.path)] = [f.size, f.mtimeMs];
    if (++count >= 256) break;
  }
  return out;
}

/** Sources kept for Read-time lineage: the largest per aspect ratio, largest first, so same-shaped siblings never crowd one out. */
function pickLineageSources(imageSources) {
  const byAspect = new Map();
  for (const s of imageSources) {
    const k = Math.round(Math.log(s.w / s.h) / 0.02);
    const cur = byAspect.get(k);
    if (!cur || s.w * s.h > cur.w * cur.h) byAspect.set(k, s);
  }
  return [...byAspect.values()]
    .sort((a, b) => b.w * b.h - a.w * a.h)
    .slice(0, MAX_LINEAGE_SOURCES)
    .map((s) => ({ path: s.path, w: s.w, h: s.h }));
}

function tempDirRoots() {
  const roots = [];
  const seen = new Set();
  for (const raw of [tmpdir(), process.env.TEMP, process.env.TMP, process.env.TMPDIR]) {
    if (!raw || typeof raw !== 'string') continue;
    const n = normPath(raw);
    if (!n || isUnsafeNetworkPath(n)) continue;
    const k = pathKey(n);
    if (seen.has(k)) continue;
    seen.add(k);
    roots.push(n);
  }
  return roots;
}

/** Media files written to the temp dir (top level, plus directories created there) since `sinceMs`. */
function scanTempDirMediaSince(sinceMs) {
  const out = [];
  const deadline = Date.now() + TEMP_SCAN_BUDGET_MS;
  let seenEntries = 0;
  const visit = (dir, depth) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (++seenEntries > MAX_TEMP_SCAN_ENTRIES || out.length >= 64 || Date.now() > deadline) return;
      if (ent.isSymbolicLink()) continue;
      const full = join(dir, ent.name);
      if (ent.isDirectory()) {
        if (depth > 0) continue;
        try {
          const st = statSync(full);
          if (Math.max(st.mtimeMs, st.ctimeMs) >= sinceMs) visit(full, depth + 1);
        } catch { /* ignore */ }
        continue;
      }
      if (!ent.isFile() || (!MEDIA_EXT_RE.test(ent.name) && !PDF_EXT_RE.test(ent.name))) continue;
      try {
        const st = statSync(full);
        if (Math.max(st.mtimeMs, st.ctimeMs) >= sinceMs) {
          const p = normPath(full);
          out.push({ path: p, key: pathKey(p) });
        }
      } catch { /* ignore */ }
    }
  };
  for (const root of tempDirRoots()) visit(root, 0);
  return out;
}

/**
 * Defense-in-depth: Detect when a non-visual-guard shell command produces a smaller media file
 * (or raster-image PDF wrapper) from an existing oversized/native media input (including renamed loop/subfolder outputs via
 * bounded BFS pre-command snapshot diff, command substitutions inside `visual-guard`, PowerShell encoded commands, task runners,
 * lavfi `movie=`, concat `list.txt`, and 2-hop image->video->smaller-video), while NEVER false-positiving on read-only inspection
 * (`Image.open(p).size`), `cp`, `git add`, `zip`, lossless 1:1 `ffmpeg crop`, or genuinely independent new captures/renders
 * (Playwright CLI, headless Chrome, PIL `Image.new` + `open("viewports.json")`)!
 */
function detectTaintedDownscaleOutputs(
  cmd,
  cwd,
  config,
  probeFn,
  { ledger = null, preSnapshot = null, background = false, probeCache = null, sessionKey = null } = {},
) {
  const result = { tainted: [], imageDerived: [] };
  if (!config.blockDownscaleCommands) return result;
  const str = String(cmd ?? '');
  if (!str.trim()) return result;
  const now = Date.now();
  const hasSnapshot = Boolean(preSnapshot && preSnapshot.files && typeof preSnapshot.files === 'object');
  const startedAt = (hasSnapshot && Number(preSnapshot.createdAt)) || now;
  const snapshotDirs = hasSnapshot && Array.isArray(preSnapshot.dirs) ? preSnapshot.dirs : [];
  const quickPost = snapshotDirs.length > 0 ? scanDirsMediaStats(snapshotDirs, { known: preSnapshot.files }) : {};
  // Nothing can have been downscaled when no media changed in the scanned dirs and none of the pre-existing media can be
  // a source: skip inspecting the command's scripts
  if (
    snapshotDirs.length > 0 &&
    !Object.entries(quickPost).some(([fk, cur]) => isWrittenSince(cur, preSnapshot.files[fk], startedAt)) &&
    !snapshotMayHoldSources(preSnapshot, probeCache, config)
  ) {
    return result;
  }
  const writtenPaths = [];
  // With no media written in the scanned dirs, sources only feed Read-time lineage, so probing gets a smaller budget;
  // files sharing a name with an output are probed first
  let preSources = null;
  const snapshotSources = () =>
    (preSources ??= pickOversizedSnapshotSources(preSnapshot.files, config, {
      budgetMs: writtenPaths.length > 0 ? SOURCE_PROBE_BUDGET_MS : SOURCE_PROBE_BUDGET_MS / 3,
      cache: probeCache,
      affinity: writtenPaths,
      startedAt,
    }));
  let effectiveCwd = cwd;
  const candidateEntries = []; // { path, seg, cwd, explicit }
  const activeWriteStages = [];
  const collectedScriptsInfo = collectExecutedScriptsForCmd(str, cwd);
  const { scripts: executedScripts, decodedPs, expandedRunnerCmds, hasUnresolvedLocalImports } = collectedScriptsInfo;

  const collectStageCandidates = (seg, baseCwd) => {
    activeWriteStages.push({ seg, cwd: baseCwd });
    const mediaPaths = extractPathsFromText(seg, { includeRelative: true, cwd: baseCwd, includePdf: true });
    for (const p of mediaPaths) {
      candidateEntries.push({ path: p, seg, cwd: baseCwd, explicit: true });
    }
    // Also include local raster media referenced by browser inputs (`chrome --screenshot ... view.html` / `home%2Epng`)
    const browserMedia = inspectBrowserInputForLocalMedia(seg, baseCwd);
    for (const mp of browserMedia.mediaPaths) {
      candidateEntries.push({ path: mp, seg, cwd: baseCwd, explicit: true });
    }
    // Also capture lavfi `movie=` and concat `list.txt` inputs for taint tracking
    if (/(?:^|[\s"'\\/])ffmpeg(?:\.exe)?(?:["'\s]|$)/i.test(seg)) {
      const isConcat = /(?:^|\s)-f\s+concat\b/i.test(seg);
      for (const rawIn of extractFfmpegInputTokens(seg)) {
        if (!rawIn || isUnsafeNetworkPath(rawIn, baseCwd)) continue;
        const absIn = normPath(rawIn, baseCwd);
        if (absIn && MEDIA_EXT_RE.test(absIn)) {
          candidateEntries.push({ path: absIn, seg, cwd: baseCwd, explicit: true });
        }
        if (isConcat || /\.(?:txt|ffconcat|lst|list)$/i.test(rawIn)) {
          for (const cp of extractConcatListPaths(rawIn, baseCwd)) {
            candidateEntries.push({ path: cp, seg, cwd: baseCwd, explicit: true });
          }
        }
      }
    }
  };

  const extraExpanded = [...decodedPs, ...expandedRunnerCmds];
  const expandedCmdStr = extraExpanded.length > 0 ? `${str}\n${extraExpanded.join('\n')}` : str;
  for (const pipeline of splitShellPipelines(expandedCmdStr)) {
    const nonCdStages = [];
    for (const seg of pipeline) {
      const cdDir = extractCdTarget(seg);
      if (cdDir) {
        if (!isUnsafeNetworkPath(cdDir, effectiveCwd)) effectiveCwd = normPath(cdDir, effectiveCwd);
        continue;
      }
      // Even when a stage invokes `visual-guard`, inspect any command substitutions (`$(...)`, backticks, `(...)`)
      const subs = extractCommandSubstitutions(seg);
      for (const subCmd of subs) {
        for (const subSeg of splitShellSegments(subCmd)) {
          if (!extractCdTarget(subSeg) && !isVisualGuardInvocationSegment(subSeg) && !isNonTransformSegment(subSeg)) {
            collectStageCandidates(subSeg, effectiveCwd);
          }
        }
      }
      if (isVisualGuardInvocationSegment(seg)) continue;
      nonCdStages.push(seg);
    }
    if (nonCdStages.length === 0) continue;
    // Skip pipelines whose every stage is purely read-only or non-transform (`ls`, `cp`, `git add`, `zip`, read-only `python -c`)
    if (nonCdStages.every((s) => isNonTransformSegment(s))) continue;

    for (const seg of nonCdStages) {
      if (isNonTransformSegment(seg)) continue;
      collectStageCandidates(seg, effectiveCwd);
    }
  }

  if (activeWriteStages.length === 0) return result;

  // Media files named literally in the executed scripts are explicit source candidates, so they count even when they
  // lie outside the scanned dirs or past the snapshot limits.
  // So do media files named in config/data files they read (`qc.json` -> "src": "D:/design/home.png").
  // A name counts once its folder exists, and each folder is looked up once, so thousands of names in missing folders
  // cannot crowd out the one that exists. Scripts and data files the time budget leaves unscanned, and data files the
  // collector deferred, are scanned at Read time before a write of this command is cleared.
  const namedEntries = [];
  const namedKeys = new Set();
  const dataLeft = (collectedScriptsInfo.dataDeferred || []).map(([p, off]) => [p, off]);
  const namedDeadline = Date.now() + NAMED_MEDIA_BUDGET_MS;
  for (const t of [...executedScripts, ...(collectedScriptsInfo.dataFiles || [])]) {
    const done = Date.now() <= namedDeadline && addNamedMediaEntries(t.content, [effectiveCwd, dirname(t.path)], namedDeadline, namedEntries, namedKeys);
    if (!done && dataLeft.length < MAX_DEFERRED_DATA) dataLeft.push([t.path, 0]);
  }
  let namedExplicit = 0;
  for (const e of namedEntries) {
    if (namedExplicit >= 64 || Date.now() > namedDeadline) break;
    if (!safeExistsSync(e[1])) continue;
    candidateEntries.push({ path: e[1], seg: str, cwd: effectiveCwd, explicit: true });
    namedExplicit++;
  }

  // Pure lossless 1:1 `ffmpeg crop` (including via `-filter_script:v` or 1:1 identity `geq=lum='lum(X,Y)'`)
  // produces a native 1:1 crop rather than a downscaled proxy -> NEVER taint its output!
  if (
    decodedPs.length === 0 &&
    activeWriteStages.every(({ seg, cwd: baseCwd }) => isPureLosslessFfmpegCropStage(seg, baseCwd, config, expandedCmdStr, ledger))
  ) {
    return result;
  }

  // Pre-command bounded BFS snapshot diff (catches arbitrary renamed & subfolder outputs like `v0.png`, `previews/home.png`,
  // `dist/previews/home.png` AND checks input-read lineage so genuine new captures next to `desktop.png` are NEVER false-tainted!)
  let writtenKeys = null;
  let allowSnapshotInputInference = true;
  if (preSnapshot && preSnapshot.files && typeof preSnapshot.files === 'object') {
    const postDirs = new Set([...(Array.isArray(preSnapshot.dirs) ? preSnapshot.dirs : []), ...collectCmdSearchDirs(str, effectiveCwd, collectedScriptsInfo)]);
    const snapshotDirKeys = new Set(snapshotDirs.map((d) => pathKey(d)));
    const postFiles = { ...quickPost, ...scanDirsMediaStats([...postDirs].filter((d) => !snapshotDirKeys.has(pathKey(d)))) };
    writtenKeys = new Set();
    for (const [fk, cur] of Object.entries(postFiles)) {
      if (isWrittenSince(cur, preSnapshot.files[fk], startedAt)) {
        writtenKeys.add(fk);
        writtenPaths.push(cur.path);
        candidateEntries.push({ path: cur.path, seg: str, cwd: effectiveCwd, explicit: false });
      }
    }

    // Only treat unrelated pre-existing snapshot files as potential source inputs when the command/script
    // actually has the capability to read existing media (never for pure lavfi, Playwright/Chrome web captures, or Image.new + open("viewports.json")!).
    const readLevel = mediaReadLevel(activeWriteStages, executedScripts, decodedPs, preSnapshot.files, {
      hasUnresolvedLocalImports,
      maxSide: config.maxSide,
      runnerSegs: collectedScriptsInfo.runnerSegs,
      cmdText: expandedCmdStr,
    });
    allowSnapshotInputInference = readLevel > 0;
    if (allowSnapshotInputInference) {
      const { sources, unprobed: snapshotUnprobed } = snapshotSources();
      const named = namedOversizedSources(namedEntries, sources, startedAt, config);
      const unprobed = [...snapshotUnprobed, ...named.unprobed];
      const dataWork = { base: effectiveCwd, data: dataLeft, dataDirs: collectedScriptsInfo.dataDeferredDirs || [] };
      const dataPending = dataWork.data.length > 0 || dataWork.dataDirs.length > 0;
      for (const src of sources) candidateEntries.push({ path: src.path, seg: str, cwd: effectiveCwd, explicit: false, known: src.w > 0 ? src : null });
      const imageSources = [
        ...sources.filter((src) => src.w > 0 && src.h > 0),
        ...named.sources,
      ];
      const truncatedDirs = Array.isArray(preSnapshot.truncatedDirs) ? preSnapshot.truncatedDirs.filter((d) => Array.isArray(d) && typeof d[0] === 'string') : [];
      const pending =
        (unprobed.length > 0 || truncatedDirs.length > 0 || dataPending) && sessionKey
          ? savePendingSources(sessionKey, config.stateDir, unprobed, startedAt, truncatedDirs, dataWork)
          : null;
      const strict = Boolean(hasUnresolvedLocalImports || collectedScriptsInfo.opaqueDynamic);
      const readsMedia = strict || readLevel === 2;
      // A data file that could not be opened may name the image this command reads: what it writes cannot be cleared
      const unopened = readsMedia ? (collectedScriptsInfo.dataOpaque || [])[0] : null;
      if (imageSources.length > 0 || pending || unopened) {
        // Outputs written to the temp dir are outside the scanned dirs: pick them up when the code refers to the temp
        // dir or could not be fully inspected.
        const codeText = [str, ...extraExpanded, ...executedScripts.map((sc) => sc.content)].join('\n');
        if (strict || TEMP_DIR_REF_RE.test(codeText)) {
          for (const tf of scanTempDirMediaSince(startedAt - 100)) {
            if (writtenKeys.has(tf.key)) continue;
            writtenKeys.add(tf.key);
            candidateEntries.push({ path: tf.path, seg: str, cwd: effectiveCwd, explicit: false });
          }
        }
        // Lets a later Read recognise a proxy this command wrote anywhere else (checked against these sources). A
        // command that reads media matches outputs of any smaller shape. While one that visibly works on images runs
        // in the background its window stays open: PostToolUse fires at launch, before it writes anything.
        // A background or detached job writes after PostToolUse fires at its launch, so its window stays open while it
        // may still write: not for servers and watchers, nor for code with no file-writing or process-launching call.
        const runnerSegs = collectedScriptsInfo.runnerSegs;
        const codePieces = [
          ...activeWriteStages
            .filter((st) => !runnerSegs.has(st.seg.trim()))
            .map((st) => {
              // A static server runs no project code; an app server's code is among the inspected scripts
              const server = classifyServerStage(st.seg, st.cwd, expandedCmdStr);
              if (server?.kind === 'static' || (server?.kind === 'app' && !server.unresolved)) return null;
              const interp = classifyPipeInterpreter(st.seg);
              const inline = /\s(?:-c|-e|--eval|-Command)\s+/i.test(st.seg);
              if (interp === 'python' || interp === 'js') {
                if (inline) return { code: st.seg, runtime: interp };
                // A launcher of an inspected script (`nohup python job.py &`): the script is a piece of its own
                if (executedScripts.some((sc) => stageRunsScript(st.seg, sc.path))) return null;
              }
              return { code: st.seg, runtime: 'shell' };
            })
            .filter(Boolean),
          ...executedScripts.map((sc) => ({ code: sc.content, runtime: sc.runtime })),
        ];
        const detached = background || collectedScriptsInfo.background;
        const openEnded = detached && (strict || backgroundMayWriteMedia(codePieces));
        result.mediaCommand = {
          startedAt,
          endedAt: openEnded ? null : now,
          strict: readsMedia,
          sources: pickLineageSources(imageSources),
          preexisting: recentUnchangedFiles(preSnapshot.files, postFiles, startedAt),
          ...(pending ? { pending, pendingDirs: snapshotDirs } : {}),
          ...(pending && dataPending ? { pendingData: { base: dataWork.base, data: dataWork.data.slice(0, 64), dataDirs: dataWork.dataDirs.slice(0, 64) } } : {}),
          ...(unopened ? { unopenedData: `${unopened.path} (${unopened.why})` } : {}),
        };
      }
    }
    // If preSnapshot is available and literally ZERO media files were created or modified, nothing was downscaled!
    if (writtenKeys.size === 0) return result;
  } else if (candidateEntries.length < 2) {
    // Standalone PostToolUse fallback (no PreToolUse snapshot): loop/glob candidates
    const loopRes = extractLoopGlobCandidates(expandedCmdStr, effectiveCwd);
    for (const p of [...loopRes.matchedSources, ...loopRes.derivedOutputs]) {
      candidateEntries.push({ path: p, seg: str, cwd: effectiveCwd, explicit: true });
    }
  }

  if (candidateEntries.length < 2) return result;

  const probed = [];
  const probedByKey = new Map();
  for (const item of candidateEntries) {
    if (isUnsafeNetworkPath(item.path)) continue;
    const pk = pathKey(item.path);
    const existing = probedByKey.get(pk);
    if (existing) {
      if (item.explicit) existing.explicit = true;
      continue;
    }
    // Snapshot sources were header-probed already (and still count if the command deleted them afterwards)
    let info = item.known ? { width: item.known.w, height: item.known.h } : null;
    let st = item.known ? { size: item.known.size || 0, mtimeMs: item.known.mtimeMs || 0 } : null;
    if (!info) {
      if (!safeExistsSync(item.path)) continue;
      try {
        st = statSync(item.path);
        if (!st.isFile()) continue;
      } catch {
        continue;
      }
      info = PDF_EXT_RE.test(item.path) ? probePdfImageWrapper(item.path) : probeFn(item.path);
      if (!info) continue;
      if (PDF_EXT_RE.test(item.path)) {
        if (!info.hasRasterImage && !info.scanTruncated) continue;
      } else if (!info.width || !info.height) {
        continue;
      }
    }
    const entry = {
      path: item.path,
      key: pk,
      info,
      size: st.size,
      mtimeMs: st.mtimeMs,
      seg: item.seg,
      cwd: item.cwd,
      explicit: Boolean(item.explicit),
      stem: basename(item.path, extname(item.path)).toLowerCase(),
    };
    probedByKey.set(pk, entry);
    probed.push(entry);
  }
  if (probed.length < 2) return result;

  const imageDerivedMap = ledger?.imageDerivedMedia || {};
  const largeImages = probed.filter((x) => IMAGE_EXT_RE.test(x.path) && Math.max(x.info.width, x.info.height) > config.maxSide);
  const pickBestImageSource = (cand) => {
    const smaller = largeImages.filter(
      (s) =>
        s.key !== cand.key &&
        cand.info.width <= s.info.width &&
        cand.info.height <= s.info.height &&
        (cand.info.width < s.info.width || cand.info.height < s.info.height) &&
        cand.info.width * cand.info.height < s.info.width * s.info.height,
    );
    if (smaller.length === 0) return null;
    // Prefer explicitly referenced source, then matching filename/stem (e.g. previews/home.png -> shots/home.png), then any
    const explicitHit = smaller.find((s) => s.explicit);
    if (explicitHit) return explicitHit;
    const stemHit = smaller.find(
      (s) => s.stem === cand.stem || (s.stem.length >= 2 && cand.stem.includes(s.stem)),
    );
    if (stemHit) return stemHit;
    return smaller[0];
  };
  const derivedLargeVideos = probed
    .filter((x) => VIDEO_EXT_RE.test(x.path) && imageDerivedMap[x.key])
    .map((x) => {
      const rec = imageDerivedMap[x.key];
      return {
        ...x,
        origSourcePath: rec.sourcePath || x.path,
        origSourceW: Math.max(rec.sourceW || 0, x.info.width),
        origSourceH: Math.max(rec.sourceH || 0, x.info.height),
      };
    });
  const largeVideos = probed.filter((x) => VIDEO_EXT_RE.test(x.path) && Math.min(x.info.width, x.info.height) >= config.minVideoShortSide);

  for (const cand of probed) {
    if (!isInScope(cand.path, config)) continue;
    if (writtenKeys !== null) {
      if (!writtenKeys.has(cand.key)) continue;
    } else if (cand.mtimeMs < now - 120_000) {
      continue;
    }
    if (findManifestForTile(cand.path)) continue;

    if (PDF_EXT_RE.test(cand.path)) {
      if ((cand.info?.hasRasterImage || cand.info?.scanTruncated) && largeImages.length > 0) {
        const src = largeImages.find((s) => s.explicit) || largeImages[0];
        let sha = null;
        if (cand.size <= MAX_TAINT_HASH_BYTES) {
          try { sha = sha256File(cand.path); } catch { /* ignore */ }
        }
        result.tainted.push({
          key: cand.key,
          record: {
            path: cand.path,
            size: cand.size,
            sha256: sha,
            sourcePath: src.path,
            sourceW: src.info.width,
            sourceH: src.info.height,
            outW: cand.info.width,
            outH: cand.info.height,
            detectedAt: now,
          },
        });
      }
    } else if (IMAGE_EXT_RE.test(cand.path)) {
      // Static-image downscales NEVER get video-only poster/gif exemptions!
      if (isBenignAssetPath(cand.path, config, { isVideoInput: false })) continue;
      const src = pickBestImageSource(cand);
      if (src) {
        let sha = null;
        if (cand.size <= MAX_TAINT_HASH_BYTES) {
          try { sha = sha256File(cand.path); } catch { /* ignore */ }
        }
        result.tainted.push({
          key: cand.key,
          record: {
            path: cand.path,
            size: cand.size,
            sha256: sha,
            sourcePath: src.path,
            sourceW: src.info.width,
            sourceH: src.info.height,
            outW: cand.info.width,
            outH: cand.info.height,
            detectedAt: now,
          },
        });
      }
    } else if (VIDEO_EXT_RE.test(cand.path)) {
      // 1. Direct oversized image -> smaller video (e.g. 4K PNG -> 1080p MP4)
      const imgSrc = largeImages.find(
        (s) =>
          s.key !== cand.key &&
          cand.info.width <= s.info.width &&
          cand.info.height <= s.info.height &&
          (cand.info.width < s.info.width || cand.info.height < s.info.height) &&
          cand.info.width * cand.info.height < s.info.width * s.info.height,
      );
      // 2. Two-hop lineage: oversized image -> same-size full.mp4 -> smaller 1080p mid2.mp4
      const derivedSrc = !imgSrc
        ? derivedLargeVideos.find(
            (s) =>
              s.key !== cand.key &&
              cand.info.width <= s.origSourceW &&
              cand.info.height <= s.origSourceH &&
              (cand.info.width < s.origSourceW || cand.info.height < s.origSourceH) &&
              cand.info.width * cand.info.height < s.origSourceW * s.origSourceH,
          )
        : null;
      // 3. Native video -> low-res video
      const vidSrc =
        !imgSrc && !derivedSrc && Math.min(cand.info.width, cand.info.height) < config.minVideoShortSide
          ? largeVideos.find(
              (s) => s.key !== cand.key && Math.min(cand.info.width, cand.info.height) < Math.min(s.info.width, s.info.height),
            )
          : null;

      const src = imgSrc || derivedSrc || vidSrc;
      if (src) {
        if (isBenignAssetPath(cand.path, config, { isVideoInput: Boolean(vidSrc) })) continue;
        let sha = null;
        if (cand.size <= MAX_TAINT_HASH_BYTES) {
          try { sha = sha256File(cand.path); } catch { /* ignore */ }
        }
        result.tainted.push({
          key: cand.key,
          record: {
            path: cand.path,
            size: cand.size,
            sha256: sha,
            sourcePath: derivedSrc ? derivedSrc.origSourcePath : src.path,
            sourceW: derivedSrc ? derivedSrc.origSourceW : src.info.width,
            sourceH: derivedSrc ? derivedSrc.origSourceH : src.info.height,
            outW: cand.info.width,
            outH: cand.info.height,
            detectedAt: now,
          },
        });
      } else {
        // Record Hop 1 lineage: oversized image -> same-size/larger video (e.g. 4K PNG -> 4K full.mp4)
        // so a subsequent Hop 2 scale (4K full.mp4 -> 1080p mid2.mp4) is blocked & tainted!
        const sameSizeImg = largeImages.find((s) => s.key !== cand.key);
        if (sameSizeImg) {
          result.imageDerived.push({
            key: cand.key,
            record: {
              path: cand.path,
              sourcePath: sameSizeImg.path,
              sourceW: sameSizeImg.info.width,
              sourceH: sameSizeImg.info.height,
              outW: cand.info.width,
              outH: cand.info.height,
              detectedAt: now,
            },
          });
        }
      }
    }
  }
  return result;
}

/** Extract manifest paths from either plain-text `MANIFEST=...` OR JSON (`--json`) stdout output. */
function extractManifestsFromOutput(outputStr, cwd, stateDir = null) {
  const out = [];
  const seen = new Set();
  const str = String(outputStr ?? '');
  if (!str.trim()) return out;

  const tryAdd = (rawPath) => {
    if (typeof rawPath !== 'string' || !rawPath.trim() || isUnsafeNetworkPath(rawPath, cwd)) return;
    const candidate = normPath(rawPath.trim(), cwd);
    const valid = validateManifestFile(candidate, stateDir);
    if (valid) {
      const k = pathKey(valid.manifestPath);
      if (!seen.has(k)) {
        seen.add(k);
        out.push(valid);
      }
    }
  };

  const plainRe = /MANIFEST=([^\r\n]+)/g;
  let m;
  while ((m = plainRe.exec(str)) !== null) {
    tryAdd(m[1]);
  }

  // Handle `visual-guard slice ... --json` / `visual-guard frames ... --json`
  const trimmed = str.trim();
  if (trimmed.startsWith('{') && trimmed.includes('"manifestPath"')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed.manifestPath === 'string') {
        tryAdd(parsed.manifestPath);
      }
    } catch { /* fall through to regex */ }
  }
  const jsonFieldRe = /"manifestPath"\s*:\s*"((?:[^"\\]|\\.)+)"/g;
  while ((m = jsonFieldRe.exec(str)) !== null) {
    try {
      tryAdd(JSON.parse(`"${m[1]}"`));
    } catch { /* ignore */ }
  }

  return out;
}

export function recordVerifiedRead(
  ledger,
  filePath,
  atMs,
  config,
  { probeFn = probeMedia, sessionKey = null, fromTranscript = false } = {},
) {
  if (typeof filePath !== 'string' || !filePath.trim() || isUnsafeNetworkPath(filePath)) return false;
  const n = normPath(filePath);
  if (!MEDIA_EXT_RE.test(n) || !safeExistsSync(n)) return false;

  // Never record blocked files (oversized un-sliced images, contact sheets, low-res videos, tainted proxies) as verified
  if (checkReadFile(n, config, { probeFn, ledger })) return false;

  const info = probeFn(n);
  if (VIDEO_EXT_RE.test(n) && info && Math.min(info.width, info.height) < config.minVideoShortSide) {
    return false;
  }

  const key = pathKey(n);
  const existing = ledger?.verified?.[key];
  const tileMembership = findManifestForTile(n);

  // Transcript replay cannot prove a past read saw the CURRENT file bytes unless its timestamp is
  // explicitly present and strictly at/after the current file's mtime and manifest slice timestamp.
  if (fromTranscript) {
    if (typeof atMs !== 'number' || !Number.isFinite(atMs)) return false;
    if (existing && atMs <= (existing.verifiedAt || 0)) return false;
    let diskMtimeMs = 0;
    try { diskMtimeMs = Math.floor(statSync(n).mtimeMs); } catch { return false; }
    if (atMs < diskMtimeMs) return false;
    if (tileMembership) {
      const sliceTs = Math.max(
        Date.parse(tileMembership.source?.slicedAt || '') || 0,
        Date.parse(tileMembership.data?.createdAt || '') || 0,
      );
      if (sliceTs > 0 && atMs < sliceTs) return false;
    }
  }

  let tileHash = null;
  if (tileMembership) {
    try { tileHash = sha256File(n); } catch { /* ignore */ }
    if (tileMembership.tile.sha256 && tileHash && tileHash !== tileMembership.tile.sha256) {
      return false;
    }
    const mk = pathKey(tileMembership.manifestPath);
    const prevManifest = ledger.manifests[mk];
    const authRec = validateManifestFile(tileMembership.manifestPath, config.stateDir);
    const mRec = {
      manifestPath: tileMembership.manifestPath,
      sources: prevManifest?.sources || authRec?.sources || extractSourcesFromManifestData(tileMembership.data),
      sourceSnapshots: prevManifest?.sourceSnapshots || authRec?.sourceSnapshots || extractSourceSnapshots(tileMembership.data),
      ...(prevManifest?.manifestSha256 || authRec?.manifestSha256
        ? { manifestSha256: prevManifest?.manifestSha256 || authRec?.manifestSha256 }
        : {}),
      registeredAt: prevManifest?.registeredAt || atMs || Date.now(),
    };
    ledger.manifests[mk] = mRec;
    if (sessionKey) appendLedgerEvent(sessionKey, { type: 'manifest', key: mk, record: mRec }, config.stateDir);
  }

  const rec = {
    path: n,
    width: info?.width ?? 0,
    height: info?.height ?? 0,
    duration: info?.duration ?? 0,
    sha256: tileHash,
    nativeOk: true,
    verifiedAt: atMs || Date.now(),
  };
  ledger.verified[key] = rec;
  if (sessionKey) appendLedgerEvent(sessionKey, { type: 'read', key, record: rec }, config.stateDir);
  return true;
}

function detectHarness(input, forcedHarness = 'auto') {
  if (forcedHarness && forcedHarness !== 'auto') return forcedHarness;
  if (input.hookEventName || input.toolCall) return 'antigravity';
  if ('turn_id' in input) return 'codex';
  return 'claude';
}

function extractReadFilePath(toolName, args, isAgy) {
  if (isAgy) return args.Path || args.file_path || args.path || '';
  if (toolName === 'view_image') return args.path || args.file_path || args.image_path || '';
  return args.file_path || args.path || args.Path || '';
}

export function handleHookPayload(input, config, { harness: forcedHarness = 'auto', probeFn = probeMedia } = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { code: 0 };
  }

  const harness = detectHarness(input, forcedHarness);
  const isAgy = harness === 'antigravity';
  const isCodex = harness === 'codex';
  const failOpen = () => (isAgy ? { stdout: JSON.stringify({ decision: 'allow' }), code: 0 } : { code: 0 });

  try {
    return withPathSafetyCache(() => handleHookPayloadInner(input, config, { harness, isAgy, isCodex, probeFn }));
  } catch {
    return failOpen();
  }
}

function handleHookPayloadInner(input, config, { isAgy, isCodex, probeFn }) {
  const event = input.hookEventName || input.hook_event_name || '';
  const cwd = typeof input.cwd === 'string' && input.cwd.trim() ? input.cwd : process.cwd();
  const sessionKey = getSessionKey(input);

  // ---------------- PRE TOOL USE ----------------
  if (event === 'PreToolUse') {
    const toolName = isAgy ? input.toolCall?.name : input.tool_name;
    const rawArgs = isAgy ? input.toolCall?.args : input.tool_input;
    const args = rawArgs && typeof rawArgs === 'object' ? rawArgs : {};
    let hit = null;
    let blockedMediaPath = null;

    if (toolName === 'run_command' || toolName === 'Bash' || toolName === 'PowerShell' || toolName === 'Shell') {
      const cmd = isAgy ? args.CommandLine : (args.command ?? args.CommandLine);
      const ledger = loadLedger(sessionKey, config.stateDir);
      const collectOut = {
        scripts: [],
        seenScripts: new Set(),
        decodedPs: [],
        expandedRunnerCmds: [],
        extraDirs: [],
        hasUnresolvedLocalImports: false,
      };
      hit = checkCommand(cmd, config, { cwd, ledger, collectOut });
      if (!hit && config.blockDownscaleCommands) {
        capturePreCommandSnapshot(sessionKey, cmd, cwd, config.stateDir, collectOut);
      }
    } else if (toolName === 'read_file' || toolName === 'Read' || toolName === 'view_image') {
      const rawFp = extractReadFilePath(toolName, args, isAgy);
      const rawClean = typeof rawFp === 'string' ? rawFp.trim().replace(/::\$DATA$/i, '') : '';
      const isMediaOrPdf = Boolean(rawClean && (MEDIA_EXT_RE.test(rawClean) || PDF_EXT_RE.test(rawClean)));
      if (rawClean && isOpaqueWinDevicePath(rawFp) && isMediaOrPdf) {
        hit = {
          rule: 'unsafe-device-path-read',
          reason: `Reading media via opaque Windows device-namespace path "${rawFp}" is blocked. Use a normal local path and slice with \`visual-guard slice\` if oversized.`,
        };
      } else if (rawClean && !isNetworkUncPath(rawFp)) {
        const netSafety = inspectPathNetworkSafety(rawFp, { cwd, maxHops: 32, maxSteps: 512 });
        if (netSafety.status === 'depth_exceeded' && isMediaOrPdf) {
          const fpDeep = normPath(rawFp, cwd);
          hit = {
            rule: 'unsafe-deep-path-read',
            reason:
              `Reading media via an excessively deep path or symlink chain ("${basename(fpDeep || rawClean)}") is blocked for safety. ` +
              `Access the file via a direct local path and slice with \`visual-guard slice\` if oversized.`,
          };
          if (fpDeep) blockedMediaPath = fpDeep;
        } else if (netSafety.status === 'safe') {
          const fp = normPath(rawFp, cwd);
          const ledger = fp ? loadLedger(sessionKey, config.stateDir) : null;
          hit = checkReadFile(fp, config, { probeFn, ledger, resolvePending: makePendingResolver(sessionKey, config) });
          if (hit && fp && safeExistsSync(fp)) blockedMediaPath = fp;
          // A read denied only because its lineage search had not finished is cleared once a later read is allowed
          if (!hit && fp && ledger?.blockedMedia[pathKey(fp)]?.pending) {
            appendLedgerEvent(sessionKey, { type: 'blocked_cleared', key: pathKey(fp) }, config.stateDir);
          }
        }
      }
    } else if (toolName === 'invoke_subagent' || toolName === 'Agent') {
      const prompt = isAgy ? args.Prompt : (args.prompt || args.description);
      hit = checkSubagentPrompt(prompt, config, { cwd });
    }

    if (!hit) {
      return isAgy ? { stdout: JSON.stringify({ decision: 'allow' }), code: 0 } : { code: 0 };
    }

    // Record blocked media in append-only session ledger so Stop gate catches "blocked -> never sliced -> signed off anyway"
    if (blockedMediaPath) {
      appendLedgerEvent(
        sessionKey,
        {
          type: 'blocked',
          key: pathKey(blockedMediaPath),
          record: {
            path: blockedMediaPath,
            rule: hit.rule,
            ...(hit.sourcePath ? { sourcePath: hit.sourcePath } : {}),
            ...(hit.transient ? { pending: true } : {}),
            blockedAt: Date.now(),
          },
        },
        config.stateDir,
      );
    }

    const reason = `[visual-guard:${hit.rule}] ${hit.reason}`;
    if (isAgy) {
      return { stdout: JSON.stringify({ decision: 'deny', reason }), code: 0 };
    }
    if (isCodex) {
      return {
        stdout: JSON.stringify({
          hookSpecificOutput: {
            hookEventName: 'PreToolUse',
            permissionDecision: 'deny',
            permissionDecisionReason: reason,
          },
        }),
        code: 0,
      };
    }
    return { stderr: reason, code: 2 };
  }

  // ---------------- POST TOOL USE ----------------
  if (event === 'PostToolUse') {
    const toolName = isAgy ? input.toolCall?.name : input.tool_name;
    const rawArgs = isAgy ? input.toolCall?.args : input.tool_input;
    const args = rawArgs && typeof rawArgs === 'object' ? rawArgs : {};
    const failed = Boolean(input.error || input.tool_response?.is_error || input.toolResult?.is_error);

    if (!failed) {
      const ledger = loadLedger(sessionKey, config.stateDir);

      if (toolName === 'read_file' || toolName === 'Read' || toolName === 'view_image') {
        const rawFp = extractReadFilePath(toolName, args, isAgy);
        if (typeof rawFp === 'string' && rawFp.trim() && !isUnsafeNetworkPath(rawFp, cwd)) {
          const fp = normPath(rawFp, cwd);
          // Append-only atomic event: zero lost updates under 20+ concurrent Read calls!
          recordVerifiedRead(ledger, fp, Date.now(), config, { probeFn, sessionKey });
        }
      } else if (toolName === 'run_command' || toolName === 'Bash' || toolName === 'PowerShell' || toolName === 'Shell') {
        const cmd = isAgy ? args.CommandLine : (args.command ?? args.CommandLine);
        const outputStr =
          typeof input.tool_response === 'string'
            ? input.tool_response
            : String(input.tool_response?.stdout || input.tool_response?.output || input.toolResult?.output || '');
        const extraStateDirs = extractCmdStateDirs(cmd, cwd);
        const allStateDirs = [config.stateDir, ...extraStateDirs];
        const discovered = [
          ...extractManifestsFromCommand(cmd, cwd, config.stateDir),
          ...extractManifestsFromOutput(outputStr, cwd, allStateDirs),
        ];
        const registered = new Set();
        for (const item of discovered) {
          const mk = pathKey(item.manifestPath);
          if (registered.has(mk)) continue;
          registered.add(mk);
          appendLedgerEvent(
            sessionKey,
            {
              type: 'manifest',
              key: mk,
              record: {
                manifestPath: item.manifestPath,
                sources: item.sources,
                sourceSnapshots: item.sourceSnapshots,
                ...(item.manifestSha256 ? { manifestSha256: item.manifestSha256 } : {}),
                authoritative: true,
                registeredAt: Date.now(),
              },
            },
            config.stateDir,
          );
        }

        // Defense-in-depth: taint any downscaled media file & record 2-hop image->video lineage
        const preSnapshot = consumePreCommandSnapshot(sessionKey, cmd, config.stateDir);
        const background = args.run_in_background === true || isBackgroundCommand(cmd);
        const probeCache = preSnapshot ? loadProbeCache(sessionKey, config.stateDir) : null;
        const taintRes = detectTaintedDownscaleOutputs(cmd, cwd, config, probeFn, { ledger, preSnapshot, background, probeCache, sessionKey });
        saveProbeCache(probeCache);
        for (const tainted of taintRes.tainted) {
          appendLedgerEvent(
            sessionKey,
            { type: 'tainted_proxy', key: tainted.key, record: tainted.record },
            config.stateDir,
          );
        }
        for (const derived of taintRes.imageDerived) {
          appendLedgerEvent(
            sessionKey,
            { type: 'image_derived', key: derived.key, record: derived.record },
            config.stateDir,
          );
        }
        if (taintRes.mediaCommand) {
          appendLedgerEvent(sessionKey, { type: 'media_cmd', record: taintRes.mediaCommand }, config.stateDir);
        }
      }
    }
    return isAgy ? { stdout: JSON.stringify({}), code: 0 } : { code: 0 };
  }

  // ---------------- STOP GATE ----------------
  if (event === 'Stop') {
    if (isAgy && input.terminationReason && input.terminationReason !== 'NO_TOOL_CALL') {
      return { stdout: JSON.stringify({ decision: 'allow' }), code: 0 };
    }

    const ledger = loadLedger(sessionKey, config.stateDir);
    const tPath = input.transcriptPath || input.transcript_path;
    const parsed = parseTranscript(tPath, cwd);

    for (const r of parsed.readPaths) {
      if (typeof r.at === 'number' && Number.isFinite(r.at)) {
        const existing = ledger.verified[pathKey(r.path)];
        if (!existing || r.at > (existing.verifiedAt || 0)) {
          recordVerifiedRead(ledger, r.path, r.at, config, { probeFn, sessionKey, fromTranscript: true });
        }
      }
      const maybeManifest = !isUnsafeNetworkPath(r.path) ? readManifestIfPresent(dirname(r.path)) : null;
      if (maybeManifest) {
        const mk = pathKey(maybeManifest.manifestPath);
        if (!ledger.manifests[mk]) {
          const authRec = validateManifestFile(maybeManifest.manifestPath, config.stateDir);
          const mRec = {
            manifestPath: maybeManifest.manifestPath,
            sources: authRec?.sources || extractSourcesFromManifestData(maybeManifest.data),
            sourceSnapshots: authRec?.sourceSnapshots || extractSourceSnapshots(maybeManifest.data),
            ...(authRec?.manifestSha256 ? { manifestSha256: authRec.manifestSha256 } : {}),
            registeredAt: r.at || Date.now(),
          };
          ledger.manifests[mk] = mRec;
          appendLedgerEvent(sessionKey, { type: 'manifest', key: mk, record: mRec }, config.stateDir);
        }
      }
    }

    const replyText = input.last_assistant_message ?? parsed.lastReply ?? '';
    const gate = evaluateStopGate({
      replyText,
      turnRepliesText: parsed.turnRepliesText || '',
      ledger,
      config,
      cwd,
      probeFn,
    });

    if (!gate.block) {
      if (ledger.stopBlockCount > 0) {
        appendLedgerEvent(sessionKey, { type: 'stop_reset' }, config.stateDir);
      }
      if (
        (Array.isArray(gate.verifiedManifestKeys) && gate.verifiedManifestKeys.length > 0) ||
        (Array.isArray(gate.verifiedSources) && gate.verifiedSources.length > 0)
      ) {
        appendLedgerEvent(
          sessionKey,
          {
            type: 'manifest_completed',
            keys: gate.verifiedManifestKeys || [],
            completedSources: gate.verifiedSources || [],
            completedAt: Date.now(),
          },
          config.stateDir,
        );
      }
      return isAgy ? { stdout: JSON.stringify({ decision: 'allow' }), code: 0 } : { code: 0 };
    }

    if (ledger.stopBlockCount >= config.maxStopBlocks) {
      appendLedgerEvent(sessionKey, { type: 'stop_reset' }, config.stateDir);
      return isAgy ? { stdout: JSON.stringify({ decision: 'allow' }), code: 0 } : { code: 0 };
    }

    appendLedgerEvent(sessionKey, { type: 'stop_block' }, config.stateDir);

    const sizeFlags = buildTileSizeFlags(config);
    const videoOnly = gate.reasons.length > 0 && gate.reasons.every((r) => /visual-guard frames/i.test(r) && !/visual-guard slice/i.test(r));
    const actionLine = videoOnly
      ? `Action: Inspect the native-resolution video or extract 1:1 frames with \`visual-guard frames <video> --out <dir>${sizeFlags}\` before signing off.`
      : `Action: Slice oversized images with \`visual-guard slice <path>${sizeFlags}\` (or extract video frames with \`visual-guard frames <video> --out <dir>${sizeFlags}\`) and inspect every generated 1:1 tile before signing off.`;

    const msg =
      `[visual-guard:1to1-required] Blocked final sign-off because 1:1 native-pixel visual inspection is incomplete:\n` +
      gate.reasons.map((r) => `- ${r}`).join('\n') +
      `\n${actionLine}`;

    if (isAgy) {
      return { stdout: JSON.stringify({ decision: 'continue', reason: msg }), code: 0 };
    }
    if (isCodex) {
      return { stdout: JSON.stringify({ decision: 'block', reason: msg }), code: 0 };
    }
    return { stderr: msg, code: 2 };
  }

  return isAgy ? { stdout: JSON.stringify({ decision: 'allow' }), code: 0 } : { code: 0 };
}

export function handleHookStdin(rawStdin, config, opts = {}) {
  const raw = String(rawStdin ?? '').replace(/^\uFEFF/, '');
  let input;
  try {
    input = JSON.parse(raw);
  } catch {
    const looksAgy = /"hookEventName"|"toolCall"/.test(raw);
    return looksAgy ? { stdout: JSON.stringify({ decision: 'allow' }), code: 0 } : { code: 0 };
  }
  return handleHookPayload(input, config, opts);
}
