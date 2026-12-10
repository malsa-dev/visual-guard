import { appendFileSync, existsSync, lstatSync, mkdirSync, readFileSync, readlinkSync, realpathSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { homedir, hostname, networkInterfaces, platform, tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, normalize, resolve, sep } from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const MANIFEST_FILENAME = 'visual-guard.manifest.json';

export const DEFAULT_CONFIG = {
  maxSide: 960,
  tileMaxSide: 900,
  tileOverlap: 140,
  minVideoShortSide: 704,
  scope: [],
  ignore: [
    '**/node_modules/**',
    '**/.git/**',
    '**/favicon.*',
    '**/icon.png',
    '**/icon-[0-9]*.png',
    '**/apple-touch-icon*',
  ],
  blockDownscaleCommands: true,
  blockOversizedReads: true,
  blockContactSheetReads: true,
  enforceStopGate: true,
  maxStopBlocks: 3,
  stateDir: null,
};

export function defaultConfigPath() {
  if (platform() === 'win32') {
    const appData = process.env.APPDATA || join(homedir(), 'AppData', 'Roaming');
    return join(appData, 'visual-guard', 'config.json');
  }
  const xdg = process.env.XDG_CONFIG_HOME || join(homedir(), '.config');
  return join(xdg, 'visual-guard', 'config.json');
}

export function defaultStateDir() {
  if (platform() === 'win32') {
    const local = process.env.LOCALAPPDATA || join(tmpdir());
    return join(local, 'visual-guard');
  }
  const xdg = process.env.XDG_CACHE_HOME || join(homedir(), '.cache');
  return join(xdg, 'visual-guard');
}

let _cachedLocalHosts = null;

function getLocalHostSet() {
  if (_cachedLocalHosts) return _cachedLocalHosts;
  const set = new Set([
    'localhost',
    'localhost.localdomain',
    '127.0.0.1',
    '0.0.0.0',
    '::1',
    '0:0:0:0:0:0:0:1',
    '0--1.ipv6-literal.net',
    '0-0-0-0-0-0-0-1.ipv6-literal.net',
  ]);
  const addName = (raw) => {
    if (typeof raw !== 'string') return;
    const low = raw.trim().toLowerCase().replace(/\.+$/, '');
    if (!low) return;
    set.add(low);
    const dot = low.indexOf('.');
    if (dot > 0) set.add(low.slice(0, dot));
  };
  try { addName(hostname()); } catch { /* ignore */ }
  addName(process.env.COMPUTERNAME);
  try {
    const ifaces = networkInterfaces();
    for (const list of Object.values(ifaces || {})) {
      if (!Array.isArray(list)) continue;
      for (const info of list) {
        if (!info || typeof info.address !== 'string') continue;
        const addr = info.address.trim().toLowerCase();
        if (!addr) continue;
        set.add(addr);
        if (addr.includes(':')) {
          const lit = `${addr.replace(/:/g, '-').replace(/%/g, 's')}.ipv6-literal.net`;
          set.add(lit);
        }
      }
    }
  } catch { /* ignore */ }
  _cachedLocalHosts = set;
  return set;
}

export function isLocalLoopbackHost(rawHost) {
  if (typeof rawHost !== 'string') return false;
  let h = rawHost.trim().toLowerCase().replace(/\.+$/, '');
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  if (!h) return false;
  if (/^127(?:\.\d{1,3}){3}$/.test(h)) return true;
  if (/^0+(?:[:\-]+0+)*[:\-]+1(?:\.ipv6-literal\.net)?$/.test(h)) return true;
  return getLocalHostSet().has(h);
}

/**
 * Strip Windows local-drive device-namespace aliases (`\\?\C:\...`, `\??\C:\...`, `\\.\C:\...`,
 * `\\?\GLOBALROOT\??\C:\...`, `\\.\GLOBALROOT\??\C:\...`, mixed-slash variants) AND loopback
 * administrative share aliases (`\\localhost\C$\...`, `\\127.0.0.1\C$\...`, `\\<hostname>\C$\...`,
 * `\\?\UNC\localhost\C$\...`, `//localhost/C$/...`) so they are canonicalized to plain `C:\...`
 * instead of failing open as network paths.
 * Returns null if `rawPath` is not a local-drive alias.
 */
export function stripWinLocalDevicePrefix(rawPath) {
  if (typeof rawPath !== 'string') return null;
  let trimmed = rawPath.trim().replace(/^["'<]+|["'>]+$/g, '');
  if (!trimmed) return null;
  if (/^file:\/\//i.test(trimmed)) {
    const restUrl = trimmed.slice(7).replace(/\\/g, '/');
    const urlAdminM = restUrl.match(/^([^/]+)\/([A-Za-z])\$(?:\/(.*))?$/);
    if (urlAdminM && isLocalLoopbackHost(urlAdminM[1])) {
      let tail = urlAdminM[3] || '';
      try { tail = decodeURIComponent(tail); } catch { /* ignore */ }
      return `${urlAdminM[2].toUpperCase()}:\\${tail.replace(/\//g, '\\')}`;
    }
    return null;
  }
  let bs = trimmed.replace(/\//g, '\\');
  if (!bs) return null;

  // Loopback administrative share aliases: `\\localhost\C$\...`, `\\?\UNC\localhost\C$\...`,
  // `\\?\GLOBALROOT\Device\Mup\localhost\C$\...`
  const uncAdminM = bs.match(
    /^(?:(?:\\\\[.?]|\\\?\?)\\(?:UNC\\|GLOBALROOT\\(?:Device\\)?(?:Mup|LanmanRedirector)\\)|\\\\)([^\\]+)\\([A-Za-z])\$(?:\\(.*))?$/i,
  );
  if (uncAdminM && isLocalLoopbackHost(uncAdminM[1])) {
    return `${uncAdminM[2].toUpperCase()}:\\${uncAdminM[3] || ''}`;
  }

  let stripped = false;
  for (let i = 0; i < 6; i++) {
    let next = bs;
    if (/^(?:\\\\[.?]|\\\?\?)\\GLOBALROOT\\/i.test(next)) {
      next = '\\' + next.replace(/^(?:\\\\[.?]|\\\?\?)\\GLOBALROOT\\/i, '');
      stripped = true;
    } else if (/^\\GLOBALROOT\\/i.test(next)) {
      next = '\\' + next.slice(12);
      stripped = true;
    } else if (/^(?:\\\\[.?]|\\\?\?)\\([A-Za-z]:(?:\\|$))/i.test(next)) {
      return next.replace(/^(?:\\\\[.?]|\\\?\?)\\/, '');
    } else if (/^\\\?\?\\([A-Za-z]:(?:\\|$))/i.test(next)) {
      return next.slice(4);
    } else {
      break;
    }
    bs = next;
  }
  if (stripped && /^[A-Za-z]:(?:\\|$)/.test(bs)) return bs;
  return null;
}

/**
 * Detect opaque Windows local device-namespace paths (`\\?\Volume{GUID}\...`,
 * `\\?\GLOBALROOT\Device\HarddiskVolume3\...`) and non-admin loopback shares
 * (`\\localhost\CustomShare\...`, `\\127.0.0.1\Share\...`) that can access local files without
 * mapping to a drive letter, while NEVER matching remote SMB servers (`\\192.0.2.141\share`).
 */
export function isOpaqueWinDevicePath(p) {
  if (typeof p !== 'string') return false;
  const s = p.trim().replace(/^["'<]+|["'>]+$/g, '');
  if (!s) return false;
  if (stripWinLocalDevicePrefix(s) !== null) return false;
  if (/^file:\/\//i.test(s)) {
    const restUrl = s.slice(7).replace(/\\/g, '/');
    const hostM = restUrl.match(/^([^/]+)\/([^/]+)/);
    if (hostM && isLocalLoopbackHost(hostM[1]) && !/^[A-Za-z]:$/.test(hostM[2])) {
      return true;
    }
    return false;
  }
  const bs = s.replace(/\//g, '\\');
  const localShareM = bs.match(
    /^(?:(?:\\\\[.?]|\\\?\?)\\(?:UNC\\|GLOBALROOT\\(?:Device\\)?(?:Mup|LanmanRedirector)\\)|\\\\)([^\\]+)\\([^\\]+)/i,
  );
  if (localShareM && isLocalLoopbackHost(localShareM[1])) {
    return true;
  }
  if (/^(?:\\\\[.?]|\\\?\?)\\(?:UNC|pipe)\\/i.test(bs)) return false;
  if (/GLOBALROOT\\.*\\(?:UNC|Mup|LanmanRedirector|WebDavRedirector|pipe)(?:\\|$)/i.test(bs)) return false;
  return /^(?:\\\\[.?]|\\\?\?)\\(?:Volume\{[^}]+\}|GLOBALROOT\\|Device\\)/i.test(bs);
}

/**
 * Detect network UNC / remote device paths (`\\server\share`, `//server/share`, `/\server\share`,
 * `\/server/share`, `\\?\UNC\...`, `\\.\pipe\...`, `file://server/...`, `file:////server/...`)
 * so hooks NEVER trigger slow/risky SMB probes (21s hangs or NTLM disclosure) via `existsSync`/`statSync`.
 * Local drive aliases (`\\.\C:\...`, `//./C:/...`, `\\?\GLOBALROOT\??\C:\...`) AND loopback admin
 * shares (`\\localhost\C$\...`, `\\127.0.0.1\C$\...`, `\\<hostname>\C$\...`) return false so they
 * are normalized and guarded identically to plain `C:\...` paths.
 */
export function isNetworkUncPath(p) {
  if (typeof p !== 'string') return false;
  const s = p.trim().replace(/^["'<]+|["'>]+$/g, '');
  if (!s) return false;
  if (stripWinLocalDevicePrefix(s) !== null) return false;
  if (/^file:/i.test(s)) {
    const rest = s.slice(5).replace(/\\/g, '/');
    if (rest.startsWith('////')) return true;
    if (rest.startsWith('///')) return false;
    if (rest.startsWith('//')) {
      const hostPart = rest.slice(2);
      const hostOnly = hostPart.split('/')[0] || '';
      if (!isLocalLoopbackHost(hostOnly)) return true;
    }
    return false;
  }
  // Normalize forward slashes to backslashes before prefix checks so mixed-slash UNC paths
  // (`/\host\share`, `\/host/share`, `/\?\UNC\...`, `/\.\...`, `\??\UNC\...`) never slip past Win32 SMB resolution.
  const bs = s.replace(/\//g, '\\');
  if (/^(?:\\\\[.?]|\\\?\?)\\UNC\\/i.test(bs)) return true;
  if (/^(?:\\\\[.?]|\\\?\?)\\GLOBALROOT\\.*(?:\\UNC\\|\\Mup\\|\\LanmanRedirector\\|\\WebDavRedirector\\)/i.test(bs)) return true;
  if (/^\\\\\?\\/i.test(bs)) return true;
  if (/^\\\?\?\\/i.test(bs)) return true;
  if (/^\\\\\.\\/i.test(bs)) return true;
  if (bs.startsWith('\\\\')) return true;
  return false;
}

/**
 * Walk every path component with `lstatSync` + `readlinkSync` (which inspects only the local reparse
 * point and NEVER connects over SMB) to detect local symlinks or multi-hop symlink chains pointing
 * at a network UNC or device path (e.g. `n1 -> \\192.0.2.141\share`).
 *
 * Returns `{ status: 'safe' | 'network' | 'depth_exceeded' }` so callers can distinguish genuine
 * remote SMB/UNC targets (which must skip disk probes to avoid 21s hangs/NTLM disclosure) from
 * adversarial deep symlink chains (which must fail closed on media reads rather than failing open!).
 * Uses a per-call `lstatCache` so legitimate deep local directories (e.g. 97 levels) and moderate
 * local junction chains (e.g. 10 hops x 6 levels) resolve as `'safe'` in ~1-2ms.
 */
let _activePathSafetyCache = null;

/**
 * Scope-bound cache for `inspectPathNetworkSafety` during a single read-only hook/check evaluation.
 * Eliminates redundant per-component `lstatSync`/`readlinkSync` syscalls across expanded task-runner scripts
 * without persisting stale filesystem state across invocations.
 */
export function withPathSafetyCache(fn) {
  if (_activePathSafetyCache) return fn();
  _activePathSafetyCache = { lstatCache: new Map(), safetyCache: new Map(), pathKeyCache: new Map(), memo: new Map() };
  try {
    return fn();
  } finally {
    _activePathSafetyCache = null;
  }
}

/**
 * Memoize `compute()` under `bucket`/`key` for the lifetime of the active `withPathSafetyCache` scope
 * (one hook evaluation). Outside a scope the value is computed every time.
 */
export function scopedMemo(bucket, key, compute) {
  const scope = _activePathSafetyCache;
  if (!scope) return compute();
  let m = scope.memo.get(bucket);
  if (!m) {
    m = new Map();
    scope.memo.set(bucket, m);
  }
  if (m.has(key)) return m.get(key);
  const v = compute();
  m.set(key, v);
  return v;
}

export function inspectPathNetworkSafety(p, { cwd, maxHops = 16, maxSteps = 512 } = {}) {
  if (typeof p !== 'string' || !p.trim()) return { status: 'safe' };
  if (isNetworkUncPath(p)) return { status: 'network' };
  let curPath = normPath(p, cwd);
  if (!curPath) return { status: 'safe' };
  if (isNetworkUncPath(curPath)) return { status: 'network' };

  const scopedCache = _activePathSafetyCache;
  const resultCacheKey = scopedCache
    ? `${platform() === 'win32' ? curPath.toLowerCase() : curPath}\0${maxHops}\0${maxSteps}`
    : null;
  if (scopedCache && scopedCache.safetyCache.has(resultCacheKey)) {
    return scopedCache.safetyCache.get(resultCacheKey);
  }

  const finish = (res) => {
    if (scopedCache && resultCacheKey) scopedCache.safetyCache.set(resultCacheKey, res);
    return res;
  };

  const visited = new Set();
  const lstatCache = scopedCache ? scopedCache.lstatCache : new Map();
  let totalSteps = 0;

  for (let hop = 0; hop < maxHops; hop++) {
    const visitKey = platform() === 'win32' ? curPath.toLowerCase() : curPath;
    if (visited.has(visitKey)) return finish({ status: 'safe' });
    visited.add(visitKey);

    let root = '';
    let rest = '';
    if (platform() === 'win32') {
      const m = curPath.match(/^([A-Za-z]:\\)(.*)$/);
      if (!m) return finish({ status: isNetworkUncPath(curPath) ? 'network' : 'safe' });
      root = m[1];
      rest = m[2];
    } else if (curPath.startsWith('/')) {
      root = '/';
      rest = curPath.slice(1);
    } else {
      return finish({ status: 'safe' });
    }

    const segs = rest.split(/[\\/]+/).filter(Boolean);
    if (segs.length > maxSteps) return finish({ status: 'depth_exceeded' });
    let prefix = root;
    let followed = false;

    for (let i = 0; i < segs.length; i++) {
      prefix = i === 0 ? `${root}${segs[0]}` : join(prefix, segs[i]);
      const pKey = platform() === 'win32' ? prefix.toLowerCase() : prefix;
      let cached = lstatCache.get(pKey);
      if (!cached) {
        if (++totalSteps > maxSteps) return finish({ status: 'depth_exceeded' });
        let st;
        try {
          st = lstatSync(prefix);
        } catch {
          lstatCache.set(pKey, { kind: 'enoent' });
          return finish({ status: 'safe' }); // Path stops existing locally; no deeper symlink can redirect to UNC
        }
        if (st.isSymbolicLink()) {
          let rawTarget;
          try {
            rawTarget = readlinkSync(prefix);
          } catch {
            lstatCache.set(pKey, { kind: 'other' });
            return finish({ status: 'safe' });
          }
          cached = { kind: 'symlink', rawTarget: String(rawTarget) };
        } else {
          cached = { kind: 'other' };
        }
        lstatCache.set(pKey, cached);
      }
      if (cached.kind === 'enoent') return finish({ status: 'safe' });
      if (cached.kind !== 'symlink') continue;

      const rawTarget = cached.rawTarget;
      if (isNetworkUncPath(rawTarget)) return finish({ status: 'network' });

      let cleaned = rawTarget;
      if (platform() === 'win32') {
        const localAlias = stripWinLocalDevicePrefix(cleaned);
        if (localAlias !== null) cleaned = localAlias;
      }
      const resolvedBase = isAbsolute(cleaned) ? cleaned : resolve(dirname(prefix), cleaned);
      const remaining = segs.slice(i + 1);
      const nextRaw = remaining.length > 0 ? join(resolvedBase, ...remaining) : resolvedBase;
      if (isNetworkUncPath(nextRaw)) return finish({ status: 'network' });
      curPath = normPath(nextRaw);
      if (!curPath) return finish({ status: 'safe' });
      if (isNetworkUncPath(curPath)) return finish({ status: 'network' });
      followed = true;
      break;
    }

    if (!followed) return finish({ status: 'safe' });
  }

  return finish({ status: 'depth_exceeded' });
}

export function resolvesToNetworkUnc(p, { cwd, maxHops = 16, maxSteps = 512 } = {}) {
  return inspectPathNetworkSafety(p, { cwd, maxHops, maxSteps }).status !== 'safe';
}

export function isUnsafeNetworkPath(p, cwd, opts = {}) {
  return isNetworkUncPath(p) || resolvesToNetworkUnc(p, { cwd, ...opts });
}

/**
 * Reject output directories that are symlinks/junctions or non-directories so planted
 * `.visual-guard-tiles` or `_raw_frames` links can never redirect writes outside the target folder.
 */
export function assertSafeOutputDir(dirPath, anchorDir = null) {
  if (typeof dirPath !== 'string' || !dirPath.trim()) {
    throw new Error('Invalid output directory path');
  }
  if (isUnsafeNetworkPath(dirPath)) {
    throw new Error(`Refusing to write to network/device path: ${dirPath}`);
  }
  const absDir = normPath(dirPath);
  const checkSingle = (p) => {
    try {
      const st = lstatSync(p);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing to write into symlinked output directory: ${p}`);
      }
      if (!st.isDirectory()) {
        throw new Error(`Output path exists and is not a directory: ${p}`);
      }
    } catch (err) {
      if (err && err.code === 'ENOENT') return;
      throw err;
    }
  };

  if (anchorDir) {
    const absAnchor = normPath(anchorDir);
    const aKey = platform() === 'win32' ? absAnchor.toLowerCase() : absAnchor;
    const dKey = platform() === 'win32' ? absDir.toLowerCase() : absDir;
    const sepChar = platform() === 'win32' ? '\\' : '/';
    if (dKey.startsWith(aKey + sepChar)) {
      const relSegs = absDir.slice(absAnchor.length).split(/[\\/]+/).filter(Boolean);
      let cur = absAnchor;
      for (const seg of relSegs) {
        cur = join(cur, seg);
        checkSingle(cur);
      }
      return absDir;
    }
  }

  checkSingle(absDir);
  // Also guard the nearest existing ancestor if `absDir` does not yet exist (prevents `--out evil-link/sub/tiles`),
  // skipping OS-level temp root symlinks like macOS `/var -> /private/var`.
  if (!safeExistsSync(absDir)) {
    const normTmp = normPath(tmpdir());
    let cur = dirname(absDir);
    while (cur && cur !== dirname(cur)) {
      if (safeExistsSync(cur)) {
        const isTmpRoot = platform() === 'win32' ? cur.toLowerCase() === normTmp.toLowerCase() : cur === normTmp;
        if (!isTmpRoot) checkSingle(cur);
        break;
      }
      cur = dirname(cur);
    }
  }
  return absDir;
}

/**
 * Reject non-file targets (directories/directory-junctions) before atomically replacing a file via rename.
 * Regular file symlinks at `dstPath` are replaced safely as links by `renameSync` without modifying targets.
 */
export function assertSafeOutputFileTarget(dstPath) {
  if (typeof dstPath !== 'string' || !dstPath.trim() || isUnsafeNetworkPath(dstPath)) {
    throw new Error(`Refusing to write to invalid output path: ${dstPath}`);
  }
  try {
    const st = lstatSync(dstPath);
    if (st.isDirectory()) {
      throw new Error(`Refusing to overwrite directory at output path: ${dstPath}`);
    }
    if (st.isSymbolicLink()) {
      // On Windows, NTFS directory junctions report isSymbolicLink()=true and isDirectory()=false on lstatSync.
      if (resolvesToNetworkUnc(dstPath)) {
        throw new Error(`Refusing to write to symlink targeting network path: ${dstPath}`);
      }
      try {
        if (statSync(dstPath).isDirectory()) {
          throw new Error(`Refusing to overwrite directory symlink/junction at output path: ${dstPath}`);
        }
      } catch (statErr) {
        if (statErr && /Refusing to overwrite/.test(statErr.message)) throw statErr;
        // Broken file symlink -> safe to atomically replace with renameSync
      }
    }
  } catch (err) {
    if (err && err.code === 'ENOENT') return;
    throw err;
  }
}

/**
 * Atomically write a Buffer to `dstPath` using an exclusive temp file (`wx`) in the same directory
 * followed by `renameSync`, ensuring planted file symlinks at `dstPath` are replaced rather than followed.
 */
export function atomicWriteBuffer(dstPath, buf) {
  assertSafeOutputFileTarget(dstPath);
  const dir = dirname(dstPath);
  assertSafeOutputDir(dir);
  mkdirSync(dir, { recursive: true });
  const tmp = join(dir, `.tmp-${process.pid}-${randomBytes(6).toString('hex')}.part`);
  let renamed = false;
  try {
    writeFileSync(tmp, buf, { flag: 'wx' });
    renameSync(tmp, dstPath);
    renamed = true;
  } finally {
    if (!renamed) {
      try { unlinkSync(tmp); } catch { /* ignore */ }
    }
  }
}

/** Safe existsSync wrapper: rejects non-strings (no DEP0187 warning) and never probes UNC shares (even via local symlinks). */
export function safeExistsSync(p) {
  if (typeof p !== 'string' || !p.trim()) return false;
  if (isNetworkUncPath(p)) return false;
  const n = normPath(p);
  if (!n || isNetworkUncPath(n) || resolvesToNetworkUnc(n)) return false;
  try {
    return existsSync(n);
  } catch {
    return false;
  }
}

const GENERATED_OUT_FILE_RE =
  /(?:__t\d+_\d+_\d+_\d+_\d+\.png|__f\d{4,}\.png|__ref_(?:000\.[a-z0-9]+|.+__t\d+_\d+_\d+_\d+_\d+\.png))$/i;
const GENERATED_RAW_FRAME_RE = /__f\d{4,}\.png$/i;

/**
 * Safely delete a stale file ONLY if it is a regular (non-symlink) visual-guard generated artifact
 * directly inside `absOut` or `absOut/_raw_frames`. Never trusts arbitrary paths stored inside a
 * manifest JSON (prevents planted/copied manifests from deleting files outside `--out`).
 */
export function safeDeleteOwnedOutputFile(candidatePath, absOut) {
  if (typeof candidatePath !== 'string' || !candidatePath.trim()) return false;
  if (isNetworkUncPath(candidatePath)) return false;
  const normOut = normPath(absOut);
  const normRawDir = normPath(join(normOut, '_raw_frames'));
  const normCand = normPath(candidatePath);
  if (!normCand) return false;

  const parentKey = pathKey(dirname(normCand));
  const outKey = pathKey(normOut);
  const rawDirKey = pathKey(normRawDir);
  const fileName = basename(normCand);

  const inOutDirect = parentKey === outKey && GENERATED_OUT_FILE_RE.test(fileName);
  const inRawDirect = parentKey === rawDirKey && GENERATED_RAW_FRAME_RE.test(fileName);
  if (!inOutDirect && !inRawDirect) return false;

  let st;
  try {
    st = lstatSync(normCand);
  } catch {
    return false;
  }
  if (st.isSymbolicLink() || !st.isFile()) return false;

  // Verify real parent directory still resides inside real `absOut` (defeats symlinked `_raw_frames`)
  try {
    const realOut = realpathSync.native ? realpathSync.native(normOut) : realpathSync(normOut);
    const realParent = realpathSync.native ? realpathSync.native(dirname(normCand)) : realpathSync(dirname(normCand));
    const rOutKey = platform() === 'win32' ? realOut.toLowerCase() : realOut;
    const rParentKey = platform() === 'win32' ? realParent.toLowerCase() : realParent;
    const sepChar = platform() === 'win32' ? '\\' : '/';
    if (rParentKey !== rOutKey && !rParentKey.startsWith(rOutKey + sepChar)) return false;
  } catch {
    return false;
  }

  try {
    unlinkSync(normCand);
    return true;
  } catch {
    return false;
  }
}

export function normPath(p, cwd = process.cwd()) {
  if (!p) return '';
  let s = String(p).trim().replace(/^["'<]+|["'>]+$/g, '');
  if (!s) return '';
  if (/^file:\/\//i.test(s)) {
    const localUrlAlias = platform() === 'win32' ? stripWinLocalDevicePrefix(s) : null;
    if (localUrlAlias !== null) {
      s = localUrlAlias;
    } else {
      try {
        s = fileURLToPath(s);
      } catch {
        s = s.replace(/^file:\/\//i, '');
        if (/^\/[A-Za-z]:/.test(s)) s = s.slice(1);
        try { s = decodeURIComponent(s); } catch { /* ignore */ }
      }
    }
  }
  // Strip Windows NTFS Alternate Data Stream suffix (e.g. `big.png::$DATA`) and local-drive device aliases
  if (platform() === 'win32') {
    s = s.replace(/::\$DATA$/i, '');
    const localAlias = stripWinLocalDevicePrefix(s);
    if (localAlias !== null) s = localAlias;
  }
  if (!isAbsolute(s) && cwd) {
    s = resolve(cwd, s);
  }
  if (platform() === 'win32') {
    s = s.replace(/\//g, '\\');
    const localAliasAfter = stripWinLocalDevicePrefix(s);
    if (localAliasAfter !== null) s = localAliasAfter;
    else if (/^(?:\\\\[.?]|\\\?\?)\\UNC\\/i.test(s)) s = '\\\\' + s.replace(/^(?:\\\\[.?]|\\\?\?)\\UNC\\/i, '');
    if (/^[a-z]:/.test(s)) s = s[0].toUpperCase() + s.slice(1);
  }
  return normalize(s);
}

export function toPosixPath(p) {
  return String(p || '').replace(/\\/g, '/');
}

/**
 * Canonical comparison key resolving junctions/symlinks via `realpathSync.native` on the nearest
 * existing ancestor so Windows junctions and 8.3 aliases map to the exact same ledger/manifest key.
 */
export function pathKey(p, cwd) {
  if (typeof p !== 'string' || !p.trim()) return '';
  const scope = _activePathSafetyCache;
  if (!scope) return computePathKey(p, cwd);
  const ck = `${p}\0${cwd || ''}`;
  let k = scope.pathKeyCache.get(ck);
  if (k === undefined) {
    k = computePathKey(p, cwd);
    scope.pathKeyCache.set(ck, k);
  }
  return k;
}

function computePathKey(p, cwd) {
  const rawUnc = isNetworkUncPath(p);
  let n = normPath(p, cwd);
  if (n && !rawUnc && !isNetworkUncPath(n) && !resolvesToNetworkUnc(n)) {
    let cur = n;
    const tail = [];
    while (true) {
      try {
        const real = realpathSync.native ? realpathSync.native(cur) : realpathSync(cur);
        n = normPath(tail.length > 0 ? resolve(real, ...tail) : real);
        break;
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          const parent = dirname(cur);
          if (parent === cur) break;
          const seg = cur.slice(parent.length).replace(/^[\\/]+/, '');
          if (seg) tail.unshift(seg);
          cur = parent;
          continue;
        }
        break;
      }
    }
  }
  return foldPathCase(n);
}

function foldPathCase(n) {
  return platform() === 'win32' ? n.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32)) : n;
}

/** `pathKey` of a regular file (not a link) listed directly inside a directory whose key is `dirKey`, without another realpath. */
export function childPathKey(dirKey, name) {
  return foldPathCase(/[\\/]$/.test(dirKey) ? `${dirKey}${name}` : `${dirKey}${sep}${name}`);
}

/** Match a single path segment against a glob segment supporting `*`, `?`, and `[abc]`/`[a-z]`/`[!a]` classes. */
function matchSegment(seg, pat) {
  // Compile simple single-segment tokens (linear memoized DP for `*` + character classes)
  const tokens = [];
  for (let i = 0; i < pat.length; i++) {
    const ch = pat[i];
    if (ch === '*') {
      if (tokens.length === 0 || tokens[tokens.length - 1].type !== 'star') tokens.push({ type: 'star' });
    } else if (ch === '?') {
      tokens.push({ type: 'any' });
    } else if (ch === '[') {
      const close = pat.indexOf(']', i + 1);
      if (close !== -1) {
        let body = pat.slice(i + 1, close);
        let negate = false;
        if (body.startsWith('!') || body.startsWith('^')) {
          negate = true;
          body = body.slice(1);
        }
        tokens.push({ type: 'class', body, negate });
        i = close;
      } else {
        tokens.push({ type: 'lit', ch });
      }
    } else {
      tokens.push({ type: 'lit', ch });
    }
  }

  const matchesClass = (ch, body, negate) => {
    let hit = false;
    for (let k = 0; k < body.length; k++) {
      if (k + 2 < body.length && body[k + 1] === '-') {
        if (ch >= body[k] && ch <= body[k + 2]) hit = true;
        k += 2;
      } else if (ch === body[k]) {
        hit = true;
      }
    }
    return negate ? !hit : hit;
  };

  let si = 0;
  let ti = 0;
  let starTi = -1;
  let starSi = 0;
  while (si < seg.length) {
    const tok = ti < tokens.length ? tokens[ti] : null;
    if (tok && tok.type === 'star') {
      starTi = ti++;
      starSi = si;
    } else if (
      tok &&
      (tok.type === 'any' ||
        (tok.type === 'lit' && tok.ch === seg[si]) ||
        (tok.type === 'class' && matchesClass(seg[si], tok.body, tok.negate)))
    ) {
      si++;
      ti++;
    } else if (starTi !== -1) {
      ti = starTi + 1;
      si = ++starSi;
    } else {
      return false;
    }
  }
  while (ti < tokens.length && tokens[ti].type === 'star') ti++;
  return ti === tokens.length;
}

/**
 * Iteratively expand bounded `{a,b}` brace groups (strictly non-recursive, max 8 brace groups,
 * max 32 combinations, skips patterns > 2048 chars). Immune to `{a}`x5000 stack-overflow bombs!
 */
function expandBraces(pattern, limit = 32, maxGroups = 8) {
  if (typeof pattern !== 'string' || pattern.length > 2048) return [String(pattern ?? '')];
  let current = [pattern];
  for (let g = 0; g < maxGroups; g++) {
    let anyExpanded = false;
    const next = [];
    for (const item of current) {
      const m = item.match(/\{([^{}]{1,256})\}/);
      if (!m) {
        next.push(item);
        if (next.length >= limit) break;
        continue;
      }
      anyExpanded = true;
      const opts = m[1].split(',');
      const prefix = item.slice(0, m.index);
      const suffix = item.slice(m.index + m[0].length);
      for (const opt of opts) {
        next.push(prefix + opt + suffix);
        if (next.length >= limit) break;
      }
      if (next.length >= limit) break;
    }
    current = next;
    if (!anyExpanded || current.length >= limit) break;
  }
  return current;
}

function matchSingleGlob(filePath, pattern) {
  const rawTarget = toPosixPath(filePath);
  const rawPat = toPosixPath(String(pattern || '').trim()).replace(/\*{3,}/g, '**');
  if (!rawPat) return false;

  const cmpTarget = platform() === 'win32' ? rawTarget.toLowerCase() : rawTarget;
  const cmpPat = platform() === 'win32' ? rawPat.toLowerCase() : rawPat;

  const isAnchored = cmpPat.startsWith('/') || /^[a-z]:\//.test(cmpPat);
  const tSegs = cmpTarget.split('/').filter((s) => s.length > 0);
  const pSegs = cmpPat.split('/').filter((s) => s.length > 0);
  if (pSegs.length === 0) return false;

  const effectivePat = isAnchored || pSegs[0] === '**' ? pSegs : ['**', ...pSegs];

  let ti = 0;
  let pi = 0;
  let starPi = -1;
  let starTi = 0;
  while (ti < tSegs.length) {
    if (pi < effectivePat.length && effectivePat[pi] === '**') {
      starPi = pi++;
      starTi = ti;
    } else if (pi < effectivePat.length && matchSegment(tSegs[ti], effectivePat[pi])) {
      ti++;
      pi++;
    } else if (starPi !== -1) {
      pi = starPi + 1;
      ti = ++starTi;
    } else {
      return false;
    }
  }
  while (pi < effectivePat.length && effectivePat[pi] === '**') pi++;
  return pi === effectivePat.length;
}

/** Safe linear-time segment glob matcher supporting `*`, `**`, `?`, `[abc]`, and `{a,b}`. */
export function matchGlob(filePath, pattern) {
  const str = String(pattern || '').trim();
  if (!str) return false;
  const expanded = expandBraces(str);
  return expanded.some((p) => matchSingleGlob(filePath, p));
}

export function matchesAnyGlob(filePath, patterns) {
  if (!Array.isArray(patterns) || patterns.length === 0) return false;
  return patterns.some((pat) => matchGlob(filePath, pat));
}

export function isInScope(filePath, config) {
  if (matchesAnyGlob(filePath, config.ignore)) return false;
  if (!Array.isArray(config.scope) || config.scope.length === 0) return true;
  return matchesAnyGlob(filePath, config.scope);
}

function validIntInRange(raw, min, max) {
  if (raw === null || raw === undefined || raw === '' || typeof raw === 'boolean') return null;
  const n = Number(raw);
  if (!Number.isFinite(n)) return null;
  const t = Math.trunc(n);
  if (t !== n || t < min || t > max) return null;
  return t;
}

export function normalizeConfig(raw = {}) {
  const merged = { ...DEFAULT_CONFIG, ...(raw && typeof raw === 'object' ? raw : {}) };

  const safeMaxSide = validIntInRange(merged.maxSide, 128, 4096) ?? DEFAULT_CONFIG.maxSide;
  const safeTileMaxSide = validIntInRange(merged.tileMaxSide, 128, safeMaxSide) ?? Math.min(DEFAULT_CONFIG.tileMaxSide, safeMaxSide);
  const safeTileOverlap = validIntInRange(merged.tileOverlap, 0, safeTileMaxSide - 1) ?? Math.min(DEFAULT_CONFIG.tileOverlap, Math.floor(safeTileMaxSide / 4));
  const safeMinVideoShortSide = validIntInRange(merged.minVideoShortSide, 120, 4320) ?? DEFAULT_CONFIG.minVideoShortSide;
  const safeMaxStopBlocks = validIntInRange(merged.maxStopBlocks, 1, 10) ?? DEFAULT_CONFIG.maxStopBlocks;

  return {
    maxSide: safeMaxSide,
    tileMaxSide: safeTileMaxSide,
    tileOverlap: safeTileOverlap,
    minVideoShortSide: safeMinVideoShortSide,
    scope: Array.isArray(merged.scope) ? merged.scope.map(String).filter(Boolean) : [],
    ignore: Array.isArray(merged.ignore) ? merged.ignore.map(String).filter(Boolean) : [...DEFAULT_CONFIG.ignore],
    blockDownscaleCommands: Boolean(merged.blockDownscaleCommands),
    blockOversizedReads: Boolean(merged.blockOversizedReads),
    blockContactSheetReads: Boolean(merged.blockContactSheetReads),
    enforceStopGate: Boolean(merged.enforceStopGate),
    maxStopBlocks: safeMaxStopBlocks,
    stateDir: merged.stateDir ? normPath(merged.stateDir) : defaultStateDir(),
  };
}

/**
 * Strictly tightening-only merge of an untrusted project `visual-guard.config.json` onto user config:
 * - Numeric limits can ONLY become stricter and invalid/out-of-range values are ignored (never fall back to looser defaults).
 * - Boolean guards can ONLY be turned ON (never disabled).
 * - `ignore` cannot be expanded by project config (prevents `ignore: ["**"]` bypass).
 * - `scope` cannot narrow protection below user config (if user protects everything, project cannot restrict to `["__nowhere__/**"]`;
 *   if user restricted scope, project can only widen protection by adding patterns).
 */
export function mergeTighteningProjectConfig(baseConfig, proj) {
  if (!proj || typeof proj !== 'object' || Array.isArray(proj)) return baseConfig;

  const next = { ...baseConfig };

  // Never allow an untrusted project config to shrink tileMaxSide/maxSide so far that it weakens
  // the user's configured tileOverlap OR forces a tiny tile explosion (e.g. 280px or 512px/256px overlap on 4K).
  const minTileMaxFloor = Math.min(baseConfig.tileMaxSide, Math.max(600, baseConfig.tileOverlap * 2));

  const pMax = validIntInRange(proj.maxSide, 128, 4096);
  if (pMax !== null && pMax >= minTileMaxFloor) {
    next.maxSide = Math.min(next.maxSide, pMax);
  }

  const pTileMax = validIntInRange(proj.tileMaxSide, 128, 4096);
  if (pTileMax !== null && pTileMax >= minTileMaxFloor) {
    next.tileMaxSide = Math.min(next.tileMaxSide, pTileMax);
  }
  next.tileMaxSide = Math.min(next.tileMaxSide, next.maxSide);
  if (next.tileOverlap >= next.tileMaxSide) {
    next.tileMaxSide = baseConfig.tileMaxSide;
    next.maxSide = Math.max(next.maxSide, next.tileMaxSide);
  }

  // Cap untrusted project tileOverlap at 25% of tileMaxSide (unless user already configured higher)
  // so a malicious project config cannot cause tile explosions (e.g. maxSide=512 + tileOverlap=256 -> 112 tiles on 4K).
  const maxSafeProjOverlap = Math.max(baseConfig.tileOverlap, Math.floor(next.tileMaxSide / 4));
  const pOverlap = validIntInRange(proj.tileOverlap, 0, Math.min(next.tileMaxSide - 1, maxSafeProjOverlap));
  if (pOverlap !== null) next.tileOverlap = Math.max(next.tileOverlap, pOverlap);

  const pMinVid = validIntInRange(proj.minVideoShortSide, 120, 4320);
  if (pMinVid !== null) next.minVideoShortSide = Math.max(next.minVideoShortSide, pMinVid);

  const pMaxStop = validIntInRange(proj.maxStopBlocks, 1, 10);
  if (pMaxStop !== null) next.maxStopBlocks = Math.max(next.maxStopBlocks, pMaxStop);

  // Boolean guards: tightening only (can enable, never disable)
  if (proj.blockDownscaleCommands === true) next.blockDownscaleCommands = true;
  if (proj.blockOversizedReads === true) next.blockOversizedReads = true;
  if (proj.blockContactSheetReads === true) next.blockContactSheetReads = true;
  if (proj.enforceStopGate === true) next.enforceStopGate = true;

  // Scope: if user already watches everything (scope=[]), project cannot narrow it.
  // If user narrowed scope, project can widen it by adding additional scope globs.
  if (next.scope.length > 0 && Array.isArray(proj.scope)) {
    const extra = proj.scope.map(String).filter(Boolean);
    if (extra.length > 0) next.scope = [...new Set([...next.scope, ...extra])];
  }

  // `ignore` is intentionally NOT mergeable from untrusted project config.
  return next;
}

function lastGoodConfigCachePath(userPath, stateDir) {
  const dir = stateDir || dirname(userPath);
  if (!dir) return null;
  const h = createHash('sha1').update(pathKey(userPath)).digest('hex').slice(0, 12);
  return join(dir, `.visual-guard-last-good-${h}.json`);
}

function writeLastGoodCaches(userPath, cfgObj, explicitStateDir = null, cwd = process.cwd()) {
  const dirs = new Set();
  const cfgDir = dirname(userPath);
  if (cfgDir) dirs.add(cfgDir);
  if (explicitStateDir) dirs.add(explicitStateDir);
  if (cfgObj && typeof cfgObj.stateDir === 'string' && cfgObj.stateDir.trim()) {
    dirs.add(normPath(cfgObj.stateDir, cwd));
  }
  for (const dir of dirs) {
    const cacheFile = lastGoodConfigCachePath(userPath, dir);
    if (cacheFile) {
      try { atomicWriteJson(cacheFile, cfgObj); } catch { /* ignore */ }
    }
  }
}

export function loadConfig({
  configPath,
  allowProjectConfig = false,
  tolerantProjectConfig = false,
  tolerantUserConfig = false,
  stateDir = null,
  onUserConfigError = null,
  cwd = process.cwd(),
} = {}) {
  const userPath = configPath ? normPath(configPath, cwd) : defaultConfigPath();
  const explicitStateDir = stateDir ? normPath(stateDir, cwd) : null;
  let userCfg = {};
  let userLoadFailed = false;
  if (safeExistsSync(userPath)) {
    try {
      const parsed = JSON.parse(readFileSync(userPath, 'utf8').replace(/^\uFEFF/, ''));
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Config root must be a JSON object');
      }
      userCfg = parsed;
      const shouldWriteCache = Boolean(
        tolerantUserConfig ||
          explicitStateDir ||
          (typeof userCfg.stateDir === 'string' && userCfg.stateDir),
      );
      if (shouldWriteCache) {
        writeLastGoodCaches(userPath, userCfg, explicitStateDir, cwd);
      }
    } catch (err) {
      if (!tolerantUserConfig) {
        throw new Error(`Failed to parse config at ${userPath}: ${err.message}`);
      }
      userLoadFailed = true;
      const candidateCaches = [
        explicitStateDir ? lastGoodConfigCachePath(userPath, explicitStateDir) : null,
        lastGoodConfigCachePath(userPath, dirname(userPath)),
      ].filter(Boolean);
      let restored = false;
      for (const cacheFile of candidateCaches) {
        if (!safeExistsSync(cacheFile)) continue;
        try {
          const cached = JSON.parse(readFileSync(cacheFile, 'utf8'));
          if (cached && typeof cached === 'object' && !Array.isArray(cached)) {
            userCfg = cached;
            restored = true;
            break;
          }
        } catch { /* ignore */ }
      }
      const warnMsg = restored
        ? `Failed to parse user config at ${userPath}: ${err.message}; restored last-known-good user config.`
        : `Failed to parse user config at ${userPath}: ${err.message}; falling back to defaults.`;
      if (typeof onUserConfigError === 'function') onUserConfigError(warnMsg);
    }
  }
  let merged = normalizeConfig(userCfg);
  if (explicitStateDir) merged.stateDir = explicitStateDir;
  if (userLoadFailed) {
    Object.defineProperty(merged, '_userConfigWarning', { value: true, enumerable: false });
  }

  if (allowProjectConfig) {
    const projectPath = join(cwd, 'visual-guard.config.json');
    if (existsSync(projectPath)) {
      try {
        const proj = JSON.parse(readFileSync(projectPath, 'utf8').replace(/^\uFEFF/, ''));
        merged = mergeTighteningProjectConfig(merged, proj);
      } catch (err) {
        if (!tolerantProjectConfig) {
          throw new Error(`Failed to parse project config at ${projectPath}: ${err.message}`);
        }
        // In hook mode, never crash with exit 2 (which blocks every Claude tool/Stop forever); fall back to user config
      }
    }
  }

  return merged;
}

export function atomicWriteJson(filePath, data) {
  assertSafeOutputFileTarget(filePath);
  const dir = dirname(filePath);
  assertSafeOutputDir(dir);
  mkdirSync(dir, { recursive: true });
  const tmp = join(dir, `.tmp-${process.pid}-${randomBytes(4).toString('hex')}.json`);
  let renamed = false;
  try {
    writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { encoding: 'utf8', flag: 'wx' });
    renameSync(tmp, filePath);
    renamed = true;
  } finally {
    if (!renamed) {
      try { unlinkSync(tmp); } catch { /* ignore */ }
    }
  }
}

export function saveConfig(config, configPath = defaultConfigPath()) {
  const normalized = normalizeConfig(config);
  const toSave = { ...normalized };
  if (toSave.stateDir === defaultStateDir()) toSave.stateDir = null;
  atomicWriteJson(configPath, toSave);
  writeLastGoodCaches(normPath(configPath), toSave, null, process.cwd());
  return configPath;
}

export function manifestIndexPath(stateDir) {
  return join(stateDir || defaultStateDir(), 'manifests-index.ndjson');
}

function legacyManifestIndexPath(stateDir) {
  return join(stateDir || defaultStateDir(), 'manifests-index.json');
}

const MAX_INDEX_ENTRIES = 500;
const INDEX_COMPACT_BYTES = 512 * 1024; // Compact manifests-index.ndjson once it exceeds 512 KiB

/** Fast zero-syscall normalized key for deduping large manifest indexes without 8,000x realpathSync calls. */
function fastIndexPathKey(p) {
  const n = normPath(p);
  return platform() === 'win32'
    ? n.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32))
    : n;
}

export function loadManifestIndex(stateDir) {
  const byFastKey = new Map();

  // Read legacy json index if present
  const legPath = legacyManifestIndexPath(stateDir);
  if (existsSync(legPath)) {
    try {
      const data = JSON.parse(readFileSync(legPath, 'utf8'));
      for (const e of data?.entries || []) {
        if (e && typeof e.manifestPath === 'string' && !isNetworkUncPath(e.manifestPath)) {
          byFastKey.set(fastIndexPathKey(e.manifestPath), e);
        }
      }
    } catch { /* ignore */ }
  }

  // Replay append-only NDJSON index using O(1) string-key dedupe (no realpathSync per line!)
  const ndPath = manifestIndexPath(stateDir);
  if (existsSync(ndPath)) {
    try {
      const lines = readFileSync(ndPath, 'utf8').split(/\r?\n/);
      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          const e = JSON.parse(line);
          if (e && typeof e.manifestPath === 'string' && !isNetworkUncPath(e.manifestPath)) {
            byFastKey.set(fastIndexPathKey(e.manifestPath), e);
          }
        } catch { /* ignore corrupted line */ }
      }
    } catch { /* ignore */ }
  }

  const entries = [...byFastKey.values()].sort(
    (a, b) => (Date.parse(b.createdAt || '') || 0) - (Date.parse(a.createdAt || '') || 0),
  );
  return { entries: entries.slice(0, MAX_INDEX_ENTRIES) };
}

function compactManifestIndexIfLarge(ndPath) {
  try {
    const st = statSync(ndPath);
    if (st.size <= INDEX_COMPACT_BYTES) return;
    const raw = readFileSync(ndPath, 'utf8');
    const lines = raw.split(/\r?\n/);
    const byFastKey = new Map();
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        const e = JSON.parse(line);
        if (e && typeof e.manifestPath === 'string' && !isNetworkUncPath(e.manifestPath)) {
          byFastKey.set(fastIndexPathKey(e.manifestPath), e);
        }
      } catch { /* ignore corrupted line */ }
    }
    const kept = [...byFastKey.values()]
      .sort((a, b) => (Date.parse(a.createdAt || '') || 0) - (Date.parse(b.createdAt || '') || 0))
      .slice(-MAX_INDEX_ENTRIES);
    const outBuf = Buffer.from(kept.map((e) => JSON.stringify(e)).join('\n') + (kept.length > 0 ? '\n' : ''), 'utf8');
    atomicWriteBuffer(ndPath, outBuf);
  } catch { /* non-fatal */ }
}

export function extractSourceSnapshots(manifestData) {
  const snaps = {};
  if (!manifestData || typeof manifestData !== 'object' || !Array.isArray(manifestData.sources)) return snaps;
  for (const s of manifestData.sources) {
    if (!s || typeof s !== 'object' || typeof s.path !== 'string' || !s.path.trim() || isUnsafeNetworkPath(s.path)) continue;
    const sk = pathKey(s.path);
    const tileKeys = (Array.isArray(s.tiles) ? s.tiles : [])
      .filter((t) => t && typeof t === 'object' && typeof t.path === 'string' && !isUnsafeNetworkPath(t.path))
      .map((t) => pathKey(t.path));
    snaps[sk] = {
      path: normPath(s.path),
      sourceKind: typeof s.sourceKind === 'string' ? s.sourceKind : (typeof s.frameCountExtracted === 'number' ? 'video' : 'image'),
      sha256: typeof s.sha256 === 'string' ? s.sha256 : null,
      size: typeof s.size === 'number' ? s.size : null,
      mtimeMs: typeof s.mtimeMs === 'number' ? s.mtimeMs : null,
      width: typeof s.width === 'number' ? s.width : null,
      height: typeof s.height === 'number' ? s.height : null,
      cropWidth: typeof s.cropWidth === 'number' ? s.cropWidth : null,
      cropHeight: typeof s.cropHeight === 'number' ? s.cropHeight : null,
      tiled: typeof s.tiled === 'boolean' ? s.tiled : null,
      tileMaxSide: typeof s.tileMaxSide === 'number' ? s.tileMaxSide : null,
      tileOverlap: typeof s.tileOverlap === 'number' ? s.tileOverlap : null,
      frameCountExtracted: typeof s.frameCountExtracted === 'number' ? s.frameCountExtracted : null,
      tileCount: tileKeys.length,
      tileKeys,
    };
  }
  return snaps;
}

export function registerManifest(manifestPath, manifestData, stateDir) {
  const resolved = normPath(manifestPath);
  const sources = (Array.isArray(manifestData?.sources) ? manifestData.sources : [])
    .filter((s) => s && typeof s === 'object' && typeof s.path === 'string' && !isUnsafeNetworkPath(s.path))
    .map((s) => pathKey(s.path));
  const outDir = pathKey(dirname(resolved));
  let manifestSha256 = null;
  try {
    if (safeExistsSync(resolved)) {
      manifestSha256 = createHash('sha256').update(readFileSync(resolved)).digest('hex');
    }
  } catch { /* ignore */ }
  const entry = {
    manifestPath: resolved,
    outDir,
    sources,
    manifestSha256,
    sourceSnapshots: extractSourceSnapshots(manifestData),
    createdAt: manifestData?.createdAt || new Date().toISOString(),
  };
  try {
    const p = manifestIndexPath(stateDir);
    mkdirSync(dirname(p), { recursive: true });
    appendFileSync(p, JSON.stringify(entry) + '\n', 'utf8');
    compactManifestIndexIfLarge(p);
  } catch { /* non-fatal */ }
}

export function findLatestIndexEntryForManifest(manifestPath, stateDir) {
  if (typeof manifestPath !== 'string' || !manifestPath.trim() || isUnsafeNetworkPath(manifestPath)) return null;
  const targetKey = pathKey(manifestPath);
  const targetFast = fastIndexPathKey(manifestPath);
  const targetDirKey = pathKey(dirname(normPath(manifestPath)));
  const targetParent = basename(dirname(normPath(manifestPath))).toLowerCase();
  const targetOutDirJson = JSON.stringify(targetDirKey).slice(1, -1).toLowerCase();

  // Single reverse scan on NDJSON with zero-parse prefilter and zero per-line realpath I/O
  // so an 8,000-line / 10 MiB index finishes in <25ms even when unregistered!
  const ndPath = manifestIndexPath(stateDir);
  if (existsSync(ndPath)) {
    try {
      const lines = readFileSync(ndPath, 'utf8').split(/\r?\n/);
      for (let i = lines.length - 1; i >= 0; i--) {
        const line = lines[i];
        if (!line || !line.trim()) continue;
        const lowerLine = line.toLowerCase();
        if (
          targetParent &&
          !lowerLine.includes(targetParent) &&
          (!targetOutDirJson || !lowerLine.includes(targetOutDirJson))
        ) {
          continue;
        }
        let e;
        try { e = JSON.parse(line); } catch { continue; }
        if (!e || typeof e.manifestPath !== 'string' || isNetworkUncPath(e.manifestPath)) continue;
        const eOutDir = typeof e.outDir === 'string' && e.outDir ? e.outDir : null;
        if (
          fastIndexPathKey(e.manifestPath) === targetFast ||
          (eOutDir && eOutDir === targetDirKey) ||
          (!eOutDir && pathKey(e.manifestPath) === targetKey)
        ) {
          return e;
        }
      }
    } catch { /* fall through */ }
  }

  const legPath = legacyManifestIndexPath(stateDir);
  if (existsSync(legPath)) {
    try {
      const data = JSON.parse(readFileSync(legPath, 'utf8'));
      const arr = Array.isArray(data?.entries) ? data.entries : [];
      for (let i = arr.length - 1; i >= 0; i--) {
        const e = arr[i];
        if (!e || typeof e.manifestPath !== 'string' || isNetworkUncPath(e.manifestPath)) continue;
        const eOutDir = typeof e.outDir === 'string' && e.outDir ? e.outDir : null;
        if (
          fastIndexPathKey(e.manifestPath) === targetFast ||
          (eOutDir && eOutDir === targetDirKey) ||
          (!eOutDir && pathKey(e.manifestPath) === targetKey)
        ) {
          return e;
        }
      }
    } catch { /* ignore */ }
  }
  return null;
}

const MAX_MANIFEST_JSON_BYTES = 2 * 1024 * 1024; // No legitimate single-directory manifest exceeds 2 MiB
const MAX_TILE_LOOKUP_IO_CHECKS = 128;
const MAX_TILE_LOOKUP_MS = 150;

export function readManifestIfPresent(dirPath) {
  if (typeof dirPath !== 'string' || !dirPath.trim() || isUnsafeNetworkPath(dirPath)) return null;
  const mp = join(dirPath, MANIFEST_FILENAME);
  if (!safeExistsSync(mp)) return null;
  try {
    const st = statSync(mp);
    if (!st.isFile() || st.size > MAX_MANIFEST_JSON_BYTES) return null;
    const data = JSON.parse(readFileSync(mp, 'utf8'));
    if (data && typeof data === 'object' && data.schemaVersion === 1 && Array.isArray(data.sources)) {
      return { manifestPath: normPath(mp), data };
    }
  } catch { /* ignore */ }
  return null;
}

function fastStringBasenameLower(rawPath) {
  const s = String(rawPath || '').replace(/[\\/]+$/, '');
  const idx = Math.max(s.lastIndexOf('/'), s.lastIndexOf('\\'));
  return (idx >= 0 ? s.slice(idx + 1) : s).toLowerCase();
}

export function findManifestForTile(tileFilePath) {
  if (typeof tileFilePath !== 'string' || !tileFilePath.trim() || isUnsafeNetworkPath(tileFilePath)) return null;
  const dir = dirname(normPath(tileFilePath));
  const found = readManifestIfPresent(dir);
  if (!found) return null;
  const targetKey = pathKey(tileFilePath);
  const targetBaseLower = basename(targetKey).toLowerCase();
  const dirCache = new Map();
  const deadline = Date.now() + MAX_TILE_LOOKUP_MS;
  let ioChecks = 0;

  for (const src of found.data.sources) {
    if (!src || typeof src !== 'object' || !Array.isArray(src.tiles)) continue;
    for (const t of src.tiles) {
      if (!t || typeof t !== 'object' || typeof t.path !== 'string' || isNetworkUncPath(t.path)) continue;
      // Zero-I/O prefilter: skip entries whose filename cannot match the target tile
      if (fastStringBasenameLower(t.path) !== targetBaseLower) continue;

      const tNorm = normPath(t.path);
      if (!tNorm || isNetworkUncPath(tNorm)) continue;
      const tDir = dirname(tNorm);
      const tDirLookupKey = platform() === 'win32' ? tDir.toLowerCase() : tDir;
      let dirState = dirCache.get(tDirLookupKey);
      if (!dirState) {
        if (++ioChecks > MAX_TILE_LOOKUP_IO_CHECKS || Date.now() > deadline) {
          return null; // Fail closed on adversarial planted manifest DoS
        }
        const unsafe = resolvesToNetworkUnc(tDir, { maxSteps: 96 });
        dirState = { unsafe, realDirKey: unsafe ? null : pathKey(tDir) };
        dirCache.set(tDirLookupKey, dirState);
      }
      if (dirState.unsafe) continue;

      const expectedTileDir = dirname(targetKey);
      if (dirState.realDirKey === expectedTileDir) {
        if (!resolvesToNetworkUnc(tNorm, { maxSteps: 96 }) && pathKey(tNorm) === targetKey) {
          return { ...found, source: src, tile: t };
        }
      }
    }
  }
  return null;
}

export function findLatestManifestForSource(sourceFilePath, stateDir) {
  if (typeof sourceFilePath !== 'string' || !sourceFilePath.trim() || isUnsafeNetworkPath(sourceFilePath)) return null;
  const srcKey = pathKey(sourceFilePath);
  const srcKeyJson = JSON.stringify(srcKey).slice(1, -1).toLowerCase();
  const candidatesByFastKey = new Map();

  // Prefilter NDJSON lines by `srcKeyJson` before JSON.parse so 10 MiB indexes stay <20ms
  const legPath = legacyManifestIndexPath(stateDir);
  if (existsSync(legPath)) {
    try {
      const data = JSON.parse(readFileSync(legPath, 'utf8'));
      for (const e of data?.entries || []) {
        if (e && typeof e.manifestPath === 'string' && !isNetworkUncPath(e.manifestPath) && Array.isArray(e.sources) && e.sources.includes(srcKey)) {
          candidatesByFastKey.set(fastIndexPathKey(e.manifestPath), e);
        }
      }
    } catch { /* ignore */ }
  }

  const ndPath = manifestIndexPath(stateDir);
  if (existsSync(ndPath)) {
    try {
      const lines = readFileSync(ndPath, 'utf8').split(/\r?\n/);
      for (const line of lines) {
        if (!line || !line.trim()) continue;
        if (srcKeyJson && !line.toLowerCase().includes(srcKeyJson)) continue;
        let e;
        try { e = JSON.parse(line); } catch { continue; }
        if (e && typeof e.manifestPath === 'string' && !isNetworkUncPath(e.manifestPath) && Array.isArray(e.sources) && e.sources.includes(srcKey)) {
          candidatesByFastKey.set(fastIndexPathKey(e.manifestPath), e);
        }
      }
    } catch { /* ignore */ }
  }

  let best = null;
  for (const entry of candidatesByFastKey.values()) {
    if (safeExistsSync(entry.manifestPath)) {
      try {
        const data = JSON.parse(readFileSync(entry.manifestPath, 'utf8'));
        if (!data || typeof data !== 'object' || !Array.isArray(data.sources)) continue;
        const src = data.sources.find(
          (s) => s && typeof s === 'object' && typeof s.path === 'string' && !isUnsafeNetworkPath(s.path) && pathKey(s.path) === srcKey,
        );
        if (!src) continue;
        const ts = Date.parse(src.slicedAt || data.createdAt || '') || 0;
        if (!best || ts > best.ts) {
          best = {
            ts,
            manifestPath: entry.manifestPath,
            data,
            source: src,
            indexEntry: entry,
          };
        }
      } catch { /* ignore */ }
    }
  }
  return best
    ? { manifestPath: best.manifestPath, data: best.data, source: best.source, indexEntry: best.indexEntry }
    : null;
}
