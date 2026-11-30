// Subscribes this Host to the official RokBot update channel (schema rokbot-update-channel/v1,
// produced by ci/release-channel.mjs). The administrator configures one address; the Host fetches
// the signed release index from it, and imports the packages the administrator picks into the
// ordinary update store, from where paired clients update exactly as they do after a manual upload.
//
// The address only says where bytes come from. Nothing is accepted unless the index is signed by a
// key in official-channel-keys.mjs (or the deployment's ROKBOT_UPDATE_SERVICE_PUBLIC_KEY), and no
// package enters the update store before its size and SHA-256 match that index.
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { mkdir, readFile, rm } from 'node:fs/promises';
import nodePath from 'node:path';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { OFFICIAL_CHANNEL_KEYS } from './official-channel-keys.mjs';
import { check, HttpError } from './security.mjs';
import { JsonStore } from './storage.mjs';
import { requestStream, resolveSafeUpdateTarget } from './update-proxy.mjs';
import { normalizeEcPublicKey } from './updates.mjs';
import { MAX_BUNDLE_BYTES } from './web-client.mjs';

export const CHANNEL_SCHEMA = 'rokbot-update-channel/v1';
const TRACKS = ['stable', 'nightly', 'dogfood'];
const TARGETS = {
  'android-arm64': { platform: 'android', kinds: ['apk'] },
  ios: { platform: 'ios', kinds: ['ipa'] },
  'darwin-arm64': { platform: 'macos', kinds: ['dmg', 'zip'] },
  'win32-x64': { platform: 'windows', kinds: ['exe', 'zip'] },
  'linux-x64': { platform: 'linux', kinds: ['deb', 'tar.gz', 'appimage'] },
  'linux-arm64': { platform: 'linux', kinds: ['deb', 'tar.gz', 'appimage'] },
  web: { platform: 'web', kinds: ['zip'] },
};
// The package of each platform that paired clients update from; other kinds are download-only.
const UPDATE_KINDS = { android: ['apk'], ios: ['ipa'], macos: ['dmg', 'zip'], windows: ['exe'], linux: ['deb', 'appimage', 'tar.gz'], web: ['zip'] };
const RELEASE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const FILENAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,179}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const CONTROL_RE = /[\u0000-\u001f\u007f]/;
const MAX_INDEX_BYTES = 1024 * 1024;
const INVALID_INDEX = '升级服务返回的版本清单无效';

const text = (value, max = 64) => typeof value === 'string' && value.length > 0 && value.length <= max && !CONTROL_RE.test(value);
const artifactId = item => `${item.target}/${item.kind}`;

function kindOf(filename) {
  const lower = filename.toLowerCase();
  return lower.endsWith('.tar.gz') ? 'tar.gz' : nodePath.extname(lower).slice(1);
}

// Same bytes as canonicalJson() in ci/release-channel.mjs; host/tests/official-updates.test.mjs keeps them in step.
export function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    check(Number.isSafeInteger(value), 502, INVALID_INDEX);
    return String(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  check(typeof value === 'object', 502, INVALID_INDEX);
  return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
}

export function keyIdOf(publicKeySpkiBase64) {
  return createHash('sha256').update(Buffer.from(publicKeySpkiBase64, 'base64')).digest('hex').slice(0, 16);
}

export function validateIndex(index) {
  const ok = condition => check(condition, 502, INVALID_INDEX);
  ok(index && typeof index === 'object' && !Array.isArray(index));
  ok(index.schema === CHANNEL_SCHEMA && TRACKS.includes(index.track));
  ok(typeof index.release === 'string' && RELEASE_RE.test(index.release));
  ok(Number.isSafeInteger(index.sequence) && index.sequence > 0);
  ok(typeof index.publishedAt === 'string' && !Number.isNaN(Date.parse(index.publishedAt)));
  ok(index.notes === undefined || (typeof index.notes === 'string' && index.notes.length <= 8192));
  ok(Array.isArray(index.artifacts) && index.artifacts.length > 0 && index.artifacts.length <= 64);
  const seen = new Set();
  for (const item of index.artifacts) {
    ok(item && typeof item === 'object' && !Array.isArray(item));
    const target = Object.hasOwn(TARGETS, item.target) ? TARGETS[item.target] : null;
    ok(target && item.platform === target.platform && target.kinds.includes(item.kind));
    ok(typeof item.filename === 'string' && FILENAME_RE.test(item.filename) && kindOf(item.filename) === item.kind);
    ok(item.path === `releases/${index.release}/${item.filename}`);
    ok(Number.isSafeInteger(item.size) && item.size > 0);
    ok(typeof item.sha256 === 'string' && SHA256_RE.test(item.sha256) && text(item.version));
    if (item.platform === 'android') {
      ok(text(item.packageName, 128) && Number.isSafeInteger(item.versionCode) && item.versionCode > 0);
      ok(typeof item.certificateSha256 === 'string' && SHA256_RE.test(item.certificateSha256));
    }
    if (item.platform === 'ios') ok(text(item.build) && text(item.bundleId, 128));
    for (const id of [artifactId(item), item.filename.toLowerCase()]) {
      ok(!seen.has(id));
      seen.add(id);
    }
  }
  const s = index.signature;
  ok(s && typeof s === 'object' && s.algorithm === 'ecdsa-p256-sha256' && typeof s.value === 'string' && s.value.length > 0);
  return index;
}

/** The id of the trusted key that signed `index`; throws when none did. */
export function verifyIndex(index, trustedKeys) {
  validateIndex(index);
  const { signature, ...unsigned } = index;
  const payload = Buffer.from(`${CHANNEL_SCHEMA}\n${canonicalJson(unsigned)}`, 'utf8');
  const value = Buffer.from(signature.value, 'base64');
  for (const spki of trustedKeys) {
    const key = createPublicKey({ key: Buffer.from(spki, 'base64'), format: 'der', type: 'spki' });
    if (verify('sha256', payload, key, value)) return keyIdOf(spki);
  }
  throw new HttpError(502, '版本清单的签名不是受信任的密钥签发的');
}

function normalizeServiceUrl(raw) {
  const value = String(raw ?? '').trim();
  if (!value) return '';
  let url;
  try { url = new URL(value); } catch { url = null; }
  check(url && ['https:', 'http:'].includes(url.protocol) && !url.username && !url.password && !url.search && !url.hash,
    400, '升级服务地址无效，需要 https:// 开头且不带参数');
  return url.href.replace(/\/+$/, '');
}

export class OfficialUpdates {
  constructor(updates, { webClient = null, env = process.env, pinnedKeys = OFFICIAL_CHANNEL_KEYS, allowOrigin = null, lookupImpl = undefined } = {}) {
    this.updates = updates;
    this.webClient = webClient;
    this.allowOrigin = allowOrigin;
    this.lookupImpl = lookupImpl;
    this.envUrl = String(env.ROKBOT_UPDATE_SERVICE_URL ?? '').trim();
    // A deployment may trust an extra key (a fork, a test channel). The admin page cannot: a key
    // typed next to an address would hand trust to whoever supplied the address.
    const extra = String(env.ROKBOT_UPDATE_SERVICE_PUBLIC_KEY ?? '').split(/[\s,]+/).filter(Boolean);
    this.trustedKeys = [
      ...pinnedKeys.map(item => ({ source: 'builtin', spki: normalizeEcPublicKey(item.publicKeySpkiBase64) })),
      ...extra.map(value => ({ source: 'deployment', spki: normalizeEcPublicKey(value) })),
    ];
    this.tmpDir = nodePath.join(updates.root, 'official-tmp');
    this.store = new JsonStore(nodePath.join(updates.root, 'official-channel.json'), {
      version: 1, url: '', track: 'stable', index: null, keyId: null, checkedAt: null, lastError: null, sequences: {}, webSha256: null,
    });
    this.queue = Promise.resolve();
  }

  async load() {
    await this.store.load();
    await rm(this.tmpDir, { recursive: true, force: true });
    return this;
  }

  get url() {
    const saved = this.store.value.url;
    if (saved) return saved;
    try { return normalizeServiceUrl(this.envUrl); } catch { return ''; }
  }

  isImported(item) {
    if (item.platform === 'web') return this.store.value.webSha256 === item.sha256;
    return this.updates.store.value.releases.some(release => release.platform === item.platform && release.sha256 === item.sha256);
  }

  role(item) {
    if (item.platform === 'web' && !this.webClient) return 'download';
    const preferred = UPDATE_KINDS[item.platform].find(kind =>
      this.store.value.index?.artifacts.some(other => other.target === item.target && other.kind === kind));
    return item.kind === preferred ? 'update' : 'download';
  }

  status() {
    const state = this.store.value, url = this.url, index = state.index;
    return {
      ok: true,
      url,
      urlSource: state.url ? 'admin' : url ? 'deployment' : null,
      track: state.track,
      ready: this.trustedKeys.length > 0,
      trustedKeys: this.trustedKeys.map(item => ({ keyId: keyIdOf(item.spki), source: item.source })),
      checkedAt: state.checkedAt,
      lastError: state.lastError,
      release: index ? {
        release: index.release, sequence: index.sequence, publishedAt: index.publishedAt, notes: index.notes ?? '', keyId: state.keyId,
        artifacts: index.artifacts.map(item => ({
          id: artifactId(item), target: item.target, platform: item.platform, kind: item.kind, filename: item.filename, version: item.version,
          size: item.size, sha256: item.sha256, downloadUrl: `${url}/${item.path}`, role: this.role(item), imported: this.isImported(item),
        })),
      } : null,
    };
  }

  async setConfig(input = {}) {
    check(input && typeof input === 'object' && !Array.isArray(input), 400, '更新设置无效');
    const url = normalizeServiceUrl(input.url);
    // Refuse an address the Host would never fetch from (plain http, a private or unresolvable host).
    if (url) await this.resolve(url).catch(() => { throw new HttpError(400, '升级服务地址需要是可从公网访问的 https:// 地址'); });
    await this.store.mutate(state => {
      if (state.url !== url) Object.assign(state, { url, index: null, keyId: null, checkedAt: null, lastError: null });
    });
    return this.status();
  }

  resolve(url) {
    return resolveSafeUpdateTarget(url, { allowOrigin: this.allowOrigin, lookupImpl: this.lookupImpl });
  }

  // Every failure here is the service's side of the conversation (unreachable, a non-200 answer,
  // a redirect to somewhere the Host will not fetch from), so it is reported as one upstream error.
  async open(relative) {
    let response;
    try {
      const { target, selectedAddress } = await this.resolve(`${this.url}/${relative}`);
      response = await requestStream({ target, selectedAddress, method: 'GET', allowOrigin: this.allowOrigin, lookupImpl: this.lookupImpl });
    } catch {
      throw new HttpError(502, '无法连接升级服务');
    }
    if (response.statusCode !== 200) {
      response.resume();
      throw new HttpError(502, '无法连接升级服务');
    }
    return response;
  }

  /** Fetches and verifies the release index. Returns the new status; records the failure otherwise. */
  check() {
    return this.serial(async () => {
      check(this.url, 400, '请先填写升级服务地址');
      check(this.trustedKeys.length > 0, 409, '此 Host 没有内置升级服务的签名公钥，无法使用升级服务');
      const track = this.store.value.track;
      try {
        const response = await this.open(`${track}.json`);
        const chunks = [];
        let size = 0;
        for await (const chunk of response) {
          size += chunk.length;
          if (size > MAX_INDEX_BYTES) { response.destroy(); throw new HttpError(502, INVALID_INDEX); }
          chunks.push(chunk);
        }
        let index;
        try { index = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw new HttpError(502, INVALID_INDEX); }
        const keyId = verifyIndex(index, this.trustedKeys.map(item => item.spki));
        check(index.track === track, 502, INVALID_INDEX);
        check(index.sequence >= (this.store.value.sequences[keyId] ?? 0), 502, '升级服务返回的版本比已接受的更旧，已拒绝');
        await this.store.mutate(state => {
          Object.assign(state, { index, keyId, checkedAt: new Date().toISOString(), lastError: null });
          state.sequences[keyId] = index.sequence;
        });
      } catch (error) {
        const message = error instanceof HttpError ? error.message : '无法连接升级服务';
        await this.store.mutate(state => { state.lastError = message; state.checkedAt = new Date().toISOString(); });
        throw error instanceof HttpError ? error : new HttpError(502, message);
      }
      return this.status();
    });
  }

  /** Imports the named packages (default: every update package not imported yet) from the verified index. */
  importArtifacts(ids, origin = '') {
    return this.serial(async () => {
      const index = this.store.value.index;
      check(index, 409, '请先检查更新');
      check(ids === undefined || (Array.isArray(ids) && ids.length > 0 && ids.every(id => typeof id === 'string')), 400, '更新设置无效');
      const wanted = ids
        ? ids.map(id => {
          const item = index.artifacts.find(candidate => artifactId(candidate) === id);
          check(item, 404, '升级服务里没有这个安装包');
          check(this.role(item) === 'update', 400, '这个安装包只提供下载，不能导入');
          return item;
        })
        : index.artifacts.filter(item => this.role(item) === 'update' && !this.isImported(item));
      const results = [];
      for (const item of wanted) {
        if (this.isImported(item)) { results.push({ id: artifactId(item), state: 'unchanged' }); continue; }
        const published = item.platform === 'web' ? await this.installWeb(item) : await this.publish(item, index, origin);
        results.push({ id: artifactId(item), state: 'imported', ...(published ? { published } : {}) });
      }
      return { ...this.status(), results };
    });
  }

  /** Downloads one package to a private file and returns its path once size and SHA-256 match the index. */
  async download(item, limit) {
    check(item.size <= limit, 413, '安装包文件过大');
    await mkdir(this.tmpDir, { recursive: true, mode: 0o700 });
    const file = nodePath.join(this.tmpDir, `${randomBytes(8).toString('hex')}.part`);
    const hash = createHash('sha256');
    let size = 0;
    const meter = new Transform({
      transform(chunk, _encoding, done) {
        size += chunk.length;
        if (size > item.size) return done(new HttpError(502, '安装包校验失败：大小或 SHA-256 与版本清单不一致'));
        hash.update(chunk);
        done(null, chunk);
      },
    });
    try {
      await pipeline(await this.open(item.path), meter, createWriteStream(file, { flags: 'wx', mode: 0o600 }));
      check(size === item.size && hash.digest('hex') === item.sha256, 502, '安装包校验失败：大小或 SHA-256 与版本清单不一致');
    } catch (error) {
      await rm(file, { force: true });
      throw error instanceof HttpError ? error : new HttpError(502, '无法连接升级服务');
    }
    return file;
  }

  async publish(item, index, origin) {
    const file = await this.download(item, this.updates.maxUploadBytes);
    try {
      const upload = createReadStream(file);
      upload.headers = { 'content-length': String(item.size) };
      const query = new URLSearchParams({ platform: item.platform, filename: item.filename });
      const stored = await this.updates.handleUpload(upload, new URL(`http://host.invalid/?${query}`));
      const sameApk = item.platform !== 'android' || (stored.apkInfo?.certificateSha256 === item.certificateSha256 &&
        stored.apkInfo?.packageName === item.packageName && Number(stored.apkInfo?.versionCode) === item.versionCode);
      if (!sameApk || stored.sha256 !== item.sha256) {
        await rm(nodePath.join(this.updates.artifactsDir, item.platform, item.filename), { force: true });
        throw new HttpError(502, !sameApk ? 'APK 的签名证书与版本清单不一致' : '安装包校验失败：大小或 SHA-256 与版本清单不一致');
      }
      return await this.updates.publish({
        platform: item.platform, track: index.track, filename: item.filename, version: item.version, releaseNotes: index.notes ?? '',
        ...(item.platform === 'android' ? { versionName: item.version, versionCode: item.versionCode, packageName: item.packageName,
          certificateSha256: item.certificateSha256 } : {}),
        ...(item.platform === 'ios' ? { build: item.build, bundleId: item.bundleId } : {}),
        ...(['macos', 'linux'].includes(item.platform) ? { targetPlatform: item.target } : {}),
      }, origin);
    } finally {
      await rm(file, { force: true });
    }
  }

  async installWeb(item) {
    const file = await this.download(item, MAX_BUNDLE_BYTES);
    try {
      await this.webClient.install(await readFile(file));
      await this.store.mutate(state => { state.webSha256 = item.sha256; });
    } finally {
      await rm(file, { force: true });
    }
    return null;
  }

  // One check or import at a time: two imports of the same package would race on its file name.
  serial(work) {
    const run = this.queue.then(work);
    this.queue = run.catch(() => {});
    return run;
  }
}
