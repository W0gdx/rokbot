#!/usr/bin/env node
// Official update channel for RokBot (schema rokbot-update-channel/v1).
//
// Builds the signed, relocatable tree that the maintainer hosts on Cloudflare R2 (or any static
// host), verifies it, and uploads it through the S3 API. Zero external dependencies.
//
//   <base>/<track>.json                        mutable pointer: the signed index of the newest release
//   <base>/releases/<release>/release.json     the same signed index, immutable
//   <base>/releases/<release>/<artifact>       immutable installers
//
// Every path in the index is relative to <base>, so the tree can move to another domain without
// re-signing. A reader fetches one small pointer object, which a single PUT replaces atomically;
// everything it names was uploaded and checked before the pointer moved.
import { createHash, createHmac, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { createReadStream } from 'node:fs';
import { copyFile, mkdir, readFile, rename, stat, writeFile } from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { entryBytes, readZip } from '../android/patchers/signing.mjs';
import { extractManifestInfo } from '../android/patchers/manifest.mjs';
import { assertSignedApkCertificate } from '../android/release/signing-guard.mjs';
import { OFFICIAL_CHANNEL_KEYS } from '../host/server/official-channel-keys.mjs';
import { loadManifestSigningKey, normalizeEcPublicKey } from './release-sign.mjs';

export const CHANNEL_SCHEMA = 'rokbot-update-channel/v1';
export const CHANNEL_TRACKS = ['stable', 'nightly', 'dogfood'];
// target -> the Host platform it belongs to and the artifact kinds it may carry.
export const CHANNEL_TARGETS = Object.freeze({
  'android-arm64': { platform: 'android', kinds: ['apk'] },
  ios: { platform: 'ios', kinds: ['ipa'] },
  'darwin-arm64': { platform: 'macos', kinds: ['dmg', 'zip'] },
  'win32-x64': { platform: 'windows', kinds: ['exe', 'zip'] },
  'linux-x64': { platform: 'linux', kinds: ['deb', 'tar.gz', 'appimage'] },
  'linux-arm64': { platform: 'linux', kinds: ['deb', 'tar.gz', 'appimage'] },
  web: { platform: 'web', kinds: ['zip'] },
});

const RELEASE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const FILENAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,179}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const CONTROL_RE = /[\u0000-\u001f\u007f]/;
const MAX_ARTIFACTS = 64;
const IMMUTABLE_CACHE = 'public, max-age=31536000, immutable';
const POINTER_CACHE = 'public, max-age=60';
const CONTENT_TYPES = {
  apk: 'application/vnd.android.package-archive', ipa: 'application/octet-stream', dmg: 'application/x-apple-diskimage',
  exe: 'application/vnd.microsoft.portable-executable', zip: 'application/zip', deb: 'application/vnd.debian.binary-package',
  'tar.gz': 'application/gzip', appimage: 'application/octet-stream',
};

const sha256Hex = bytes => createHash('sha256').update(bytes).digest('hex');
const need = (condition, message) => { if (!condition) throw new Error(message); };
const text = (value, max = 64) => typeof value === 'string' && value.length > 0 && value.length <= max && !CONTROL_RE.test(value);

export async function sha256File(filename) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(filename)) hash.update(chunk);
  return hash.digest('hex');
}

export function artifactKind(filename) {
  const lower = String(filename).toLowerCase();
  if (lower.endsWith('.tar.gz')) return 'tar.gz';
  const ext = path.extname(lower).slice(1);
  return Object.hasOwn(CONTENT_TYPES, ext) ? ext : null;
}

// Deterministic JSON: sorted keys, no whitespace, integers only. The signature covers these bytes.
export function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    need(Number.isSafeInteger(value), 'Channel index numbers must be safe integers');
    return String(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  need(typeof value === 'object', 'Unsupported value in channel index');
  return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
}

export function channelKeyId(publicKeySpkiBase64) {
  return sha256Hex(Buffer.from(normalizeEcPublicKey(publicKeySpkiBase64), 'base64')).slice(0, 16);
}

function signedPayload(index) {
  const { signature: _signature, ...unsigned } = index;
  return Buffer.from(`${CHANNEL_SCHEMA}\n${canonicalJson(unsigned)}`, 'utf8');
}

export function signChannelIndex(index, privateKey, publicKeySpkiBase64) {
  const key = typeof privateKey === 'string' ? createPrivateKey(privateKey) : privateKey;
  const { signature: _signature, ...unsigned } = index;
  validateChannelIndex(unsigned, { signed: false });
  return {
    ...unsigned,
    signature: {
      algorithm: 'ecdsa-p256-sha256',
      keyId: channelKeyId(publicKeySpkiBase64),
      value: sign('sha256', signedPayload(unsigned), key).toString('base64'),
    },
  };
}

/** Throws unless one of `publicKeys` (base64 SPKI or PEM) signed `index`. Returns the key id that did. */
export function verifyChannelIndex(index, publicKeys) {
  validateChannelIndex(index);
  const keys = [].concat(publicKeys ?? []).map(normalizeEcPublicKey);
  need(keys.length > 0, 'No trusted update channel key is configured');
  const payload = signedPayload(index);
  const value = Buffer.from(index.signature.value, 'base64');
  for (const spki of keys) {
    const key = createPublicKey({ key: Buffer.from(spki, 'base64'), format: 'der', type: 'spki' });
    if (verify('sha256', payload, key, value)) return { keyId: channelKeyId(spki) };
  }
  throw new Error('Update channel index signature is not from a trusted key');
}

export function validateChannelIndex(index, { signed = true } = {}) {
  need(index && typeof index === 'object' && !Array.isArray(index), 'Invalid update channel index');
  need(index.schema === CHANNEL_SCHEMA, `Unsupported update channel schema: ${index.schema}`);
  need(CHANNEL_TRACKS.includes(index.track), `Invalid track: ${index.track}`);
  need(typeof index.release === 'string' && RELEASE_RE.test(index.release), 'Invalid release id');
  need(Number.isSafeInteger(index.sequence) && index.sequence > 0, 'Invalid sequence');
  need(typeof index.publishedAt === 'string' && !Number.isNaN(Date.parse(index.publishedAt)), 'Invalid publishedAt');
  need(index.notes === undefined || (typeof index.notes === 'string' && index.notes.length <= 8192), 'Invalid notes');
  need(Array.isArray(index.artifacts) && index.artifacts.length > 0 && index.artifacts.length <= MAX_ARTIFACTS, 'Invalid artifact list');
  const seen = new Set();
  for (const item of index.artifacts) {
    need(item && typeof item === 'object' && !Array.isArray(item), 'Invalid artifact');
    const target = Object.hasOwn(CHANNEL_TARGETS, item.target) ? CHANNEL_TARGETS[item.target] : null;
    need(target, `Unknown artifact target: ${item.target}`);
    need(item.platform === target.platform, `Artifact platform does not match target ${item.target}`);
    need(target.kinds.includes(item.kind), `Artifact kind ${item.kind} is not allowed for ${item.target}`);
    need(typeof item.filename === 'string' && FILENAME_RE.test(item.filename) && artifactKind(item.filename) === item.kind,
      `Invalid artifact filename: ${item.filename}`);
    need(item.path === `releases/${index.release}/${item.filename}`, `Invalid artifact path: ${item.path}`);
    need(Number.isSafeInteger(item.size) && item.size > 0, `Invalid artifact size: ${item.filename}`);
    need(typeof item.sha256 === 'string' && SHA256_RE.test(item.sha256), `Invalid artifact sha256: ${item.filename}`);
    need(text(item.version), `Invalid artifact version: ${item.filename}`);
    if (item.platform === 'android') {
      need(text(item.packageName, 128) && Number.isSafeInteger(item.versionCode) && item.versionCode > 0 &&
        typeof item.certificateSha256 === 'string' && SHA256_RE.test(item.certificateSha256), `Invalid Android artifact: ${item.filename}`);
    }
    if (item.platform === 'ios') need(text(item.build) && text(item.bundleId, 128), `Invalid iOS artifact: ${item.filename}`);
    for (const id of [`${item.target}/${item.kind}`, item.filename.toLowerCase()]) {
      need(!seen.has(id), `Duplicate artifact: ${id}`);
      seen.add(id);
    }
  }
  if (signed) {
    const s = index.signature;
    need(s && typeof s === 'object' && s.algorithm === 'ecdsa-p256-sha256' && typeof s.keyId === 'string' &&
      typeof s.value === 'string' && s.value.length > 0, 'Update channel index is not signed');
  }
  return index;
}

function readApk(file, bytes, { devSigning }) {
  // Refuses anything not signed with the pinned release certificate unless dev signing is explicit.
  const verified = assertSignedApkCertificate({ apkPath: file, apkBytes: bytes, enforceReleasePin: !devSigning, minSdk: 24 });
  const manifests = readZip(bytes).entries.filter(entry => entry.name === 'AndroidManifest.xml');
  need(manifests.length === 1, 'Invalid APK: expected exactly one AndroidManifest.xml');
  const info = extractManifestInfo(entryBytes(manifests[0]));
  need(info.packageName && info.versionName && info.versionCode, 'Invalid APK: missing package or version');
  return {
    version: String(info.versionName), versionCode: Number(info.versionCode), packageName: String(info.packageName),
    certificateSha256: verified.certificateSha256,
  };
}

/** Fails unless Gatekeeper would accept the disk image: a stapled notarization ticket on a Developer ID signature. */
export function assertNotarized(file, { run = execFileSync } = {}) {
  need(process.platform === 'darwin', '--require-notarized needs macOS (xcrun stapler)');
  run('xcrun', ['stapler', 'validate', file], { stdio: 'pipe' });
  run('spctl', ['--assess', '--type', 'open', '--context', 'context:primary-signature', file], { stdio: 'pipe' });
}

/**
 * Writes the channel tree for one release into `outDir` and returns the signed index.
 * `artifacts`: [{ target, file, version?, build?, bundleId? }]. Android versions come from the APK.
 */
export async function buildChannel({
  outDir, release, artifacts, keyInfo, track = 'stable', sequence, notes = '', devSigning = false,
  requireNotarized = false, now = new Date(), notarized = assertNotarized,
}) {
  need(RELEASE_RE.test(String(release ?? '')), 'Invalid --release (letters, digits, dot, dash, underscore; at most 64)');
  need(CHANNEL_TRACKS.includes(track), `Invalid track: ${track}`);
  need(Array.isArray(artifacts) && artifacts.length > 0, 'At least one --artifact is required');
  const releaseDir = path.join(outDir, 'releases', release);
  const entries = [];
  for (const spec of artifacts) {
    const target = Object.hasOwn(CHANNEL_TARGETS, spec.target) ? CHANNEL_TARGETS[spec.target] : null;
    need(target, `Unknown target ${spec.target}; use one of ${Object.keys(CHANNEL_TARGETS).join(', ')}`);
    const file = path.resolve(spec.file);
    const filename = path.basename(file);
    const kind = artifactKind(filename);
    need(FILENAME_RE.test(filename), `Artifact file name must be plain ASCII without spaces: ${filename}`);
    need(kind && target.kinds.includes(kind), `${filename} is not a ${target.kinds.join(' / ')} file for ${spec.target}`);
    const info = await stat(file);
    need(info.isFile() && info.size > 0, `Not a file: ${file}`);
    const entry = { target: spec.target, platform: target.platform, kind, filename, path: `releases/${release}/${filename}`, size: info.size };
    if (target.platform === 'android') {
      const bytes = await readFile(file);
      Object.assign(entry, { sha256: sha256Hex(bytes) }, readApk(file, bytes, { devSigning }));
    } else {
      entry.sha256 = await sha256File(file);
      entry.version = String(spec.version ?? '');
      if (target.platform === 'ios') Object.assign(entry, { build: String(spec.build ?? ''), bundleId: String(spec.bundleId ?? '') });
    }
    if (requireNotarized && kind === 'dmg') notarized(file);
    entries.push({ entry, file });
  }
  const index = signChannelIndex({
    schema: CHANNEL_SCHEMA, track, release,
    sequence: sequence ?? Math.floor(now.getTime() / 1000),
    publishedAt: now.toISOString(),
    ...(notes ? { notes } : {}),
    artifacts: entries.map(item => item.entry),
  }, keyInfo.privateKey, keyInfo.publicKeySpkiBase64);
  verifyChannelIndex(index, [keyInfo.publicKeySpkiBase64]);

  await mkdir(releaseDir, { recursive: true });
  for (const { entry, file } of entries) {
    const dest = path.join(releaseDir, entry.filename);
    const existing = await stat(dest).catch(() => null);
    if (existing) need(existing.size === entry.size && await sha256File(dest) === entry.sha256,
      `${entry.path} already exists with different content; published files are immutable, use a new --release`);
    else if (path.resolve(dest) !== file) await copyFile(file, dest);
  }
  let bytes = `${JSON.stringify(index, null, 2)}\n`;
  const releaseJson = path.join(releaseDir, 'release.json');
  const previous = await readFile(releaseJson, 'utf8').catch(() => null);
  if (previous !== null) {
    // release.json is immutable once uploaded, so building the same release again keeps its bytes.
    const before = JSON.parse(previous);
    const same = canonicalJson(before.artifacts) === canonicalJson(index.artifacts) && before.track === track &&
      (before.notes ?? '') === notes && (sequence === undefined || before.sequence === sequence);
    need(same, `Release ${release} was already built with different contents; published releases are immutable, use a new --release`);
    verifyChannelIndex(before, [keyInfo.publicKeySpkiBase64]);
    await writeAtomic(path.join(outDir, `${track}.json`), previous);
    return before;
  }
  await writeAtomic(releaseJson, bytes);
  await writeAtomic(path.join(outDir, `${track}.json`), bytes);
  return index;
}

async function writeAtomic(target, bytes) {
  await mkdir(path.dirname(target), { recursive: true });
  const tmp = `${target}.tmp-${process.pid}-${Date.now()}`;
  await writeFile(tmp, bytes);
  await rename(tmp, target);
}

/** Verifies a local channel tree: signature, pointer and release copy agree, every artifact matches. */
export async function verifyChannelDir({ dir, track = 'stable', publicKeys }) {
  const pointerBytes = await readFile(path.join(dir, `${track}.json`));
  const index = JSON.parse(pointerBytes.toString('utf8'));
  const { keyId } = verifyChannelIndex(index, publicKeys);
  need(index.track === track, `${track}.json describes track ${index.track}`);
  const releaseBytes = await readFile(path.join(dir, 'releases', index.release, 'release.json'));
  need(releaseBytes.equals(pointerBytes), `${track}.json and releases/${index.release}/release.json differ`);
  for (const item of index.artifacts) {
    const file = path.join(dir, ...item.path.split('/'));
    const info = await stat(file).catch(() => null);
    need(info?.isFile(), `Missing artifact: ${item.path}`);
    need(info.size === item.size, `Size mismatch: ${item.path}`);
    need(await sha256File(file) === item.sha256, `SHA-256 mismatch: ${item.path}`);
  }
  return { index, keyId, pointerBytes };
}

// ---------- S3 (Cloudflare R2) ----------

const rfc3986 = value => encodeURIComponent(value).replace(/[!'()*]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
const hmac = (key, data) => createHmac('sha256', key).update(data).digest();

/** AWS Signature Version 4 for one S3 request. Returns the headers to send, Authorization included. */
export function signS3Request({ method, url, headers = {}, payloadSha256, accessKeyId, secretAccessKey, region = 'auto', date = new Date() }) {
  const target = new URL(url);
  const amzDate = date.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
  const day = amzDate.slice(0, 8);
  const all = { ...Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v).trim().replace(/\s+/g, ' ')])),
    host: target.host, 'x-amz-content-sha256': payloadSha256, 'x-amz-date': amzDate };
  const names = Object.keys(all).sort();
  const canonicalUri = target.pathname.split('/').map(part => rfc3986(decodeURIComponent(part))).join('/');
  const canonicalQuery = [...target.searchParams].map(([k, v]) => `${rfc3986(k)}=${rfc3986(v)}`).sort().join('&');
  const canonicalRequest = [method, canonicalUri, canonicalQuery, ...names.map(name => `${name}:${all[name]}`), '', names.join(';'), payloadSha256].join('\n');
  const scope = `${day}/${region}/s3/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256Hex(canonicalRequest)].join('\n');
  const signingKey = hmac(hmac(hmac(hmac(`AWS4${secretAccessKey}`, day), region), 's3'), 'aws4_request');
  const signature = createHmac('sha256', signingKey).update(stringToSign).digest('hex');
  return { ...all, authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope},SignedHeaders=${names.join(';')},Signature=${signature}` };
}

export class S3Client {
  constructor({ endpoint, bucket, accessKeyId, secretAccessKey, region = 'auto', now = () => new Date() }) {
    need(endpoint && bucket && accessKeyId && secretAccessKey, 'S3 endpoint, bucket, access key id and secret access key are required');
    this.endpoint = String(endpoint).replace(/\/+$/, '');
    Object.assign(this, { bucket, accessKeyId, secretAccessKey, region, now });
  }

  url(key) {
    return `${this.endpoint}/${[this.bucket, ...key.split('/')].map(rfc3986).join('/')}`;
  }

  async request(method, key, { headers = {}, bytes = null, file = null, size = 0, sha256 = null } = {}) {
    const url = this.url(key);
    const length = bytes ? bytes.length : file ? size : 0;
    const payloadSha256 = bytes ? sha256Hex(bytes) : file ? sha256 : sha256Hex('');
    const signed = signS3Request({ method, url, headers, payloadSha256, accessKeyId: this.accessKeyId,
      secretAccessKey: this.secretAccessKey, region: this.region, date: this.now() });
    const target = new URL(url);
    const client = target.protocol === 'https:' ? https : http;
    return new Promise((resolve, reject) => {
      const req = client.request(target, { method, headers: { ...signed, ...(method === 'PUT' ? { 'content-length': String(length) } : {}) } }, res => {
        const chunks = [];
        res.on('data', chunk => chunks.push(chunk));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
        res.on('error', reject);
      });
      req.setTimeout(120_000, () => req.destroy(new Error(`S3 ${method} ${key} timed out`)));
      req.on('error', reject);
      if (bytes) req.end(bytes);
      else if (file) createReadStream(file).on('error', error => req.destroy(error)).pipe(req);
      else req.end();
    });
  }

  /** { size, sha256 } of an object, or null when it does not exist. */
  async head(key) {
    const res = await this.request('HEAD', key);
    if (res.status === 404) return null;
    need(res.status === 200, `S3 HEAD ${key} failed with HTTP ${res.status}`);
    return { size: Number(res.headers['content-length']), sha256: res.headers['x-amz-meta-sha256'] ?? null };
  }

  async get(key) {
    const res = await this.request('GET', key);
    if (res.status === 404) return null;
    need(res.status === 200, `S3 GET ${key} failed with HTTP ${res.status}`);
    return res.body;
  }

  async put(key, body, { contentType, cacheControl }) {
    const sha256 = body.bytes ? sha256Hex(body.bytes) : body.sha256;
    const res = await this.request('PUT', key, { ...body, sha256,
      headers: { 'content-type': contentType, 'cache-control': cacheControl, 'x-amz-meta-sha256': sha256 } });
    need(res.status === 200, `S3 PUT ${key} failed with HTTP ${res.status}: ${res.body.toString('utf8').slice(0, 300)}`);
  }
}

/**
 * Uploads a verified channel tree. Immutable objects go first and are checked on the bucket; the
 * pointer is written last, and only when it moves forward. Without `publish` nothing is written.
 */
export async function uploadChannel({ dir, client, publicKeys, track = 'stable', prefix = '', publish = false, allowRollback = false, log = () => {} }) {
  const { index, pointerBytes } = await verifyChannelDir({ dir, track, publicKeys });
  const base = String(prefix).replace(/^\/+|\/+$/g, '');
  const key = relative => (base ? `${base}/${relative}` : relative);
  const immutable = [
    ...index.artifacts.map(item => ({ key: key(item.path), file: path.join(dir, ...item.path.split('/')), size: item.size, sha256: item.sha256,
      contentType: CONTENT_TYPES[item.kind] })),
    { key: key(`releases/${index.release}/release.json`), bytes: pointerBytes, size: pointerBytes.length, sha256: sha256Hex(pointerBytes),
      contentType: 'application/json; charset=utf-8' },
  ];
  const pointerKey = key(`${track}.json`);
  const plan = { release: index.release, sequence: index.sequence, publish, uploaded: [], unchanged: [], pointer: 'unchanged' };
  if (!client) {
    need(!publish, 'S3 credentials are required to publish');
    plan.uploaded = immutable.map(item => item.key);
    plan.pointer = 'would-write';
    log(`dry run without credentials: ${immutable.length} immutable objects, then ${pointerKey}`);
    return plan;
  }

  const currentBytes = await client.get(pointerKey);
  if (currentBytes) {
    const current = JSON.parse(currentBytes.toString('utf8'));
    if (!currentBytes.equals(pointerBytes) && !allowRollback) {
      need(Number.isSafeInteger(current.sequence) && index.sequence > current.sequence,
        `${pointerKey} is already at sequence ${current.sequence} (release ${current.release}); refusing to move it back to ${index.sequence}. ` +
        'Build with a higher --sequence, or pass --allow-rollback.');
    }
  }
  for (const item of immutable) {
    const existing = await client.head(item.key);
    if (existing) {
      need(existing.size === item.size && existing.sha256 === item.sha256,
        `${item.key} already exists on the bucket with different content; published files are immutable, use a new --release`);
      plan.unchanged.push(item.key);
      continue;
    }
    plan.uploaded.push(item.key);
    if (!publish) continue;
    log(`upload ${item.key} (${item.size} bytes)`);
    await client.put(item.key, item.bytes ? { bytes: item.bytes } : { file: item.file, size: item.size, sha256: item.sha256 },
      { contentType: item.contentType, cacheControl: IMMUTABLE_CACHE });
    const stored = await client.head(item.key);
    need(stored && stored.size === item.size && stored.sha256 === item.sha256, `${item.key} did not store correctly`);
  }
  if (currentBytes?.equals(pointerBytes)) return plan;
  plan.pointer = publish ? 'written' : 'would-write';
  if (!publish) return plan;
  log(`switch ${pointerKey} to release ${index.release}`);
  await client.put(pointerKey, { bytes: pointerBytes }, { contentType: 'application/json; charset=utf-8', cacheControl: POINTER_CACHE });
  const stored = await client.get(pointerKey);
  need(stored?.equals(pointerBytes), `${pointerKey} did not store correctly`);
  return plan;
}

export function s3ClientFromEnv(env = process.env) {
  const endpoint = env.R2_ENDPOINT || (env.R2_ACCOUNT_ID ? `https://${env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com` : '');
  const values = [endpoint, env.R2_BUCKET, env.R2_ACCESS_KEY_ID, env.R2_SECRET_ACCESS_KEY];
  if (values.every(value => !value)) return null;
  need(values.every(Boolean), 'Set R2_ACCOUNT_ID (or R2_ENDPOINT), R2_BUCKET, R2_ACCESS_KEY_ID and R2_SECRET_ACCESS_KEY together');
  return new S3Client({ endpoint, bucket: env.R2_BUCKET, accessKeyId: env.R2_ACCESS_KEY_ID, secretAccessKey: env.R2_SECRET_ACCESS_KEY });
}

// ---------- CLI ----------

const USAGE = `Usage:
  node ci/release-channel.mjs build --release <id> --out <dir> --manifest-key <key.json>
        --artifact target=<target>,file=<path>[,version=<v>][,build=<n>][,bundleId=<id>] [--artifact ...]
        [--track stable] [--sequence <n>] [--notes-file <file>] [--require-notarized] [--dev-signing]
  node ci/release-channel.mjs verify --dir <dir> [--track stable] [--public-key <base64 SPKI | PEM file>]
  node ci/release-channel.mjs upload --dir <dir> [--track stable] [--prefix <path>] [--public-key <...>]
        [--publish] [--allow-rollback]
  node ci/release-channel.mjs public-key --manifest-key <key.json>

Targets: ${Object.entries(CHANNEL_TARGETS).map(([name, t]) => `${name} (${t.kinds.join('|')})`).join(', ')}
Android versions are read from the APK, which must carry the pinned release certificate.
verify and upload trust host/server/official-channel-keys.mjs unless --public-key is given.
upload is a dry run unless --publish is given. It reads R2_ACCOUNT_ID (or R2_ENDPOINT), R2_BUCKET,
R2_ACCESS_KEY_ID and R2_SECRET_ACCESS_KEY from the environment.`;

function parseArgs(argv) {
  const flags = new Set(['--publish', '--allow-rollback', '--require-notarized', '--dev-signing', '--help']);
  const values = {}, artifacts = [];
  for (let i = 0; i < argv.length; i++) {
    const name = argv[i];
    if (flags.has(name)) { values[name] = true; continue; }
    need(name.startsWith('--') && argv[i + 1] !== undefined, `Unexpected argument: ${name}`);
    const value = argv[++i];
    if (name === '--artifact') {
      const spec = Object.fromEntries(value.split(',').map(pair => {
        const at = pair.indexOf('=');
        need(at > 0, `Invalid --artifact field: ${pair}`);
        return [pair.slice(0, at), pair.slice(at + 1)];
      }));
      need(spec.target && spec.file, '--artifact needs target=<target>,file=<path>');
      artifacts.push(spec);
    } else {
      need(!(name in values), `${name} given twice`);
      values[name] = value;
    }
  }
  return { values, artifacts };
}

async function trustedKeys(raw) {
  if (!raw) return OFFICIAL_CHANNEL_KEYS.map(item => item.publicKeySpkiBase64);
  const fromFile = await readFile(raw, 'utf8').catch(() => null);
  return [normalizeEcPublicKey(fromFile ?? raw)];
}

async function cli(argv) {
  const [command, ...rest] = argv;
  const { values, artifacts } = parseArgs(rest);
  if (!command || command === '--help' || values['--help']) return console.log(USAGE);
  const print = value => console.log(JSON.stringify(value, null, 2));
  if (command === 'public-key') {
    need(values['--manifest-key'], 'Missing --manifest-key');
    const info = await loadManifestSigningKey(path.resolve(values['--manifest-key']));
    return print({ keyId: channelKeyId(info.publicKeySpkiBase64), publicKeySpkiBase64: info.publicKeySpkiBase64,
      addedOn: new Date().toISOString().slice(0, 10) });
  }
  if (command === 'build') {
    need(values['--release'] && values['--out'] && values['--manifest-key'], 'Missing --release, --out or --manifest-key');
    const keyFile = path.resolve(values['--manifest-key']);
    need(await stat(keyFile).catch(() => null), `Manifest key not found: ${keyFile} (create it with ci/release-sign.mjs init-manifest-key)`);
    const index = await buildChannel({
      outDir: path.resolve(values['--out']), release: values['--release'], artifacts, keyInfo: await loadManifestSigningKey(keyFile),
      track: values['--track'] ?? 'stable', sequence: values['--sequence'] === undefined ? undefined : Number(values['--sequence']),
      notes: values['--notes-file'] ? (await readFile(values['--notes-file'], 'utf8')).trim() : '',
      devSigning: values['--dev-signing'] === true, requireNotarized: values['--require-notarized'] === true,
    });
    return print({ built: true, out: path.resolve(values['--out']), index });
  }
  if (command === 'verify' || command === 'upload') {
    need(values['--dir'], 'Missing --dir');
    const options = { dir: path.resolve(values['--dir']), track: values['--track'] ?? 'stable', publicKeys: await trustedKeys(values['--public-key']) };
    if (command === 'verify') {
      const { index, keyId } = await verifyChannelDir(options);
      return print({ verified: true, keyId, release: index.release, sequence: index.sequence, artifacts: index.artifacts.map(item => item.path) });
    }
    return print(await uploadChannel({ ...options, client: s3ClientFromEnv(), prefix: values['--prefix'] ?? '',
      publish: values['--publish'] === true, allowRollback: values['--allow-rollback'] === true, log: line => console.error(line) }));
  }
  throw new Error(`Unknown command: ${command}\n\n${USAGE}`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  cli(process.argv.slice(2)).catch(error => { console.error(error.message); process.exitCode = 1; });
}
