import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { buildChannel, canonicalJson as publisherCanonicalJson } from '../../ci/release-channel.mjs';
import { createEntry, createSigningIdentity, entryBytes, readZip, signApk, writeZip } from '../../android/patchers/signing.mjs';
import { canonicalJson, verifyIndex } from '../server/official-updates.mjs';

const dependencies = existsSync(new URL('../server/node_modules/ws/package.json', import.meta.url));
const skip = { skip: !dependencies && 'run npm ci --prefix host/server' };
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const repoRoot = fileURLToPath(new URL('../../', import.meta.url));

function newKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return { privateKey, publicKeySpkiBase64: publicKey.export({ format: 'der', type: 'spki' }).toString('base64') };
}

async function tempDir(t, prefix) {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

async function sourceArtifacts(dir, tag) {
  const base = await readFile(join(repoRoot, 'android/bin/rokbot-native-base.apk'));
  const manifest = entryBytes(readZip(base).entries.find(entry => entry.name === 'AndroidManifest.xml'));
  const apk = join(dir, `RokBotLocal-${tag}-android.apk`);
  await writeFile(apk, signApk(writeZip([
    createEntry('AndroidManifest.xml', manifest, { store: true }),
    createEntry('assets/payload.bin', Buffer.from(`apk-${tag}-${'p'.repeat(4096)}`), { store: true }),
  ]), createSigningIdentity({ type: 'rsa', modulusLength: 2048 })));
  const plain = async (name, target, version) => {
    const file = join(dir, name);
    await writeFile(file, Buffer.from(`${name}:${'z'.repeat(3000)}`));
    return { target, file, version };
  };
  return [
    await plain(`RokBotLocal-${tag}-x64-Setup.exe`, 'win32-x64', tag),
    await plain(`RokBotLocal-${tag}-x64-portable.zip`, 'win32-x64', tag),
    await plain(`RokBotLocal-${tag}-arm64.dmg`, 'darwin-arm64', tag),
    await plain(`RokBotLocal-${tag}-linux-arm64.deb`, 'linux-arm64', tag),
    { ...(await plain(`RokBot-Local-${tag}.ipa`, 'ios', tag)), build: '29519.3', bundleId: 'dev.rokbot.local' },
    { target: 'android-arm64', file: apk },
  ];
}

// The update service: a static file server over the channel tree, like a public R2 bucket.
async function startChannel(t) {
  const root = await tempDir(t, 'rokbot-official-channel-');
  const state = { hits: [], override: null };
  const server = http.createServer(async (request, response) => {
    state.hits.push(request.url);
    if (state.override && await state.override(request, response)) return;
    const body = await readFile(join(root, ...decodeURIComponent(request.url).split('/').filter(part => part && part !== '..'))).catch(() => null);
    if (!body) return response.writeHead(404).end();
    response.writeHead(200, { 'content-length': String(body.length) }).end(body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  return { root, state, origin: `http://127.0.0.1:${server.address().port}` };
}

async function startHost(t, officialUpdates) {
  const { createSelfHostServer } = await import('../server/index.mjs');
  const dir = await tempDir(t, 'rokbot-official-host-');
  const core = http.createServer((req, res) => res.writeHead(200, { 'content-type': 'application/json' }).end('null'));
  await new Promise(resolve => core.listen(0, '127.0.0.1', resolve));
  const coreUrl = `http://127.0.0.1:${core.address().port}`;
  const host = await createSelfHostServer({ dataDir: dir, hostUrl: coreUrl, vncUrl: coreUrl, forkVncUrl: coreUrl, internalToken: 'c'.repeat(40), officialUpdates });
  await host.start(0, '127.0.0.1');
  t.after(async () => { await host.close(); await new Promise(resolve => core.close(resolve)); });
  const origin = `http://127.0.0.1:${host.server.address().port}`;
  const cookie = `rokbot_admin=${await host.auth.setup(host.auth.setupKey, 'AdminPass123')}`;
  const device = await host.auth.pair({ password: 'AdminPass123', deviceName: 'Test Client', platform: 'desktop' });
  const admin = async (method, path, body) => {
    const response = await fetch(`${origin}${path}`, {
      method, headers: { cookie, 'x-rokbot-csrf': '1', ...(body ? { 'content-type': 'application/json' } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    return { status: response.status, body: await response.json() };
  };
  const asDevice = path => fetch(`${origin}${path}`, { headers: { authorization: `Bearer ${device.token}` } });
  return { dir, origin, admin, asDevice };
}

async function artifactFiles(hostDir) {
  const out = [];
  for (const platform of await readdir(join(hostDir, 'updates', 'artifacts'))) {
    for (const name of await readdir(join(hostDir, 'updates', 'artifacts', platform))) out.push(`${platform}/${name}`);
  }
  return out.sort();
}

test('the Host and the publisher sign the same bytes', () => {
  const sample = { schema: 'x', b: [3, { z: null, a: 'é"\n' }], a: true, n: 9007199254740991 };
  assert.equal(canonicalJson(sample), publisherCanonicalJson(sample));
});

test('one address is enough: check, import, and paired clients update from the Host', skip, async t => {
  const channel = await startChannel(t);
  const key = newKey();
  const src = await tempDir(t, 'rokbot-official-src-');
  const index = await buildChannel({ outDir: join(channel.root, 'rokbot'), release: '2026.12.01', sequence: 20, notes: '修复问题',
    artifacts: await sourceArtifacts(src, '1.3.5'), keyInfo: key, devSigning: true });
  assert.equal(verifyIndex(index, [key.publicKeySpkiBase64]), index.signature.keyId, 'the Host accepts what the publisher signs');

  const host = await startHost(t, { pinnedKeys: [{ publicKeySpkiBase64: key.publicKeySpkiBase64 }], allowOrigin: channel.origin, env: {} });
  assert.equal((await fetch(`${host.origin}/admin/api/updates/official`)).status, 401);

  const initial = await host.admin('GET', '/admin/api/updates/official');
  assert.deepEqual([initial.status, initial.body.url, initial.body.ready, initial.body.release], [200, '', true, null]);
  assert.equal((await host.admin('POST', '/admin/api/updates/official/check')).status, 400, 'no address yet');

  for (const bad of ['http://10.0.0.5/updates', 'https://user:pw@updates.example.com', 'https://updates.example.com/?token=1', 'ftp://updates.example.com', 'nonsense']) {
    assert.equal((await host.admin('PUT', '/admin/api/updates/official', { url: bad })).status, 400, bad);
  }
  const saved = await host.admin('PUT', '/admin/api/updates/official', { url: `${channel.origin}/rokbot/` });
  assert.deepEqual([saved.status, saved.body.url, saved.body.urlSource], [200, `${channel.origin}/rokbot`, 'admin']);

  const checked = await host.admin('POST', '/admin/api/updates/official/check');
  assert.equal(checked.status, 200);
  assert.equal(checked.body.release.release, '2026.12.01');
  const roles = Object.fromEntries(checked.body.release.artifacts.map(item => [item.id, item.role]));
  assert.deepEqual(roles, { 'win32-x64/exe': 'update', 'win32-x64/zip': 'download', 'darwin-arm64/dmg': 'update',
    'linux-arm64/deb': 'update', 'ios/ipa': 'update', 'android-arm64/apk': 'update' });
  assert.ok(checked.body.release.artifacts.every(item => item.imported === false));
  assert.equal(checked.body.release.artifacts[0].downloadUrl, `${channel.origin}/rokbot/releases/2026.12.01/RokBotLocal-1.3.5-x64-Setup.exe`);

  assert.equal((await host.admin('POST', '/admin/api/updates/official/import', { ids: ['win32-x64/zip'] })).status, 400, 'download-only');
  assert.equal((await host.admin('POST', '/admin/api/updates/official/import', { ids: ['solaris/pkg'] })).status, 404);

  const imported = await host.admin('POST', '/admin/api/updates/official/import', {});
  assert.equal(imported.status, 200);
  assert.deepEqual(imported.body.results.map(item => [item.id, item.state]), [
    ['win32-x64/exe', 'imported'], ['darwin-arm64/dmg', 'imported'], ['linux-arm64/deb', 'imported'], ['ios/ipa', 'imported'], ['android-arm64/apk', 'imported']]);
  assert.ok(imported.body.release.artifacts.filter(item => item.role === 'update').every(item => item.imported));

  const overview = await host.admin('GET', '/admin/api/updates');
  const bySha = new Map(overview.body.releases.map(release => [release.sha256, release]));
  for (const item of index.artifacts.filter(candidate => candidate.kind !== 'zip')) {
    const release = bySha.get(item.sha256);
    assert.ok(release, `${item.filename} is published on the Host`);
    assert.deepEqual([release.platform, release.version, release.track, release.releaseNotes], [item.platform, item.version, 'stable', '修复问题']);
  }
  const android = index.artifacts.find(item => item.platform === 'android');
  assert.equal(bySha.get(android.sha256).certificateSha256, android.certificateSha256);
  assert.equal(bySha.get(android.sha256).versionCode, android.versionCode);
  assert.equal(bySha.get(index.artifacts.find(item => item.kind === 'deb').sha256).targetPlatform, 'linux-arm64');

  // A paired desktop client now gets the official build through the ordinary Host feed.
  const feed = await (await host.asDevice('/local/updates/win32-x64.json')).json();
  const exe = index.artifacts.find(item => item.kind === 'exe');
  assert.deepEqual([feed.version, feed.sha256, feed.size], ['1.3.5', exe.sha256, exe.size]);
  const bytes = Buffer.from(await (await host.asDevice(new URL(feed.url).pathname)).arrayBuffer());
  assert.equal(sha256(bytes), exe.sha256);

  const before = channel.state.hits.length;
  const again = await host.admin('POST', '/admin/api/updates/official/import', {});
  assert.deepEqual(again.body.results, []);
  const named = await host.admin('POST', '/admin/api/updates/official/import', { ids: ['win32-x64/exe'] });
  assert.deepEqual(named.body.results, [{ id: 'win32-x64/exe', state: 'unchanged' }]);
  assert.equal(channel.state.hits.length, before, 'nothing is downloaded twice');
  assert.equal((await host.admin('GET', '/admin/api/updates')).body.releases.length, 5);
  assert.deepEqual(await readdir(join(host.dir, 'updates', 'official-tmp')).catch(() => []), []);
});

test('the address decides where bytes come from, never whose bytes are accepted', skip, async t => {
  const channel = await startChannel(t);
  const maintainer = newKey(), stranger = newKey();
  const src = await tempDir(t, 'rokbot-official-src-');
  await buildChannel({ outDir: join(channel.root, 'evil'), release: 'r1', sequence: 5, artifacts: await sourceArtifacts(src, '9.9.9'), keyInfo: stranger, devSigning: true });

  const host = await startHost(t, { pinnedKeys: [{ publicKeySpkiBase64: maintainer.publicKeySpkiBase64 }], allowOrigin: channel.origin, env: {} });
  await host.admin('PUT', '/admin/api/updates/official', { url: `${channel.origin}/evil` });
  const checked = await host.admin('POST', '/admin/api/updates/official/check');
  assert.equal(checked.status, 502);
  assert.match(checked.body.error ?? checked.body.message ?? JSON.stringify(checked.body), /受信任/);
  const status = await host.admin('GET', '/admin/api/updates/official');
  assert.equal(status.body.release, null);
  assert.match(status.body.lastError, /受信任/);
  assert.equal((await host.admin('POST', '/admin/api/updates/official/import', {})).status, 409);
  assert.deepEqual(await artifactFiles(host.dir), []);

  const keyless = await startHost(t, { pinnedKeys: [], allowOrigin: channel.origin, env: {} });
  await keyless.admin('PUT', '/admin/api/updates/official', { url: `${channel.origin}/evil` });
  assert.equal((await keyless.admin('GET', '/admin/api/updates/official')).body.ready, false);
  assert.equal((await keyless.admin('POST', '/admin/api/updates/official/check')).status, 409, 'no pinned key: fail closed');

  const deployment = await startHost(t, { pinnedKeys: [], allowOrigin: channel.origin,
    env: { ROKBOT_UPDATE_SERVICE_URL: `${channel.origin}/evil`, ROKBOT_UPDATE_SERVICE_PUBLIC_KEY: stranger.publicKeySpkiBase64 } });
  const fromEnv = await deployment.admin('POST', '/admin/api/updates/official/check');
  assert.deepEqual([fromEnv.status, fromEnv.body.urlSource, fromEnv.body.trustedKeys[0].source, fromEnv.body.release.release], [200, 'deployment', 'deployment', 'r1']);
});

test('a package that does not match the signed index never reaches the update store', skip, async t => {
  const channel = await startChannel(t);
  const key = newKey();
  const src = await tempDir(t, 'rokbot-official-src-');
  const base = join(channel.root, 'c');
  const index = await buildChannel({ outDir: base, release: 'r2', sequence: 20, artifacts: await sourceArtifacts(src, '2.0.0'), keyInfo: key, devSigning: true });
  const host = await startHost(t, { pinnedKeys: [{ publicKeySpkiBase64: key.publicKeySpkiBase64 }], allowOrigin: channel.origin, env: {} });
  await host.admin('PUT', '/admin/api/updates/official', { url: `${channel.origin}/c` });
  assert.equal((await host.admin('POST', '/admin/api/updates/official/check')).status, 200);

  const exe = index.artifacts.find(item => item.kind === 'exe');
  const exeFile = join(base, exe.path);
  const original = await readFile(exeFile);
  const expectRejected = async label => {
    const result = await host.admin('POST', '/admin/api/updates/official/import', { ids: ['win32-x64/exe'] });
    assert.equal(result.status, 502, `${label}: ${JSON.stringify(result.body)}`);
    assert.deepEqual(await artifactFiles(host.dir), [], `${label}: nothing stored`);
    assert.equal((await host.admin('GET', '/admin/api/updates')).body.releases.length, 0, `${label}: nothing published`);
    assert.deepEqual(await readdir(join(host.dir, 'updates', 'official-tmp')).catch(() => []), [], `${label}: no leftovers`);
  };

  const flipped = Buffer.from(original);
  flipped[10] ^= 0xff;
  await writeFile(exeFile, flipped);
  await expectRejected('same size, different bytes');
  await writeFile(exeFile, original.subarray(0, original.length - 7));
  await expectRejected('truncated');
  await writeFile(exeFile, Buffer.concat([original, Buffer.alloc(64 * 1024, 1)]));
  await expectRejected('longer than declared');
  await writeFile(exeFile, original);

  // A redirect cannot move the download to an address the Host would not fetch directly.
  channel.state.override = (request, response) => {
    if (!request.url.endsWith('.exe')) return false;
    response.writeHead(302, { location: 'http://127.0.0.1:9/internal.exe' }).end();
    return true;
  };
  await expectRejected('redirect to another origin');
  channel.state.override = null;

  const ok = await host.admin('POST', '/admin/api/updates/official/import', { ids: ['win32-x64/exe'] });
  assert.deepEqual([ok.status, ok.body.results[0].state], [200, 'imported']);
  assert.deepEqual(await artifactFiles(host.dir), [`windows/${exe.filename}`]);

  // Rollback: an older index, validly signed by the same key, is refused once a newer one was accepted.
  await buildChannel({ outDir: join(channel.root, 'old'), release: 'r1', sequence: 10, artifacts: await sourceArtifacts(src, '1.0.0'), keyInfo: key, devSigning: true });
  await host.admin('PUT', '/admin/api/updates/official', { url: `${channel.origin}/old` });
  const rolledBack = await host.admin('POST', '/admin/api/updates/official/check');
  assert.equal(rolledBack.status, 502);
  assert.match((await host.admin('GET', '/admin/api/updates/official')).body.lastError, /更旧/);

  // An oversized or unparsable index is refused before any signature work.
  channel.state.override = (request, response) => {
    if (!request.url.endsWith('stable.json')) return false;
    response.writeHead(200).end(Buffer.alloc(1024 * 1024 + 1, 0x20));
    return true;
  };
  assert.equal((await host.admin('POST', '/admin/api/updates/official/check')).status, 502);
});

test('every message of the update service has English text', async () => {
  const { default: english } = await import('../server/public/locales-en.js');
  const source = await readFile(new URL('../server/official-updates.mjs', import.meta.url), 'utf8');
  const messages = new Set([...source.matchAll(/'([^'\n]*[\u4e00-\u9fff][^'\n]*)'/g)].map(match => match[1]));
  assert.ok(messages.size >= 10);
  for (const message of messages) assert.ok(english[message], `Missing locales-en.js translation: ${message}`);
});
