import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import http from 'node:http';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createEntry, createSigningIdentity, entryBytes, readZip, signApk, writeZip } from '../android/patchers/signing.mjs';
import {
  CHANNEL_SCHEMA, S3Client, buildChannel, canonicalJson, channelKeyId, signChannelIndex, signS3Request,
  uploadChannel, validateChannelIndex, verifyChannelDir, verifyChannelIndex,
} from './release-channel.mjs';

const repoRoot = fileURLToPath(new URL('../', import.meta.url));
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

function newKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return { privateKey, publicKeySpkiBase64: publicKey.export({ format: 'der', type: 'spki' }).toString('base64') };
}

async function tempDir(t, prefix) {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

async function desktopArtifacts(dir, tag = 'a') {
  const files = {
    'darwin-arm64': ['RokBotLocal-1.3.5-arm64.dmg', '1.3.5'],
    'win32-x64': ['RokBotLocal-1.3.5-x64-Setup.exe', '1.3.5'],
    'linux-x64': ['RokBotLocal-1.3.5-linux-x64.deb', '1.3.5'],
    'linux-arm64': ['RokBotLocal-1.3.5-linux-arm64.tar.gz', '1.3.5'],
    web: ['RokBotLocal-web-1.3.5.zip', '1.3.5'],
  };
  const out = [];
  for (const [target, [name, version]] of Object.entries(files)) {
    const file = path.join(dir, name);
    await writeFile(file, Buffer.from(`${target}:${tag}:${'x'.repeat(2048)}`));
    out.push({ target, file, version });
  }
  const ipa = path.join(dir, 'RokBot-Local-1.27.0.ipa');
  await writeFile(ipa, Buffer.from(`ios:${tag}`));
  out.push({ target: 'ios', file: ipa, version: '1.27.0', build: '29519.3', bundleId: 'dev.rokbot.local' });
  return out;
}

async function devSignedApk(dir) {
  const base = await readFile(path.join(repoRoot, 'android/bin/rokbot-native-base.apk'));
  const manifest = entryBytes(readZip(base).entries.find(entry => entry.name === 'AndroidManifest.xml'));
  const unsigned = writeZip([
    createEntry('AndroidManifest.xml', manifest, { store: true }),
    createEntry('assets/payload.bin', Buffer.alloc(4096, 0x52), { store: true }),
  ]);
  const file = path.join(dir, 'RokBotLocal-test-android.apk');
  await writeFile(file, signApk(unsigned, createSigningIdentity({ type: 'rsa', modulusLength: 2048 })));
  return file;
}

test('canonical JSON is order independent and rejects values that do not round-trip', () => {
  assert.equal(canonicalJson({ b: [2, { d: null, c: 'x' }], a: true }), '{"a":true,"b":[2,{"c":"x","d":null}]}');
  assert.equal(canonicalJson({ a: 1, b: 2 }), canonicalJson({ b: 2, a: 1 }));
  assert.throws(() => canonicalJson({ a: 1.5 }), /safe integers/);
  assert.throws(() => canonicalJson({ a: undefined }), /Unsupported/);
});

test('build writes a relocatable tree that verifies, and rebuilding the same release keeps its bytes', async t => {
  const src = await tempDir(t, 'rokbot-channel-src-');
  const out = await tempDir(t, 'rokbot-channel-out-');
  const key = newKey();
  const artifacts = await desktopArtifacts(src);
  const index = await buildChannel({ outDir: out, release: '2026.12.01', artifacts, keyInfo: key, notes: 'first', now: new Date('2026-12-01T00:00:00Z') });

  assert.equal(index.schema, CHANNEL_SCHEMA);
  assert.equal(index.sequence, Date.parse('2026-12-01T00:00:00Z') / 1000);
  assert.equal(index.signature.keyId, channelKeyId(key.publicKeySpkiBase64));
  assert.deepEqual(index.artifacts.map(item => `${item.target}/${item.kind}`), [
    'darwin-arm64/dmg', 'win32-x64/exe', 'linux-x64/deb', 'linux-arm64/tar.gz', 'web/zip', 'ios/ipa']);
  for (const item of index.artifacts) {
    assert.equal(item.path, `releases/2026.12.01/${item.filename}`);
    assert.doesNotMatch(item.path, /^https?:|^\//, 'paths stay relative so the tree can move to another domain');
  }
  assert.deepEqual({ build: index.artifacts[5].build, bundleId: index.artifacts[5].bundleId }, { build: '29519.3', bundleId: 'dev.rokbot.local' });

  const verified = await verifyChannelDir({ dir: out, publicKeys: [key.publicKeySpkiBase64] });
  assert.equal(verified.index.release, '2026.12.01');
  const pointer = await readFile(path.join(out, 'stable.json'));
  assert.deepEqual(pointer, await readFile(path.join(out, 'releases/2026.12.01/release.json')));

  const again = await buildChannel({ outDir: out, release: '2026.12.01', artifacts, keyInfo: key, notes: 'first', now: new Date('2026-12-02T00:00:00Z') });
  assert.deepEqual(again, index);
  assert.deepEqual(await readFile(path.join(out, 'stable.json')), pointer);

  const changed = await desktopArtifacts(src, 'b');
  await assert.rejects(buildChannel({ outDir: out, release: '2026.12.01', artifacts: changed, keyInfo: key, notes: 'first' }), /immutable/);
});

test('verification rejects a wrong key, an edited index and edited artifacts', async t => {
  const src = await tempDir(t, 'rokbot-channel-src-');
  const out = await tempDir(t, 'rokbot-channel-out-');
  const key = newKey();
  const index = await buildChannel({ outDir: out, release: 'r1', artifacts: await desktopArtifacts(src), keyInfo: key });

  await assert.rejects(verifyChannelDir({ dir: out, publicKeys: [newKey().publicKeySpkiBase64] }), /not from a trusted key/);
  await assert.rejects(verifyChannelDir({ dir: out, publicKeys: [] }), /No trusted update channel key/);
  assert.equal(verifyChannelIndex(index, [newKey().publicKeySpkiBase64, key.publicKeySpkiBase64]).keyId, index.signature.keyId);

  for (const edit of [
    copy => { copy.sequence += 1; },
    copy => { copy.artifacts[0].sha256 = 'f'.repeat(64); },
    copy => { copy.artifacts[0].size += 1; },
    copy => { copy.track = 'nightly'; },
    copy => { copy.notes = 'surprise'; },
    copy => { copy.artifacts.pop(); },
  ]) {
    const copy = structuredClone(index);
    edit(copy);
    assert.throws(() => verifyChannelIndex(copy, [key.publicKeySpkiBase64]), /not from a trusted key/);
  }

  const dmg = path.join(out, index.artifacts[0].path);
  const original = await readFile(dmg);
  await writeFile(dmg, Buffer.concat([original.subarray(0, original.length - 1), Buffer.from('!')]));
  await assert.rejects(verifyChannelDir({ dir: out, publicKeys: [key.publicKeySpkiBase64] }), /SHA-256 mismatch/);
  await writeFile(dmg, Buffer.concat([original, Buffer.from('!')]));
  await assert.rejects(verifyChannelDir({ dir: out, publicKeys: [key.publicKeySpkiBase64] }), /Size mismatch/);
});

test('an index cannot point outside its own release directory or carry unknown targets', () => {
  const key = newKey();
  const base = {
    schema: CHANNEL_SCHEMA, track: 'stable', release: 'r1', sequence: 1, publishedAt: '2026-12-01T00:00:00.000Z',
    artifacts: [{ target: 'win32-x64', platform: 'windows', kind: 'exe', filename: 'Setup.exe', path: 'releases/r1/Setup.exe',
      size: 1, sha256: 'a'.repeat(64), version: '1.3.5' }],
  };
  assert.ok(signChannelIndex(base, key.privateKey, key.publicKeySpkiBase64).signature.value);
  const bad = [
    a => { a.path = '../Setup.exe'; },
    a => { a.path = 'https://evil.example/Setup.exe'; },
    a => { a.path = 'releases/r2/Setup.exe'; },
    a => { a.filename = '../Setup.exe'; a.path = 'releases/r1/../Setup.exe'; },
    a => { a.filename = 'Setup.sh'; a.path = 'releases/r1/Setup.sh'; },
    a => { a.target = 'solaris'; },
    a => { a.platform = 'macos'; },
    a => { a.kind = 'dmg'; },
    a => { a.sha256 = 'A'.repeat(64); },
    a => { a.size = 0; },
    a => { a.version = 'bad\nversion'; },
  ];
  for (const edit of bad) {
    const copy = structuredClone(base);
    edit(copy.artifacts[0]);
    assert.throws(() => validateChannelIndex(copy, { signed: false }));
  }
  for (const [field, value] of [['release', '../r1'], ['sequence', 0], ['sequence', 1.5], ['track', 'beta'], ['schema', 'other/v1'], ['publishedAt', 'soon']]) {
    assert.throws(() => validateChannelIndex({ ...structuredClone(base), [field]: value }, { signed: false }));
  }
  const twice = structuredClone(base);
  twice.artifacts.push({ ...twice.artifacts[0] });
  assert.throws(() => validateChannelIndex(twice, { signed: false }), /Duplicate/);
  assert.throws(() => validateChannelIndex(base), /not signed/);
});

test('Android artifacts must carry the pinned release certificate unless dev signing is explicit', async t => {
  const src = await tempDir(t, 'rokbot-channel-apk-');
  const out = await tempDir(t, 'rokbot-channel-out-');
  const key = newKey();
  const apk = await devSignedApk(src);
  const artifacts = [{ target: 'android-arm64', file: apk }];
  await assert.rejects(buildChannel({ outDir: out, release: 'r1', artifacts, keyInfo: key }), /pinned release certificate/);

  const index = await buildChannel({ outDir: out, release: 'r1', artifacts, keyInfo: key, devSigning: true });
  const [item] = index.artifacts;
  assert.equal(item.platform, 'android');
  assert.match(item.certificateSha256, /^[0-9a-f]{64}$/);
  assert.ok(item.versionCode > 0 && item.packageName && item.version);
  assert.equal(item.sha256, sha256(await readFile(apk)));
});

test('--require-notarized asks macOS about every disk image and stops the build when it says no', async t => {
  const src = await tempDir(t, 'rokbot-channel-src-');
  const out = await tempDir(t, 'rokbot-channel-out-');
  const artifacts = (await desktopArtifacts(src)).filter(item => ['darwin-arm64', 'win32-x64'].includes(item.target));
  const asked = [];
  await buildChannel({ outDir: out, release: 'r1', artifacts, keyInfo: newKey(), requireNotarized: true, notarized: file => asked.push(path.basename(file)) });
  assert.deepEqual(asked, ['RokBotLocal-1.3.5-arm64.dmg']);
  await assert.rejects(buildChannel({ outDir: out, release: 'r2', artifacts, keyInfo: newKey(), requireNotarized: true,
    notarized: () => { throw new Error('The validate action failed'); } }), /validate action failed/);
});

// Published by AWS: "Signature Calculations for the Authorization Header: Transferring Payload in a Single Chunk".
test('SigV4 matches the AWS documentation examples', () => {
  const credentials = { accessKeyId: 'AKIAIOSFODNN7EXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', region: 'us-east-1',
    date: new Date('2013-05-24T00:00:00Z') };
  const get = signS3Request({ ...credentials, method: 'GET', url: 'https://examplebucket.s3.amazonaws.com/test.txt',
    headers: { Range: 'bytes=0-9' }, payloadSha256: sha256('') });
  assert.equal(get.authorization, 'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,' +
    'SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41');
  const put = signS3Request({ ...credentials, method: 'PUT', url: 'https://examplebucket.s3.amazonaws.com/test$file.text',
    headers: { Date: 'Fri, 24 May 2013 00:00:00 GMT', 'x-amz-storage-class': 'REDUCED_REDUNDANCY' },
    payloadSha256: sha256('Welcome to Amazon S3.') });
  assert.equal(put.authorization, 'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,' +
    'SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class,Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd');
});

// A bucket that checks every request the way S3 does: the signature and the payload hash must match.
async function mockBucket(t, { accessKeyId = 'test-id', secretAccessKey = 'test-secret' } = {}) {
  const objects = new Map(), log = [];
  const server = http.createServer((request, response) => {
    const chunks = [];
    request.on('data', chunk => chunks.push(chunk));
    request.on('end', () => {
      const body = Buffer.concat(chunks);
      const key = decodeURIComponent(new URL(request.url, 'http://x').pathname).replace(/^\/bucket\//, '');
      const signedNames = /SignedHeaders=([^,]+)/.exec(request.headers.authorization ?? '')?.[1].split(';') ?? [];
      const extra = Object.fromEntries(signedNames.filter(name => !['host', 'x-amz-date', 'x-amz-content-sha256'].includes(name))
        .map(name => [name, request.headers[name]]));
      const stamp = request.headers['x-amz-date'] ?? '';
      const date = new Date(`${stamp.slice(0, 4)}-${stamp.slice(4, 6)}-${stamp.slice(6, 8)}T${stamp.slice(9, 11)}:${stamp.slice(11, 13)}:${stamp.slice(13, 15)}Z`);
      const expected = signS3Request({ method: request.method, url: `http://${request.headers.host}${request.url}`, headers: extra,
        payloadSha256: request.headers['x-amz-content-sha256'], accessKeyId, secretAccessKey, date });
      if (expected.authorization !== request.headers.authorization || sha256(body) !== request.headers['x-amz-content-sha256']) {
        response.writeHead(403).end('SignatureDoesNotMatch');
        return;
      }
      log.push(`${request.method} ${key}`);
      const object = objects.get(key);
      if (request.method === 'PUT') {
        objects.set(key, { body, sha256: request.headers['x-amz-meta-sha256'], cache: request.headers['cache-control'] });
        response.writeHead(200).end();
      } else if (!object) {
        response.writeHead(404).end();
      } else {
        response.writeHead(200, { 'content-length': String(object.body.length), 'x-amz-meta-sha256': object.sha256 });
        response.end(request.method === 'HEAD' ? undefined : object.body);
      }
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const client = new S3Client({ endpoint: `http://127.0.0.1:${server.address().port}`, bucket: 'bucket', accessKeyId, secretAccessKey });
  return { client, objects, log, writes: () => log.filter(line => line.startsWith('PUT ')) };
}

test('upload is a dry run by default, writes the pointer last, and is a no-op the second time', async t => {
  const src = await tempDir(t, 'rokbot-channel-src-');
  const out = await tempDir(t, 'rokbot-channel-out-');
  const key = newKey();
  const publicKeys = [key.publicKeySpkiBase64];
  const index = await buildChannel({ outDir: out, release: 'r1', sequence: 10, artifacts: await desktopArtifacts(src), keyInfo: key });
  const bucket = await mockBucket(t);

  const offline = await uploadChannel({ dir: out, client: null, publicKeys });
  assert.equal(offline.pointer, 'would-write');
  await assert.rejects(uploadChannel({ dir: out, client: null, publicKeys, publish: true }), /credentials are required/);

  const dry = await uploadChannel({ dir: out, client: bucket.client, publicKeys, prefix: 'updates' });
  assert.equal(dry.uploaded.length, index.artifacts.length + 1);
  assert.equal(dry.pointer, 'would-write');
  assert.deepEqual(bucket.writes(), [], 'a dry run must not write');

  const done = await uploadChannel({ dir: out, client: bucket.client, publicKeys, prefix: 'updates', publish: true });
  assert.equal(done.pointer, 'written');
  const writes = bucket.writes();
  assert.equal(writes.at(-1), 'PUT updates/stable.json', 'the pointer moves only after everything it names is stored');
  assert.equal(writes.length, index.artifacts.length + 2);
  assert.deepEqual(bucket.objects.get('updates/stable.json').body, await readFile(path.join(out, 'stable.json')));
  assert.equal(bucket.objects.get('updates/stable.json').cache, 'public, max-age=60');
  for (const item of index.artifacts) {
    const stored = bucket.objects.get(`updates/${item.path}`);
    assert.equal(sha256(stored.body), item.sha256);
    assert.match(stored.cache, /immutable/);
  }

  const before = bucket.writes().length;
  const repeat = await uploadChannel({ dir: out, client: bucket.client, publicKeys, prefix: 'updates', publish: true });
  assert.deepEqual([repeat.uploaded, repeat.pointer], [[], 'unchanged']);
  assert.equal(bucket.writes().length, before);

  await assert.rejects(uploadChannel({ dir: out, client: bucket.client, publicKeys: [newKey().publicKeySpkiBase64], publish: true }),
    /not from a trusted key/, 'a tree that Hosts would reject is never uploaded');
});

test('upload refuses to overwrite a published file or to move the pointer backwards', async t => {
  const src = await tempDir(t, 'rokbot-channel-src-');
  const key = newKey();
  const publicKeys = [key.publicKeySpkiBase64];
  const bucket = await mockBucket(t);

  const first = await tempDir(t, 'rokbot-channel-out-');
  await buildChannel({ outDir: first, release: 'r2', sequence: 20, artifacts: await desktopArtifacts(src, 'a'), keyInfo: key });
  await uploadChannel({ dir: first, client: bucket.client, publicKeys, publish: true });

  const clash = await tempDir(t, 'rokbot-channel-out-');
  await buildChannel({ outDir: clash, release: 'r2', sequence: 30, artifacts: await desktopArtifacts(src, 'b'), keyInfo: key });
  const before = bucket.writes().length;
  await assert.rejects(uploadChannel({ dir: clash, client: bucket.client, publicKeys, publish: true }), /immutable/);
  assert.equal(bucket.writes().length, before, 'nothing is written when a published file would change');

  const older = await tempDir(t, 'rokbot-channel-out-');
  await buildChannel({ outDir: older, release: 'r1', sequence: 10, artifacts: await desktopArtifacts(src, 'c'), keyInfo: key });
  await assert.rejects(uploadChannel({ dir: older, client: bucket.client, publicKeys, publish: true }), /refusing to move it back/);
  assert.equal(bucket.writes().length, before);
  assert.equal(JSON.parse(bucket.objects.get('stable.json').body).release, 'r2');

  const forced = await uploadChannel({ dir: older, client: bucket.client, publicKeys, publish: true, allowRollback: true });
  assert.equal(forced.pointer, 'written');
  assert.equal(JSON.parse(bucket.objects.get('stable.json').body).release, 'r1');
});

test('a bucket that rejects the signature stops the upload', async t => {
  const src = await tempDir(t, 'rokbot-channel-src-');
  const out = await tempDir(t, 'rokbot-channel-out-');
  const key = newKey();
  await buildChannel({ outDir: out, release: 'r1', artifacts: await desktopArtifacts(src), keyInfo: key });
  const bucket = await mockBucket(t, { secretAccessKey: 'the-real-secret' });
  const wrong = new S3Client({ endpoint: bucket.client.endpoint, bucket: 'bucket', accessKeyId: 'test-id', secretAccessKey: 'a-wrong-secret' });
  await assert.rejects(uploadChannel({ dir: out, client: wrong, publicKeys: [key.publicKeySpkiBase64], publish: true }), /HTTP 403/);
  assert.deepEqual(bucket.writes(), []);
});
