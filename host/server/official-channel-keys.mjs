// Public keys trusted to sign the official RokBot update channel (schema rokbot-update-channel/v1).
//
// A Host only accepts a channel index signed by one of these keys, whatever address the
// administrator configures: the address decides where bytes come from, the key decides whose
// bytes are accepted. The matching private key never enters this repository.
//
// The list is empty until the maintainer creates the release key:
//   node ci/release-sign.mjs init-manifest-key --key ~/.rokbot-local/release-channel-key.json
//   node ci/release-channel.mjs public-key --manifest-key ~/.rokbot-local/release-channel-key.json
// and pastes the printed entry below. Keep a retired key listed until every Host has moved on;
// add the new key in one release and start signing with it in a later one.
export const OFFICIAL_CHANNEL_KEYS = Object.freeze([
  // { keyId: '0123456789abcdef', publicKeySpkiBase64: 'MFkw…', addedOn: '2026-12-01' },
]);
