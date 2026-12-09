# @cathode-ray-tube/moq-secure

Encryption and signing utilities for secure media payloads.

This package is maintained separately from the upstream MoQ JavaScript
packages. The corresponding secure publish and watch packages are:

- [`@cathode-ray-tube/moq-secure-publish`](https://www.npmjs.com/package/@cathode-ray-tube/moq-secure-publish)
- [`@cathode-ray-tube/moq-secure-watch`](https://www.npmjs.com/package/@cathode-ray-tube/moq-secure-watch)

## Choose how to use MoQ-Secure

Use this library directly when you want to integrate encryption and signing
into your own JavaScript application. It works at the frame level, so you can
protect text or byte payloads, or connect your own audio/video encoders and
decoders to the frame API.

If you want to publish or watch media in a browser without building that
pipeline yourself, use the browser packages built on this JavaScript library:

- [`@cathode-ray-tube/moq-secure-publish`](https://www.npmjs.com/package/@cathode-ray-tube/moq-secure-publish) — browser broadcaster for publishing media, such as a camera or screen share.
- [`@cathode-ray-tube/moq-secure-watch`](https://www.npmjs.com/package/@cathode-ray-tube/moq-secure-watch) — browser player for watching a broadcast.

The example below demonstrates library-level encryption, signing, decryption,
and verification of a payload. It does not set up a browser broadcast, capture
camera or screen media, or provide an audio/video encoder or decoder. For an
end-to-end browser broadcast, follow the publish and watch package instructions
instead.

## Install

```bash
npm install @cathode-ray-tube/moq-secure
```

## Encrypt, sign, decrypt, and verify a payload

This example generates an ML-DSA-65 key pair with the Web Crypto API, exports
the key material in the formats expected by this package, encrypts and signs a
frame, then decrypts and verifies it.

The runtime must support Web Crypto ML-DSA-65, including the `"raw-seed"` and
`"raw-public"` key formats. The package uses the private-key seed for signing
and the public-key bytes for verification.

```js
import {
  EncryptionType,
  InMemoryKeyStore,
  MoqSecureDecrypter,
  MoqSecureEncrypter,
  SignatureType,
} from "@cathode-ray-tube/moq-secure";

const crypto = globalThis.crypto;
const subtle = crypto?.subtle;

if (!subtle) {
  throw new Error("Web Crypto SubtleCrypto is unavailable");
}

// Generate an extractable key pair so the keys can be exported in the
// formats expected by this package.
const keyPair = await subtle.generateKey(
  { name: "ML-DSA-65" },
  true,
  ["sign", "verify"],
);

const signingPrivateKey = new Uint8Array(
  await subtle.exportKey("raw-seed", keyPair.privateKey),
);
const broadcasterPublicKey = new Uint8Array(
  await subtle.exportKey("raw-public", keyPair.publicKey),
);

// Generate a fresh 32-byte AEAD key for this demo.
const aeadKey = crypto.getRandomValues(new Uint8Array(32));
const keyId = 1;

const keyStore = new InMemoryKeyStore();
keyStore.setKey(keyId, aeadKey);

const encrypter = new MoqSecureEncrypter({
  keyStore,
  signingPrivateKey,
  signingAlgorithm: SignatureType.ML_DSA_65,
  keyId,
  encryptionType: EncryptionType.CHACHA20_POLY1305,
  nSigned: 1, // Sign every frame.
  padLen: 0,
});

const payload = new TextEncoder().encode(
  "Hello from an ML-DSA-signed MoQ frame!",
);

const encryptedFrame = await encrypter.encrypt(payload);

const decrypter = new MoqSecureDecrypter({
  keyStore,
  broadcasterPublicKey,
  signatureType: SignatureType.ML_DSA_65,
});

const decrypted = await decrypter.decrypt(encryptedFrame);
console.log(new TextDecoder().decode(decrypted));
```

The program should print:

```text
Hello from an ML-DSA-signed MoQ frame!
```

This example generates temporary keys each time it runs. In an application,
securely provision and persist keys as appropriate, and share the verifying
public key with recipients through a trusted mechanism. Never reuse a frame
counter with the same encryption key.

## Signing algorithms

`SignatureType` supports these signing algorithms:

- `SignatureType.ED25519`
- `SignatureType.ML_DSA_44`
- `SignatureType.ML_DSA_65`
- `SignatureType.ML_DSA_87`

For ML-DSA signing, `signingPrivateKey` must be the 32-byte private-key seed.
For verification, `broadcasterPublicKey` must be the corresponding public-key
bytes. The package imports these using Web Crypto's `"raw-seed"` and
`"raw-public"` formats. Availability depends on the Web Crypto implementation
in the runtime.

The `signingAlgorithm` passed to the encrypter and the `signatureType` passed
to the decrypter must match.

## Signing cadence

`nSigned` controls which frames are signed:

- `0`: signing disabled
- `1`: every frame signed
- `2`: every second frame
- `3`: every third frame

The schedule starts with the first frame. For example, `nSigned: 2` signs
frames 1, 3, 5, and so on.

## Playback and replay handling

The decrypter tracks counters separately for each key ID and rejects replayed
or out-of-order counters within the current playback mode.

For live playback, call:

```js
decrypter.beginLive();
```

At the start of a rewind invocation, call:

```js
decrypter.beginRewind();
```

`beginRewind()` resets the rewind playback cursor while retaining the live
counter high-water marks. Call `beginLive()` when returning to live playback.

## Encryption types

`EncryptionType` provides these wire-header identifiers:

- `EncryptionType.NONE`
- `EncryptionType.CHACHA20_POLY1305`
- `EncryptionType.AES_256_GCM` (the default)

These numeric identifiers are protocol values and must remain stable.

## Development

From the JavaScript package directory:

```bash
npm install
npm run build
npm run typecheck
npm test
```

## License

Dual-licensed under either of the following, at your option:

- MIT
- Apache License 2.0

See [`LICENSE-MIT`](LICENSE-MIT) and
[`LICENSE-APACHE-2.0`](LICENSE-APACHE-2.0) for the license texts.
