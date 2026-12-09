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
});

const decrypted = await decrypter.decrypt(encryptedFrame);
console.log(new TextDecoder().decode(decrypted));
