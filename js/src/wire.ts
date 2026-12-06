import * as ed25519 from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";
import { concatBytes } from "@noble/hashes/utils.js";

import {
  AEAD_TAG_LEN,
  EncryptionType,
  FIXED_HEADER_LEN,
  MAGIC,
  PAD_LEN_FIELD_LEN,
  SIGNATURE_LENGTH,
  SignatureType,
  VERSION,
} from "./constants.js";
import { aeadDecrypt, aeadEncrypt, sha256Digest } from "./crypto.js";
import { MoqSecureError } from "./errors.js";
import type { KeyStore } from "./keys.js";
import { prependZeroPadding, removePadding } from "./padding.js";

ed25519.hashes.sha512 = (...messages: Uint8Array[]) => sha512(concatBytes(...messages));

export type SigningAlgorithm =
  | typeof SignatureType.ED25519
  | typeof SignatureType.ML_DSA_44
  | typeof SignatureType.ML_DSA_65
  | typeof SignatureType.ML_DSA_87;

function isSignatureType(value: number): value is SignatureType {
  return Number.isInteger(value) && value >= 0 && value <= 4;
}

function isEncryptionType(value: number): value is EncryptionType {
  return value === EncryptionType.NONE ||
    value === EncryptionType.CHACHA20_POLY1305 ||
    value === EncryptionType.AES_256_GCM;
}

function algorithmForEncryptionType(
  encryptionType: EncryptionType,
): "CHACHA20-POLY1305" | "AES-256-GCM" | undefined {
  switch (encryptionType) {
    case EncryptionType.NONE:
      return undefined;
    case EncryptionType.CHACHA20_POLY1305:
      return "CHACHA20-POLY1305";
    case EncryptionType.AES_256_GCM:
      return "AES-256-GCM";
  }
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function encodeUint32BE(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffff_ffff) {
    throw new RangeError("padLen must be a uint32");
  }
  const result = new Uint8Array(4);
  new DataView(result.buffer).setUint32(0, value, false);
  return result;
}

const ML_DSA_NAMES: Partial<Record<SignatureType, string>> = {
  [SignatureType.ML_DSA_44]: "ML-DSA-44",
  [SignatureType.ML_DSA_65]: "ML-DSA-65",
  [SignatureType.ML_DSA_87]: "ML-DSA-87",
};

function subtleCrypto(): SubtleCrypto {
  if (!globalThis.crypto?.subtle) {
    throw new Error("WebCrypto SubtleCrypto is unavailable");
  }
  return globalThis.crypto.subtle;
}

function requireMlDsaSupport(
  operation: "importKey" | "sign" | "verify",
  name: string,
): void {
  const subtle = subtleCrypto() as SubtleCrypto & {
    supports?: (operation: string, algorithm: AlgorithmIdentifier) => boolean;
  };

  if (typeof subtle.supports !== "function" ||
      !subtle.supports(operation, { name })) {
    throw new Error(`WebCrypto does not support ${name} ${operation}`);
  }
}

async function importMlDsaPrivateKey(
  type: SignatureType,
  seed: Uint8Array,
): Promise<CryptoKey> {
  const name = ML_DSA_NAMES[type]!;
  requireMlDsaSupport("importKey", name);
  if (seed.length !== 32) {
    throw new Error(`${name} private key seed must be exactly 32 bytes`);
  }

  return subtleCrypto().importKey(
    "raw-seed",
    seed,
    { name } as AlgorithmIdentifier,
    false,
    ["sign"],
  );
}

async function importMlDsaPublicKey(
  type: SignatureType,
  publicKey: Uint8Array,
): Promise<CryptoKey> {
  const name = ML_DSA_NAMES[type]!;
  requireMlDsaSupport("importKey", name);

  return subtleCrypto().importKey(
    "raw-public",
    publicKey,
    { name } as AlgorithmIdentifier,
    false,
    ["verify"],
  );
}

async function signDigest(
  type: SigningAlgorithm,
  privateKey: Uint8Array,
  digest: Uint8Array,
): Promise<Uint8Array> {
  if (type === SignatureType.ED25519) {
    return ed25519.sign(digest, privateKey);
  }

  const name = ML_DSA_NAMES[type];
  if (!name) throw MoqSecureError.invalidSigType(type);
  requireMlDsaSupport("sign", name);
  const key = await importMlDsaPrivateKey(type, privateKey);
  const signature = new Uint8Array(
    await subtleCrypto().sign({ name } as AlgorithmIdentifier, key, digest),
  );
  if (signature.length !== SIGNATURE_LENGTH[type]) {
    throw MoqSecureError.invalidSignature();
  }
  return signature;
}

async function verifyDigest(
  type: SignatureType,
  publicKey: Uint8Array,
  digest: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  if (signature.length !== SIGNATURE_LENGTH[type]) return false;

  if (type === SignatureType.ED25519) {
    return ed25519.verify(signature, digest, publicKey);
  }

  const name = ML_DSA_NAMES[type];
  if (!name) throw MoqSecureError.invalidSigType(type);
  requireMlDsaSupport("verify", name);
  const key = await importMlDsaPublicKey(type, publicKey);
  return subtleCrypto().verify(
    { name } as AlgorithmIdentifier,
    key,
    signature,
    digest,
  );
}

export class WireHeader {
  constructor(
    public readonly magic: Uint8Array,
    public readonly version: number,
    public readonly keyId: number,
    public readonly ctr: bigint,
    public readonly nSigned: number,
    public readonly sigType: number,
    public readonly encryptionType: number,
  ) {}

  encode(): Uint8Array {
    const result = new Uint8Array(FIXED_HEADER_LEN);
    result.set(this.magic, 0);
    result[4] = this.version;
    result[5] = this.keyId;
    new DataView(result.buffer).setBigUint64(6, this.ctr, false);
    result[14] = this.nSigned;
    result[15] = this.sigType;
    result[16] = this.encryptionType;
    return result;
  }

  aad(): Uint8Array {
    return this.encode();
  }

  validate(): void {
    if (!equalBytes(this.magic, MAGIC)) throw MoqSecureError.invalidMagic();
    if (this.version !== VERSION) throw MoqSecureError.unsupportedVersion(this.version);

    if (!Number.isInteger(this.nSigned) || this.nSigned < 0 || this.nSigned > 255) {
      throw new MoqSecureError("InvalidNSigned", `invalid nSigned: ${this.nSigned}`);
    }
    if (!isSignatureType(this.sigType)) throw MoqSecureError.invalidSigType(this.sigType);
    if (!isEncryptionType(this.encryptionType)) {
      throw MoqSecureError.unsupportedAlgorithm(this.encryptionType);
    }
    if (this.nSigned === 0 && this.sigType !== SignatureType.UNSIGNED) {
      throw new MoqSecureError("SigningMismatch", "signing disabled but sig_type is signed");
    }
  }
}

export interface FrameInit {
  header: WireHeader;
  payload: Uint8Array;
  tag?: Uint8Array;
  signature?: Uint8Array;
}

export class Frame {
  readonly header: WireHeader;
  readonly payload: Uint8Array;
  readonly tag: Uint8Array;
  readonly signature?: Uint8Array;

  constructor(init: FrameInit) {
    this.header = init.header;
    this.payload = init.payload.slice();
    this.tag = (init.tag ?? new Uint8Array(AEAD_TAG_LEN)).slice();
    this.signature = init.signature?.slice();
  }

  static parse(input: Uint8Array): Frame {
    if (input.length < FIXED_HEADER_LEN) throw MoqSecureError.truncated();
    const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
    const header = new WireHeader(
      input.slice(0, 4), input[4], input[5], view.getBigUint64(6, false),
      input[14], input[15], input[16],
    );
    header.validate();

    const signatureLength = SIGNATURE_LENGTH[header.sigType as SignatureType];
    if (input.length < FIXED_HEADER_LEN + signatureLength) {
      throw MoqSecureError.truncated();
    }

    const bodyEnd = input.length - signatureLength;
    const body = input.slice(FIXED_HEADER_LEN, bodyEnd);
    const signature = signatureLength ? input.slice(bodyEnd) : undefined;

    if (signature?.every((b) => b === 0)) throw MoqSecureError.invalidSignature();

    if (header.encryptionType !== EncryptionType.NONE) {
      if (body.length < AEAD_TAG_LEN) {
        throw new MoqSecureError("CiphertextTooShort", "ciphertext too short for AEAD tag");
      }
      const end = body.length - AEAD_TAG_LEN;
      return new Frame({
        header,
        payload: body.slice(0, end),
        tag: body.slice(end),
        signature,
      });
    }
    return new Frame({ header, payload: body, signature });
  }

  serialize(): Uint8Array {
    const encrypted = this.header.encryptionType !== EncryptionType.NONE;
    const expected = SIGNATURE_LENGTH[this.header.sigType as SignatureType];
    if (expected === undefined) throw MoqSecureError.invalidSigType(this.header.sigType);
    if (expected === 0 && this.signature) throw MoqSecureError.invalidSignature();
    if (expected > 0 && (!this.signature || this.signature.length !== expected)) {
      throw MoqSecureError.invalidSignature();
    }
    return concat(
      this.header.encode(),
      this.payload,
      ...(encrypted ? [this.tag] : []),
      ...(this.signature ? [this.signature] : []),
    );
  }

  aadBytes(): Uint8Array {
    return this.header.aad();
  }

  digestForSignature(): Uint8Array {
    return sha256Digest(concat(
      this.header.encode(),
      this.payload,
      ...(this.header.encryptionType !== EncryptionType.NONE ? [this.tag] : []),
    ));
  }

  async decodePlaintext(
    keyStore: KeyStore,
    broadcasterPublicKey: Uint8Array,
    signatureType: SignatureType,
    lease: { remaining: number },
  ): Promise<Uint8Array> {
    const signed = this.header.sigType !== SignatureType.UNSIGNED;
    if (signed !== (this.header.sigType === signatureType && signatureType !== SignatureType.UNSIGNED)) {
      throw MoqSecureError.invalidSignature();
    }

    if (this.header.nSigned === 0) {
      if (signed || this.signature) throw new MoqSecureError("SigningMismatch");
    } else if (signed) {
      if (!this.signature || !await verifyDigest(
        signatureType, broadcasterPublicKey, this.digestForSignature(), this.signature,
      )) throw MoqSecureError.invalidSignature();
    } else if (!Number.isSafeInteger(lease.remaining) || lease.remaining <= 0) {
      throw MoqSecureError.invalidSignature();
    }

    let padded: Uint8Array;
    if (this.header.encryptionType === EncryptionType.NONE) {
      padded = this.payload;
    } else {
      const algorithm = algorithmForEncryptionType(this.header.encryptionType as EncryptionType);
      if (!algorithm) throw MoqSecureError.unsupportedAlgorithm(this.header.encryptionType);
      const key = keyStore.aeadKey(this.header.keyId);
      if (!key) throw new MoqSecureError("InvalidKeyId", `unknown key_id: ${this.header.keyId}`);
      padded = await aeadDecrypt(
        algorithm, key, this.header.keyId, this.header.ctr,
        this.aadBytes(), this.payload, this.tag,
      );
    }

    let plaintext: Uint8Array;
    try {
      plaintext = removePadding(padded);
    } catch {
      throw new MoqSecureError("InvalidPadLength", "invalid padding length");
    }

    if (this.header.nSigned > 0) {
      lease.remaining = signed ? Math.max(this.header.nSigned - 1, 0) : lease.remaining - 1;
    }
    return plaintext;
  }
}

export async function encryptFrame(
  keyStore: KeyStore,
  signingPrivateKey: Uint8Array,
  signingAlgorithm: SigningAlgorithm,
  keyId: number,
  ctr: bigint,
  nSigned: number,
  maybeSign: boolean,
  encryptionType: EncryptionType,
  padLen: number,
  plaintext: Uint8Array,
): Promise<Frame> {
  if (!isEncryptionType(encryptionType)) throw MoqSecureError.unsupportedAlgorithm(encryptionType);
  const sigType = nSigned !== 0 && maybeSign ? signingAlgorithm : SignatureType.UNSIGNED;
  const header = new WireHeader(MAGIC, VERSION, keyId, ctr, nSigned, sigType, encryptionType);
  header.validate();

  const padded = concat(encodeUint32BE(padLen), prependZeroPadding(plaintext, padLen));
  let payload: Uint8Array;
  let tag = new Uint8Array(AEAD_TAG_LEN);

  if (encryptionType === EncryptionType.NONE) {
    payload = padded;
  } else {
    const algorithm = algorithmForEncryptionType(encryptionType);
    const key = keyStore.aeadKey(keyId);
    if (!algorithm) throw MoqSecureError.unsupportedAlgorithm(encryptionType);
    if (!key) throw new MoqSecureError("InvalidKeyId", `unknown key_id: ${keyId}`);
    const result = await aeadEncrypt(algorithm, key, keyId, ctr, header.aad(), padded);
    payload = result.ciphertext;
    tag = Uint8Array.from(result.tag);
  }

  const frame = new Frame({ header, payload, tag });
  if (sigType === SignatureType.UNSIGNED) return frame;

  const signature = await signDigest(sigType as SigningAlgorithm, signingPrivateKey, frame.digestForSignature());
  return new Frame({ header, payload, tag, signature });
}

export async function decryptFrame(
  keyStore: KeyStore,
  broadcasterPublicKey: Uint8Array,
  signatureType: SignatureType,
  lease: { remaining: number },
  frameBytes: Uint8Array,
): Promise<Uint8Array> {
  return Frame.parse(frameBytes).decodePlaintext(
    keyStore, broadcasterPublicKey, signatureType, lease,
  );
}
