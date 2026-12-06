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
  signatureTypeForAlgorithm,
} from "./constants.js";
import type {
  EncryptionType as EncryptionTypeValue,
  SignatureType as SignatureTypeValue,
  SigningAlgorithm,
} from "./constants.js";
import { aeadDecrypt, aeadEncrypt, sha256Digest } from "./crypto.js";
import { MoqSecureError } from "./errors.js";
import type { KeyStore } from "./keys.js";
import { prependZeroPadding, removePadding } from "./padding.js";

ed25519.hashes.sha512 = (...messages: Uint8Array[]) =>
  sha512(concatBytes(...messages));

function subtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw MoqSecureError.unsupportedAlgorithm("WebCrypto");
  return subtle;
}

function supports(operation: string, algorithm: string): boolean {
  const ctor = globalThis.SubtleCrypto as unknown as {
    supports?: (operation: string, algorithm: string) => boolean;
  } | undefined;

  // Older implementations may not expose supports(); actual operation
  // failures are caught and translated by the callers below.
  return !ctor?.supports || ctor.supports(operation, algorithm);
}

function algorithmForSignature(type: SignatureTypeValue): string {
  switch (type) {
    case SignatureType.ML_DSA_44: return "ML-DSA-44";
    case SignatureType.ML_DSA_65: return "ML-DSA-65";
    case SignatureType.ML_DSA_87: return "ML-DSA-87";
    default: throw MoqSecureError.invalidSignature();
  }
}

function isEncryptionType(value: number): value is EncryptionTypeValue {
  return value === EncryptionType.NONE ||
    value === EncryptionType.CHACHA20_POLY1305 ||
    value === EncryptionType.AES_256_GCM;
}

function algorithmForEncryptionType(
  type: EncryptionTypeValue,
): "CHACHA20-POLY1305" | "AES-256-GCM" | undefined {
  if (type === EncryptionType.CHACHA20_POLY1305) return "CHACHA20-POLY1305";
  if (type === EncryptionType.AES_256_GCM) return "AES-256-GCM";
  return undefined;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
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

function encodeUint32BE(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffff_ffff) {
    throw new RangeError("padLen must be a uint32");
  }
  const result = new Uint8Array(4);
  new DataView(result.buffer).setUint32(0, value, false);
  return result;
}

async function signDigest(
  type: SignatureTypeValue,
  privateKeyBytes: Uint8Array,
  digest: Uint8Array,
): Promise<Uint8Array> {
  try {
    if (type === SignatureType.ED25519) {
      return await ed25519.sign(digest, privateKeyBytes);
    }

    const algorithm = algorithmForSignature(type);
    if (!supports("importKey", algorithm) || !supports("sign", algorithm)) {
      throw MoqSecureError.unsupportedAlgorithm(algorithm);
    }

    const subtle = subtleCrypto() as any;
    const key = await subtle.importKey(
      "raw-seed",
      privateKeyBytes,
      algorithm,
      false,
      ["sign"],
    );
    return new Uint8Array(await subtle.sign(algorithm, key, digest));
  } catch (error) {
    if (error instanceof MoqSecureError) throw error;
    throw MoqSecureError.unsupportedAlgorithm(
      algorithmForSignature(type),
    );
  }
}

async function verifyDigest(
  type: SignatureTypeValue,
  publicKeyBytes: Uint8Array,
  digest: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  try {
    if (type === SignatureType.ED25519) {
      return await ed25519.verify(signature, digest, publicKeyBytes);
    }

    const algorithm = algorithmForSignature(type);
    if (!supports("importKey", algorithm) || !supports("verify", algorithm)) {
      throw MoqSecureError.unsupportedAlgorithm(algorithm);
    }

    const subtle = subtleCrypto() as any;
    const key = await subtle.importKey(
      "raw-public",
      publicKeyBytes,
      algorithm,
      false,
      ["verify"],
    );
    return await subtle.verify(algorithm, key, signature, digest);
  } catch (error) {
    if (error instanceof MoqSecureError) throw error;
    throw MoqSecureError.invalidSignature();
  }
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
    let offset = 0;
    result.set(this.magic, offset); offset += 4;
    result[offset++] = this.version;
    result[offset++] = this.keyId;
    new DataView(result.buffer).setBigUint64(offset, this.ctr, false);
    offset += 8;
    result[offset++] = this.nSigned;
    result[offset++] = this.sigType;
    result[offset] = this.encryptionType;
    return result;
  }

  aad(): Uint8Array {
    return this.encode();
  }

  validate(): void {
    if (!equalBytes(this.magic, MAGIC)) throw MoqSecureError.invalidMagic();
    if (this.version !== VERSION) throw MoqSecureError.unsupportedVersion(this.version);

    if (!Number.isInteger(this.nSigned) || this.nSigned < 0 || this.nSigned > 255) {
      throw new MoqSecureError("InvalidNSigned", "nSigned must be an unsigned byte");
    }
    if (!(this.sigType in SIGNATURE_LENGTH) ||
        !Number.isInteger(this.sigType) || this.sigType < 0 || this.sigType > 4) {
      throw MoqSecureError.invalidSigType(this.sigType);
    }
    if (!isEncryptionType(this.encryptionType)) {
      throw MoqSecureError.unsupportedAlgorithm(this.encryptionType);
    }
    if (this.nSigned === 0 && this.sigType !== SignatureType.UNSIGNED) {
      throw new MoqSecureError("SigningMismatch", "signature type set while signing is disabled");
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

    const sigLen = SIGNATURE_LENGTH[header.sigType as SignatureTypeValue];
    if (input.length < FIXED_HEADER_LEN + sigLen) throw MoqSecureError.truncated();

    const bodyEnd = input.length - sigLen;
    const body = input.slice(FIXED_HEADER_LEN, bodyEnd);
    const signature = sigLen ? input.slice(bodyEnd) : undefined;

    if (signature && signature.every((byte) => byte === 0)) {
      throw MoqSecureError.invalidSignature();
    }

    if (header.encryptionType !== EncryptionType.NONE) {
      if (body.length < AEAD_TAG_LEN) {
        throw new MoqSecureError("CiphertextTooShort", "ciphertext too short for AEAD tag");
      }
      return new Frame({
        header,
        payload: body.slice(0, -AEAD_TAG_LEN),
        tag: body.slice(-AEAD_TAG_LEN),
        signature,
      });
    }

    return new Frame({ header, payload: body, signature });
  }

  serialize(): Uint8Array {
    this.header.validate();
    const expected = SIGNATURE_LENGTH[this.header.sigType as SignatureTypeValue];
    if (expected === 0 && this.signature) {
      throw new MoqSecureError("SigningMismatch", "unsigned frame has a signature");
    }
    if (expected > 0 && !this.signature) {
      throw new MoqSecureError("MissingSigSlot", "signature is missing");
    }
    if (this.signature && this.signature.length !== expected) {
      throw MoqSecureError.invalidSignature();
    }

    const body = this.header.encryptionType !== EncryptionType.NONE
      ? concat(this.payload, this.tag)
      : this.payload;
    return concat(this.header.encode(), body, this.signature ?? new Uint8Array());
  }

  aadBytes(): Uint8Array {
    return this.header.aad();
  }

  digestForSignature(): Uint8Array {
    const body = this.header.encryptionType !== EncryptionType.NONE
      ? concat(this.payload, this.tag)
      : this.payload;
    return sha256Digest(concat(this.header.encode(), body));
  }

  async decodePlaintext(
    keyStore: KeyStore,
    broadcasterPublicKey: Uint8Array,
    expectedSignatureType: SignatureTypeValue,
    lease: { remaining: number },
  ): Promise<Uint8Array> {
    const signed = this.header.sigType !== SignatureType.UNSIGNED;
    const enabled = this.header.nSigned > 0;

    if (!enabled && (signed || this.signature)) {
      throw new MoqSecureError("SigningMismatch", "signing is disabled but signature is present");
    }

    if (signed) {
      if (this.header.sigType !== expectedSignatureType) {
        throw MoqSecureError.invalidSignature();
      }
      if (!this.signature) throw new MoqSecureError("MissingSigSlot", "signature missing");
      if (!await verifyDigest(
        this.header.sigType as SignatureTypeValue,
        broadcasterPublicKey,
        this.digestForSignature(),
        this.signature,
      )) {
        throw MoqSecureError.invalidSignature();
      }
    } else if (enabled && lease.remaining <= 0) {
      throw new MoqSecureError("SignatureNotAllowedByNSigned", "signature lease exhausted");
    }

    let padded: Uint8Array;
    if (this.header.encryptionType === EncryptionType.NONE) {
      padded = this.payload;
    } else {
      const algorithm = algorithmForEncryptionType(this.header.encryptionType as EncryptionTypeValue);
      if (!algorithm) throw MoqSecureError.unsupportedAlgorithm(this.header.encryptionType);
      const key = keyStore.aeadKey(this.header.keyId);
      if (!key) {
        throw new MoqSecureError("InvalidKeyId", `unknown or not-loaded key_id: ${this.header.keyId}`, this.header.keyId);
      }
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

    if (enabled) {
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
  encryptionType: EncryptionTypeValue,
  padLen: number,
  plaintext: Uint8Array,
): Promise<Frame> {
  if (!isEncryptionType(encryptionType)) {
    throw MoqSecureError.unsupportedAlgorithm(encryptionType);
  }

  const sigType = nSigned !== 0 && maybeSign
    ? signatureTypeForAlgorithm(signingAlgorithm)
    : SignatureType.UNSIGNED;

  const header = new WireHeader(MAGIC, VERSION, keyId, ctr, nSigned, sigType, encryptionType);
  header.validate();

  const padded = concat(encodeUint32BE(padLen), prependZeroPadding(plaintext, padLen));
  let payload: Uint8Array;
  let tag = new Uint8Array(AEAD_TAG_LEN);

  if (encryptionType === EncryptionType.NONE) {
    payload = padded;
  } else {
    const algorithm = algorithmForEncryptionType(encryptionType);
    if (!algorithm) throw MoqSecureError.unsupportedAlgorithm(encryptionType);
    const key = keyStore.aeadKey(keyId);
    if (!key) throw new MoqSecureError("InvalidKeyId", `unknown key_id: ${keyId}`, keyId);
    const encrypted = await aeadEncrypt(algorithm, key, keyId, ctr, header.aad(), padded);
    payload = encrypted.ciphertext;
    tag = encrypted.tag;
  }

  const frame = new Frame({ header, payload, tag });
  if (sigType === SignatureType.UNSIGNED) return frame;

  const signature = await signDigest(sigType, signingPrivateKey, frame.digestForSignature());
  return new Frame({ header, payload, tag, signature });
}

export async function decryptFrame(
  keyStore: KeyStore,
  broadcasterPublicKey: Uint8Array,
  expectedSignatureType: SignatureTypeValue,
  lease: { remaining: number },
  frameBytes: Uint8Array,
): Promise<Uint8Array> {
  const frame = Frame.parse(frameBytes);
  return frame.decodePlaintext(keyStore, broadcasterPublicKey, expectedSignatureType, lease);
}
