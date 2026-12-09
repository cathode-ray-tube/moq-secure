import * as ed25519 from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";
import { concatBytes } from "@noble/hashes/utils.js";

import {
  AEAD_TAG_LEN,
  EncryptionType,
  FIXED_HEADER_LEN,
  MAGIC,
  SIGNATURE_LENGTH,
  SignatureType,
  VERSION,
} from "./constants.js";

import {
  aeadDecrypt,
  aeadEncrypt,
  sha256Digest,
} from "./crypto.js";

import { MoqSecureError } from "./errors.js";
import type { KeyStore } from "./keys.js";

import {
  prependZeroPadding,
  removePadding,
} from "./padding.js";

ed25519.hashes.sha512 = (...messages: Uint8Array[]) => {
  return sha512(concatBytes(...messages));
};

export type SigningAlgorithm =
  | typeof SignatureType.ED25519
  | typeof SignatureType.ML_DSA_44
  | typeof SignatureType.ML_DSA_65
  | typeof SignatureType.ML_DSA_87;

const ML_DSA_NAME: Partial<Record<SignatureType, string>> = {
  [SignatureType.ML_DSA_44]: "ML-DSA-44",
  [SignatureType.ML_DSA_65]: "ML-DSA-65",
  [SignatureType.ML_DSA_87]: "ML-DSA-87",
};

type SubtleCryptoConstructorWithSupports = typeof SubtleCrypto & {
  supports?: (
    operation: string,
    algorithm: AlgorithmIdentifier,
  ) => boolean;
};

type MlDsaSubtleCrypto = SubtleCrypto & {
  importKey(
    format: "raw-seed" | "raw-public",
    keyData: Uint8Array<ArrayBuffer>,
    algorithm: AlgorithmIdentifier,
    extractable: boolean,
    keyUsages: KeyUsage[],
  ): Promise<CryptoKey>;
};

function cryptoBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.buffer instanceof ArrayBuffer) {
    return bytes as Uint8Array<ArrayBuffer>;
  }

  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

function subtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;

  if (!subtle) {
    throw new Error("WebCrypto SubtleCrypto is unavailable");
  }

  return subtle;
}

function requireMlDsaSupport(
  operation: "importKey" | "sign" | "verify",
  algorithmName: string,
): void {
  const Subtle = (
    globalThis as typeof globalThis & {
      SubtleCrypto?: SubtleCryptoConstructorWithSupports;
    }
  ).SubtleCrypto;

  if (
    typeof Subtle?.supports !== "function" ||
    !Subtle.supports(operation, { name: algorithmName })
  ) {
    throw new Error(
      `WebCrypto does not support ${algorithmName} ${operation}`,
    );
  }
}

function isSignatureType(value: number): value is SignatureType {
  return Number.isInteger(value) &&
    value >= SignatureType.UNSIGNED &&
    value <= SignatureType.ML_DSA_87;
}

function isEncryptionType(
  value: number,
): value is EncryptionType {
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

function equalBytes(
  a: Uint8Array,
  b: Uint8Array,
): boolean {
  return a.length === b.length &&
    a.every((value, index) => value === b[index]);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(
    parts.reduce((length, part) => length + part.length, 0),
  );

  let offset = 0;

  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }

  return result;
}

function encodeUint32BE(value: number): Uint8Array {
  if (
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > 0xffff_ffff
  ) {
    throw new RangeError("padLen must be a uint32");
  }

  const result = new Uint8Array(4);
  new DataView(result.buffer).setUint32(0, value, false);
  return result;
}

async function importMlDsaPrivateKey(
  signatureType: SignatureType,
  seed: Uint8Array,
): Promise<CryptoKey> {
  const algorithmName = ML_DSA_NAME[signatureType];

  if (!algorithmName) {
    throw MoqSecureError.invalidSigType(signatureType);
  }

  if (seed.length !== 32) {
    throw new Error(
      `${algorithmName} private key seed must be exactly 32 bytes`,
    );
  }

  requireMlDsaSupport("importKey", algorithmName);

  const subtle = subtleCrypto() as MlDsaSubtleCrypto;
  return subtle.importKey(
    "raw-seed",
    cryptoBytes(seed),
    { name: algorithmName },
    false,
    ["sign"],
  );
}

async function importMlDsaPublicKey(
  signatureType: SignatureType,
  publicKey: Uint8Array,
): Promise<CryptoKey> {
  const algorithmName = ML_DSA_NAME[signatureType];

  if (!algorithmName) {
    throw MoqSecureError.invalidSigType(signatureType);
  }

  requireMlDsaSupport("importKey", algorithmName);

  const subtle = subtleCrypto() as MlDsaSubtleCrypto;
  return subtle.importKey(
    "raw-public",
    cryptoBytes(publicKey),
    { name: algorithmName },
    false,
    ["verify"],
  );
}

async function signDigest(
  signatureType: SigningAlgorithm,
  privateKey: Uint8Array,
  digest: Uint8Array,
): Promise<Uint8Array> {
  if (signatureType === SignatureType.ED25519) {
    return ed25519.sign(digest, privateKey);
  }

  const algorithmName = ML_DSA_NAME[signatureType];

  if (!algorithmName) {
    throw MoqSecureError.invalidSigType(signatureType);
  }

  requireMlDsaSupport("sign", algorithmName);
  const key = await importMlDsaPrivateKey(signatureType, privateKey);
  const signature = new Uint8Array(
    await subtleCrypto().sign(
      { name: algorithmName },
      key,
      cryptoBytes(digest),
    ),
  );

  if (signature.length !== SIGNATURE_LENGTH[signatureType]) {
    throw MoqSecureError.invalidSignature();
  }

  return signature;
}

async function verifyDigest(
  signatureType: SignatureType,
  publicKey: Uint8Array,
  digest: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  if (signature.length !== SIGNATURE_LENGTH[signatureType]) {
    return false;
  }

  if (signatureType === SignatureType.ED25519) {
    return ed25519.verify(signature, digest, publicKey);
  }

  const algorithmName = ML_DSA_NAME[signatureType];

  if (!algorithmName) {
    throw MoqSecureError.invalidSigType(signatureType);
  }

  requireMlDsaSupport("verify", algorithmName);
  const key = await importMlDsaPublicKey(signatureType, publicKey);

  return subtleCrypto().verify(
    { name: algorithmName },
    key,
    cryptoBytes(signature),
    cryptoBytes(digest),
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
    let offset = 0;

    result.set(this.magic, offset);
    offset += 4;

    result[offset++] = this.version;
    result[offset++] = this.keyId;

    new DataView(result.buffer).setBigUint64(
      offset,
      this.ctr,
      false,
    );
    offset += 8;

    result[offset++] = this.nSigned;
    result[offset++] = this.sigType;
    result[offset++] = this.encryptionType;

    return result;
  }

  aad(): Uint8Array {
    return this.encode();
  }

  validate(): void {
    if (
      !Number.isInteger(this.keyId) ||
      this.keyId < 0 ||
      this.keyId > 0xff
    ) {
      throw new MoqSecureError(
        "InvalidKeyId",
        `keyId must be an unsigned byte, got ${this.keyId}`,
        this.keyId,
      );
    }

    if (!equalBytes(this.magic, MAGIC)) {
      throw MoqSecureError.invalidMagic();
    }

    if (this.version !== VERSION) {
      throw MoqSecureError.unsupportedVersion(this.version);
    }

    if (
      !Number.isInteger(this.nSigned) ||
      this.nSigned < 0 ||
      this.nSigned > 0xff
    ) {
      throw new MoqSecureError(
        "InvalidNSigned",
        `nSigned must be an unsigned byte, got ${this.nSigned}`,
      );
    }

    if (!isSignatureType(this.sigType)) {
      throw MoqSecureError.invalidSigType(this.sigType);
    }

    if (!isEncryptionType(this.encryptionType)) {
      throw MoqSecureError.unsupportedAlgorithm(
        this.encryptionType,
      );
    }

    if (
      this.nSigned === 0 &&
      this.sigType !== SignatureType.UNSIGNED
    ) {
      throw new MoqSecureError(
        "SigningMismatch",
        "signing is disabled but sig_type indicates a signature",
      );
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
    this.tag = (
      init.tag ?? new Uint8Array(AEAD_TAG_LEN)
    ).slice();
    this.signature = init.signature?.slice();
  }

  static parse(input: Uint8Array): Frame {
    if (input.length < FIXED_HEADER_LEN) {
      throw MoqSecureError.truncated();
    }

    const view = new DataView(
      input.buffer,
      input.byteOffset,
      input.byteLength,
    );

    const header = new WireHeader(
      input.slice(0, 4),
      input[4],
      input[5],
      view.getBigUint64(6, false),
      input[14],
      input[15],
      input[16],
    );

    header.validate();

    const signatureLength =
      SIGNATURE_LENGTH[header.sigType as SignatureType];

    if (input.length < FIXED_HEADER_LEN + signatureLength) {
      throw MoqSecureError.truncated();
    }

    const bodyEnd = input.length - signatureLength;
    const body = input.slice(FIXED_HEADER_LEN, bodyEnd);
    let signature: Uint8Array | undefined;

    if (signatureLength > 0) {
      signature = input.slice(bodyEnd);

      if (signature.every((byte) => byte === 0)) {
        throw MoqSecureError.invalidSignature();
      }
    }

    if (header.encryptionType !== EncryptionType.NONE) {
      if (body.length < AEAD_TAG_LEN) {
        throw new MoqSecureError(
          "CiphertextTooShort",
          "ciphertext too short for AEAD tag",
        );
      }

      const ciphertextEnd = body.length - AEAD_TAG_LEN;

      return new Frame({
        header,
        payload: body.slice(0, ciphertextEnd),
        tag: body.slice(ciphertextEnd),
        signature,
      });
    }

    return new Frame({
      header,
      payload: body,
      signature,
    });
  }

  serialize(): Uint8Array {
    const signatureLength =
      SIGNATURE_LENGTH[this.header.sigType as SignatureType];

    if (signatureLength === undefined) {
      throw MoqSecureError.invalidSigType(this.header.sigType);
    }

    if (
      signatureLength === 0
        ? this.signature !== undefined
        : !this.signature || this.signature.length !== signatureLength
    ) {
      throw MoqSecureError.invalidSignature();
    }

    const body = this.header.encryptionType !== EncryptionType.NONE
      ? concat(this.payload, this.tag)
      : this.payload;

    return concat(
      this.header.encode(),
      body,
      this.signature ?? new Uint8Array(),
    );
  }

  aadBytes(): Uint8Array {
    return this.header.aad();
  }

  digestForSignature(): Uint8Array {
    const body = this.header.encryptionType !== EncryptionType.NONE
      ? concat(this.payload, this.tag)
      : this.payload;

    return sha256Digest(
      concat(this.header.encode(), body),
    );
  }

  async decodePlaintext(
    keyStore: KeyStore,
    broadcasterPublicKey: Uint8Array,
    lease: { remaining: number },
  ): Promise<Uint8Array> {
    const signingEnabled = this.header.nSigned > 0;
    const signed = this.header.sigType !== SignatureType.UNSIGNED;

    if (!signingEnabled) {
      if (signed || this.signature) {
        throw new MoqSecureError(
          "SigningMismatch",
          "signing is disabled but a signature is present",
        );
      }
    } else if (signed) {
      if (!this.signature) {
        throw MoqSecureError.invalidSignature();
      }

      // Frame.parse() validates the header's signature type.
      const signatureType = this.header.sigType as SignatureType;
      const valid = await verifyDigest(
        signatureType,
        broadcasterPublicKey,
        this.digestForSignature(),
        this.signature,
      );

      if (!valid) {
        throw MoqSecureError.invalidSignature();
      }
    } else if (
      !Number.isSafeInteger(lease.remaining) ||
      lease.remaining <= 0
    ) {
      throw MoqSecureError.invalidSignature();
    }

    let paddedPlaintext: Uint8Array;

    if (this.header.encryptionType === EncryptionType.NONE) {
      paddedPlaintext = this.payload;
    } else {
      const algorithm = algorithmForEncryptionType(
        this.header.encryptionType as EncryptionType,
      );

      if (!algorithm) {
        throw MoqSecureError.unsupportedAlgorithm(
          this.header.encryptionType,
        );
      }

      const key = keyStore.aeadKey(this.header.keyId);

      if (!key) {
        throw new MoqSecureError(
          "InvalidKeyId",
          `unknown or not-loaded key_id: ${this.header.keyId}`,
          this.header.keyId,
        );
      }

      paddedPlaintext = await aeadDecrypt(
        algorithm,
        key,
        this.header.keyId,
        this.header.ctr,
        this.aadBytes(),
        this.payload,
        this.tag,
      );
    }

    let plaintext: Uint8Array;

    try {
      plaintext = removePadding(paddedPlaintext);
    } catch {
      throw new MoqSecureError(
        "InvalidPadLength",
        "invalid padding length",
      );
    }

    if (signingEnabled) {
      lease.remaining = signed
        ? Math.max(this.header.nSigned - 1, 0)
        : lease.remaining - 1;
    }

    return plaintext;
  }
}

export async function encryptFrame(
  keyStore: KeyStore,
  broadcasterPrivateKey: Uint8Array,
  signingAlgorithm: SigningAlgorithm,
  keyId: number,
  ctr: bigint,
  nSigned: number,
  maybeSign: boolean,
  encryptionType: EncryptionType,
  padLen: number,
  plaintext: Uint8Array,
): Promise<Frame> {
  if (!isEncryptionType(encryptionType)) {
    throw MoqSecureError.unsupportedAlgorithm(encryptionType);
  }

  const shouldSign = nSigned !== 0 && maybeSign;
  const sigType = shouldSign
    ? signingAlgorithm
    : SignatureType.UNSIGNED;

  const header = new WireHeader(
    MAGIC,
    VERSION,
    keyId,
    ctr,
    nSigned,
    sigType,
    encryptionType,
  );

  header.validate();

  const paddedPlaintext = concat(
    encodeUint32BE(padLen),
    prependZeroPadding(plaintext, padLen),
  );

  let payload: Uint8Array;
  let tag = new Uint8Array(AEAD_TAG_LEN);

  if (encryptionType === EncryptionType.NONE) {
    payload = paddedPlaintext;
  } else {
    const algorithm = algorithmForEncryptionType(encryptionType);

    if (!algorithm) {
      throw MoqSecureError.unsupportedAlgorithm(encryptionType);
    }

    const key = keyStore.aeadKey(keyId);

    if (!key) {
      throw new MoqSecureError(
        "InvalidKeyId",
        `unknown or not-loaded key_id: ${keyId}`,
        keyId,
      );
    }

    const encryptedResult = await aeadEncrypt(
      algorithm,
      key,
      keyId,
      ctr,
      header.aad(),
      paddedPlaintext,
    );

    payload = encryptedResult.ciphertext;
    tag = Uint8Array.from(encryptedResult.tag);
  }

  const unsignedFrame = new Frame({
    header,
    payload,
    tag,
  });

  if (!shouldSign) {
    return unsignedFrame;
  }

  const signature = await signDigest(
    signingAlgorithm,
    broadcasterPrivateKey,
    unsignedFrame.digestForSignature(),
  );

  return new Frame({
    header,
    payload,
    tag,
    signature,
  });
}

export async function decryptFrame(
  keyStore: KeyStore,
  broadcasterPublicKey: Uint8Array,
  lease: { remaining: number },
  frameBytes: Uint8Array,
): Promise<Uint8Array> {
  const frame = Frame.parse(frameBytes);

  return frame.decodePlaintext(
    keyStore,
    broadcasterPublicKey,
    lease,
  );
}
