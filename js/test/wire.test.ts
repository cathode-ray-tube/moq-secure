import { describe, expect, it } from "vitest";
import * as ed25519 from "@noble/ed25519";

import vectors from "../../test-vectors/frames.json";

import {
  Frame,
  WireHeader,
  decryptFrame,
  encryptFrame,
  type EncryptionType,
  type SigningAlgorithm,
} from "../src/wire.js";
import { InMemoryKeyStore } from "../src/keys.js";
import {
  MAGIC,
  SIGNATURE_LENGTH,
  SignatureType,
  VERSION,
  type SignatureType as SignatureTypeValue,
} from "../src/constants.js";

type FrameVector = {
  name: string;
  plaintext: string;
  padLen: number;
  frame: string;
  header: string;
  payload: string;
  tag: string;
  signature: string | null;
  initialLease: number;
  lease: number;
};

type TestVectors = {
  version: number;
  aeadKey: string;
  ed25519Seed: string;
  mlDsa44Seed: string;
  mlDsa65Seed: string;
  mlDsa87Seed: string;
  mlDsa44PublicKey: string;
  mlDsa65PublicKey: string;
  mlDsa87PublicKey: string;
  nonceVectors: Array<{
    keyId: number;
    ctr: string;
    nonce: string;
  }>;
  frames: FrameVector[];
};

const testVectors = vectors as TestVectors;

const hex = (value: string): Uint8Array =>
  Uint8Array.from(
    value.match(/../g)?.map((part) => Number.parseInt(part, 16)) ?? [],
  );

function readU64BE(value: Uint8Array, offset: number): bigint {
  let result = 0n;
  for (let index = 0; index < 8; index++) {
    result = (result << 8n) | BigInt(value[offset + index]);
  }
  return result;
}

function vector(name: string): FrameVector {
  const result = testVectors.frames.find((frame) => frame.name === name);
  if (!result) throw new Error(`Missing frame vector: ${name}`);
  return result;
}

function headerFields(headerHex: string) {
  const header = hex(headerHex);
  return {
    bytes: header,
    keyId: header[5],
    ctr: readU64BE(header, 6),
    nSigned: header[14],
    sigType: header[15],
    encryptionType: header[16],
  };
}

function storeWithKey(): InMemoryKeyStore {
  const store = new InMemoryKeyStore();
  store.setKey(7, hex(testVectors.aeadKey));
  return store;
}

async function ed25519PublicKey(): Promise<Uint8Array> {
  return ed25519.getPublicKeyAsync(hex(testVectors.ed25519Seed));
}

async function makeEd25519Frame(
  ctr: bigint,
  nSigned: number,
  signed: boolean,
  encryptionType: EncryptionType = 1,
): Promise<Frame> {
  return encryptFrame(
    storeWithKey(),
    hex(testVectors.ed25519Seed),
    SignatureType.ED25519,
    7,
    ctr,
    nSigned,
    signed,
    encryptionType,
    0,
    new Uint8Array([0]),
  );
}

async function decryptEd25519Frame(
  frame: Frame,
  lease: { remaining: number },
): Promise<Uint8Array> {
  return decryptFrame(
    storeWithKey(),
    frame.header.sigType === SignatureType.ED25519
      ? await ed25519PublicKey()
      : new Uint8Array(),
    lease,
    frame.serialize(),
  );
}

type SubtleCryptoWithSupports = typeof SubtleCrypto & {
  supports?: (
    operation: string,
    algorithm: AlgorithmIdentifier,
  ) => boolean;
};

function mlDsaSupport(algorithmName: string): {
  supported: boolean;
  reason?: string;
} {
  const subtle = globalThis.crypto?.subtle;
  const constructor = (
    globalThis as typeof globalThis & {
      SubtleCrypto?: SubtleCryptoWithSupports;
    }
  ).SubtleCrypto;

  if (!subtle) {
    return { supported: false, reason: "WebCrypto SubtleCrypto is unavailable" };
  }
  if (typeof constructor?.supports !== "function") {
    return {
      supported: false,
      reason: "SubtleCrypto.supports() is unavailable",
    };
  }

  for (const operation of [
    "generateKey",
    "exportKey",
    "importKey",
    "sign",
    "verify",
  ]) {
    try {
      if (!constructor.supports(operation, { name: algorithmName })) {
        return {
          supported: false,
          reason: `WebCrypto reports ${operation} unsupported`,
        };
      }
    } catch {
      return {
        supported: false,
        reason: `WebCrypto support check failed for ${operation}`,
      };
    }
  }
  return { supported: true };
}

async function makeMlDsaKeyPair(
  algorithmName: string,
): Promise<{ privateSeed: Uint8Array; publicKey: Uint8Array }> {
  const pair = await globalThis.crypto.subtle.generateKey(
    { name: algorithmName } as Algorithm,
    true,
    ["sign", "verify"],
  );

  const privateSeed = new Uint8Array(
    await globalThis.crypto.subtle.exportKey(
      "raw-seed" as KeyFormat,
      pair.privateKey,
    ),
  );
  const publicKey = new Uint8Array(
    await globalThis.crypto.subtle.exportKey(
      "raw-public" as KeyFormat,
      pair.publicKey,
    ),
  );

  expect(privateSeed).toHaveLength(32);
  expect(publicKey.length).toBeGreaterThan(0);
  return { privateSeed, publicKey };
}

const mlDsaCases: Array<{
  signatureType: SignatureTypeValue;
  algorithmName: string;
}> = [
  { signatureType: SignatureType.ML_DSA_44, algorithmName: "ML-DSA-44" },
  { signatureType: SignatureType.ML_DSA_65, algorithmName: "ML-DSA-65" },
  { signatureType: SignatureType.ML_DSA_87, algorithmName: "ML-DSA-87" },
];

const supportedMlDsaCases = mlDsaCases.filter(({ algorithmName }) => {
  const support = mlDsaSupport(algorithmName);
  if (!support.supported) {
    console.info(
      `[wire.test] ML-DSA checks skipped for ${algorithmName}: ${support.reason}.`,
    );
  }
  return support.supported;
});

const mlDsaVectors = [
  {
    name: "mldsa44_signed",
    signatureType: SignatureType.ML_DSA_44,
    publicKey: () => hex(testVectors.mlDsa44PublicKey),
  },
  {
    name: "mldsa65_signed",
    signatureType: SignatureType.ML_DSA_65,
    publicKey: () => hex(testVectors.mlDsa65PublicKey),
  },
  {
    name: "mldsa87_signed",
    signatureType: SignatureType.ML_DSA_87,
    publicKey: () => hex(testVectors.mlDsa87PublicKey),
  },
];

const ed25519Vectors = testVectors.frames.filter(({ header }) => {
  const { sigType } = headerFields(header);
  return sigType === SignatureType.UNSIGNED ||
    sigType === SignatureType.ED25519;
});

describe("WireHeader", () => {
  it("encodes and parses the 17-byte header", () => {
    const header = new WireHeader(MAGIC, VERSION, 7, 42n, 3, 0, 1);
    expect(header.encode()).toHaveLength(17);

    const encoded = new Uint8Array([
      ...header.encode(),
      0, 0, 0, 0,
      ...new Uint8Array(16),
    ]);
    const parsed = Frame.parse(encoded).header;

    expect(parsed.magic).toEqual(MAGIC);
    expect(parsed.version).toBe(VERSION);
    expect(parsed.keyId).toBe(7);
    expect(parsed.ctr).toBe(42n);
    expect(parsed.nSigned).toBe(3);
    expect(parsed.sigType).toBe(SignatureType.UNSIGNED);
    expect(parsed.encryptionType).toBe(1);
  });

  it("does not include pad_len in the header", () => {
    expect(new WireHeader(MAGIC, VERSION, 7, 42n, 3, 0, 1).encode())
      .toHaveLength(17);
  });

  it("rejects invalid magic", () => {
    const header = new WireHeader(
      new Uint8Array([0, 0, 0, 0]), VERSION, 0, 0n, 0, 0, 0,
    );
    expect(() => header.validate()).toThrowError(
      expect.objectContaining({ code: "InvalidMagic" }),
    );
  });

  it("rejects unsupported version", () => {
    const header = new WireHeader(MAGIC, VERSION + 1, 0, 0n, 0, 0, 0);
    expect(() => header.validate()).toThrowError(
      expect.objectContaining({ code: "UnsupportedVersion" }),
    );
  });

  it("rejects signing when nSigned is zero", () => {
    const header = new WireHeader(MAGIC, VERSION, 0, 0n, 0, 1, 0);
    expect(() => header.validate()).toThrowError(
      expect.objectContaining({ code: "SigningMismatch" }),
    );
  });

  it.each([-1, 256, 1.5])("rejects invalid keyId %s", (keyId) => {
    const header = new WireHeader(MAGIC, VERSION, keyId, 0n, 0, 0, 0);
    expect(() => header.validate()).toThrowError(
      expect.objectContaining({ code: "InvalidKeyId" }),
    );
  });
});

describe("generated Ed25519 frame vectors", () => {
  it.each(ed25519Vectors)(
    "$name has the expected serialized components",
    async (expected) => {
      const fields = headerFields(expected.header);
      const frame = await encryptFrame(
        storeWithKey(),
        hex(testVectors.ed25519Seed),
        SignatureType.ED25519,
        fields.keyId,
        fields.ctr,
        fields.nSigned,
        fields.sigType === SignatureType.ED25519,
        fields.encryptionType as EncryptionType,
        expected.padLen,
        hex(expected.plaintext),
      );

      expect(frame.header.encode()).toEqual(fields.bytes);
      expect(frame.payload).toEqual(hex(expected.payload));
      expect(frame.tag).toEqual(hex(expected.tag));

      if (expected.signature === null) {
        expect(frame.signature).toBeUndefined();
      } else {
        expect(frame.signature).toEqual(hex(expected.signature));
      }
      expect(frame.serialize()).toEqual(hex(expected.frame));
    },
  );

  it.each(ed25519Vectors)(
    "$name decrypts to the expected plaintext and lease",
    async (expected) => {
      const fields = headerFields(expected.header);
      const signed = fields.sigType === SignatureType.ED25519;
      const lease = { remaining: expected.initialLease };

      const plaintext = await decryptFrame(
        fields.encryptionType !== 0 ? storeWithKey() : new InMemoryKeyStore(),
        signed ? await ed25519PublicKey() : new Uint8Array(),
        lease,
        hex(expected.frame),
      );

      expect(plaintext).toEqual(hex(expected.plaintext));
      expect(lease.remaining).toBe(expected.lease);
      expect(lease.remaining).toBeGreaterThanOrEqual(0);
    },
  );
});

describe("generated ML-DSA frame vectors", () => {
  it.each(mlDsaVectors)("$name parses and verifies", async (entry) => {
    const expected = vector(entry.name);
    const fields = headerFields(expected.header);
    const parsed = Frame.parse(hex(expected.frame));

    expect(fields.sigType).toBe(entry.signatureType);
    expect(parsed.header.encode()).toEqual(fields.bytes);
    expect(parsed.payload).toEqual(hex(expected.payload));
    expect(parsed.tag).toEqual(hex(expected.tag));
    expect(parsed.signature).toEqual(hex(expected.signature!));

    const lease = { remaining: expected.initialLease };
    const plaintext = await decryptFrame(
      storeWithKey(),
      entry.publicKey(),
      lease,
      hex(expected.frame),
    );

    expect(plaintext).toEqual(hex(expected.plaintext));
    expect(lease.remaining).toBe(expected.lease);
  });
});

describe("AES-256-GCM frames", () => {
  it("round-trips an unsigned encrypted frame", async () => {
    const plaintext = new Uint8Array([0, 1, 127, 128, 255]);
    const frame = await encryptFrame(
      storeWithKey(), hex(testVectors.ed25519Seed), SignatureType.ED25519,
      7, 100n, 0, false, 2, 3, plaintext,
    );

    expect(frame.header.encryptionType).toBe(2);
    expect(frame.tag).toHaveLength(16);
    await expect(decryptFrame(
      storeWithKey(),
      new Uint8Array(),
      { remaining: 0 },
      frame.serialize(),
    )).resolves.toEqual(plaintext);
  });

  it("round-trips a signed encrypted frame", async () => {
    const plaintext = new Uint8Array([1, 2, 3]);
    const frame = await encryptFrame(
      storeWithKey(), hex(testVectors.ed25519Seed), SignatureType.ED25519,
      7, 101n, 1, true, 2, 0, plaintext,
    );

    await expect(decryptFrame(
      storeWithKey(),
      await ed25519PublicKey(),
      { remaining: 0 },
      frame.serialize(),
    )).resolves.toEqual(plaintext);
  });

  it("rejects an AES-GCM frame when the algorithm field is modified", async () => {
    const frame = await encryptFrame(
      storeWithKey(), hex(testVectors.ed25519Seed), SignatureType.ED25519,
      7, 102n, 0, false, 2, 0, new Uint8Array([1, 2, 3]),
    );
    const serialized = frame.serialize();
    serialized[16] = 1;

    await expect(decryptFrame(
      storeWithKey(),
      new Uint8Array(),
      { remaining: 0 },
      serialized,
    )).rejects.toThrow();
  });
});

describe("ML-DSA frame signing and verification", () => {
  it.each(supportedMlDsaCases)(
    "$algorithmName signs, verifies, and rejects a modified signature",
    async ({ signatureType, algorithmName }) => {
      const { privateSeed, publicKey } = await makeMlDsaKeyPair(algorithmName);
      const plaintext = new Uint8Array([0, 1, 2, 127, 128, 255]);
      const frame = await encryptFrame(
        storeWithKey(),
        privateSeed,
        signatureType as SigningAlgorithm,
        7,
        500n,
        1,
        true,
        1,
        2,
        plaintext,
      );

      expect(frame.signature).toBeDefined();
      expect(frame.signature).toHaveLength(SIGNATURE_LENGTH[signatureType]);

      await expect(decryptFrame(
        storeWithKey(),
        publicKey,
        { remaining: 0 },
        frame.serialize(),
      )).resolves.toEqual(plaintext);

      const tampered = frame.serialize();
      tampered[tampered.length - 1] ^= 1;
      await expect(decryptFrame(
        storeWithKey(),
        publicKey,
        { remaining: 0 },
        tampered,
      )).rejects.toThrowError(
        expect.objectContaining({ code: "InvalidSignature" }),
      );
    },
  );

  it.each(supportedMlDsaCases)(
    "$algorithmName rejects verification with a different public key",
    async ({ signatureType, algorithmName }) => {
      const signer = await makeMlDsaKeyPair(algorithmName);
      const other = await makeMlDsaKeyPair(algorithmName);
      const frame = await encryptFrame(
        storeWithKey(),
        signer.privateSeed,
        signatureType as SigningAlgorithm,
        7,
        501n,
        1,
        true,
        0,
        0,
        new Uint8Array([9, 8, 7]),
      );

      await expect(decryptFrame(
        new InMemoryKeyStore(),
        other.publicKey,
        { remaining: 0 },
        frame.serialize(),
      )).rejects.toThrowError(
        expect.objectContaining({ code: "InvalidSignature" }),
      );
    },
  );
});

describe("signed-frame lease", () => {
  it("sets lease_remaining to nSigned - 1 after a signed frame", async () => {
    const frame = await makeEd25519Frame(1n, 4, true);
    const lease = { remaining: 0 };
    await decryptEd25519Frame(frame, lease);
    expect(lease.remaining).toBe(3);
  });

  it("sets lease_remaining to zero when nSigned is one", async () => {
    const frame = await makeEd25519Frame(1n, 1, true);
    const lease = { remaining: 99 };
    await decryptEd25519Frame(frame, lease);
    expect(lease.remaining).toBe(0);
  });

  it("accepts no unsigned frames when nSigned is one", async () => {
    const signed = await makeEd25519Frame(1n, 1, true);
    const unsigned = await makeEd25519Frame(2n, 1, false);
    const lease = { remaining: 0 };
    await decryptEd25519Frame(signed, lease);
    await expect(decryptEd25519Frame(unsigned, lease)).rejects.toThrow();
    expect(lease.remaining).toBe(0);
  });

  it("accepts exactly nSigned - 1 unsigned frames", async () => {
    const signed = await makeEd25519Frame(1n, 3, true);
    const unsigned1 = await makeEd25519Frame(2n, 3, false);
    const unsigned2 = await makeEd25519Frame(3n, 3, false);
    const unsigned3 = await makeEd25519Frame(4n, 3, false);
    const lease = { remaining: 0 };

    await decryptEd25519Frame(signed, lease);
    expect(lease.remaining).toBe(2);
    await decryptEd25519Frame(unsigned1, lease);
    expect(lease.remaining).toBe(1);
    await decryptEd25519Frame(unsigned2, lease);
    expect(lease.remaining).toBe(0);
    await expect(decryptEd25519Frame(unsigned3, lease)).rejects.toThrow();
    expect(lease.remaining).toBe(0);
  });

  it("does not apply the lease when signing is disabled", async () => {
    const frames = [
      await makeEd25519Frame(1n, 0, false),
      await makeEd25519Frame(2n, 0, false),
      await makeEd25519Frame(3n, 0, false),
    ];
    const lease = { remaining: 7 };
    for (const frame of frames) await decryptEd25519Frame(frame, lease);
    expect(lease.remaining).toBe(7);
  });

  it("never makes lease_remaining negative", async () => {
    const signed = await makeEd25519Frame(1n, 2, true);
    const unsigned1 = await makeEd25519Frame(2n, 2, false);
    const unsigned2 = await makeEd25519Frame(3n, 2, false);
    const lease = { remaining: 0 };

    await decryptEd25519Frame(signed, lease);
    expect(lease.remaining).toBe(1);
    await decryptEd25519Frame(unsigned1, lease);
    expect(lease.remaining).toBe(0);
    await expect(decryptEd25519Frame(unsigned2, lease)).rejects.toThrow();
    expect(lease.remaining).toBe(0);
  });
});

describe("Frame errors", () => {
  it("rejects a frame shorter than the header", () => {
    expect(() => Frame.parse(new Uint8Array(16))).toThrowError(
      expect.objectContaining({ code: "TruncatedFrame" }),
    );
  });

  it("rejects an unsupported version", () => {
    const encoded = hex(vector("encrypted_unsigned_empty").frame);
    encoded[4] = 99;
    expect(() => Frame.parse(encoded)).toThrowError(
      expect.objectContaining({ code: "UnsupportedVersion" }),
    );
  });

  it("rejects tampered encrypted frame data", async () => {
    const encoded = hex(vector("encrypted_unsigned_binary").frame);
    encoded[encoded.length - 1] ^= 1;
    await expect(decryptFrame(
      storeWithKey(),
      new Uint8Array(),
      { remaining: 0 },
      encoded,
    )).rejects.toThrow();
  });

  it("rejects an unknown encryption key", async () => {
    const expected = vector("encrypted_unsigned_empty");
    await expect(decryptFrame(
      new InMemoryKeyStore(),
      new Uint8Array(),
      { remaining: expected.initialLease },
      hex(expected.frame),
    )).rejects.toThrowError(
      expect.objectContaining({ code: "InvalidKeyId" }),
    );
  });

  it("rejects a missing encrypted-frame tag", () => {
    const encoded = hex(vector("encrypted_unsigned_empty").frame);
    expect(() => Frame.parse(encoded.slice(0, encoded.length - 16)))
      .toThrow();
  });

  it("rejects a missing signed-frame signature", () => {
    const encoded = hex(vector("cleartext_signed").frame);
    expect(() => Frame.parse(encoded.slice(0, encoded.length - 64)))
      .toThrow();
  });
});
