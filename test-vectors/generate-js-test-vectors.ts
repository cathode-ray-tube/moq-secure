import { createHash } from "node:crypto";
import {
  copyFile,
  mkdir,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import * as ed25519 from "@noble/ed25519";

import {
  InMemoryKeyStore,
  SignatureType,
  deriveNonce12,
  encryptFrame,
  type EncryptionType,
  type Frame,
  type SigningAlgorithm,
} from "../js/src/index.js";

ed25519.hashes.sha512 = (...messages: Uint8Array[]) => {
  const hash = createHash("sha512");
  for (const message of messages) hash.update(message);
  return new Uint8Array(hash.digest());
};

function hex(value: Uint8Array): string {
  return Array.from(value)
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function bytes(...values: number[]): Uint8Array {
  return new Uint8Array(values);
}

function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

function frameRecord(
  name: string,
  frame: Frame,
  plaintext: Uint8Array,
  padLen: number,
  initialLease: number,
  lease: number,
) {
  return {
    name,
    plaintext: hex(plaintext),
    padLen,
    frame: hex(frame.serialize()),
    header: hex(frame.header.encode()),
    payload: hex(frame.payload),
    tag: hex(frame.tag),
    signature: frame.signature ? hex(frame.signature) : null,
    initialLease,
    lease,
  };
}

const aeadKey = Uint8Array.from(
  Array.from({ length: 32 }, (_, index) => index),
);

const ed25519Seed = Uint8Array.from(
  Array.from({ length: 32 }, (_, index) => 31 - index),
);

const mlDsa44Seed = Uint8Array.from(
  Array.from({ length: 32 }, (_, index) => 0x40 + index),
);
const mlDsa65Seed = Uint8Array.from(
  Array.from({ length: 32 }, (_, index) => 0x60 + index),
);
const mlDsa87Seed = Uint8Array.from(
  Array.from({ length: 32 }, (_, index) => 0x80 + index),
);

async function deriveMlDsaPublicKey(
  algorithmName: string,
  seed: Uint8Array,
): Promise<Uint8Array> {
  const privateKey = await crypto.subtle.importKey(
    "raw-seed" as KeyFormat,
    seed,
    { name: algorithmName },
    false,
    ["sign"],
  );

  const subtleWithGetPublicKey = crypto.subtle as SubtleCrypto & {
    getPublicKey?: (
      key: CryptoKey,
      keyUsages: KeyUsage[],
    ) => Promise<CryptoKey>;
  };

  if (typeof subtleWithGetPublicKey.getPublicKey !== "function") {
    throw new Error("SubtleCrypto.getPublicKey() is required");
  }

  const publicKey = await subtleWithGetPublicKey.getPublicKey(
    privateKey,
    ["verify"],
  );

  return new Uint8Array(
    await crypto.subtle.exportKey(
      "raw-public" as KeyFormat,
      publicKey,
    ),
  );
}

const mlDsa44PublicKey = await deriveMlDsaPublicKey(
  "ML-DSA-44",
  mlDsa44Seed,
);
const mlDsa65PublicKey = await deriveMlDsaPublicKey(
  "ML-DSA-65",
  mlDsa65Seed,
);
const mlDsa87PublicKey = await deriveMlDsaPublicKey(
  "ML-DSA-87",
  mlDsa87Seed,
);

const keyStore = new InMemoryKeyStore();
keyStore.setKey(7, aeadKey);

const nonceInputs = [
  { keyId: 0, ctr: 0n },
  { keyId: 1, ctr: 1n },
  { keyId: 7, ctr: 42n },
  { keyId: 255, ctr: 0xffff_ffff_ffff_ffffn },
];

const nonceVectors = nonceInputs.map(({ keyId, ctr }) => ({
  keyId,
  ctr: ctr.toString(),
  nonce: hex(deriveNonce12(keyId, ctr)),
}));

type TestCase = {
  name: string;
  keyId: number;
  ctr: bigint;
  nSigned: number;
  maybeSign: boolean;
  encryptionType: EncryptionType;
  padLen: number;
  plaintext: Uint8Array;
  signingAlgorithm?: SigningAlgorithm;
  signingKey?: Uint8Array;
};

const cases: TestCase[] = [
  {
    name: "encrypted_unsigned_empty",
    keyId: 7,
    ctr: 0n,
    nSigned: 0,
    maybeSign: false,
    encryptionType: 1,
    padLen: 0,
    plaintext: new Uint8Array(),
  },
  {
    name: "encrypted_unsigned_binary",
    keyId: 7,
    ctr: 1n,
    nSigned: 0,
    maybeSign: false,
    encryptionType: 1,
    padLen: 3,
    plaintext: bytes(0, 1, 2, 127, 128, 254, 255),
  },
  {
    name: "encrypted_signed",
    keyId: 7,
    ctr: 2n,
    nSigned: 3,
    maybeSign: true,
    encryptionType: 1,
    padLen: 5,
    plaintext: utf8("signed encrypted media"),
  },
  {
    name: "cleartext_unsigned",
    keyId: 7,
    ctr: 3n,
    nSigned: 0,
    maybeSign: false,
    encryptionType: 0,
    padLen: 2,
    plaintext: utf8("cleartext"),
  },
  {
    name: "cleartext_signed",
    keyId: 7,
    ctr: 4n,
    nSigned: 2,
    maybeSign: true,
    encryptionType: 0,
    padLen: 1,
    plaintext: bytes(0xde, 0xad, 0xbe, 0xef),
  },
  {
    name: "encrypted_signed_once",
    keyId: 7,
    ctr: 5n,
    nSigned: 1,
    maybeSign: true,
    encryptionType: 1,
    padLen: 0,
    plaintext: utf8("signed once"),
  },
  {
    name: "aes256gcm_unsigned_empty",
    keyId: 7,
    ctr: 10n,
    nSigned: 0,
    maybeSign: false,
    encryptionType: 2,
    padLen: 0,
    plaintext: new Uint8Array(),
  },
  {
    name: "aes256gcm_unsigned_binary",
    keyId: 7,
    ctr: 11n,
    nSigned: 0,
    maybeSign: false,
    encryptionType: 2,
    padLen: 3,
    plaintext: bytes(0, 1, 2, 127, 128, 254, 255),
  },
  {
    name: "aes256gcm_signed",
    keyId: 7,
    ctr: 12n,
    nSigned: 3,
    maybeSign: true,
    encryptionType: 2,
    padLen: 5,
    plaintext: utf8("signed AES-GCM media"),
  },
  {
    name: "aes256gcm_signed_once",
    keyId: 7,
    ctr: 13n,
    nSigned: 1,
    maybeSign: true,
    encryptionType: 2,
    padLen: 0,
    plaintext: utf8("AES-GCM signed once"),
  },
  {
    name: "mldsa44_signed",
    keyId: 7,
    ctr: 20n,
    nSigned: 1,
    maybeSign: true,
    signingAlgorithm: SignatureType.ML_DSA_44,
    signingKey: mlDsa44Seed,
    encryptionType: 2,
    padLen: 0,
    plaintext: utf8("ML-DSA-44 signed media"),
  },
  {
    name: "mldsa65_signed",
    keyId: 7,
    ctr: 21n,
    nSigned: 1,
    maybeSign: true,
    signingAlgorithm: SignatureType.ML_DSA_65,
    signingKey: mlDsa65Seed,
    encryptionType: 2,
    padLen: 0,
    plaintext: utf8("ML-DSA-65 signed media"),
  },
  {
    name: "mldsa87_signed",
    keyId: 7,
    ctr: 22n,
    nSigned: 1,
    maybeSign: true,
    signingAlgorithm: SignatureType.ML_DSA_87,
    signingKey: mlDsa87Seed,
    encryptionType: 2,
    padLen: 0,
    plaintext: utf8("ML-DSA-87 signed media"),
  },
];

const frames: ReturnType<typeof frameRecord>[] = [];
let leaseRemaining = 0;

for (const testCase of cases) {
  const signingKey = testCase.signingKey ?? ed25519Seed;
  const signingAlgorithm =
    testCase.signingAlgorithm ?? SignatureType.ED25519;

  const frame = await encryptFrame(
    keyStore,
    signingKey,
    signingAlgorithm,
    testCase.keyId,
    testCase.ctr,
    testCase.nSigned,
    testCase.maybeSign,
    testCase.encryptionType,
    testCase.padLen,
    testCase.plaintext,
  );

  const initialLease = leaseRemaining;

  if (testCase.nSigned > 0) {
    if (testCase.maybeSign) {
      leaseRemaining = testCase.nSigned - 1;
    } else {
      if (leaseRemaining === 0) {
        throw new Error(
          `unsigned frame has no remaining lease: ${testCase.name}`,
        );
      }
      leaseRemaining -= 1;
    }
  }

  frames.push(
    frameRecord(
      testCase.name,
      frame,
      testCase.plaintext,
      testCase.padLen,
      initialLease,
      leaseRemaining,
    ),
  );
}

const output = {
  version: 2,
  aeadKey: hex(aeadKey),
  ed25519Seed: hex(ed25519Seed),
  mlDsa44Seed: hex(mlDsa44Seed),
  mlDsa65Seed: hex(mlDsa65Seed),
  mlDsa87Seed: hex(mlDsa87Seed),
  mlDsa44PublicKey: hex(mlDsa44PublicKey),
  mlDsa65PublicKey: hex(mlDsa65PublicKey),
  mlDsa87PublicKey: hex(mlDsa87PublicKey),
  nonceVectors,
  frames,
};

const outputPath = join(
  fileURLToPath(new URL(".", import.meta.url)),
  "frames.json",
);

const rustOutputDirectory = fileURLToPath(
  new URL("../rs/moq-secure/test-vectors/", import.meta.url),
);
const rustOutputPath = join(rustOutputDirectory, "frames.json");

await writeFile(outputPath, `${JSON.stringify(output, null, 2)}\n`);
await mkdir(rustOutputDirectory, { recursive: true });
await copyFile(outputPath, rustOutputPath);

console.log(`wrote ${outputPath}`);
console.log(`copied ${rustOutputPath}`);
