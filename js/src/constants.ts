export const MAGIC = new Uint8Array([0x4d, 0x4f, 0x51, 0x53]); // MOQS

export const VERSION = 2;

export const AEAD_TAG_LEN = 16;
export const PAD_LEN_FIELD_LEN = 4;
export const FIXED_HEADER_LEN = 18;

export const SignatureType = {
  UNSIGNED: 0,
  ED25519: 1,
  ML_DSA_44: 2,
  ML_DSA_65: 3,
  ML_DSA_87: 4,
} as const;

export type SignatureType =
  (typeof SignatureType)[keyof typeof SignatureType];

export const SIGNATURE_LENGTH: Record<SignatureType, number> = {
  [SignatureType.UNSIGNED]: 0,
  [SignatureType.ED25519]: 64,
  [SignatureType.ML_DSA_44]: 2420,
  [SignatureType.ML_DSA_65]: 3309,
  [SignatureType.ML_DSA_87]: 4627,
};

/** Encryption algorithm identifiers used in the wire header. */
export const EncryptionType = {
  NONE: 0,
  CHACHA20_POLY1305: 1,
  AES_256_GCM: 2,
} as const;

export type EncryptionType =
  (typeof EncryptionType)[keyof typeof EncryptionType];
