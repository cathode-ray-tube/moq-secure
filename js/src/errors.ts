export type MoqSecureErrorCode =
  | "InvalidMagic"
  | "UnsupportedVersion"
  | "UnsupportedAlgorithm"
  | "InvalidSigType"
  | "TruncatedFrame"
  | "CiphertextTooShort"
  | "InvalidEncryptedFlag"
  | "InvalidSigFlag"
  | "AeadAuthFailed"
  | "InvalidSignature"
  | "SigningMismatch"
  | "MissingSigSlot"
  | "SignatureNotAllowedByNSigned"
  | "DecryptFailed"
  | "InvalidKeyId"
  | "InvalidPadLength"
  | "InvalidNSigned"
  | "CounterExhausted";

export class MoqSecureError extends Error {
  readonly code: MoqSecureErrorCode;
  readonly value?: number;

  constructor(code: MoqSecureErrorCode, message?: string, value?: number) {
    super(message ?? code);
    this.name = "MoqSecureError";
    Object.setPrototypeOf(this, new.target.prototype);
    this.code = code;
    this.value = value;
  }

  static counterExhausted(): MoqSecureError {
    return new MoqSecureError("CounterExhausted", "encryption counter exhausted");
  }

  static invalidMagic(): MoqSecureError {
    return new MoqSecureError("InvalidMagic", "invalid magic bytes");
  }

  static unsupportedVersion(version: number): MoqSecureError {
    return new MoqSecureError(
      "UnsupportedVersion",
      `unsupported version: ${version}`,
      version,
    );
  }

  static unsupportedAlgorithm(algorithm: number | string): MoqSecureError {
    return new MoqSecureError(
      "UnsupportedAlgorithm",
      `unsupported AEAD algorithm: ${algorithm}`,
      typeof algorithm === "number" ? algorithm : undefined,
    );
  }

  static invalidSigType(value: number): MoqSecureError {
    return new MoqSecureError("InvalidSigType", `invalid signature type: ${value}`, value);
  }

  static truncated(): MoqSecureError {
    return new MoqSecureError("TruncatedFrame", "not enough bytes in frame");
  }

  static authFailed(): MoqSecureError {
    return new MoqSecureError("AeadAuthFailed", "AEAD authentication failed");
  }

  static invalidSignature(): MoqSecureError {
    return new MoqSecureError(
      "InvalidSignature",
      "signature invalid or signature verification failed",
    );
  }
}
