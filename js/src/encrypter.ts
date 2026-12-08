import { EncryptionType, SignatureType } from "./constants.js";
import { MoqSecureError } from "./errors.js";
import { encryptFrame, type SigningAlgorithm } from "./wire.js";
import type { KeyStore } from "./keys.js";

const MAX_U64 = 0xffff_ffff_ffff_ffffn;

export interface FrameEncrypter {
  encrypt(plaintext: Uint8Array): Promise<Uint8Array>;
}

export interface MoqSecureEncrypterProps {
  keyStore: KeyStore;
  signingPrivateKey: Uint8Array;
  signingAlgorithm: SigningAlgorithm;
  keyId: number;
  encryptionType?: EncryptionType;
  nSigned: number;
  padLen: number;
  initialCtr?: bigint;
}

export class MoqSecureEncrypter implements FrameEncrypter {
  readonly keyStore: KeyStore;
  readonly signingPrivateKey: Uint8Array;
  readonly signingAlgorithm: SigningAlgorithm;
  readonly keyId: number;
  readonly encryptionType: EncryptionType;
  readonly nSigned: number;
  readonly padLen: number;

  #ctr: bigint;
  #frameCount = 0;

  constructor(props: MoqSecureEncrypterProps) {
    if (!Number.isInteger(props.keyId) || props.keyId < 0 || props.keyId > 255) {
      throw new RangeError("keyId must be an unsigned byte");
    }
    if (!Number.isInteger(props.nSigned) || props.nSigned < 0 || props.nSigned > 255) {
      throw new RangeError("nSigned must be an unsigned byte");
    }
    if (!Number.isInteger(props.padLen) || props.padLen < 0 || props.padLen > 0xffff_ffff) {
      throw new RangeError("padLen must be a uint32");
    }
    if (![SignatureType.ED25519, SignatureType.ML_DSA_44, SignatureType.ML_DSA_65, SignatureType.ML_DSA_87]
      .includes(props.signingAlgorithm)) {
      throw new RangeError("unsupported signingAlgorithm");
    }

    const initialCtr = props.initialCtr ?? 0n;
    if (initialCtr < 0n || initialCtr > MAX_U64) {
      throw new RangeError("initialCtr must fit in an unsigned 64-bit integer");
    }

    this.keyStore = props.keyStore;
    this.signingPrivateKey = props.signingPrivateKey.slice();
    this.signingAlgorithm = props.signingAlgorithm;
    this.keyId = props.keyId;
    this.encryptionType = props.encryptionType ?? EncryptionType.AES_256_GCM;
    this.nSigned = props.nSigned;
    this.padLen = props.padLen;
    this.#ctr = initialCtr;
  }

  nextCounter(): bigint {
    return this.#ctr;
  }

  #takeCounter(): bigint {
    if (this.#ctr === MAX_U64) throw MoqSecureError.counterExhausted();
    return this.#ctr++;
  }

  async encrypt(plaintext: Uint8Array): Promise<Uint8Array> {
    const ctr = this.#takeCounter();
    const shouldSign = this.nSigned !== 0 && this.#frameCount % this.nSigned === 0;
    this.#frameCount++;

    const frame = await encryptFrame(
      this.keyStore,
      this.signingPrivateKey,
      this.signingAlgorithm,
      this.keyId,
      ctr,
      this.nSigned,
      shouldSign,
      this.encryptionType,
      this.padLen,
      plaintext,
    );
    return frame.serialize();
  }
}
