import { SignatureType } from "./constants.js";
import { decryptFrame, Frame } from "./wire.js";
import type { KeyStore } from "./keys.js";

export interface FrameDecrypter {
  decrypt(ciphertext: Uint8Array): Promise<Uint8Array>;
}

export interface MoqSecureDecrypterProps {
  keyStore: KeyStore;
  broadcasterPublicKey: Uint8Array;
  signatureType: SignatureType;
}

export type PlaybackMode = "live" | "rewind";

interface CounterState {
  liveMaxCtr?: bigint;
  playbackCtr?: bigint;
}

export class MoqSecureDecrypter implements FrameDecrypter {
  readonly keyStore: KeyStore;
  readonly broadcasterPublicKey: Uint8Array;
  readonly signatureType: SignatureType;

  #leaseRemaining = 0;
  #mode: PlaybackMode = "live";
  #counters = new Map<number, CounterState>();
  #decryptTail: Promise<void> = Promise.resolve();

  constructor(props: MoqSecureDecrypterProps) {
    this.keyStore = props.keyStore;
    this.broadcasterPublicKey = props.broadcasterPublicKey.slice();
    this.signatureType = props.signatureType;
  }

  static withLease(
    keyStore: KeyStore,
    broadcasterPublicKey: Uint8Array,
    signatureType: SignatureType,
    leaseRemaining: number,
  ): MoqSecureDecrypter {
    const result = new MoqSecureDecrypter({ keyStore, broadcasterPublicKey, signatureType });
    result.#setLease(leaseRemaining);
    return result;
  }

  leaseRemaining(): number {
    return this.#leaseRemaining;
  }

  resetLease(): void {
    this.#leaseRemaining = 0;
  }

  playbackMode(): PlaybackMode {
    return this.#mode;
  }

  beginLive(): void {
    this.#mode = "live";
  }

  beginRewind(): void {
    this.#mode = "rewind";
    for (const state of this.#counters.values()) delete state.playbackCtr;
  }

  #setLease(value: number): void {
    if (!Number.isInteger(value) || value < 0 || value > 255) {
      throw new RangeError("leaseRemaining must be an unsigned byte");
    }
    this.#leaseRemaining = value;
  }

  #checkCounter(keyId: number, ctr: bigint): void {
    const state = this.#counters.get(keyId);
    if (!state) return;

    const replayed = this.#mode === "live"
      ? state.liveMaxCtr !== undefined && ctr <= state.liveMaxCtr
      : state.playbackCtr !== undefined && ctr <= state.playbackCtr;

    if (replayed) throw new Error("replay detected");
  }

  #recordCounter(keyId: number, ctr: bigint): void {
    let state = this.#counters.get(keyId);
    if (!state) {
      state = {};
      this.#counters.set(keyId, state);
    }

    if (this.#mode === "live") {
      if (state.liveMaxCtr === undefined || ctr > state.liveMaxCtr) state.liveMaxCtr = ctr;
    } else {
      state.playbackCtr = ctr;
    }
  }

  async decrypt(ciphertext: Uint8Array): Promise<Uint8Array> {
    let release!: () => void;
    const current = new Promise<void>((resolve) => { release = resolve; });
    const previous = this.#decryptTail;
    this.#decryptTail = previous.catch(() => undefined).then(() => current);
    await previous.catch(() => undefined);

    try {
      const frame = Frame.parse(ciphertext);
      const keyId = frame.header.keyId;
      const ctr = frame.header.ctr;
      this.#checkCounter(keyId, ctr);

      const lease = { remaining: this.#leaseRemaining };
      const plaintext = await decryptFrame(
        this.keyStore,
        this.broadcasterPublicKey,
        this.signatureType,
        lease,
        ciphertext,
      );

      this.#leaseRemaining = lease.remaining;
      this.#recordCounter(keyId, ctr);
      return plaintext;
    } finally {
      release();
    }
  }
}

