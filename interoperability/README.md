## Interoperability

The Rust and TypeScript/JavaScript implementations are intended to interoperate byte-for-byte. Browser and Node.js builds must use the same v2 wire format and cryptographic inputs.

### 1. Async cryptographic APIs

Rust APIs may be synchronous:

```rust
signing_key.sign(&digest)
verifying_key.verify(&digest, &signature)
```

TypeScript WebCrypto operations are asynchronous:

```ts
const frame = await encryptFrame(...);
const plaintext = await decryptFrame(...);
```

This API difference does not affect the wire format.

### 2. `u64` counters in JavaScript

Rust counters are `u64`. TypeScript must use `bigint` to represent their full range:

```ts
ctr: bigint;

const ctr = 123n;
```

Do not convert counters through `Number`; values above JavaScript’s safe-integer range may be corrupted, breaking nonce derivation and interoperability.

### 3. Byte-array types and key sizes

Portable core code should use `Uint8Array`, not Node-specific `Buffer` types. Validate input lengths at public API boundaries and copy byte arrays when retaining them to prevent later mutation.

| Value | Length |
|---|---:|
| AEAD key | 32 bytes |
| Nonce | 12 bytes |
| AEAD tag | 16 bytes |
| Ed25519 private-key seed | 32 bytes |
| Ed25519 public key | 32 bytes |
| Ed25519 signature | 64 bytes |
| ML-DSA private-key seed | 32 bytes |
| ML-DSA-44 signature | 2420 bytes |
| ML-DSA-65 signature | 3309 bytes |
| ML-DSA-87 signature | 4627 bytes |

ML-DSA public-key encodings are algorithm-specific and must be passed in the format expected by the implementation. In WebCrypto, import them using `"raw-public"`. Import ML-DSA private keys from 32-byte seeds using `"raw-seed"`.

Do not silently treat PEM, PKCS#8, hex, or Base64 as raw key bytes. Add explicit converters if those formats are supported.

### 4. WebCrypto ML-DSA support

ML-DSA availability may vary by runtime. Use `SubtleCrypto.supports()` to detect support for the requested algorithm before attempting ML-DSA operations. If it is unavailable, reject the operation with a clear unsupported-algorithm error; do not silently substitute a different signature algorithm.

### 5. Portable byte handling

Core implementation code should use standard typed-array APIs:

```ts
Uint8Array
DataView
ArrayBuffer
```

Node-specific conversions belong in optional adapters. In particular, the browser build must not depend on `Buffer`.

For array handling, `slice()` creates a copy while `subarray()` creates a view. Prefer copies for parsed frame data and stored keys when later mutation could affect them.

### 6. Integer encoding and validation

All multibyte integers in the v2 wire format are big-endian. Use explicit big-endian writes:

```ts
view.setBigUint64(offset, ctr, false);
view.setUint32(offset, padLen, false);
```

The final `false` selects big-endian encoding.

| Field | Valid values |
|---|---|
| `key_id` | 0–255 |
| `n_signed` | 0–255 |
| `sig_type` | 0–4 |
| `encryption_type` | 0–2 |
| `pad_len` | 0–4,294,967,295 (`uint32`) |
| `ctr` | 0–2⁶⁴−1 (`bigint`) |

`sig_type` 0 means unsigned; 1 is Ed25519; 2 is ML-DSA-44; 3 is ML-DSA-65; and 4 is ML-DSA-87. Signature length is determined by `sig_type`, not by a separate signature-present flag.

### 7. Payload and padding

The logical payload always begins with a four-byte big-endian `pad_len`, including when `pad_len` is zero:

```text
pad_len (4 bytes) || zero_padding (pad_len bytes) || plaintext
```

The plaintext begins after the four-byte length and the padding. For encrypted frames, the entire logical payload is encrypted. For unencrypted frames, it is stored directly after the header.

After decryption or direct payload retrieval, validate that the payload contains the four-byte length and that `pad_len` does not exceed the remaining payload. The receiver SHOULD verify that the padding bytes are zero.

### 8. Header, AEAD tag, and serialization

The v2 header is exactly 17 bytes:

```text
magic(4) || version(1) || key_id(1) || ctr(8) ||
n_signed(1) || sig_type(1) || encryption_type(1)
```

For encrypted frames, the wire order is:

```text
header || ciphertext || AEAD_tag || optional_signature
```

For unencrypted frames, it is:

```text
header || logical_payload || optional_signature
```

The AEAD tag is 16 bytes. Keep it distinct from the ciphertext in internal representations, and serialize it after the ciphertext. Do not omit it, include it in the ciphertext field while also appending it, or reverse their order.

### 9. AEAD AAD and nonce derivation

For encrypted frames, the complete encoded 17-byte header is the AEAD additional authenticated data:

```text
AAD = header
```

The signature trailer is not part of the AAD.

The nonce is derived identically in every implementation:

```text
nonce = ASCII("non") || key_id(1 byte) || ctr.to_be_bytes()(8 bytes)
```

The prefix consists of the ASCII bytes `6e 6f 6e`; it is not UTF-16 encoded. The counter is eight big-endian bytes, and `key_id` is exactly one byte.

A given `(key_id, ctr)` pair must not be reused with the same symmetric key.

### 10. Signature input and trailer

For every signed frame, sign or verify the SHA-256 digest of the serialized frame bytes preceding the signature trailer:

```text
encrypted:   SHA-256(header || ciphertext || AEAD_tag)
unencrypted: SHA-256(header || logical_payload)
```

The signature trailer itself is excluded from the digest. Its length is determined by `sig_type`:

| `sig_type` | Signature | Length |
|---:|---|---:|
| 1 | Ed25519 | 64 bytes |
| 2 | ML-DSA-44 | 2420 bytes |
| 3 | ML-DSA-65 | 3309 bytes |
| 4 | ML-DSA-87 | 4627 bytes |

For `sig_type == 0`, no signature trailer is present. Reject unsupported signature types and frames whose signature trailer is missing or has an incorrect length.

### 11. Lease updates and failed frames

Lease state should only be updated for a frame that has passed all required validation, including signature verification and AEAD authentication where applicable. In particular, a failed signature or AEAD check must not refresh or consume a lease credit.

Conceptually:

```ts
const lease = { remaining: 0 };
```

A valid signed frame refreshes the lease to `n_signed - 1`. An unsigned frame with `n_signed > 0` is accepted only when the lease has credits remaining; on acceptance, it consumes one credit. When `n_signed == 0`, lease gating is disabled.

If multiple consumers can process frames concurrently, they must coordinate access to shared lease state.

### 12. Error handling

Use stable error codes rather than matching error-message strings. The implementation should distinguish invalid signature types and unsupported algorithms from signature-verification or AEAD-authentication failures.

```ts
try {
  await decryptFrame(...);
} catch (error) {
  if (
    error instanceof MoqSecureError &&
    error.code === "AeadAuthFailed"
  ) {
    // Handle authentication failure.
  }
}
```

### 13. Streams and WASM interop

A portable streaming interface can use:

```ts
AsyncIterable<Uint8Array>
```

Adapters may support Web `ReadableStream`, Node.js readable streams, Rust/WASM stream wrappers, or async generators. Preserve backpressure, propagate errors, and clean up resources in `finally` blocks. Avoid full-buffering unless the operation requires it.

For WASM interop, bindings may expose typed arrays, copied arrays, pointers and lengths, promises, callbacks, or stream wrappers. Copy data unless ownership and lifetime are explicit; a Rust-owned buffer may not remain valid after a call returns.

### 14. Browser and Node packaging

Keep Node-only imports out of the core and browser builds:

```ts
import { Buffer } from "node:buffer";
import { Readable } from "node:stream";
```

Use optional Node adapters or conditional exports where needed. A browser-compatible TypeScript configuration may include:

```json
{
  "lib": ["ES2022", "DOM", "DOM.Iterable"]
}
```

### 15. Tests and compatibility

Run the Rust and JavaScript test suites from the monorepo root:

```bash
npm run test-rust
npm test
```

If the scripts generate test vectors, ensure the generated vectors are available to the tests. Compare serialized bytes and cryptographic inputs across implementations; those are the compatibility boundaries. Internal class names, module layout, and synchronous versus asynchronous APIs may differ.

### 16. Deprecated v1 differences

Version 1 is deprecated. Version 2 changes the version byte to `2` and replaces the v1 `sig_flag` with `sig_type`, which identifies the signature algorithm and determines the trailer length. Implementations must not parse v1 frames as v2 frames.
