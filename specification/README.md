![moq-secure-frame-layout](https://github.com/cathode-ray-tube/moq-secure/blob/main/assets/moq-secure-frame-layout-new.jpeg)

# MoQ-Secure Wire Format

This document specifies version 2 of the MoQ-Secure frame format. A MoQ-Secure frame is carried entirely inside the payload of a MoQ frame; the transport treats its bytes as opaque.

## 1. Goals and scope

Version 2 provides:

- Optional payload encryption using ChaCha20-Poly1305 or AES-256-GCM.
- Optional frame signing with Ed25519 or ML-DSA-44, ML-DSA-65, or ML-DSA-87.
- A signature type identifier in the header, allowing the receiver to determine the signature algorithm and trailer length.
- A frame counter and signed-frame lease mechanism for lossy delivery and late joining.

Handshake and out-of-band key exchange are outside this specification. For example, peers may exchange key material through an application service or another agreed channel.

## 2. Wire format

All integer fields are big-endian unless otherwise stated.

A frame is serialized as:

```text
header || payload || optional_aead_tag || optional_signature
```

The fixed header is **17 bytes**:

| Field | Type | Size | Description |
|---|---|---:|---|
| `magic` | `bytes[4]` | 4 bytes | ASCII `MOQS` (`0x4d 0x4f 0x51 0x53`) |
| `version` | `uint8` | 1 byte | MUST be `2` |
| `key_id` | `uint8` | 1 byte | Selects the symmetric key; supports key rotation |
| `ctr` | `uint64` | 8 bytes | Frame counter |
| `n_signed` | `uint8` | 1 byte | Signing interval and lease parameter |
| `sig_type` | `uint8` | 1 byte | Signature algorithm; see below |
| `encryption_type` | `uint8` | 1 byte | Encryption algorithm; see below |

The header does not include `pad_len`. For encrypted frames, `pad_len` is inside the encrypted payload.

### 2.1 Signature type identifiers

| `sig_type` | Algorithm | Signature length |
|---:|---|---:|
| `0` | Unsigned | 0 bytes |
| `1` | Ed25519 | 64 bytes |
| `2` | ML-DSA-44 | 2420 bytes |
| `3` | ML-DSA-65 | 3309 bytes |
| `4` | ML-DSA-87 | 4627 bytes |

Any other `sig_type` is invalid and MUST be rejected as an unsupported signature type.

`sig_type == 0` means no signature trailer is present. For `sig_type` values 1–4, the corresponding signature trailer MUST be present and MUST have exactly the length shown above.

### 2.2 Encryption type identifiers

| `encryption_type` | Algorithm | AEAD tag |
|---:|---|---:|
| `0` | No encryption | None |
| `1` | ChaCha20-Poly1305 | 16 bytes |
| `2` | AES-256-GCM | 16 bytes |

Any other `encryption_type` is invalid.

## 3. Payload format

The logical payload is:

```text
pad_len       (4 bytes, big-endian)
zero_padding  (pad_len bytes)
plaintext     (remaining bytes)
```

`pad_len` is the number of zero-padding bytes prepended to the plaintext.

### 3.1 Encrypted frames

For `encryption_type` 1 or 2, the entire logical payload is encrypted:

```text
ciphertext = AEAD_Encrypt(key, nonce, logical_payload, AAD)
```

The serialized frame contains:

```text
header || ciphertext || aead_tag || optional_signature
```

The ciphertext has the same length as the logical payload. The AEAD tag is 16 bytes.

### 3.2 Unencrypted frames

For `encryption_type == 0`, no AEAD operation or tag is used. The frame contains:

```text
header || pad_len || zero_padding || plaintext || optional_signature
```

## 4. Nonce derivation

For encrypted frames, the 12-byte nonce is derived from `key_id` and `ctr`; it is not transmitted:

```text
nonce = ASCII("non") || key_id(1 byte) || ctr(8 bytes)
```

The ASCII bytes for `"non"` are `0x6e 0x6f 0x6e`.

A sender MUST NOT reuse the same `(key_id, ctr)` pair with the same symmetric key.

## 5. AEAD additional authenticated data

For encrypted frames, the complete 17-byte header is the AEAD additional authenticated data:

```text
AAD = header
```

The sender encrypts the logical payload using the symmetric key selected by `key_id`, the derived nonce, and this AAD. The receiver MUST use the same values when decrypting.

## 6. Signatures

A signature trailer follows the payload and, for encrypted frames, the AEAD tag. Its size is determined by `sig_type`.

The signature covers the frame bytes preceding the signature trailer:

```text
signed_bytes = header || payload_area || optional_aead_tag
digest = SHA-256(signed_bytes)
signature = Sign(digest, private_key)
```

For an encrypted frame, `payload_area` is the ciphertext. For an unencrypted frame, it is the logical payload.

The signature trailer is not included in the AEAD AAD. A receiver MUST verify a present signature against the matching signature algorithm and public key.

### 6.1 Ed25519

For `sig_type == 1`, the signature is exactly 64 bytes. The Ed25519 operation signs or verifies the 32-byte SHA-256 digest defined above.

### 6.2 ML-DSA

For `sig_type` 2, 3, or 4, the signature is produced or verified using the corresponding ML-DSA parameter set and the 32-byte digest defined above. The signature length MUST match the value in the signature type table.

Implementations using WebCrypto MUST:

- Detect support for the requested ML-DSA algorithm at runtime using `SubtleCrypto.supports()`.
- Reject an unsupported algorithm with a clear error rather than silently substituting another algorithm.
- Import ML-DSA private keys from 32-byte seeds using the `"raw-seed"` format.
- Import ML-DSA public keys using the `"raw-public"` format.

The sender and receiver MUST agree on the algorithm and key material. Key encoding and exchange are otherwise out of band.

## 7. Signing interval and lease

`n_signed` indicates whether signing and lease gating are enabled and, when enabled, the lease length.

### 7.1 Signing disabled

When `n_signed == 0`:

- `sig_type` MUST be `0`.
- No signature trailer is present.
- The receiver MUST NOT perform signature verification or lease gating.

A frame with `n_signed == 0` and `sig_type != 0` is invalid.

### 7.2 Signing enabled

When `n_signed > 0`:

- A signed frame uses a nonzero `sig_type` and includes the matching signature trailer.
- An unsigned frame uses `sig_type == 0` and has no signature trailer.
- A valid signed frame refreshes the receiver’s lease.
- An unsigned frame is accepted only while the receiver has lease credits remaining.

The sender’s signing schedule is application-defined. For example, `n_signed == 1` can be used to sign every frame; larger values allow a signed frame to authorize subsequent unsigned frames.

### 7.3 Lease handling

The receiver initializes `lease_remaining` to zero.

For a valid signed frame:

```text
lease_remaining = n_signed - 1
```

For an unsigned frame when `n_signed > 0`:

- Accept it only if `lease_remaining > 0`.
- After accepting it, decrement `lease_remaining` by one.
- Reject it if `lease_remaining == 0`.

When `n_signed == 0`, skip lease handling.

## 8. Receiver processing

A receiver MUST know the enclosing MoQ payload boundary to determine the MoQ-Secure frame length.

1. **Parse and validate the header.** Check the magic, require `version == 2`, and validate `sig_type`, `encryption_type`, and the `n_signed`/`sig_type` combination.
2. **Determine trailer sizes.** Use `sig_type` to determine the signature length. If `encryption_type` is 1 or 2, reserve 16 bytes immediately before the signature trailer for the AEAD tag. Reject frames too short to contain the header and declared trailers.
3. **Verify a present signature.** For `sig_type != 0`, compute the SHA-256 digest of the header, payload area, and optional AEAD tag, then verify the signature. Reject the frame if verification fails.
4. **Apply lease gating.** When `n_signed > 0`, accept a successfully verified signed frame and refresh the lease. Accept an unsigned frame only if lease credits remain, then decrement the lease. When `n_signed == 0`, skip this step.
5. **Decrypt if required.** For `encryption_type` 1 or 2, derive the nonce and decrypt using the selected key and the complete header as AAD. Reject the frame if AEAD authentication fails.
6. **Parse padding.** The logical payload MUST contain at least four bytes for `pad_len`. Reject the frame if `pad_len` exceeds the number of bytes remaining after that field. The receiver SHOULD verify that all padding bytes are zero and SHOULD reject the frame if any are nonzero.
7. **Deliver plaintext.** The plaintext begins immediately after the four-byte `pad_len` field and the `pad_len` padding bytes.

## 9. Frame size

Let:

- `P` = plaintext length.
- `pad_len` = number of zero-padding bytes.
- `N = 4 + pad_len + P` = logical payload length.
- `S` = signature length for `sig_type` (0, 64, 2420, 3309, or 4627 bytes).
- `T` = AEAD tag length (16 bytes when encrypted; otherwise 0).

Then:

```text
total_frame_size = 17 + N + T + S
```

Equivalently:

```text
total_frame_size = 21 + pad_len + P + T + S
```

## 10. Invalid frames

A receiver MUST reject a frame if any of the following apply:

- The magic is incorrect or the version is not 2.
- `sig_type` or `encryption_type` has an unsupported value.
- `n_signed == 0` but `sig_type != 0`.
- The frame is too short for its header, declared AEAD tag, or declared signature.
- A present signature has the wrong length or fails verification.
- AEAD authentication fails.
- The logical payload is shorter than four bytes.
- `pad_len` exceeds the available payload after the four-byte length field.
- Padding bytes are nonzero, if the receiver enforces the recommended zero-padding check.
- The frame violates the applicable lease rules.

## 11. Version 1 compatibility note

Version 1 is deprecated and is not part of this specification. Version 2 changes the version byte from 1 to 2 and replaces the v1 `sig_flag` field with `sig_type`, which identifies both unsigned frames and the signature algorithm. Consequently, signature trailers in v2 may be variable-length. Version 1 frames MUST NOT be interpreted as version 2 frames.
