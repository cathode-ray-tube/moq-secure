![moq-secure-logo-and-badges](https://github.com/cathode-ray-tube/moq-secure/blob/main/assets/moq-secure-new.jpeg)

[![JavaScript Tests](https://github.com/cathode-ray-tube/moq-secure/actions/workflows/test-js.yml/badge.svg)](https://github.com/cathode-ray-tube/moq-secure/actions/workflows/test-js.yml)
[![Rust Tests](https://github.com/cathode-ray-tube/moq-secure/actions/workflows/test-rust.yml/badge.svg)](https://github.com/cathode-ray-tube/moq-secure/actions/workflows/test-rust.yml)
[![CodeQL](https://github.com/cathode-ray-tube/moq-secure/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/cathode-ray-tube/moq-secure/actions/workflows/github-code-scanning/codeql)
![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue)
[![crates.io version](https://img.shields.io/crates/v/moq-secure.svg)](https://crates.io/crates/moq-secure)
[![moq-secure crates.io downloads](https://img.shields.io/crates/d/moq-secure.svg)](https://crates.io/crates/moq-secure)
[![docs.rs](https://img.shields.io/docsrs/moq-secure)](https://docs.rs/moq-secure)
[![npm](https://img.shields.io/npm/v/@cathode-ray-tube/moq-secure)](https://www.npmjs.com/package/@cathode-ray-tube/moq-secure)
[![moq-secure npm downloads](https://img.shields.io/npm/dm/@cathode-ray-tube/moq-secure)](https://www.npmjs.com/package/@cathode-ray-tube/moq-secure)

# MoQ-Secure Encryption & Signing

A fixed format for end-to-end secure **media payloads** carried by **Media over QUIC (MoQ)**.

Encryption algorithms:
- **ChaCha20-Poly1305**
- **AES-256-GCM**

Signature algorithms:
- **Ed25519**
- **ML-DSA** (Post-Quantum / Post-AI / FUD-Upgrade)

*ML-DSA is supported in Rust, Node.js (v24.7.0+), Chrome (155+) and Edge (155+). See [benchmarking](https://github.com/cathode-ray-tube/moq-secure/tree/main/benchmarking) for Chrome browser performance tests.*

> **Payload-Only Encryption:** MoQ is a content-agnostic transport format. MoQ-Secure encrypts only the frame’s media payload bytes. Transport framing and routing remain unchanged. **Metadata such as broadcast name, media codec and resolution remains unencrypted and visible to the relay.**

## Purpose

People increasingly want to protect their communications from pervasive monitoring and mass surveillance. At the same time, audiences need confidence that media is genuine: in an era of deepfakes, you often can’t tell whether a video or audio clip truly came from the person it claims to be.

MoQ-Secure is designed to provide:
- **Privacy** for the media payload - so content can’t be inspected in transit
- **Integrity** - so tampering is detected
- **Authenticity** - so frames can be verified as coming from a particular publisher
- **Flexibility** - balancing security and performance

Publishers are able to use **any** public MoQ CDN, with the hosting provider unable to see the content. Consumers can verify the publisher of the content, wherever they receive it from.

## Choose how to use MoQ-Secure

MoQ-Secure has implementations in **Rust and JavaScript**. Use the library directly when you want to integrate encryption and signing into your own application—for example, to protect text or byte streams, or to connect your own audio/video encoders and decoders to the frame API.

If you want to publish or watch media in a browser without building that pipeline yourself, use the browser apps built on the JavaScript implementation:

- [`@cathode-ray-tube/moq-secure-publish`](https://www.npmjs.com/package/@cathode-ray-tube/moq-secure-publish) — browser broadcaster for publishing media such as a camera or screen share.
- [`@cathode-ray-tube/moq-secure-watch`](https://www.npmjs.com/package/@cathode-ray-tube/moq-secure-watch) — browser player for watching a broadcast.

The Rust example below is for **manual, library-level use**. It demonstrates a frame round trip; it does not set up a browser, capture a camera or screen, or provide a media encoder or decoder. For an end-to-end browser broadcast, follow the publish and watch package instructions instead.

## Standalone Rust example

This example creates a standalone Rust project that uses `ML-DSA-65` to sign a frame and `ChaCha20-Poly1305` to encrypt it. It then serializes the frame, decrypts and verifies it, and prints the original payload.

### 1. Create a project

```sh
cargo new moq-secure-demo
cd moq-secure-demo
```

### 2. Add dependencies

Replace the contents of `Cargo.toml` with:

```toml
[package]
name = "moq-secure-demo"
version = "0.1.0"
edition = "2021"

[dependencies]
moq-secure = "0.2.0"
fips204 = "0.5"
rand = "0.8"
```

### 3. Add the example program

Replace the contents of `src/main.rs` with:

```rust
use std::error::Error;

use fips204::{
    ml_dsa_65::KG,
    traits::{KeyGen, SerDes},
};
use moq_secure::{
    decrypt_frame, encrypt_frame, InMemoryKeyStore, SigningKey, VerifyingKey,
    ENCRYPTION_CHACHA20_POLY1305,
};
use rand::{rngs::OsRng, RngCore};

fn main() -> Result<(), Box<dyn Error>> {
    let mut rng = OsRng;

    // Generate a fresh 32-byte encryption key and load it into the key store.
    let mut encryption_key = [0u8; 32];
    rng.fill_bytes(&mut encryption_key);

    let key_id = 1;
    let mut key_store = InMemoryKeyStore::empty();
    key_store.set_key(key_id, encryption_key);

    // Generate an ML-DSA-65 key pair from a fresh 32-byte seed.
    let mut signing_seed = [0u8; 32];
    rng.fill_bytes(&mut signing_seed);

    let (public_key, _private_key) = KG::keygen_from_seed(&signing_seed);
    let public_key_bytes = public_key.into_bytes();

    // moq-secure imports the ML-DSA private key from the same seed.
    let signing_key =
        SigningKey::import_ml_dsa_65_private_key(&signing_seed)?;
    let verifying_key =
        VerifyingKey::import_ml_dsa_65_public_key(&public_key_bytes)?;

    let payload = b"Hello from an ML-DSA-signed MoQ frame!";

    // A nonzero signed-frame lease and `true` request a signature on this frame.
    let frame = encrypt_frame(
        &key_store,
        &signing_key,
        key_id,
        0,    // Counter; do not reuse with this key.
        1,    // Signed-frame lease.
        true, // Sign this frame.
        ENCRYPTION_CHACHA20_POLY1305,
        0,    // Padding length.
        payload,
    )?;

    let encoded_frame = frame.serialize()?;

    // Verify the signature and decrypt the frame.
    let mut lease_remaining = 0;
    let decrypted = decrypt_frame(
        &key_store,
        &verifying_key,
        &mut lease_remaining,
        &encoded_frame,
    )?;

    println!("{}", String::from_utf8(decrypted)?);
    Ok(())
}
```

### 4. Run it

```sh
cargo run
```

The program should print:

```text
Hello from an ML-DSA-signed MoQ frame!
```

The example generates temporary keys each time it runs. In an application, securely provision and persist keys as appropriate, and share the verifying public key with recipients through a trusted mechanism. Never reuse a frame counter with the same encryption key.

## Specification

The complete field layout, byte concatenation rules, nonce/AAD/digest definitions, and receiver processing order are in [specification](https://github.com/cathode-ray-tube/moq-secure/blob/main/specification/README.md).

Quick reference [format](https://github.com/cathode-ray-tube/moq-secure/blob/main/frame_format.txt).

## Interoperability

Only encrypts the payload so it should work with any MoQ implementation (moq-lite, IETF implementations, etc.).

While aimed at MoQ, with some additional wiring it could encrypt and sign data sent via other transports (such as WebSockets, WebRTC Data Channels, etc).

This repo contains implementations in [rust](https://github.com/cathode-ray-tube/moq-secure/tree/main/rs) and [javascript](https://github.com/cathode-ray-tube/moq-secure/tree/main/js). Compatability considerations between the two are in [interoperability](https://github.com/cathode-ray-tube/moq-secure/blob/main/interoperability/README.md).

## Tests 

Run **rust** tests, from monorepo root (script generates test vectors first, populating `frames.json` file in the `test-vectors` folder):

```bash
npm run test-rust
```

Run **javascript** tests, from monorepo root (script generates test vectors first, populating `frames.json` file in the `test-vectors` folder):

```bash
npm test
```

## License

This project is dual-licensed: MIT OR Apache-2.0, choose either. See LICENSE-MIT and LICENSE-APACHE-2.0 in the repository root.


