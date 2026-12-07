mod common;

use common::{hex_decode, read_vectors};

use fips204::traits::KeyGen;
use moq_secure::{
    decrypt_frame, encrypt_frame, Frame, InMemoryKeyStore, MoqSecureError,
    SigningKey, VerifyingKey, ENCRYPTION_AES_256_GCM,
    ENCRYPTION_CHACHA20_POLY1305, ENCRYPTION_UNENCRYPTED, SIG_ED25519,
    SIG_ML_DSA_44, SIG_ML_DSA_65, SIG_ML_DSA_87, SIG_UNSIGNED,
};

fn seed32(hex: &str) -> [u8; 32] {
    hex_decode(hex).try_into().expect("32-byte seed")
}

fn test_key_store(vectors: &common::VectorFile) -> InMemoryKeyStore {
    let key: [u8; 32] = hex_decode(&vectors.aead_key)
        .try_into()
        .expect("32-byte AEAD key");

    let mut key_store = InMemoryKeyStore::empty();
    key_store.set_key(7, key);
    key_store
}

fn signing_key(
    sig_type: u8,
    vectors: &common::VectorFile,
) -> Result<SigningKey, MoqSecureError> {
    match sig_type {
        SIG_ED25519 => SigningKey::import_ed25519_private_key(
            &hex_decode(&vectors.ed25519_seed),
        ),
        SIG_ML_DSA_44 => SigningKey::import_ml_dsa_44_private_key(
            &hex_decode(&vectors.ml_dsa_44_seed),
        ),
        SIG_ML_DSA_65 => SigningKey::import_ml_dsa_65_private_key(
            &hex_decode(&vectors.ml_dsa_65_seed),
        ),
        SIG_ML_DSA_87 => SigningKey::import_ml_dsa_87_private_key(
            &hex_decode(&vectors.ml_dsa_87_seed),
        ),
        other => panic!("no signing key for signature type {other}"),
    }
}

fn verifying_key(
    sig_type: u8,
    vectors: &common::VectorFile,
) -> VerifyingKey {
    match sig_type {
        SIG_ED25519 => {
            let private = ed25519_dalek::SigningKey::from_bytes(
                &seed32(&vectors.ed25519_seed),
            );
            VerifyingKey::Ed25519(ed25519_dalek::VerifyingKey::from(&private))
        }
        SIG_ML_DSA_44 => {
            let seed = seed32(&vectors.ml_dsa_44_seed);
            let (public, _) =
                fips204::ml_dsa_44::KG::keygen_from_seed(&seed);
            VerifyingKey::MlDsa44(public)
        }
        SIG_ML_DSA_65 => {
            let seed = seed32(&vectors.ml_dsa_65_seed);
            let (public, _) =
                fips204::ml_dsa_65::KG::keygen_from_seed(&seed);
            VerifyingKey::MlDsa65(public)
        }
        SIG_ML_DSA_87 => {
            let seed = seed32(&vectors.ml_dsa_87_seed);
            let (public, _) =
                fips204::ml_dsa_87::KG::keygen_from_seed(&seed);
            VerifyingKey::MlDsa87(public)
        }
        other => panic!("no verifying key for signature type {other}"),
    }
}

fn frame_signature_type(frame: &Frame) -> u8 {
    frame.header.sig_type
}

fn is_mldsa_signature(sig_type: u8) -> bool {
    matches!(sig_type, SIG_ML_DSA_44 | SIG_ML_DSA_65 | SIG_ML_DSA_87)
}

#[test]
fn vector_file_has_expected_version_and_keys() {
    let vectors = read_vectors();

    assert_eq!(vectors.version, 2);
    assert_eq!(vectors.aead_key.len(), 64);
    assert_eq!(vectors.ed25519_seed.len(), 64);
    assert_eq!(vectors.ml_dsa_44_seed.len(), 64);
    assert_eq!(vectors.ml_dsa_65_seed.len(), 64);
    assert_eq!(vectors.ml_dsa_87_seed.len(), 64);
    assert!(!vectors.nonce_vectors.is_empty());
    assert!(!vectors.frames.is_empty());
}

#[test]
fn vector_file_contains_all_encryption_types() {
    let vectors = read_vectors();

    let mut has_unencrypted = false;
    let mut has_chacha = false;
    let mut has_aes = false;

    for vector in &vectors.frames {
        let frame = Frame::parse(&hex_decode(&vector.frame))
            .expect("generated vector should parse");

        match frame.header.encryption_type {
            ENCRYPTION_UNENCRYPTED => has_unencrypted = true,
            ENCRYPTION_CHACHA20_POLY1305 => has_chacha = true,
            ENCRYPTION_AES_256_GCM => has_aes = true,
            value => panic!("unexpected encryption type {value}"),
        }
    }

    assert!(has_unencrypted, "missing unencrypted vector");
    assert!(has_chacha, "missing ChaCha20-Poly1305 vector");
    assert!(has_aes, "missing AES-256-GCM vector");
}

#[test]
fn vector_file_contains_all_signature_types() {
    let vectors = read_vectors();

    let mut has_ed25519 = false;
    let mut has_ml_dsa_44 = false;
    let mut has_ml_dsa_65 = false;
    let mut has_ml_dsa_87 = false;

    for vector in &vectors.frames {
        let frame = Frame::parse(&hex_decode(&vector.frame))
            .expect("generated vector should parse");

        match frame.header.sig_type {
            SIG_UNSIGNED => {}
            SIG_ED25519 => has_ed25519 = true,
            SIG_ML_DSA_44 => has_ml_dsa_44 = true,
            SIG_ML_DSA_65 => has_ml_dsa_65 = true,
            SIG_ML_DSA_87 => has_ml_dsa_87 = true,
            value => panic!("unexpected signature type {value}"),
        }
    }

    assert!(has_ed25519, "missing Ed25519 vector");
    assert!(has_ml_dsa_44, "missing ML-DSA-44 vector");
    assert!(has_ml_dsa_65, "missing ML-DSA-65 vector");
    assert!(has_ml_dsa_87, "missing ML-DSA-87 vector");
}

#[test]
fn rust_nonce_vectors_match_js() {
    let vectors = read_vectors();

    for vector in &vectors.nonce_vectors {
        let ctr: u64 = vector.ctr.parse().expect("valid counter");
        let actual = moq_secure::derive_nonce12(vector.key_id, ctr);

        assert_eq!(
            hex::encode(actual),
            vector.nonce,
            "nonce mismatch for key_id={} ctr={}",
            vector.key_id,
            ctr,
        );
    }
}

#[test]
fn rust_parses_every_js_frame() {
    let vectors = read_vectors();

    for vector in &vectors.frames {
        let frame_bytes = hex_decode(&vector.frame);
        let frame = Frame::parse(&frame_bytes).unwrap_or_else(|error| {
            panic!("failed to parse {}: {error}", vector.name)
        });

        assert_eq!(
            frame.serialize().expect("frame should serialize"),
            frame_bytes,
            "parse/serialize mismatch for {}",
            vector.name,
        );

        assert_eq!(
            frame.header.encode(),
            hex_decode(&vector.header),
            "header mismatch for {}",
            vector.name,
        );

        assert_eq!(
            frame.payload,
            hex_decode(&vector.payload),
            "payload mismatch for {}",
            vector.name,
        );

        assert_eq!(
            hex::encode(frame.tag),
            vector.tag,
            "tag mismatch for {}",
            vector.name,
        );

        match (&frame.signature, &vector.signature) {
            (None, None) => {}
            (Some(actual), Some(expected)) => {
                assert_eq!(
                    hex::encode(actual),
                    *expected,
                    "signature mismatch for {}",
                    vector.name,
                );
            }
            (None, Some(_)) => panic!("missing signature for {}", vector.name),
            (Some(_), None) => {
                panic!("unexpected signature for {}", vector.name)
            }
        }
    }
}

#[test]
fn rust_consumes_js_frames() {
    let vectors = read_vectors();
    let key_store = test_key_store(&vectors);
    let mut lease_remaining = 0u8;

    for vector in &vectors.frames {
        assert_eq!(
            lease_remaining,
            vector.initial_lease,
            "initial lease mismatch for {}",
            vector.name,
        );

        let frame_bytes = hex_decode(&vector.frame);
        let parsed = Frame::parse(&frame_bytes)
            .expect("generated vector should parse");

        // Unsigned frames don't use the verification key. Pass a valid
        // placeholder because decrypt_frame still requires a key argument.
        let sig_type = frame_signature_type(&parsed);
        let verification_sig_type = if sig_type == SIG_UNSIGNED {
            SIG_ED25519
        } else {
            sig_type
        };
        let key = verifying_key(verification_sig_type, &vectors);

        let plaintext = decrypt_frame(
            &key_store,
            &key,
            &mut lease_remaining,
            &frame_bytes,
        )
        .unwrap_or_else(|error| {
            panic!("Rust failed to consume {}: {error}", vector.name)
        });

        assert_eq!(
            plaintext,
            hex_decode(&vector.plaintext),
            "plaintext mismatch for {}",
            vector.name,
        );

        assert_eq!(
            lease_remaining,
            vector.lease,
            "lease mismatch after {}",
            vector.name,
        );
    }
}

#[test]
fn rust_produces_the_same_frames_as_js() {
    let vectors = read_vectors();
    let key_store = test_key_store(&vectors);

    for vector in &vectors.frames {
        let frame_bytes = hex_decode(&vector.frame);
        let parsed = Frame::parse(&frame_bytes)
            .expect("JS frame should parse in Rust");

        let sig_type = frame_signature_type(&parsed);
        let signing_sig_type = if sig_type == SIG_UNSIGNED {
            SIG_ED25519
        } else {
            sig_type
        };
        let key = signing_key(signing_sig_type, &vectors)
            .expect("test vector should contain a valid signing key");

        let generated = encrypt_frame(
            &key_store,
            &key,
            parsed.header.key_id,
            parsed.header.ctr,
            parsed.header.n_signed,
            sig_type != SIG_UNSIGNED,
            parsed.header.encryption_type,
            vector.pad_len,
            &hex_decode(&vector.plaintext),
        )
        .unwrap_or_else(|error| {
            panic!("Rust encryption failed for {}: {error}", vector.name)
        });

        if is_mldsa_signature(sig_type) {
            // ML-DSA signing is randomized, so a regenerated signature—and
            // any frame bytes dependent on it—need not match the JS vector.
            // The JS-frame consumption and Rust round-trip tests check
            // interoperability and correctness instead.
            continue;
        }

        assert_eq!(
            generated.serialize().expect("frame should serialize"),
            frame_bytes,
            "wire mismatch for {}",
            vector.name,
        );
    }
}

#[test]
fn every_vector_round_trips_through_rust() {
    let vectors = read_vectors();
    let key_store = test_key_store(&vectors);

    for vector in &vectors.frames {
        let plaintext = hex_decode(&vector.plaintext);
        let original = Frame::parse(&hex_decode(&vector.frame))
            .expect("vector frame should parse");

        let sig_type = frame_signature_type(&original);
        let signing = if sig_type == SIG_UNSIGNED {
            // The frame is unsigned; encrypt_frame still receives a key,
            // but will not use it while maybe_sign is false.
            signing_key(SIG_ED25519, &vectors)
        } else {
            signing_key(sig_type, &vectors)
        }
        .expect("test signing key should import");

        let generated = encrypt_frame(
            &key_store,
            &signing,
            original.header.key_id,
            original.header.ctr,
            original.header.n_signed,
            sig_type != SIG_UNSIGNED,
            original.header.encryption_type,
            vector.pad_len,
            &plaintext,
        )
        .expect("Rust encryption should succeed");

        let verify_sig_type = if sig_type == SIG_UNSIGNED {
            SIG_ED25519
        } else {
            sig_type
        };
        let verification = verifying_key(verify_sig_type, &vectors);
        let mut lease_remaining = vector.initial_lease;

        let decrypted = decrypt_frame(
            &key_store,
            &verification,
            &mut lease_remaining,
            &generated.serialize().expect("frame should serialize"),
        )
        .unwrap_or_else(|error| {
            panic!(
                "round-trip decryption failed for {}: {error}",
                vector.name
            )
        });

        assert_eq!(
            decrypted, plaintext,
            "round-trip plaintext mismatch for {}",
            vector.name,
        );

        assert_eq!(
            lease_remaining,
            vector.lease,
            "round-trip lease mismatch for {}",
            vector.name,
        );
    }
}

#[test]
fn aes256gcm_vectors_are_individually_usable() {
    let vectors = read_vectors();
    let key_store = test_key_store(&vectors);

    for vector in &vectors.frames {
        let frame_bytes = hex_decode(&vector.frame);
        let frame = Frame::parse(&frame_bytes)
            .expect("vector frame should parse");

        if frame.header.encryption_type != ENCRYPTION_AES_256_GCM {
            continue;
        }

        let sig_type = frame_signature_type(&frame);
        let verification_sig_type = if sig_type == SIG_UNSIGNED {
            SIG_ED25519
        } else {
            sig_type
        };
        let verification =
            verifying_key(verification_sig_type, &vectors);
        let mut lease_remaining = vector.initial_lease;

        let plaintext = hex_decode(&vector.plaintext);
        let decrypted = decrypt_frame(
            &key_store,
            &verification,
            &mut lease_remaining,
            &frame_bytes,
        )
        .expect("AES-256-GCM vector should decrypt");

        assert_eq!(
            decrypted, plaintext,
            "AES-256-GCM plaintext mismatch for {}",
            vector.name,
        );

        let signing_sig_type = if sig_type == SIG_UNSIGNED {
            SIG_ED25519
        } else {
            sig_type
        };
        let signing = signing_key(signing_sig_type, &vectors)
            .expect("test signing key should import");

        let regenerated = encrypt_frame(
            &key_store,
            &signing,
            frame.header.key_id,
            frame.header.ctr,
            frame.header.n_signed,
            sig_type != SIG_UNSIGNED,
            frame.header.encryption_type,
            vector.pad_len,
            &plaintext,
        )
        .expect("AES-256-GCM vector should encrypt");

        if !is_mldsa_signature(sig_type) {
            assert_eq!(
                regenerated.serialize().expect("frame should serialize"),
                frame_bytes,
                "AES-256-GCM wire mismatch for {}",
                vector.name,
            );
        }
    }
}

#[test]
fn vector_headers_have_fixed_wire_length() {
    let vectors = read_vectors();

    for vector in &vectors.frames {
        assert_eq!(
            hex_decode(&vector.header).len(),
            17,
            "invalid header length for {}",
            vector.name,
        );
    }
}

#[test]
fn vector_tags_have_expected_length_for_encrypted_frames() {
    let vectors = read_vectors();

    for vector in &vectors.frames {
        let frame = Frame::parse(&hex_decode(&vector.frame))
            .expect("vector frame should parse");

        if frame.header.encryption_type == ENCRYPTION_UNENCRYPTED {
            assert_eq!(
                vector.tag,
                "00000000000000000000000000000000",
                "unencrypted tag should be zero-filled for {}",
                vector.name,
            );
        } else {
            assert_eq!(
                hex_decode(&vector.tag).len(),
                16,
                "invalid AEAD tag length for {}",
                vector.name,
            );
        }
    }
}
