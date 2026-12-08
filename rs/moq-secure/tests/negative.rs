mod common;

use common::{hex_decode, read_vectors};

use ed25519_dalek::{
    SigningKey as DalekSigningKey,
    VerifyingKey as DalekVerifyingKey,
};
use moq_secure::{
    decrypt_frame,
    encrypt_frame,
    Frame,
    InMemoryKeyStore,
    MoqSecureError,
    SigningKey,
    VerifyingKey,
};

const HEADER_LEN: usize = 17;
const TAG_LEN: usize = 16;
const ED25519_SIGNATURE_LEN: usize = 64;

const ENCRYPTION_UNENCRYPTED: u8 = 0;
const ENCRYPTION_CHACHA20_POLY1305: u8 = 1;
const ENCRYPTION_AES_256_GCM: u8 = 2;

const SIG_ED25519: u8 = 1;
const SIG_ML_DSA_44: u8 = 2;
const SIG_ML_DSA_65: u8 = 3;
const SIG_ML_DSA_87: u8 = 4;

fn valid_header() -> Vec<u8> {
    let mut frame = vec![0u8; HEADER_LEN];

    frame[0..4].copy_from_slice(b"MOQS");
    frame[4] = 2;
    frame[5] = 7;
    frame[14] = 0; // n_signed
    frame[15] = 0; // unsigned sig_type
    frame[16] = ENCRYPTION_UNENCRYPTED;

    frame
}

fn test_key_store() -> InMemoryKeyStore {
    let mut key_store = InMemoryKeyStore::empty();
    key_store.set_key(7, [0u8; 32]);
    key_store
}

fn test_dalek_signing_key() -> DalekSigningKey {
    DalekSigningKey::from_bytes(&[1u8; 32])
}

fn test_signing_key() -> SigningKey {
    SigningKey::Ed25519(test_dalek_signing_key())
}

fn test_verifying_key() -> VerifyingKey {
    let verifying_key = DalekVerifyingKey::from(&test_dalek_signing_key());
    VerifyingKey::Ed25519(verifying_key)
}

fn valid_encrypted_frame(encryption_type: u8) -> Vec<u8> {
    let mut frame = valid_header();
    frame[16] = encryption_type;
    frame.extend_from_slice(&[0u8; TAG_LEN]);
    frame
}

fn header_with_signature(sig_type: u8) -> Vec<u8> {
    let mut frame = valid_header();
    frame[14] = 1;
    frame[15] = sig_type;
    frame
}

fn header_with_signature_and_n_signed_zero(sig_type: u8) -> Vec<u8> {
    let mut frame = valid_header();
    frame[14] = 0;
    frame[15] = sig_type;
    frame
}

#[test]
fn rejects_short_header() {
    let result = Frame::parse(&vec![0u8; HEADER_LEN - 1]);
    assert!(matches!(result, Err(MoqSecureError::TruncatedFrame)));
}

#[test]
fn rejects_bad_magic() {
    let mut frame = valid_header();
    frame[0..4].copy_from_slice(b"NOPE");

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::InvalidMagic)
    ));
}

#[test]
fn rejects_invalid_version() {
    let mut frame = valid_header();
    frame[4] = 1;

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::UnsupportedVersion(1))
    ));
}

#[test]
fn rejects_invalid_signature_type() {
    let mut frame = valid_header();
    frame[15] = 5;

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::InvalidSigType(5))
    ));
}

#[test]
fn rejects_unsupported_encryption_type() {
    let mut frame = valid_header();
    frame[16] = 3;

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::UnsupportedAlgorithm(3))
    ));
}

#[test]
fn accepts_chacha20_poly1305_encryption_type() {
    assert!(Frame::parse(&valid_encrypted_frame(
        ENCRYPTION_CHACHA20_POLY1305
    ))
    .is_ok());
}

#[test]
fn accepts_aes256_gcm_encryption_type() {
    assert!(Frame::parse(&valid_encrypted_frame(ENCRYPTION_AES_256_GCM)).is_ok());
}

#[test]
fn rejects_encrypted_body_without_tag() {
    let mut frame = valid_header();
    frame[16] = ENCRYPTION_CHACHA20_POLY1305;

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::CiphertextTooShort)
    ));
}

#[test]
fn rejects_aes256_gcm_body_without_tag() {
    let mut frame = valid_header();
    frame[16] = ENCRYPTION_AES_256_GCM;

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::CiphertextTooShort)
    ));
}

#[test]
fn rejects_zero_ed25519_signature() {
    let mut frame = header_with_signature(SIG_ED25519);
    frame.extend_from_slice(&[0u8; ED25519_SIGNATURE_LEN]);

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::InvalidSignature)
    ));
}

#[test]
fn rejects_ed25519_signature_type_without_signature_bytes() {
    let frame = header_with_signature(SIG_ED25519);

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::TruncatedFrame)
    ));
}

#[test]
fn rejects_nonzero_signature_type_when_n_signed_is_zero() {
    let mut frame = valid_header();
    frame[15] = SIG_ED25519;

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::SigningMismatch)
    ));
}

#[test]
fn rejects_ml_dsa_44_zero_signature() {
    let mut frame = header_with_signature(SIG_ML_DSA_44);
    frame.extend_from_slice(&[0u8; 2420]);

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::InvalidSignature)
    ));
}

#[test]
fn rejects_ml_dsa_44_truncated_signature() {
    let mut frame = header_with_signature(SIG_ML_DSA_44);
    frame.extend_from_slice(&[1u8; 2419]);

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::TruncatedFrame)
    ));
}

#[test]
fn rejects_ml_dsa_65_zero_signature() {
    let mut frame = header_with_signature(SIG_ML_DSA_65);
    frame.extend_from_slice(&[0u8; 3309]);

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::InvalidSignature)
    ));
}

#[test]
fn rejects_ml_dsa_65_truncated_signature() {
    let mut frame = header_with_signature(SIG_ML_DSA_65);
    frame.extend_from_slice(&[1u8; 3308]);

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::TruncatedFrame)
    ));
}

#[test]
fn rejects_ml_dsa_87_zero_signature() {
    let mut frame = header_with_signature(SIG_ML_DSA_87);
    frame.extend_from_slice(&[0u8; 4627]);

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::InvalidSignature)
    ));
}

#[test]
fn rejects_ml_dsa_87_truncated_signature() {
    let mut frame = header_with_signature(SIG_ML_DSA_87);
    frame.extend_from_slice(&[1u8; 4626]);

    assert!(matches!(
        Frame::parse(&frame),
        Err(MoqSecureError::TruncatedFrame)
    ));
}

#[test]
fn rejects_invalid_signature_during_decryption() {
    let key_store = test_key_store();
    let verifying_key = test_verifying_key();

    let mut frame = header_with_signature(SIG_ED25519);
    frame.extend_from_slice(&[1u8; ED25519_SIGNATURE_LEN]);

    let mut lease_remaining = 0;
    let result = decrypt_frame(
        &key_store,
        &verifying_key,
        &mut lease_remaining,
        &frame,
    );

    assert!(
        matches!(result, Err(MoqSecureError::InvalidSignature)),
        "expected InvalidSignature, got: {result:?}",
    );
}

#[test]
fn rejects_invalid_signing_state_during_decryption() {
    let vectors = read_vectors();
    let vector = vectors
        .frames
        .iter()
        .find(|frame| frame.name == "encrypted_signed")
        .expect("encrypted_signed vector");

    let signature = hex_decode(
        vector.signature.as_deref().expect("signed vector has signature"),
    );

    let mut frame = header_with_signature_and_n_signed_zero(SIG_ED25519);
    frame.extend_from_slice(&signature);

    let key_store = test_key_store();
    let verifying_key = test_verifying_key();
    let mut lease_remaining = 0;

    let result = decrypt_frame(
        &key_store,
        &verifying_key,
        &mut lease_remaining,
        &frame,
    );

    assert!(
        matches!(result, Err(MoqSecureError::SigningMismatch)),
        "expected SigningMismatch, got: {result:?}",
    );
}

#[test]
fn rejects_invalid_padding_length_field() {
    let key_store = test_key_store();
    let verifying_key = test_verifying_key();
    let signing_key = test_signing_key();

    let frame = encrypt_frame(
        &key_store,
        &signing_key,
        7,
        1,
        0,
        false,
        ENCRYPTION_UNENCRYPTED,
        0,
        b"payload",
    )
    .expect("frame should encrypt");

    let mut bytes = frame.serialize().expect("frame should serialize");

    bytes[HEADER_LEN..HEADER_LEN + 4]
        .copy_from_slice(&u32::MAX.to_be_bytes());

    let mut lease_remaining = 0;
    let result = decrypt_frame(
        &key_store,
        &verifying_key,
        &mut lease_remaining,
        &bytes,
    );

    assert!(matches!(
        result,
        Err(MoqSecureError::InvalidPadLength)
    ));
}

#[test]
fn rejects_truncated_plaintext_padding_field() {
    let key_store = test_key_store();
    let verifying_key = test_verifying_key();

    let mut frame = valid_header();
    frame.extend_from_slice(&[0u8; 3]);

    let mut lease_remaining = 0;
    let result = decrypt_frame(
        &key_store,
        &verifying_key,
        &mut lease_remaining,
        &frame,
    );

    assert!(matches!(
        result,
        Err(MoqSecureError::InvalidPadLength)
    ));
}

#[test]
fn rejects_unknown_key_id_during_encryption() {
    let key_store = test_key_store();
    let signing_key = test_signing_key();

    let result = encrypt_frame(
        &key_store,
        &signing_key,
        99,
        0,
        0,
        false,
        ENCRYPTION_AES_256_GCM,
        0,
        b"payload",
    );

    assert!(matches!(
        result,
        Err(MoqSecureError::InvalidKeyId(99))
    ));
}

#[test]
fn rejects_tampered_aes256_gcm_ciphertext() {
    let key_store = test_key_store();
    let verifying_key = test_verifying_key();
    let signing_key = test_signing_key();

    let frame = encrypt_frame(
        &key_store,
        &signing_key,
        7,
        42,
        0,
        false,
        ENCRYPTION_AES_256_GCM,
        0,
        b"payload",
    )
    .expect("frame should encrypt");

    let mut bytes = frame.serialize().expect("frame should serialize");
    bytes[HEADER_LEN] ^= 1;

    let mut lease_remaining = 0;
    let result = decrypt_frame(
        &key_store,
        &verifying_key,
        &mut lease_remaining,
        &bytes,
    );

    assert!(matches!(
        result,
        Err(MoqSecureError::AeadAuthFailed)
    ));
}
