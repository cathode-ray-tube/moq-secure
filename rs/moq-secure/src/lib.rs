pub mod crypto;
pub mod error;
pub mod key_store;
pub mod nonce;
pub mod wire;

pub use error::MoqSecureError;
pub use key_store::{InMemoryKeyStore, KeyStore, KeyStoreError};
pub use nonce::derive_nonce12;

pub use wire::{
    decrypt_frame,
    encrypt_frame,
    EncryptionType,
    Frame,
    SignatureType,
    SigningKey,
    VerifyingKey,
    WireHeader,
    ENCRYPTION_AES_256_GCM,
    ENCRYPTION_CHACHA20_POLY1305,
    ENCRYPTION_UNENCRYPTED,
    FIXED_HEADER_LEN,
    MAGIC,
    SIG_ED25519,
    SIG_ML_DSA_44,
    SIG_ML_DSA_65,
    SIG_ML_DSA_87,
    SIG_UNSIGNED,
    VERSION,
};
