use crate::crypto::{aead_decrypt, aead_encrypt, sha256_digest, AEAD_TAG_LEN};
use crate::error::MoqSecureError;
use crate::key_store::KeyStore;

use ed25519_dalek::{
    Signer as Ed25519Signer, Verifier as Ed25519Verifier,
};
use fips204::traits::{
    KeyGen, SerDes, Signer as MlDsaSigner, Verifier as MlDsaVerifier,
};

pub const MAGIC: [u8; 4] = *b"MOQS";
pub const VERSION: u8 = 2;
pub const PAD_LEN_FIELD_LEN: usize = 4;

pub const SIG_UNSIGNED: u8 = 0;
pub const SIG_ED25519: u8 = 1;
pub const SIG_ML_DSA_44: u8 = 2;
pub const SIG_ML_DSA_65: u8 = 3;
pub const SIG_ML_DSA_87: u8 = 4;

pub const ENCRYPTION_UNENCRYPTED: u8 = 0;
pub const ENCRYPTION_CHACHA20_POLY1305: u8 = 1;
pub const ENCRYPTION_AES_256_GCM: u8 = 2;

pub const FIXED_HEADER_LEN: usize = 4 + 1 + 1 + 8 + 1 + 1 + 1;

const ED25519_SEED_LEN: usize = 32;
const ML_DSA_SEED_LEN: usize = 32;
const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;
const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SignatureType {
    Unsigned = SIG_UNSIGNED,
    Ed25519 = SIG_ED25519,
    MlDsa44 = SIG_ML_DSA_44,
    MlDsa65 = SIG_ML_DSA_65,
    MlDsa87 = SIG_ML_DSA_87,
}

impl SignatureType {
    pub fn signature_len(self) -> usize {
        match self {
            Self::Unsigned => 0,
            Self::Ed25519 => 64,
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }
}

impl TryFrom<u8> for SignatureType {
    type Error = MoqSecureError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            SIG_UNSIGNED => Ok(Self::Unsigned),
            SIG_ED25519 => Ok(Self::Ed25519),
            SIG_ML_DSA_44 => Ok(Self::MlDsa44),
            SIG_ML_DSA_65 => Ok(Self::MlDsa65),
            SIG_ML_DSA_87 => Ok(Self::MlDsa87),
            other => Err(MoqSecureError::InvalidSigType(other)),
        }
    }
}

impl From<SignatureType> for u8 {
    fn from(value: SignatureType) -> Self {
        value as u8
    }
}

/// An owned signing key. Algorithm choice is explicit at import time.
pub enum SigningKey {
    Ed25519(ed25519_dalek::SigningKey),
    MlDsa44(fips204::ml_dsa_44::PrivateKey),
    MlDsa65(fips204::ml_dsa_65::PrivateKey),
    MlDsa87(fips204::ml_dsa_87::PrivateKey),
}

impl SigningKey {
    pub fn import_ed25519_private_key(
        seed: &[u8],
    ) -> Result<Self, MoqSecureError> {
        let seed: &[u8; ED25519_SEED_LEN] = seed
            .try_into()
            .map_err(|_| MoqSecureError::InvalidKeyLength {
                expected: ED25519_SEED_LEN,
                actual: seed.len(),
            })?;

        Ok(Self::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed)))
    }

    pub fn import_ml_dsa_44_private_key(
        seed: &[u8],
    ) -> Result<Self, MoqSecureError> {
        let seed = seed32(seed)?;
        let (_, private_key) =
            fips204::ml_dsa_44::KG::keygen_from_seed(&seed);
        Ok(Self::MlDsa44(private_key))
    }

    pub fn import_ml_dsa_65_private_key(
        seed: &[u8],
    ) -> Result<Self, MoqSecureError> {
        let seed = seed32(seed)?;
        let (_, private_key) =
            fips204::ml_dsa_65::KG::keygen_from_seed(&seed);
        Ok(Self::MlDsa65(private_key))
    }

    pub fn import_ml_dsa_87_private_key(
        seed: &[u8],
    ) -> Result<Self, MoqSecureError> {
        let seed = seed32(seed)?;
        let (_, private_key) =
            fips204::ml_dsa_87::KG::keygen_from_seed(&seed);
        Ok(Self::MlDsa87(private_key))
    }

    fn signature_type(&self) -> SignatureType {
        match self {
            Self::Ed25519(_) => SignatureType::Ed25519,
            Self::MlDsa44(_) => SignatureType::MlDsa44,
            Self::MlDsa65(_) => SignatureType::MlDsa65,
            Self::MlDsa87(_) => SignatureType::MlDsa87,
        }
    }
}

/// An owned verification key. Algorithm choice is explicit at import time.
pub enum VerifyingKey {
    Ed25519(ed25519_dalek::VerifyingKey),
    MlDsa44(fips204::ml_dsa_44::PublicKey),
    MlDsa65(fips204::ml_dsa_65::PublicKey),
    MlDsa87(fips204::ml_dsa_87::PublicKey),
}

impl VerifyingKey {
    pub fn import_ed25519_public_key(
        bytes: &[u8],
    ) -> Result<Self, MoqSecureError> {
        let bytes: &[u8; 32] = bytes
            .try_into()
            .map_err(|_| MoqSecureError::InvalidKeyLength {
                expected: 32,
                actual: bytes.len(),
            })?;

        let key = ed25519_dalek::VerifyingKey::from_bytes(bytes)
            .map_err(|_| MoqSecureError::InvalidKey)?;
        Ok(Self::Ed25519(key))
    }

       pub fn import_ml_dsa_44_public_key(
        bytes: &[u8],
    ) -> Result<Self, MoqSecureError> {
        let bytes: [u8; ML_DSA_44_PUBLIC_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| MoqSecureError::InvalidKeyLength {
                expected: ML_DSA_44_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            })?;

        let key = fips204::ml_dsa_44::PublicKey::try_from_bytes(bytes)
            .map_err(|_| MoqSecureError::InvalidKey)?;
        Ok(Self::MlDsa44(key))
    }

    pub fn import_ml_dsa_65_public_key(
        bytes: &[u8],
    ) -> Result<Self, MoqSecureError> {
        let bytes: [u8; ML_DSA_65_PUBLIC_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| MoqSecureError::InvalidKeyLength {
                expected: ML_DSA_65_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            })?;

        let key = fips204::ml_dsa_65::PublicKey::try_from_bytes(bytes)
            .map_err(|_| MoqSecureError::InvalidKey)?;
        Ok(Self::MlDsa65(key))
    }

    pub fn import_ml_dsa_87_public_key(
        bytes: &[u8],
    ) -> Result<Self, MoqSecureError> {
        let bytes: [u8; ML_DSA_87_PUBLIC_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| MoqSecureError::InvalidKeyLength {
                expected: ML_DSA_87_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            })?;

        let key = fips204::ml_dsa_87::PublicKey::try_from_bytes(bytes)
            .map_err(|_| MoqSecureError::InvalidKey)?;
        Ok(Self::MlDsa87(key))
    }

}

fn seed32(seed: &[u8]) -> Result<[u8; ML_DSA_SEED_LEN], MoqSecureError> {
    seed.try_into()
        .map_err(|_| MoqSecureError::InvalidKeyLength {
            expected: ML_DSA_SEED_LEN,
            actual: seed.len(),
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EncryptionType {
    Unencrypted = ENCRYPTION_UNENCRYPTED,
    ChaCha20Poly1305 = ENCRYPTION_CHACHA20_POLY1305,
    Aes256Gcm = ENCRYPTION_AES_256_GCM,
}

impl TryFrom<u8> for EncryptionType {
    type Error = MoqSecureError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            ENCRYPTION_UNENCRYPTED => Ok(Self::Unencrypted),
            ENCRYPTION_CHACHA20_POLY1305 => Ok(Self::ChaCha20Poly1305),
            ENCRYPTION_AES_256_GCM => Ok(Self::Aes256Gcm),
            other => Err(MoqSecureError::UnsupportedAlgorithm(other)),
        }
    }
}

impl From<EncryptionType> for u8 {
    fn from(value: EncryptionType) -> Self {
        value as u8
    }
}

fn is_valid_encryption_type(value: u8) -> bool {
    EncryptionType::try_from(value).is_ok()
}

fn is_encrypted(encryption_type: u8) -> bool {
    encryption_type != ENCRYPTION_UNENCRYPTED
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireHeader {
    pub magic: [u8; 4],
    pub version: u8,
    pub key_id: u8,
    pub ctr: u64,
    pub n_signed: u8,
    pub sig_type: u8,
    pub encryption_type: u8,
}

impl WireHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut result = Vec::with_capacity(FIXED_HEADER_LEN);
        result.extend_from_slice(&self.magic);
        result.push(self.version);
        result.push(self.key_id);
        result.extend_from_slice(&self.ctr.to_be_bytes());
        result.push(self.n_signed);
        result.push(self.sig_type);
        result.push(self.encryption_type);
        result
    }

    pub fn aad(&self) -> Vec<u8> {
        self.encode()
    }

    pub fn validate(&self) -> Result<(), MoqSecureError> {
        if self.magic != MAGIC {
            return Err(MoqSecureError::InvalidMagic);
        }
        if self.version != VERSION {
            return Err(MoqSecureError::UnsupportedVersion(self.version));
        }
        SignatureType::try_from(self.sig_type)?;
        if !is_valid_encryption_type(self.encryption_type) {
            return Err(MoqSecureError::UnsupportedAlgorithm(
                self.encryption_type,
            ));
        }
        if self.n_signed == 0 && self.sig_type != SIG_UNSIGNED {
            return Err(MoqSecureError::SigningMismatch);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Frame {
    pub header: WireHeader,

    /// Ciphertext without the AEAD tag when encrypted.
    /// For unencrypted frames: pad_len || padding || plaintext.
    pub payload: Vec<u8>,

    pub tag: [u8; AEAD_TAG_LEN],

    /// Encoded signature bytes, if this frame carries a signature.
    pub signature: Option<Vec<u8>>,
}

impl Frame {
    pub fn parse(frame: &[u8]) -> Result<Self, MoqSecureError> {
        if frame.len() < FIXED_HEADER_LEN {
            return Err(MoqSecureError::TruncatedFrame);
        }

        let (header_bytes, body_and_signature) =
            frame.split_at(FIXED_HEADER_LEN);

        let mut offset = 0;
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&header_bytes[offset..offset + 4]);
        offset += 4;

        let version = header_bytes[offset];
        offset += 1;
        let key_id = header_bytes[offset];
        offset += 1;

        let mut ctr_bytes = [0u8; 8];
        ctr_bytes.copy_from_slice(&header_bytes[offset..offset + 8]);
        offset += 8;
        let ctr = u64::from_be_bytes(ctr_bytes);

        let n_signed = header_bytes[offset];
        offset += 1;
        let sig_type = header_bytes[offset];
        offset += 1;
        let encryption_type = header_bytes[offset];

        let header = WireHeader {
            magic,
            version,
            key_id,
            ctr,
            n_signed,
            sig_type,
            encryption_type,
        };
        header.validate()?;

        let signature_len =
            SignatureType::try_from(header.sig_type)?.signature_len();

        if body_and_signature.len() < signature_len {
            return Err(MoqSecureError::TruncatedFrame);
        }

        let body_len = body_and_signature.len() - signature_len;
        let (body, signature_bytes) = body_and_signature.split_at(body_len);

        let signature = if signature_len == 0 {
            None
        } else {
            if signature_bytes.len() != signature_len
                || signature_bytes.iter().all(|byte| *byte == 0)
            {
                return Err(MoqSecureError::InvalidSignature);
            }
            Some(signature_bytes.to_vec())
        };

        if is_encrypted(header.encryption_type) {
            if body.len() < AEAD_TAG_LEN {
                return Err(MoqSecureError::CiphertextTooShort);
            }
            let ciphertext_len = body.len() - AEAD_TAG_LEN;
            let ciphertext = &body[..ciphertext_len];
            let tag: [u8; AEAD_TAG_LEN] = body[ciphertext_len..]
                .try_into()
                .map_err(|_| MoqSecureError::CiphertextTooShort)?;

            Ok(Self {
                header,
                payload: ciphertext.to_vec(),
                tag,
                signature,
            })
        } else {
            Ok(Self {
                header,
                payload: body.to_vec(),
                tag: [0u8; AEAD_TAG_LEN],
                signature,
            })
        }
    }

    pub fn serialize(&self) -> Result<Vec<u8>, MoqSecureError> {
        self.header.validate()?;

        let sig_type = SignatureType::try_from(self.header.sig_type)?;
        match (sig_type, self.signature.as_deref()) {
            (SignatureType::Unsigned, None) => {}
            (SignatureType::Unsigned, Some(_)) => {
                return Err(MoqSecureError::SigningMismatch);
            }
            (_, None) => return Err(MoqSecureError::MissingSigSlot),
            (sig_type, Some(signature))
                if signature.len() != sig_type.signature_len() =>
            {
                return Err(MoqSecureError::InvalidSignature);
            }
            (_, Some(_)) => {}
        }

        let encrypted = is_encrypted(self.header.encryption_type);
        let mut result = Vec::with_capacity(
            FIXED_HEADER_LEN
                + self.payload.len()
                + if encrypted { AEAD_TAG_LEN } else { 0 }
                + self.signature.as_ref().map_or(0, Vec::len),
        );

        result.extend_from_slice(&self.header.encode());
        result.extend_from_slice(&self.payload);

        if encrypted {
            result.extend_from_slice(&self.tag);
        }
        if let Some(signature) = &self.signature {
            result.extend_from_slice(signature);
        }
        Ok(result)
    }

    pub fn aad_bytes(&self) -> Vec<u8> {
        self.header.aad()
    }

    pub fn digest_for_signature(&self) -> [u8; 32] {
        let header_bytes = self.header.encode();
        let encrypted = is_encrypted(self.header.encryption_type);
        let mut data = Vec::with_capacity(
            header_bytes.len()
                + self.payload.len()
                + if encrypted { AEAD_TAG_LEN } else { 0 },
        );

        data.extend_from_slice(&header_bytes);
        data.extend_from_slice(&self.payload);
        if encrypted {
            data.extend_from_slice(&self.tag);
        }
        sha256_digest(&data)
    }

    pub fn decode_plaintext_with_key_store(
        &self,
        key_store: &dyn KeyStore,
        broadcaster_public_key: &VerifyingKey,
        lease_remaining: &mut u8,
    ) -> Result<Vec<u8>, MoqSecureError> {
        let signing_enabled = self.header.n_signed > 0;
        let sig_type = SignatureType::try_from(self.header.sig_type)?;

        let next_lease_remaining = if !signing_enabled {
            if sig_type != SignatureType::Unsigned || self.signature.is_some() {
                return Err(MoqSecureError::SigningMismatch);
            }
            None
        } else if sig_type != SignatureType::Unsigned {
            let signature = self
                .signature
                .as_deref()
                .ok_or(MoqSecureError::MissingSigSlot)?;
            let digest = self.digest_for_signature();
            verify_digest(broadcaster_public_key, sig_type, &digest, signature)?;
            Some(self.header.n_signed.saturating_sub(1))
        } else {
            if self.signature.is_some() || *lease_remaining == 0 {
                return Err(MoqSecureError::InvalidSignature);
            }
            Some(lease_remaining.saturating_sub(1))
        };

        let padded_plaintext = if is_encrypted(self.header.encryption_type) {
            let key = key_store
                .aead_key(self.header.key_id)
                .ok_or(MoqSecureError::InvalidKeyId(self.header.key_id))?;

            aead_decrypt(
                self.header.encryption_type,
                key,
                self.header.key_id,
                self.header.ctr,
                &self.aad_bytes(),
                &self.payload,
                &self.tag,
            )?
        } else {
            self.payload.clone()
        };

        if padded_plaintext.len() < PAD_LEN_FIELD_LEN {
            return Err(MoqSecureError::InvalidPadLength);
        }

        let mut pad_len_bytes = [0u8; PAD_LEN_FIELD_LEN];
        pad_len_bytes.copy_from_slice(&padded_plaintext[..PAD_LEN_FIELD_LEN]);
        let pad_len = u32::from_be_bytes(pad_len_bytes) as usize;

        let content_start = PAD_LEN_FIELD_LEN
            .checked_add(pad_len)
            .ok_or(MoqSecureError::InvalidPadLength)?;
        if content_start > padded_plaintext.len() {
            return Err(MoqSecureError::InvalidPadLength);
        }

        let plaintext = padded_plaintext[content_start..].to_vec();
        if let Some(next) = next_lease_remaining {
            *lease_remaining = next;
        }
        Ok(plaintext)
    }
}

fn sign_digest(
    key: &SigningKey,
    digest: &[u8; 32],
) -> Result<(SignatureType, Vec<u8>), MoqSecureError> {
    let result = match key {
        SigningKey::Ed25519(key) => (
            SignatureType::Ed25519,
            key.sign(digest).to_bytes().to_vec(),
        ),
        SigningKey::MlDsa44(key) => (
            SignatureType::MlDsa44,
            key.try_sign(digest, &[])
                .map_err(|_| MoqSecureError::InvalidSignature)?
                .to_vec(),
        ),
        SigningKey::MlDsa65(key) => (
            SignatureType::MlDsa65,
            key.try_sign(digest, &[])
                .map_err(|_| MoqSecureError::InvalidSignature)?
                .to_vec(),
        ),
        SigningKey::MlDsa87(key) => (
            SignatureType::MlDsa87,
            key.try_sign(digest, &[])
                .map_err(|_| MoqSecureError::InvalidSignature)?
                .to_vec(),
        ),
    };
    Ok(result)
}

fn verify_digest(
    key: &VerifyingKey,
    sig_type: SignatureType,
    digest: &[u8; 32],
    signature: &[u8],
) -> Result<(), MoqSecureError> {
    let valid = match (key, sig_type) {
        (VerifyingKey::Ed25519(key), SignatureType::Ed25519) => {
            let bytes: [u8; 64] = signature
                .try_into()
                .map_err(|_| MoqSecureError::InvalidSignature)?;
            let signature = ed25519_dalek::Signature::from_bytes(&bytes);
            key.verify(digest, &signature).is_ok()
        }
        (VerifyingKey::MlDsa44(key), SignatureType::MlDsa44) => {
            let signature: [u8; 2420] = signature
                .try_into()
                .map_err(|_| MoqSecureError::InvalidSignature)?;
            key.verify(digest, &signature, &[])
        }
        (VerifyingKey::MlDsa65(key), SignatureType::MlDsa65) => {
            let signature: [u8; 3309] = signature
                .try_into()
                .map_err(|_| MoqSecureError::InvalidSignature)?;
            key.verify(digest, &signature, &[])
        }
        (VerifyingKey::MlDsa87(key), SignatureType::MlDsa87) => {
            let signature: [u8; 4627] = signature
                .try_into()
                .map_err(|_| MoqSecureError::InvalidSignature)?;
            key.verify(digest, &signature, &[])
        }
        _ => return Err(MoqSecureError::InvalidSignature),
    };

    if valid {
        Ok(())
    } else {
        Err(MoqSecureError::InvalidSignature)
    }
}

pub fn encrypt_frame(
    key_store: &dyn KeyStore,
    broadcaster_private_key: &SigningKey,
    key_id: u8,
    ctr: u64,
    n_signed: u8,
    maybe_sign: bool,
    encryption_type: u8,
    pad_len: u32,
    plaintext: &[u8],
) -> Result<Frame, MoqSecureError> {
    if !is_valid_encryption_type(encryption_type) {
        return Err(MoqSecureError::UnsupportedAlgorithm(encryption_type));
    }

    let should_sign = n_signed != 0 && maybe_sign;
    let sig_type = if should_sign {
        broadcaster_private_key.signature_type()
    } else {
        SignatureType::Unsigned
    };

    let header = WireHeader {
        magic: MAGIC,
        version: VERSION,
        key_id,
        ctr,
        n_signed,
        sig_type: sig_type.into(),
        encryption_type,
    };

    let pad_len_usize = pad_len as usize;
    let mut padded_plaintext = Vec::with_capacity(
        PAD_LEN_FIELD_LEN + pad_len_usize + plaintext.len(),
    );
    padded_plaintext.extend_from_slice(&pad_len.to_be_bytes());
    padded_plaintext.resize(PAD_LEN_FIELD_LEN + pad_len_usize, 0);
    padded_plaintext.extend_from_slice(plaintext);

    let mut frame = if is_encrypted(encryption_type) {
        let key = key_store
            .aead_key(key_id)
            .ok_or(MoqSecureError::InvalidKeyId(key_id))?;
        let (payload, tag) = aead_encrypt(
            encryption_type,
            key,
            key_id,
            ctr,
            &header.aad(),
            &padded_plaintext,
        )?;
        Frame {
            header,
            payload,
            tag,
            signature: None,
        }
    } else {
        Frame {
            header,
            payload: padded_plaintext,
            tag: [0u8; AEAD_TAG_LEN],
            signature: None,
        }
    };

    if should_sign {
        let digest = frame.digest_for_signature();
        let (signed_type, signature) =
            sign_digest(broadcaster_private_key, &digest)?;

        if signed_type != sig_type {
            return Err(MoqSecureError::SigningMismatch);
        }

        frame.signature = Some(signature);
    }

    frame.header.validate()?;
    Ok(frame)
}

pub fn decrypt_frame(
    key_store: &dyn KeyStore,
    broadcaster_public_key: &VerifyingKey,
    lease_remaining: &mut u8,
    frame_bytes: &[u8],
) -> Result<Vec<u8>, MoqSecureError> {
    let frame = Frame::parse(frame_bytes)?;
    frame.decode_plaintext_with_key_store(
        key_store,
        broadcaster_public_key,
        lease_remaining,
    )
}
