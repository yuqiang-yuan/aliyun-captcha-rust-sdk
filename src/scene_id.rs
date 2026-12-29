use std::fmt;

use aes::Aes256;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use cbc::{
    Encryptor,
    cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7},
};
use time::OffsetDateTime;

const KEY_LENGTH: usize = 32;
const IV_LENGTH: usize = 16;
const MAX_EXPIRE_SECONDS: u32 = 86_400;

type Aes256CbcEncryptor = Encryptor<Aes256>;

/// Generates `EncryptedSceneId` values for Captcha V3 encrypted mode.
#[derive(Clone)]
pub struct SceneIdEncryptor {
    key: [u8; KEY_LENGTH],
}

impl SceneIdEncryptor {
    /// Decodes the Base64 `ekey` from the Captcha console.
    pub fn new(ekey: &str) -> Result<Self, Error> {
        let decoded = BASE64_STANDARD
            .decode(ekey)
            .map_err(Error::InvalidEkeyEncoding)?;
        let key: [u8; KEY_LENGTH] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidEkeyLength(decoded.len()))?;

        Ok(Self { key })
    }

    /// Encrypts `sceneId&timestamp&expireTime` with a fresh random IV.
    pub fn encrypt(&self, scene_id: &str, expire_seconds: u32) -> Result<String, Error> {
        let mut iv = [0_u8; IV_LENGTH];
        getrandom::fill(&mut iv).map_err(Error::RandomIv)?;
        let timestamp = OffsetDateTime::now_utc().unix_timestamp();

        self.encrypt_at(scene_id, timestamp, expire_seconds, &iv)
    }

    fn encrypt_at(
        &self,
        scene_id: &str,
        timestamp: i64,
        expire_seconds: u32,
        iv: &[u8; IV_LENGTH],
    ) -> Result<String, Error> {
        if scene_id.is_empty() || scene_id.contains('&') {
            return Err(Error::InvalidSceneId);
        }
        if !(1..=MAX_EXPIRE_SECONDS).contains(&expire_seconds) {
            return Err(Error::InvalidExpireSeconds(expire_seconds));
        }

        let plaintext = format!("{scene_id}&{timestamp}&{expire_seconds}");
        let encryptor = Aes256CbcEncryptor::new_from_slices(&self.key, iv)
            .expect("fixed 32-byte key and 16-byte IV have valid lengths");
        let ciphertext = encryptor.encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());

        let mut combined = Vec::with_capacity(IV_LENGTH + ciphertext.len());
        combined.extend_from_slice(iv);
        combined.extend_from_slice(&ciphertext);

        Ok(BASE64_STANDARD.encode(combined))
    }
}

impl fmt::Debug for SceneIdEncryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SceneIdEncryptor")
            .field("key", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("failed to Base64-decode ekey: {0}")]
    InvalidEkeyEncoding(#[source] base64::DecodeError),

    #[error("ekey must decode to 32 bytes, got {0} bytes")]
    InvalidEkeyLength(usize),

    #[error("scene_id must be non-empty and must not contain '&'")]
    InvalidSceneId,

    #[error("expire_seconds must be between 1 and 86400, got {0}")]
    InvalidExpireSeconds(u32),

    #[error("failed to generate a random IV: {0}")]
    RandomIv(#[source] getrandom::Error),
}

#[cfg(test)]
mod tests {
    use cbc::{
        Decryptor,
        cipher::{BlockDecryptMut, block_padding::Pkcs7},
    };

    use super::*;

    type Aes256CbcDecryptor = Decryptor<Aes256>;

    #[test]
    fn encrypted_scene_id_has_iv_prefix_and_expected_plaintext() {
        let ekey = BASE64_STANDARD.encode([7_u8; KEY_LENGTH]);
        let encryptor = SceneIdEncryptor::new(&ekey).unwrap();
        let iv = [9_u8; IV_LENGTH];

        let encrypted = encryptor
            .encrypt_at("scene-123", 1_712_345_678, 3_600, &iv)
            .unwrap();
        let combined = BASE64_STANDARD.decode(encrypted).unwrap();
        let (actual_iv, ciphertext) = combined.split_at(IV_LENGTH);
        assert_eq!(actual_iv, iv);

        let decryptor = Aes256CbcDecryptor::new_from_slices(&encryptor.key, &iv).unwrap();
        let plaintext = decryptor
            .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
            .unwrap();
        assert_eq!(
            String::from_utf8(plaintext).unwrap(),
            "scene-123&1712345678&3600"
        );
    }

    #[test]
    fn random_iv_produces_different_ciphertexts() {
        let ekey = BASE64_STANDARD.encode([7_u8; KEY_LENGTH]);
        let encryptor = SceneIdEncryptor::new(&ekey).unwrap();

        let first = encryptor.encrypt("scene-123", 3_600).unwrap();
        let second = encryptor.encrypt("scene-123", 3_600).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn rejects_invalid_key_scene_and_expiry() {
        assert!(matches!(
            SceneIdEncryptor::new("not-base64!"),
            Err(Error::InvalidEkeyEncoding(_))
        ));
        assert!(matches!(
            SceneIdEncryptor::new(&BASE64_STANDARD.encode([1_u8; 16])),
            Err(Error::InvalidEkeyLength(16))
        ));

        let ekey = BASE64_STANDARD.encode([7_u8; KEY_LENGTH]);
        let encryptor = SceneIdEncryptor::new(&ekey).unwrap();
        assert!(matches!(
            encryptor.encrypt("", 60),
            Err(Error::InvalidSceneId)
        ));
        assert!(matches!(
            encryptor.encrypt("scene", 0),
            Err(Error::InvalidExpireSeconds(0))
        ));
        assert!(matches!(
            encryptor.encrypt("scene", 86_401),
            Err(Error::InvalidExpireSeconds(86_401))
        ));
        assert!(encryptor.encrypt("scene", 86_400).is_ok());
    }

    #[test]
    fn debug_does_not_expose_key() {
        let ekey = BASE64_STANDARD.encode([7_u8; KEY_LENGTH]);
        let encryptor = SceneIdEncryptor::new(&ekey).unwrap();

        assert!(!format!("{encryptor:?}").contains(&ekey));
    }
}
