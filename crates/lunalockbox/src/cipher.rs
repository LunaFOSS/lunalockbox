//! The shared record layout is sealed bytes (including tags) followed by a
//! 24-byte nonce field. The caller supplies storage for the whole record.
use aes_gcm_siv::{
    Aes256GcmSiv,
    aead::{AeadCore, AeadInOut, KeyInit, Nonce, Tag, consts::U16},
};
use chacha20poly1305::XChaCha20Poly1305;
use ctutils::CtEq;
use zeroize::Zeroizing;

use crate::{
    Error, Result,
    crypto::{Key, random},
};

const NONCE: usize = 24;
const TAG: usize = 16;
const DOMAIN: &[u8] = b"LunaLockbox/v1/";
pub(crate) const MAX_OVERHEAD: usize = CipherId::Cascade.overhead();

/// The authenticated cipher choice for an entire vault, fixed at creation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum CipherId {
    /// XChaCha20-Poly1305 with a random 192-bit nonce.
    #[default]
    XChaCha20Poly1305 = 1,
    /// AES-256-GCM-SIV with a record subkey and a 96-bit nonce.
    Aes256GcmSiv = 2,
    /// AES-256-GCM-SIV followed by XChaCha20-Poly1305, with separate keys.
    Cascade = 3,
}

impl std::fmt::Display for CipherId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::XChaCha20Poly1305 => "XChaCha20-Poly1305",
            Self::Aes256GcmSiv => "AES-256-GCM-SIV",
            Self::Cascade => "Cascade",
        })
    }
}

impl TryFrom<u8> for CipherId {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::XChaCha20Poly1305),
            2 => Ok(Self::Aes256GcmSiv),
            3 => Ok(Self::Cascade),
            _ => Err(Error::Unsupported),
        }
    }
}

impl CipherId {
    pub(crate) const fn overhead(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 | Self::Aes256GcmSiv => NONCE + TAG,
            Self::Cascade => NONCE + 2 * TAG,
        }
    }
}

/// One purpose's layer keys. Construct cipher state only during a record operation.
pub(crate) enum RecordKey {
    ChaCha(Key),
    Aes(Key),
    Cascade { aes: Key, chacha: Key },
}

impl RecordKey {
    pub(crate) fn derive(root: &Key, id: CipherId, purpose: &[u8]) -> Result<Self> {
        let layer = |name: &[u8]| root.derive(&[DOMAIN, &[id as u8], b"/", purpose, b"/", name]);
        Ok(match id {
            CipherId::XChaCha20Poly1305 => Self::ChaCha(layer(b"xchacha")?),
            CipherId::Aes256GcmSiv => Self::Aes(layer(b"aes")?),
            CipherId::Cascade => Self::Cascade {
                aes: layer(b"aes")?,
                chacha: layer(b"xchacha")?,
            },
        })
    }

    pub(crate) fn id(&self) -> CipherId {
        match self {
            Self::ChaCha(_) => CipherId::XChaCha20Poly1305,
            Self::Aes(_) => CipherId::Aes256GcmSiv,
            Self::Cascade { .. } => CipherId::Cascade,
        }
    }

    // The master key uses these in-place operations directly on locked memory.
    pub(crate) fn seal(&self, aad: &[u8], record: &mut [u8]) -> Result<()> {
        let len = record
            .len()
            .checked_sub(self.id().overhead())
            .ok_or(Error::InvalidInput)?;
        let (body, field) = record.split_at_mut(record.len() - NONCE);
        field.copy_from_slice(&random::<NONCE>()?);
        let seal_aes = |key: &Key, data: &mut [u8]| {
            seal_layer(&aes_record_cipher(key, field)?, &field[12..], aad, data)
        };
        let seal_chacha = |key: &Key, data: &mut [u8]| {
            seal_layer(
                &XChaCha20Poly1305::new(key.secret().into()),
                field,
                aad,
                data,
            )
        };
        match self {
            Self::ChaCha(key) => seal_chacha(key, body),
            Self::Aes(key) => seal_aes(key, body),
            Self::Cascade { aes, chacha } => {
                seal_aes(aes, &mut body[..len + TAG])?;
                seal_chacha(chacha, body)
            }
        }
    }

    pub(crate) fn open(&self, aad: &[u8], record: &mut [u8]) -> Result<usize> {
        let len = record
            .len()
            .checked_sub(self.id().overhead())
            .ok_or(Error::Corrupt)?;
        let (body, field) = record.split_at_mut(record.len() - NONCE);
        let open_aes = |key: &Key, data: &mut [u8]| {
            open_layer(&aes_record_cipher(key, field)?, &field[12..], aad, data)
        };
        match self {
            Self::ChaCha(key) => open_layer(
                &XChaCha20Poly1305::new(key.secret().into()),
                field,
                aad,
                body,
            )?,
            Self::Aes(key) => open_aes(key, body)?,
            Self::Cascade { aes, chacha } => {
                let cipher = XChaCha20Poly1305::new(chacha.secret().into());
                let original = body.to_vec();
                open_layer(&cipher, field, aad, body)?;
                // Reproduce the entire outer ciphertext and tag before opening
                // the inner layer (Combiners for AEAD, Fig. 2). Both temporary
                // buffers hold encrypted data only, including for key wrapping.
                let mut check = body.to_vec();
                seal_layer(&cipher, field, aad, &mut check)?;
                if !check.as_slice().ct_eq(original.as_slice()).to_bool() {
                    return Err(Error::Authentication);
                }
                open_aes(aes, &mut body[..len + TAG])?;
            }
        }
        Ok(len)
    }

    pub(crate) fn encrypt(&self, aad: &[u8], mut msg: Zeroizing<Vec<u8>>) -> Result<Vec<u8>> {
        let size = msg
            .len()
            .checked_add(self.id().overhead())
            .ok_or(Error::TooLarge)?;
        // Never let Vec growth release an unwiped plaintext allocation.
        if size > msg.capacity() {
            let mut larger = Zeroizing::new(Vec::with_capacity(size));
            larger.extend_from_slice(&msg);
            msg = larger;
        }
        msg.resize(size, 0);
        self.seal(aad, &mut msg)?;
        Ok(std::mem::take(&mut *msg))
    }

    pub(crate) fn decrypt(&self, aad: &[u8], ciphertext: Vec<u8>) -> Result<Zeroizing<Vec<u8>>> {
        let mut buf = Zeroizing::new(ciphertext);
        let len = self.open(aad, &mut buf)?;
        buf.truncate(len);
        Ok(buf)
    }
}

// Use the first 12 random bytes for key derivation and the other 12
// as the AES-GCM-SIV nonce in both AES-bearing suites.
fn aes_record_cipher(layer: &Key, field: &[u8]) -> Result<Aes256GcmSiv> {
    let key = layer.derive(&[DOMAIN, b"aes-record/", &field[..12]])?;
    Ok(Aes256GcmSiv::new(key.secret().into()))
}

fn seal_layer<A: AeadInOut + AeadCore<TagSize = U16>>(
    cipher: &A,
    nonce: &[u8],
    aad: &[u8],
    body: &mut [u8],
) -> Result<()> {
    let nonce = <&Nonce<A>>::try_from(nonce).map_err(|_| Error::InvalidInput)?;
    let (msg, tag) = body.split_at_mut(body.len() - TAG);
    let result = cipher
        .encrypt_inout_detached(nonce, aad, msg.into())
        .map_err(|_| Error::TooLarge)?;
    tag.copy_from_slice(&result);
    Ok(())
}

fn open_layer<A: AeadInOut + AeadCore<TagSize = U16>>(
    cipher: &A,
    nonce: &[u8],
    aad: &[u8],
    body: &mut [u8],
) -> Result<()> {
    let nonce = <&Nonce<A>>::try_from(nonce).map_err(|_| Error::Corrupt)?;
    let (msg, tag) = body.split_at_mut(body.len() - TAG);
    let tag = <&Tag<A>>::try_from(&*tag).map_err(|_| Error::Corrupt)?;
    cipher
        .decrypt_inout_detached(nonce, aad, msg.into(), tag)
        .map_err(|_| Error::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keys;

    #[test]
    fn record_roundtrips_require_the_right_purpose_context_and_complete_record() -> Result<()> {
        for id in [
            CipherId::XChaCha20Poly1305,
            CipherId::Aes256GcmSiv,
            CipherId::Cascade,
        ] {
            let keys = Keys::create(b"disposable record test", id, crate::FormatVersion::V2)?;
            let key = &keys.content;
            let aad = b"record context";
            for msg in [&b""[..], b"public example"] {
                let data = key.encrypt(aad, Zeroizing::new(msg.to_vec()))?;
                assert_eq!(data.len(), msg.len() + id.overhead());
                assert_eq!(&*key.decrypt(aad, data.clone())?, msg);
                assert!(matches!(
                    key.decrypt(b"other", data.clone()),
                    Err(Error::Authentication)
                ));
                assert!(matches!(
                    keys.head.decrypt(aad, data.clone()),
                    Err(Error::Authentication)
                ));
                for i in 0..data.len() {
                    let mut changed = data.clone();
                    changed[i] ^= 1;
                    assert!(matches!(
                        key.decrypt(aad, changed),
                        Err(Error::Authentication)
                    ));
                }
            }
            for n in 0..id.overhead() {
                assert!(matches!(key.decrypt(aad, vec![0; n]), Err(Error::Corrupt)));
            }
        }
        Ok(())
    }

    #[test]
    fn cascade_requires_the_correct_inner_key_even_with_the_correct_outer_key() -> Result<()> {
        let keys = Keys::create(
            b"public layer test",
            CipherId::Cascade,
            crate::FormatVersion::V2,
        )?;
        let data = keys.head.encrypt(b"context", Zeroizing::new(vec![7; 40]))?;
        let RecordKey::Cascade { chacha, .. } = keys.head else {
            unreachable!()
        };
        let RecordKey::Cascade { aes, .. } = keys.content else {
            unreachable!()
        };
        let mismatched = RecordKey::Cascade { aes, chacha };
        assert!(matches!(
            mismatched.decrypt(b"context", data),
            Err(Error::Authentication)
        ));
        Ok(())
    }
}
