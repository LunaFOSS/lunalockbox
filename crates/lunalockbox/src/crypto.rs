//! Key lifetime and the authenticated record envelope shared by v1 and v2.
use argon2::{Algorithm, Argon2, Block, Params, Version};
use ctutils::CtEq;
use hkdf::Hkdf;
use memmap2::MmapMut;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    CipherId, Error, FormatVersion, Result,
    cipher::{MAX_OVERHEAD, RecordKey},
};

const MAGIC: &[u8; 6] = b"LLBOX\0";
const IDENTITY: usize = 24;
const KEY_LEN: usize = 32;
const PASSWORD_LEN: std::ops::RangeInclusive<usize> = 1..=4096;

const fn prefix_len(id: CipherId) -> usize {
    IDENTITY + KEY_LEN + id.overhead()
}

pub(crate) const fn max_head_len(id: CipherId) -> usize {
    prefix_len(id) + 8 + crate::snapshot::MAX_ANCESTRY + crate::pages::MAX_MANIFEST + id.overhead()
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}

// One private mapping per raw key. Drop wipes before the guard unlocks,
// and the guard must go away before the mapping is released.
pub(crate) struct Key {
    _guard: region::LockGuard,
    bytes: MmapMut,
}

impl Drop for Key {
    fn drop(&mut self) {
        self.bytes[..].zeroize();
    }
}

impl Key {
    fn allocate() -> Result<Self> {
        let bytes = MmapMut::map_anon(KEY_LEN + MAX_OVERHEAD).map_err(|_| Error::Protection)?;
        let guard = region::lock(bytes.as_ptr(), bytes.len()).map_err(|_| Error::Protection)?;
        #[cfg(target_os = "linux")]
        bytes
            .advise(memmap2::Advice::DontDump)
            .map_err(|_| Error::Protection)?;
        Ok(Self {
            _guard: guard,
            bytes,
        })
    }

    fn password_key(password: &[u8], salt: &[u8]) -> Result<Self> {
        if !PASSWORD_LEN.contains(&password.len()) {
            return Err(Error::InvalidInput);
        }
        let mut key = Self::allocate()?;
        // Costs are fixed by the format revision. Untrusted input cannot raise them.
        let params = Params::new(65536, 3, 4, Some(KEY_LEN)).map_err(|_| Error::Unsupported)?;
        let mut blocks = Zeroizing::new(Vec::<Block>::new());
        blocks
            .try_reserve_exact(params.block_count())
            .map_err(|_| Error::TooLarge)?;
        blocks.resize_with(params.block_count(), Block::default);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(password, salt, &mut key.bytes[..KEY_LEN], &mut blocks)
            .map_err(|_| Error::InvalidInput)?;
        Ok(key)
    }

    pub(crate) fn secret(&self) -> &[u8; KEY_LEN] {
        self.bytes.first_chunk().expect("fixed key mapping")
    }

    pub(crate) fn derive(&self, labels: &[&[u8]]) -> Result<Self> {
        let mut subkey = Self::allocate()?;
        let hk = Hkdf::<Sha256>::from_prk(self.secret()).map_err(|_| Error::Unsupported)?;
        hk.expand_multi_info(labels, &mut subkey.bytes[..KEY_LEN])
            .map_err(|_| Error::Unsupported)?;
        Ok(subkey)
    }
}

pub(crate) struct Keys {
    pub(crate) format: FormatVersion,
    pub(crate) prefix: Box<[u8]>,
    pub(crate) head: RecordKey,
    pub(crate) content: RecordKey,
    pub(crate) page: RecordKey,
}

impl Keys {
    fn expand(master: &Key, id: CipherId, prefix: Box<[u8]>) -> Result<Self> {
        Ok(Self {
            format: FormatVersion::try_from(prefix[6])?,
            prefix,
            head: RecordKey::derive(master, id, b"head")?,
            content: RecordKey::derive(master, id, b"content")?,
            page: RecordKey::derive(master, id, b"page")?,
        })
    }

    fn wrap_key(password: &[u8], id: CipherId, identity: &[u8]) -> Result<RecordKey> {
        let root = Key::password_key(password, &identity[8..])?;
        RecordKey::derive(&root, id, b"wrap")
    }

    pub(crate) fn create(password: &[u8], id: CipherId, format: FormatVersion) -> Result<Self> {
        let mut prefix = vec![0; prefix_len(id)].into_boxed_slice();
        prefix[..6].copy_from_slice(MAGIC);
        prefix[6] = format as u8;
        prefix[7] = id as u8;
        prefix[8..IDENTITY].copy_from_slice(&random::<16>()?);
        let wrap = Self::wrap_key(password, id, &prefix[..IDENTITY])?;
        let mut master = Key::allocate()?;
        getrandom::fill(&mut master.bytes[..KEY_LEN]).map_err(|_| Error::Random)?;
        Self::seal_master(wrap, master, prefix)
    }

    fn seal_master(wrap: RecordKey, mut master: Key, prefix: Box<[u8]>) -> Result<Self> {
        let mut keys = Self::expand(&master, wrap.id(), prefix)?;
        let (identity, wrapped) = keys.prefix.split_at_mut(IDENTITY);
        // Only copy the sealed record out of its locked mapping.
        let buf = &mut master.bytes[..wrapped.len()];
        wrap.seal(identity, buf)?;
        wrapped.copy_from_slice(buf);
        Ok(keys)
    }

    fn open_master(wrap: RecordKey, prefix: &[u8]) -> Result<Key> {
        let (identity, wrapped) = prefix.split_at(IDENTITY);
        let mut master = Key::allocate()?;
        let buf = &mut master.bytes[..wrapped.len()];
        buf.copy_from_slice(wrapped);
        wrap.open(identity, buf)?;
        Ok(master)
    }

    pub(crate) fn rewrap(&self, current: &[u8], replacement: &[u8]) -> Result<Self> {
        if !PASSWORD_LEN.contains(&replacement.len()) || current.ct_eq(replacement).to_bool() {
            return Err(Error::InvalidInput);
        }
        // The identity, including its salt, authenticates all existing chunks.
        // Finish both password derivations before unsealing the master key.
        let identity = &self.prefix[..IDENTITY];
        let id = self.head.id();
        let old = Self::wrap_key(current, id, identity)?;
        let new = Self::wrap_key(replacement, id, identity)?;
        let master = Self::open_master(old, &self.prefix)?;
        Self::seal_master(new, master, self.prefix.clone())
    }

    pub(crate) fn open(password: &[u8], head: &[u8]) -> Result<Self> {
        // Reject unsupported formats and inconsistent lengths before Argon2.
        if head.len() < 8 {
            return Err(Error::Corrupt);
        }
        if &head[..6] != MAGIC {
            return Err(Error::Unsupported);
        }
        FormatVersion::try_from(head[6])?;
        let id = CipherId::try_from(head[7])?;
        if head.len() > max_head_len(id) {
            return Err(Error::TooLarge);
        }
        if head.len() < prefix_len(id) + 8 + 8 + id.overhead() {
            return Err(Error::Corrupt);
        }
        let prefix = &head[..prefix_len(id)];
        let wrap = Self::wrap_key(password, id, &prefix[..IDENTITY])?;
        let master = Self::open_master(wrap, prefix)?;
        Self::expand(&master, id, prefix.into())
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn dedicated_key_pages_are_locked_and_excluded_from_core_dumps() {
    // Ask the kernel about each live mapping. Checking the process-wide total
    // alone could accidentally count another test's pages.
    let keys = Keys::create(b"public mapping test", CipherId::Cascade, FormatVersion::V2).unwrap();
    let maps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    for record in [&keys.head, &keys.content, &keys.page] {
        let RecordKey::Cascade { aes, chacha } = record else {
            panic!("expected two layer keys")
        };
        for key in [aes, chacha] {
            let address = key.bytes.as_ptr() as usize;
            let mut lines = maps.lines();
            let mapping = lines.find(|line| {
                let Some((start, end)) = line
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.split_once('-'))
                else {
                    return false;
                };
                let hex = |s| usize::from_str_radix(s, 16).unwrap();
                (hex(start)..hex(end)).contains(&address)
            });
            assert!(mapping.is_some());
            let flags = lines.find(|s| s.starts_with("VmFlags:")).unwrap();
            for required in ["lo", "dd"] {
                assert!(flags.split_whitespace().any(|s| s == required));
            }
        }
    }
}
