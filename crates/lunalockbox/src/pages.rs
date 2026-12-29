//! The encrypted manifest pins the order, exact length and ciphertext digest
//! of every immutable page. Only changed pages get new names.
use crate::{
    Entry, Error, Result,
    catalog::{
        CatalogSize, DICT_ROWS, Dictionary, MAX_ENTRIES, MAX_PATH, MAX_SLOTS, validate_path,
    },
    cipher::MAX_OVERHEAD,
    crypto::Keys,
    parallel,
    query::MAX_TAG_BYTES,
    store::Store,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use zeroize::Zeroizing;

const LIMIT: usize = 1024 * 1024;
const TARGET: usize = 256 * 1024;
const MAX_PAGES: usize = 65_536;
const PAGE_REF_BYTES: usize = 32 + 4; // Sealed digest and length.
pub(crate) const MAX_MANIFEST: usize = 8 + MAX_PAGES * PAGE_REF_BYTES;
const DICT: u8 = 0;
const FILES: u8 = 1;

#[derive(Clone, Copy)]
struct Page {
    id: [u8; 32],
    len: usize,
}

struct Leaf {
    page: Page,
    last: Zeroizing<String>,
    dirty: bool,
}

#[derive(Default)]
pub(crate) struct Pages {
    dict: Vec<Page>,
    files: Vec<Leaf>,
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    let (bytes, rest) = input.split_first_chunk::<N>().ok_or(Error::Corrupt)?;
    *input = rest;
    Ok(*bytes)
}

fn number(input: &mut &[u8]) -> Result<usize> {
    Ok(u32::from_le_bytes(take(input)?) as usize)
}

fn text<'a>(input: &mut &'a [u8], max: usize) -> Result<&'a str> {
    let len = u16::from_le_bytes(take(input)?) as usize;
    if len > max {
        return Err(Error::Corrupt);
    }
    std::str::from_utf8(input.split_off(..len).ok_or(Error::Corrupt)?).map_err(|_| Error::Corrupt)
}

impl Entry {
    fn encoded_len(&self) -> usize {
        let tags = self.tags.encoded().len();
        32 + 8 + 1 + 12 * usize::from(self.modified.is_some()) + 2 + self.path.len() + 2 + tags
    }
}

fn read_file(bytes: &mut &[u8], dict: &Dictionary, budget: &mut CatalogSize) -> Result<Entry> {
    let id = take(bytes)?;
    let size = u64::from_le_bytes(take(bytes)?);
    let modified = match take::<1>(bytes)?[0] {
        0 => None,
        1 => {
            let seconds = i64::from_le_bytes(take(bytes)?);
            let nanos = number(bytes)?;
            if nanos >= 1_000_000_000 {
                return Err(Error::Corrupt);
            }
            Some(i128::from(seconds) * 1_000_000_000 + nanos as i128)
        }
        _ => return Err(Error::Corrupt),
    };
    let path = text(bytes, MAX_PATH)?;
    validate_path(path).map_err(|_| Error::Corrupt)?;
    let count = u16::from_le_bytes(take(bytes)?);
    budget.include(path, count as usize)?;
    let tags = crate::tag_ids::TagIds::read(bytes, count, dict)?;
    Ok(Entry {
        id,
        modified,
        size,
        path: path.into(),
        tags,
    })
}

fn put_text(buf: &mut Vec<u8>, text: &str) {
    buf.extend_from_slice(&(text.len() as u16).to_le_bytes());
    buf.extend_from_slice(text.as_bytes());
}

fn aad(keys: &Keys, kind: u8) -> [u8; 25] {
    let mut context = [0; 25];
    context[..24].copy_from_slice(&keys.prefix[..24]);
    context[24] = kind;
    context
}

impl Page {
    fn save(store: &impl Store, keys: &Keys, kind: u8, data: Zeroizing<Vec<u8>>) -> Result<Self> {
        if data.is_empty() || data.len() > LIMIT {
            return Err(Error::TooLarge);
        }
        let bytes = keys.page.encrypt(&aad(keys, kind), data)?;
        let id = Sha256::digest(&bytes).into();
        store.create(&hex::encode(id), &bytes)?;
        Ok(Self {
            id,
            len: bytes.len(),
        })
    }

    fn read(&self, store: &dyn Store) -> Result<Vec<u8>> {
        let data = store.read(&hex::encode(self.id), self.len)?;
        if data.len() != self.len || Sha256::digest(&data)[..] != self.id {
            return Err(Error::Corrupt);
        }
        Ok(data)
    }
}

impl Pages {
    fn all(&self) -> impl Iterator<Item = &Page> {
        self.dict
            .iter()
            .chain(self.files.iter().map(|leaf| &leaf.page))
    }

    pub(crate) fn ids(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.all().map(|p| p.id)
    }

    pub(crate) fn verify(&self, store: &impl Store) -> Result<()> {
        let pages: Vec<_> = self.all().collect();
        parallel::read(
            store,
            0..pages.len() as u64,
            parallel::PAGE_WORKERS,
            |s, i| pages[i as usize].read(s).map(drop),
            |()| Ok(()),
        )
    }

    pub(crate) fn open(
        store: &impl Store,
        keys: &Keys,
        mut input: &[u8],
    ) -> Result<(Self, Dictionary, Vec<Entry>, CatalogSize)> {
        let slots = number(&mut input)?;
        let count = number(&mut input)?;
        let dict_pages = slots.div_ceil(DICT_ROWS);
        let total = input.len() / PAGE_REF_BYTES;
        if slots > MAX_SLOTS || count > MAX_ENTRIES || total > MAX_PAGES {
            return Err(Error::TooLarge);
        }
        if !input.len().is_multiple_of(PAGE_REF_BYTES)
            || total < dict_pages
            || total - dict_pages > count
            || (count == 0 && slots != 0)
            || (count > 0 && total == dict_pages)
        {
            return Err(Error::Corrupt);
        }
        // Check the entire authenticated manifest before issuing any page reads.
        let mut refs = Vec::with_capacity(total);
        let mut seen = HashSet::with_capacity(total);
        let overhead = keys.page.id().overhead();
        for _ in 0..total {
            let page = Page {
                id: take(&mut input)?,
                len: number(&mut input)?,
            };
            if !seen.insert(page.id) || page.len <= overhead || page.len > LIMIT + overhead {
                return Err(Error::Corrupt);
            }
            refs.push(page);
        }
        drop(seen);

        let mut pages = Self::default();
        let mut dict = Dictionary::new();
        let mut files = Vec::with_capacity(count.min(16_384));
        let mut size = CatalogSize::default();
        // Only encrypted bytes cross worker boundaries. Decrypt and decode
        // in manifest order so every file sees a complete dictionary.
        parallel::read(
            store,
            0..total as u64,
            parallel::PAGE_WORKERS,
            |s, i| {
                let page = refs[i as usize];
                Ok((page, page.read(s)?))
            },
            |(page, data)| {
                let kind = if pages.dict.len() < dict_pages {
                    DICT
                } else {
                    FILES
                };
                let plain = keys.page.decrypt(&aad(keys, kind), data)?;
                let mut bytes = &plain[..];
                if kind == DICT {
                    for _ in 0..DICT_ROWS.min(slots - dict.len()) {
                        dict.load(text(&mut bytes, MAX_TAG_BYTES)?)?;
                    }
                    if !bytes.is_empty() {
                        return Err(Error::Corrupt);
                    }
                    pages.dict.push(page);
                } else {
                    while !bytes.is_empty() {
                        if files.len() >= count {
                            return Err(Error::Corrupt);
                        }
                        files.push(read_file(&mut bytes, &dict, &mut size)?);
                    }
                    pages.push_leaf(page, files.last().ok_or(Error::Corrupt)?);
                }
                Ok(())
            },
        )?;
        if files.len() != count {
            return Err(Error::Corrupt);
        }
        Ok((pages, dict, files, size))
    }

    fn push_leaf(&mut self, page: Page, last: &Entry) {
        self.files.push(Leaf {
            page,
            last: Zeroizing::new(last.path.clone()),
            dirty: false,
        });
    }

    // Keep the existing upper path boundaries through the transaction. Mark
    // both ends of a rename, even when the destination was previously vacant.
    pub(crate) fn mark(&mut self, path: &str) {
        if !self.files.is_empty() {
            let i = self
                .files
                .partition_point(|leaf| leaf.last.as_str() < path)
                .min(self.files.len() - 1);
            self.files[i].dirty = true;
        }
    }

    pub(crate) fn write_dictionary(
        &mut self,
        store: &impl Store,
        keys: &Keys,
        dict: &Dictionary,
        dirty: &HashSet<usize>,
    ) -> Result<()> {
        let blocks = dict.len().div_ceil(DICT_ROWS);
        self.dict.truncate(blocks);
        for i in 0..blocks {
            if i < self.dict.len() && !dirty.contains(&i) {
                continue;
            }
            let range = i * DICT_ROWS..((i + 1) * DICT_ROWS).min(dict.len());
            let size: usize = range
                .clone()
                .map(|i| 2 + dict.name(i as u32).map_or(0, str::len))
                .sum();
            let mut bytes = Zeroizing::new(Vec::with_capacity(size + MAX_OVERHEAD));
            for id in range {
                put_text(&mut bytes, dict.name(id as u32).unwrap_or(""));
            }
            let page = Page::save(store, keys, DICT, bytes)?;
            if i == self.dict.len() {
                self.dict.push(page)
            } else {
                self.dict[i] = page
            }
        }
        Ok(())
    }

    pub(crate) fn write_files(
        &mut self,
        store: &impl Store,
        keys: &Keys,
        mut rest: &[Entry],
    ) -> Result<()> {
        let old = std::mem::take(&mut self.files);
        let count = old.len();
        for (i, leaf) in old.into_iter().enumerate() {
            let end = if i + 1 == count {
                rest.len()
            } else {
                rest.partition_point(|e| e.path() <= leaf.last.as_str())
            };
            if leaf.dirty {
                self.pack(store, keys, &rest[..end])?;
            } else {
                self.files.push(leaf);
            }
            rest = &rest[end..];
        }
        self.pack(store, keys, rest)
    }

    fn pack(&mut self, store: &impl Store, keys: &Keys, mut files: &[Entry]) -> Result<()> {
        // Leave room for a growing row. A change to the first page must
        // never shift the boundary of every subsequent page.
        let size: u64 = files.iter().map(|f| f.encoded_len() as u64).sum();
        let limit = if size <= (2 * TARGET) as u64 {
            2 * TARGET
        } else {
            TARGET
        };
        while !files.is_empty() {
            let mut n = 1;
            let mut len = files[0].encoded_len();
            while n < files.len() && len + files[n].encoded_len() <= limit {
                len += files[n].encoded_len();
                n += 1;
            }
            let mut data = Zeroizing::new(Vec::with_capacity(len + MAX_OVERHEAD));
            for file in &files[..n] {
                data.extend_from_slice(&file.id);
                data.extend_from_slice(&file.size.to_le_bytes());
                data.push(u8::from(file.modified.is_some()));
                if let Some(time) = file.modified {
                    let seconds = i64::try_from(time.div_euclid(1_000_000_000))
                        .map_err(|_| Error::TooLarge)?;
                    data.extend_from_slice(&seconds.to_le_bytes());
                    data.extend_from_slice(&(time.rem_euclid(1_000_000_000) as u32).to_le_bytes());
                }
                put_text(&mut data, &file.path);
                data.extend_from_slice(&(file.tags.len() as u16).to_le_bytes());
                data.extend_from_slice(file.tags.encoded());
            }
            let page = Page::save(store, keys, FILES, data)?;
            self.push_leaf(page, &files[n - 1]);
            files = &files[n..];
        }
        Ok(())
    }

    pub(crate) fn metadata(
        &self,
        generation: u64,
        ancestors: &[u8],
        slots: usize,
        count: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let pages = self.dict.len() + self.files.len();
        if pages > MAX_PAGES {
            return Err(Error::TooLarge);
        }
        let mut data = Zeroizing::new(Vec::with_capacity(
            8 + ancestors.len() + 8 + PAGE_REF_BYTES * pages + MAX_OVERHEAD,
        ));
        data.extend_from_slice(&generation.to_le_bytes());
        data.extend_from_slice(ancestors);
        data.extend_from_slice(&(slots as u32).to_le_bytes());
        data.extend_from_slice(&(count as u32).to_le_bytes());
        for page in self.all() {
            data.extend_from_slice(&page.id);
            data.extend_from_slice(&(page.len as u32).to_le_bytes());
        }
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CipherId, store::Revision};
    use std::{cell::RefCell, collections::HashMap};

    #[derive(Default)]
    struct Objects(RefCell<HashMap<String, Vec<u8>>>);
    impl Store for Objects {
        fn head(&self, _: usize) -> Result<(Vec<u8>, Revision)> {
            unreachable!()
        }
        fn create(&self, name: &str, data: &[u8]) -> Result<()> {
            assert!(
                self.0
                    .borrow_mut()
                    .insert(name.into(), data.to_vec())
                    .is_none()
            );
            Ok(())
        }
        fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
            let data = self
                .0
                .borrow()
                .get(name)
                .cloned()
                .ok_or(Error::Unavailable)?;
            assert_eq!(data.len(), limit);
            Ok(data)
        }
    }

    #[test]
    fn concurrent_pages_preserve_order_and_reject_damage() -> Result<()> {
        use std::{sync::Mutex, thread};

        struct Reader {
            data: HashMap<String, Vec<u8>>,
            readers: Mutex<HashSet<thread::ThreadId>>,
        }
        impl Store for Reader {
            fn head(&self, _: usize) -> Result<(Vec<u8>, Revision)> {
                unreachable!()
            }
            fn parallel_reader(&self) -> Option<&(dyn Store + Sync)> {
                Some(self)
            }
            fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
                self.readers.lock().unwrap().insert(thread::current().id());
                let bytes = self.data.get(name).ok_or(Error::Unavailable)?;
                assert_eq!(limit, bytes.len());
                Ok(bytes.clone())
            }
        }

        let keys = Keys::create(b"test fixture", CipherId::Cascade)?;
        let writer = Objects::default();
        let mut manifest = vec![1, 0, 0, 0, 24, 0, 0, 0];
        let mut add = |kind, data| -> Result<()> {
            let page = Page::save(&writer, &keys, kind, Zeroizing::new(data))?;
            manifest.extend_from_slice(&page.id);
            manifest.extend_from_slice(&(page.len as u32).to_le_bytes());
            Ok(())
        };
        add(DICT, b"\x01\0a".to_vec())?;
        for id in 1..=24 {
            let mut row = vec![id; 40];
            row.push(0);
            put_text(&mut row, &format!("{id:02}"));
            row.extend_from_slice(&[1, 0, 0]);
            add(FILES, row)?;
        }
        let mut store = Reader {
            data: writer.0.into_inner(),
            readers: Mutex::default(),
        };
        let mut bad = manifest.clone();
        let end = bad.len();
        bad[end - 4..].fill(255);
        assert!(matches!(
            Pages::open(&store, &keys, &bad),
            Err(Error::Corrupt)
        ));
        assert!(store.readers.lock().unwrap().is_empty());

        let (pages, _, files, _) = Pages::open(&store, &keys, &manifest)?;
        for (i, file) in files.iter().enumerate() {
            assert_eq!(file.path(), format!("{:02}", i + 1));
            assert!(file.tags.iter().eq([0]));
        }
        let check_workers = |store: &mut Reader| {
            let readers = store.readers.get_mut().unwrap();
            if thread::available_parallelism().is_ok_and(|n| n.get() > 1) {
                assert!((2..=parallel::PAGE_WORKERS).contains(&readers.len()));
            }
            readers.clear();
        };
        check_workers(&mut store);
        pages.verify(&store)?;
        check_workers(&mut store);
        let name = hex::encode(pages.files[1].page.id);
        store.data.get_mut(&name).unwrap()[0] ^= 1;
        assert!(matches!(
            Pages::open(&store, &keys, &manifest),
            Err(Error::Corrupt)
        ));
        assert!(matches!(pages.verify(&store), Err(Error::Corrupt)));
        store.data.remove(&name);
        assert!(matches!(
            Pages::open(&store, &keys, &manifest),
            Err(Error::Unavailable)
        ));
        assert!(matches!(pages.verify(&store), Err(Error::Unavailable)));
        Ok(())
    }

    #[test]
    fn authenticated_pages_still_require_valid_canonical_records() -> Result<()> {
        let store = Objects::default();
        let keys = Keys::create(b"public fixture", CipherId::Aes256GcmSiv)?;
        let mut row = vec![9; 40];
        row.push(0);
        put_text(&mut row, "a/b");
        row.extend_from_slice(&2u16.to_le_bytes());
        row.extend_from_slice(&[0, 0]);
        let manifest = |names: &[u8], data: &[u8]| -> Result<Vec<u8>> {
            let mut head = vec![2, 0, 0, 0, 1, 0, 0, 0];
            for (kind, bytes) in [(DICT, names), (FILES, data)] {
                let page = Page::save(&store, &keys, kind, Zeroizing::new(bytes.to_vec()))?;
                head.extend_from_slice(&page.id);
                head.extend_from_slice(&(page.len as u32).to_le_bytes());
            }
            Ok(head)
        };
        let names = b"\x01\0a\x01\0b";
        let valid = manifest(names, &row)?;
        let (_, dict, entries, _) = Pages::open(&store, &keys, &valid)?;
        assert_eq!(dict.name(1), Some("b"));
        assert!(entries[0].tags.iter().eq([0, 1]));
        for cut in 0..valid.len() {
            assert!(Pages::open(&store, &keys, &valid[..cut]).is_err());
        }
        for cut in 1..row.len() {
            assert!(Pages::open(&store, &keys, &manifest(names, &row[..cut])?).is_err());
        }
        for bad in [
            b"\x01\0a\x01\0a".as_slice(),
            b"\x01\0a\0\0",
            b"\x01\0a\x01\0\n",
            b"\x01\0a\x01\0\xff",
            b"\x01\0a\x01\0b\0",
        ] {
            assert!(Pages::open(&store, &keys, &manifest(bad, &row)?).is_err());
        }
        for pair in [[1, 0], [0, 1], [0, 2], [128, 0]] {
            let mut bad = row[..row.len() - 2].to_vec();
            bad.extend_from_slice(&pair);
            assert!(Pages::open(&store, &keys, &manifest(names, &bad)?).is_err());
        }
        let mut bad = row.clone();
        bad[40] = 2;
        assert!(Pages::open(&store, &keys, &manifest(names, &bad)?).is_err());
        let mut bad = row.clone();
        bad[40] = 1;
        bad.splice(41..41, [255; 12]);
        assert!(Pages::open(&store, &keys, &manifest(names, &bad)?).is_err());
        let mut mixed = valid.clone();
        mixed[8..].rotate_left(36);
        assert!(matches!(
            Pages::open(&store, &keys, &mixed),
            Err(Error::Authentication)
        ));
        let mut duplicate = valid.clone();
        duplicate.copy_within(8..44, 44);
        assert!(matches!(
            Pages::open(&store, &keys, &duplicate),
            Err(Error::Corrupt)
        ));
        for i in [0, 4, 40, 76] {
            let mut bad = valid.clone();
            bad[i..i + 4].fill(255);
            assert!(Pages::open(&store, &keys, &bad).is_err());
        }
        row.push(0);
        assert!(Pages::open(&store, &keys, &manifest(names, &row)?).is_err());
        Ok(())
    }
}
