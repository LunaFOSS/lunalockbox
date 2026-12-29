use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{Predicate, Query, Term};
use crate::tag_ids::TagIds;
use crate::{
    Entry, Error, Result,
    catalog::{MAX_ENTRIES, MAX_SLOTS},
};

/// Derived from the authenticated rows. File positions belong to this ordering
/// only, so an insertion, deletion or rename requires a rebuild.
pub(crate) struct Index {
    lists: Vec<Posting>,
    words: usize,
}

#[derive(ZeroizeOnDrop)]
enum Posting {
    Sparse(Vec<u32>),
    Dense { bits: Box<[u64]>, count: usize },
}

pub(crate) fn positions(block: usize, mut word: u64) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        if word == 0 {
            return None;
        }
        let bit = word.trailing_zeros() as usize;
        word &= word - 1;
        Some(block * 64 + bit)
    })
}

fn mark(bits: &mut [u64], file: usize) {
    bits[file / 64] |= 1 << (file % 64);
}

fn expand(bits: &mut [u64], ids: &[u32]) {
    bits.fill(0);
    for &id in ids {
        mark(bits, id as usize);
    }
}

// Vec growth can release the old allocation without wiping it.
fn resize_sparse(ids: &mut Vec<u32>, capacity: usize) {
    let mut next = Vec::with_capacity(capacity);
    next.extend_from_slice(ids);
    std::mem::replace(ids, next).zeroize();
}

impl Posting {
    fn update(&mut self, file: usize, add: bool, words: usize) {
        match self {
            Self::Sparse(ids) => {
                let position = ids.partition_point(|&id| id < file as u32);
                if !add {
                    ids.remove(position);
                    if ids.len() <= ids.capacity() / 4 {
                        resize_sparse(ids, ids.len());
                    }
                } else if ids.len() + 1 >= 2 * words {
                    // Two u32 positions cost one bitmap word.
                    let mut bits = vec![0; words].into_boxed_slice();
                    expand(&mut bits, ids);
                    mark(&mut bits, file);
                    *self = Self::Dense {
                        bits,
                        count: ids.len() + 1,
                    };
                } else {
                    if ids.len() == ids.capacity() {
                        resize_sparse(ids, (2 * ids.len()).clamp(1, 2 * words));
                    }
                    ids.insert(position, file as u32);
                }
            }
            Self::Dense { bits, count } => {
                if add {
                    mark(bits, file);
                    *count += 1;
                } else {
                    bits[file / 64] &= !(1 << (file % 64));
                    *count -= 1;
                    // Leave room between thresholds to avoid repeated conversions.
                    if *count <= words {
                        let mut ids = Vec::with_capacity(*count);
                        for (block, &word) in bits.iter().enumerate() {
                            ids.extend(positions(block, word).map(|id| id as u32));
                        }
                        *self = Self::Sparse(ids);
                    }
                }
            }
        }
    }
}

impl Index {
    /// Count first to allocate exactly once per live tag. The catalog bounds
    /// the vocabulary and validates each file's sorted, distinct tag IDs.
    pub(crate) fn build(files: &[Entry], vocabulary: usize) -> Result<Self> {
        if files.len() > MAX_ENTRIES || vocabulary > MAX_SLOTS {
            return Err(Error::TooLarge);
        }
        let words = files.len().div_ceil(64);
        let mut counts = Zeroizing::new(vec![0u32; vocabulary]);
        for file in files {
            for id in file.tags.iter() {
                *counts.get_mut(id as usize).ok_or(Error::Corrupt)? += 1;
            }
        }
        let mut lists: Vec<_> = counts
            .iter()
            .map(|&count| {
                let count = count as usize;
                if count == 0 || count < 2 * words {
                    Posting::Sparse(Vec::with_capacity(count))
                } else {
                    Posting::Dense {
                        bits: vec![0; words].into_boxed_slice(),
                        count,
                    }
                }
            })
            .collect();
        for (file, entry) in files.iter().enumerate() {
            for id in entry.tags.iter() {
                match &mut lists[id as usize] {
                    Posting::Sparse(ids) => ids.push(file as u32),
                    Posting::Dense { bits, .. } => mark(bits, file),
                }
            }
        }
        Ok(Self { lists, words })
    }

    pub(crate) fn count(&self, tag: u32) -> usize {
        match self.lists.get(tag as usize) {
            Some(Posting::Sparse(ids)) => ids.len(),
            Some(Posting::Dense { count, .. }) => *count,
            None => 0,
        }
    }

    // Both sets use the same ID space. The caller retires unused IDs only
    // after applying every change in the batch.
    pub(crate) fn update(
        &mut self,
        file: usize,
        before: &TagIds,
        after: &TagIds,
        vocabulary: usize,
    ) {
        if vocabulary > self.lists.len() {
            self.lists
                .resize_with(vocabulary, || Posting::Sparse(Vec::new()));
        }
        // Merge the sorted sets, skipping all unchanged memberships.
        let mut change = |id: u32, add| self.lists[id as usize].update(file, add, self.words);
        let mut previous = before.iter().peekable();
        for id in after.iter() {
            while let Some(old) = previous.next_if(|&old| old < id) {
                change(old, false);
            }
            if previous.next_if_eq(&id).is_none() {
                change(id, true);
            }
        }
        for old in previous {
            change(old, false);
        }
    }

    pub(crate) fn bitmap(
        &self,
        query: &Query,
        files: &[Entry],
        resolve: impl Fn(&str) -> Option<u32>,
    ) -> Zeroizing<Vec<u64>> {
        let mut result = Zeroizing::new(vec![0; self.words]);
        self.evaluate(query, files, &resolve, &mut result);
        result
    }

    pub(crate) fn search<'a>(
        &'a self,
        query: &Query,
        files: &'a [Entry],
        resolve: impl Fn(&str) -> Option<u32>,
    ) -> impl Iterator<Item = &'a Entry> + 'a {
        let result = self.bitmap(query, files, resolve);
        (0..result.len())
            .flat_map(move |block| positions(block, result[block]))
            .map(|file| &files[file])
    }

    // Reuse two bitmaps per level of the depth-limited query. Apply indexed
    // terms first so extension and size filters visit only remaining rows.
    fn evaluate(
        &self,
        query: &Query,
        files: &[Entry],
        resolve: &impl Fn(&str) -> Option<u32>,
        result: &mut [u64],
    ) {
        result.fill(0);
        let mut hits = Zeroizing::new(vec![0; self.words]);
        let mut scratch = Zeroizing::new(vec![0; self.words]);
        let indexed =
            |term: &&Term| matches!(term.predicate, Predicate::Group(_) | Predicate::Tag(_));
        for terms in &query.alternatives {
            hits.fill(u64::MAX);
            if !files.len().is_multiple_of(64) {
                hits[self.words - 1] = (1 << (files.len() % 64)) - 1;
            }
            for term in terms
                .iter()
                .filter(indexed)
                .chain(terms.iter().filter(|t| !indexed(t)))
            {
                let bits = match &term.predicate {
                    Predicate::Tag(tag) => {
                        match resolve(tag).and_then(|id| self.lists.get(id as usize)) {
                            Some(Posting::Dense { bits, .. }) => &bits[..],
                            Some(Posting::Sparse(ids)) => {
                                expand(&mut scratch, ids);
                                &scratch[..]
                            }
                            None if term.negated => continue,
                            None => {
                                hits.fill(0);
                                break;
                            }
                        }
                    }
                    Predicate::Group(group) => {
                        self.evaluate(group, files, resolve, &mut scratch);
                        &scratch[..]
                    }
                    predicate => {
                        for (block, word) in hits.iter_mut().enumerate() {
                            for id in positions(block, *word) {
                                let file = &files[id];
                                if predicate.matches(
                                    file.path(),
                                    file.size(),
                                    &[],
                                    file.modified_nanos(),
                                ) == term.negated
                                {
                                    *word &= !(1 << (id % 64));
                                }
                            }
                        }
                        continue;
                    }
                };
                let invert = if term.negated { u64::MAX } else { 0 };
                for (word, &mask) in hits.iter_mut().zip(bits) {
                    *word &= mask ^ invert;
                }
            }
            for (out, word) in result.iter_mut().zip(hits.iter()) {
                *out |= word;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ID order deliberately differs from lexical order.
    const TAGS: [&str; 5] = ["snow", "ice", "OR", "ext:pdf", "new"];

    fn rows(n: usize) -> Vec<Entry> {
        (0..n)
            .map(|i| {
                let ext = if i % 3 == 0 { "JpG" } else { "pdf" };
                Entry {
                    id: [i as u8; 32],
                    path: format!("dir/{i:03}.{ext}"),
                    size: i as u64,
                    modified: (i % 2 == 0).then_some((i as i128 - 64) * super::super::DAY),
                    tags: TagIds::new(
                        &[2, 3, 63, 127]
                            .into_iter()
                            .enumerate()
                            .filter_map(|(id, m)| (i % m == 0).then_some(id as u32))
                            .collect::<Vec<_>>(),
                    ),
                }
            })
            .collect()
    }

    fn compare(index: &Index, files: &[Entry]) {
        let resolve = |name: &str| TAGS.iter().position(|&t| t == name).map(|i| i as u32);
        for tag in 0..TAGS.len() as u32 {
            let count = files
                .iter()
                .filter(|f| f.tags.iter().any(|id| id == tag))
                .count();
            assert_eq!(index.count(tag), count);
        }
        for text in [
            "snow",
            "tag:OR",
            "-tag:ext:pdf",
            "missing | new",
            "-missing",
            "(snow | ice) -tag:OR",
            "-(missing | -(ice new))",
            "size:>=63 (snow | tag:OR) -ext:jpg",
            "ext:pdf tag:ext:pdf | ext:jpg -new | size:>126",
            "new | -(ice (snow | -size:0))",
            r#"name="064.pdf" | (folder="dir" modified:<1970-01-01)"#,
            r#"(modified:>=1970-01-01 ext="Jpg") -name="066.JpG""#,
        ] {
            let q = Query::parse(text).unwrap();
            let expected = files.iter().filter(|f| {
                let mut tags: Vec<_> = f.tags.iter().map(|t| TAGS[t as usize].to_owned()).collect();
                tags.sort_unstable();
                q.matches_with_modified(f.path(), f.size(), &tags, f.modified())
            });
            let actual = index.search(&q, files, resolve);
            assert!(
                actual.map(Entry::path).eq(expected.map(Entry::path)),
                "{text}"
            );
        }
    }

    #[test]
    fn exact_order_and_membership_across_word_boundaries() {
        for n in [0, 1, 63, 64, 65, 130] {
            let files = rows(n);
            compare(&Index::build(&files, 4).unwrap(), &files);
        }
        assert!(matches!(Index::build(&rows(1), 3), Err(Error::Corrupt)));
        assert!(matches!(
            Index::build(&[], MAX_SLOTS + 1),
            Err(Error::TooLarge)
        ));
    }

    #[test]
    fn incremental_growth_promotion_and_demotion_match_scan() {
        let mut files = rows(130);
        let mut index = Index::build(&files, 4).unwrap();
        for add in [true, false] {
            for i in [129, 0, 10, 64, 1, 128, 66, 63] {
                let before = &files[i].tags;
                let mut after: Vec<_> = before.iter().collect();
                if add {
                    after.push(4);
                } else {
                    after.pop();
                }
                let after = TagIds::new(&after);
                index.update(i, before, &after, 5);
                files[i].tags = after;
                compare(&index, &files);
            }
            assert_eq!(matches!(index.lists[4], Posting::Dense { .. }), add);
        }
        index.update(0, &files[0].tags, &TagIds::new(&[1, 4]), 5);
        files[0].tags = TagIds::new(&[1, 4]);
        compare(&index, &files);
    }
}
