//! A reusable selection over one unlocked catalog.
use std::collections::BTreeMap;

use zeroize::Zeroizing;

use super::Vault;
use crate::{Entry, Query, Result, catalog::Dictionary, query::positions, store::Store};

/// Matching file positions in path order. Borrows the open vault, so the
/// results cannot outlive it or become stale during an edit.
pub struct Selection<'a> {
    files: &'a [Entry],
    dict: &'a Dictionary,
    bits: Zeroizing<Vec<u64>>,
}

impl<S: Store> Vault<S> {
    /// Evaluate a filter once for paging and counting without storage requests.
    /// The selection costs one bit per catalog entry, rounded up to whole words.
    pub fn select(&self, query: &Query) -> Result<Selection<'_>> {
        let state = self.state()?;
        Ok(Selection {
            files: &state.files,
            dict: &state.dict,
            bits: state
                .index
                .bitmap(query, &state.files, |name| state.dict.resolve(name)),
        })
    }
}

impl<'a> Selection<'a> {
    /// Number of files matching the complete filter.
    pub fn len(&self) -> usize {
        self.bits
            .iter()
            .map(|word| word.count_ones() as usize)
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.bits.iter().all(|&word| word == 0)
    }

    /// Skip `offset` matches, then yield at most `limit` files in exact path order.
    pub fn page(&self, mut offset: usize, limit: usize) -> impl Iterator<Item = &'a Entry> + '_ {
        // Skip entire words without visiting the earlier matching files.
        let mut block = 0;
        while offset > 0 && block < self.bits.len() {
            let count = self.bits[block].count_ones() as usize;
            if offset < count {
                break;
            }
            offset -= count;
            block += 1;
        }
        (block..self.bits.len())
            .flat_map(move |i| positions(i, self.bits[i]))
            .skip(offset)
            .take(limit)
            .map(|i| &self.files[i])
    }

    /// Count labels starting with `prefix` across all matched files. An empty
    /// prefix includes every tag in the selection. Zero counts are omitted.
    pub fn tag_counts(&self, prefix: &str) -> BTreeMap<&'a str, usize> {
        // Count numeric memberships directly, avoiding one path lookup and
        // sorted string list per file. Every tag appears at most once per file.
        let mut counts = Zeroizing::new(vec![0u32; self.dict.len()]);
        for entry in self.page(0, usize::MAX) {
            for id in entry.tags.iter() {
                counts[id as usize] += 1;
            }
        }
        self.dict
            .names()
            .filter_map(|(name, id)| {
                let n = counts[id as usize];
                (n > 0 && name.starts_with(prefix)).then_some((name, n as usize))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Filter, query::Index};

    #[test]
    fn pages_and_filtered_counts_across_empty_and_partial_bitmap_words() -> Result<()> {
        let mut dict = Dictionary::new();
        for label in ["hit", "odd", "", "subject:cat", "subject:unused"] {
            dict.load(label)?;
        }
        let files: Vec<_> = (0..203u8)
            .map(|i| {
                let mut tags = vec![];
                if !(64..128).contains(&i) && i % 3 == 0 {
                    tags.push(0);
                    tags.push(3);
                } else {
                    tags.push(4);
                }
                if i % 2 == 1 {
                    tags.insert(usize::from(tags[0] == 0), 1);
                }
                Entry {
                    id: [i; 32],
                    size: i.into(),
                    path: format!("{i:03}"),
                    modified: None,
                    tags: crate::tag_ids::TagIds::new(&tags),
                }
            })
            .collect();
        let index = Index::build(&files, dict.len())?;
        for tag in ["hit", "odd", "missing"] {
            let query = Query::from_filter(Filter::Tag(tag))?;
            let expected: Vec<_> = index
                .search(&query, &files, |key| dict.resolve(key))
                .map(Entry::size)
                .collect();
            let selection = Selection {
                files: &files,
                dict: &dict,
                bits: index.bitmap(&query, &files, |key| dict.resolve(key)),
            };
            assert_eq!(selection.len(), expected.len());
            assert_eq!(selection.is_empty(), expected.is_empty());
            for offset in (0..=expected.len()).chain([usize::MAX]) {
                for limit in [0, 3, 64, usize::MAX] {
                    assert!(
                        selection.page(offset, limit).map(Entry::size).eq(expected
                            .iter()
                            .copied()
                            .skip(offset)
                            .take(limit))
                    );
                }
            }
            if tag == "hit" {
                let counts = selection.tag_counts("");
                assert_eq!(counts.len(), 3);
                assert_eq!(
                    counts["odd"],
                    expected.iter().filter(|&&n| n % 2 == 1).count()
                );
                assert_eq!(
                    selection.tag_counts("subject:"),
                    BTreeMap::from([("subject:cat", expected.len())])
                );
            }
            if tag == "missing" {
                assert!(selection.tag_counts("").is_empty());
            }
        }
        Ok(())
    }
}
