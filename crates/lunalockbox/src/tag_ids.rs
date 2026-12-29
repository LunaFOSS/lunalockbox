//! The in-memory representation of a file's tag set is its canonical page encoding.
//! Only validated, strictly increasing, bounded IDs can enter the catalog.
use crate::{
    Error, Result,
    catalog::{Dictionary, MAX_SLOTS},
};
use zeroize::Zeroize;

#[derive(Clone, Default, PartialEq, Eq, Zeroize, zeroize::ZeroizeOnDrop)]
pub(crate) struct TagIds {
    encoded: Box<[u8]>,
    count: u16,
}

impl TagIds {
    // Dictionary operations have already sorted, deduplicated and bounded these IDs.
    pub(crate) fn new(ids: &[u32]) -> Self {
        let count = u16::try_from(ids.len()).expect("validated tag count");
        let bytes = gaps(ids)
            .map(|g| (32 - g.leading_zeros()).max(1).div_ceil(7) as usize)
            .sum();
        let mut encoded = Vec::with_capacity(bytes);
        for gap in gaps(ids) {
            put_gap(&mut encoded, gap);
        }
        Self {
            encoded: encoded.into_boxed_slice(),
            count,
        }
    }

    pub(crate) fn read(input: &mut &[u8], count: u16, dict: &Dictionary) -> Result<Self> {
        if count as usize > dict.len() || count as usize > input.len() {
            return Err(Error::Corrupt);
        }
        let original = *input;
        let mut base = 0;
        for _ in 0..count {
            let id = base + read_gap(input)?;
            dict.name(id).ok_or(Error::Corrupt)?;
            base = id + 1;
        }
        Ok(Self {
            encoded: original[..original.len() - input.len()].into(),
            count,
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.count as usize
    }
    pub(crate) fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    pub(crate) fn iter(&self) -> impl ExactSizeIterator<Item = u32> + '_ {
        let mut bytes = self.encoded();
        let mut base = 0;
        (0..self.count).map(move |_| {
            let id = base + read_gap(&mut bytes).expect("validated tag gap");
            base = id + 1;
            id
        })
    }
}

// Sorted IDs are encoded as unsigned LEB128 gaps. The first base is zero,
// later bases are the previous ID + 1. Reject non-minimal or oversized gaps.
fn gaps(tags: &[u32]) -> impl Iterator<Item = u32> + '_ {
    let mut base = 0;
    tags.iter().map(move |&id| {
        let gap = id - base;
        base = id + 1;
        gap
    })
}

fn put_gap(out: &mut Vec<u8>, mut gap: u32) {
    while gap >= 128 {
        out.push(gap as u8 | 128);
        gap >>= 7;
    }
    out.push(gap as u8);
}

fn read_gap(bytes: &mut &[u8]) -> Result<u32> {
    let mut value = 0;
    for shift in [0, 7, 14, 21] {
        let byte = *bytes.split_off_first().ok_or(Error::Corrupt)?;
        value |= u32::from(byte & 127) << shift;
        if byte < 128 {
            if (shift > 0 && byte == 0) || value as usize >= MAX_SLOTS {
                return Err(Error::Corrupt);
            }
            return Ok(value);
        }
    }
    Err(Error::Corrupt)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gaps_are_bounded_and_canonical() -> Result<()> {
        for gap in [
            0,
            1,
            127,
            128,
            16_383,
            16_384,
            2_097_152,
            MAX_SLOTS as u32 - 1,
        ] {
            let mut encoded = Vec::new();
            put_gap(&mut encoded, gap);
            let mut bytes = &encoded[..];
            assert_eq!(read_gap(&mut bytes)?, gap);
            assert!(bytes.is_empty());
        }
        for bad in [&[128, 0][..], &[128, 128, 128, 2], &[255; 4], &[128]] {
            assert!(read_gap(&mut &bad[..]).is_err());
        }
        Ok(())
    }
}
