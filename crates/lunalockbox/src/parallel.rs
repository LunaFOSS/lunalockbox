//! Read independent immutable objects with one ordered consumer per call.
use std::{ops::Range, sync::mpsc::sync_channel, thread};

use crate::{Error, Result, store::Store};

// Metadata workers handle ciphertext only. Chunk workers also hold plaintext
// and may need locked memory for per-record keys.
pub(crate) const PAGE_WORKERS: usize = 16;
pub(crate) const CHUNK_WORKERS: usize = 4;

fn worker_count(objects: u64, limit: usize) -> usize {
    if objects < 4 {
        return 1;
    }
    let cap = objects.min(limit as u64) as usize;
    thread::available_parallelism().map_or(1, |n| n.get().min(cap))
}

pub(crate) fn read<T: Send>(
    store: &impl Store,
    indices: Range<u64>,
    limit: usize,
    fetch: impl Fn(&dyn Store, u64) -> Result<T> + Sync,
    mut consume: impl FnMut(T) -> Result<()>,
) -> Result<()> {
    let workers = worker_count(indices.end - indices.start, limit);
    if workers > 1
        && let Some(reader) = store.parallel_reader()
    {
        return read_ordered(indices, workers, |i| fetch(reader, i), consume);
    }
    for i in indices {
        consume(fetch(store, i)?)?;
    }
    Ok(())
}

fn read_ordered<T: Send>(
    indices: Range<u64>,
    workers: usize,
    read: impl Fn(u64) -> Result<T> + Sync,
    mut consume: impl FnMut(T) -> Result<()>,
) -> Result<()> {
    debug_assert!((2..=PAGE_WORKERS).contains(&workers));
    debug_assert!(indices.end - indices.start >= workers as u64);
    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        // A rendezvous per worker bounds read-ahead to one object each. Drop
        // all receivers before joining, including on spawn, read or write errors.
        let mut result = (|| {
            let mut receivers = Vec::with_capacity(workers);
            for lane in 0..workers {
                let (tx, rx) = sync_channel(0);
                let read = &read;
                let range = indices.start + lane as u64..indices.end;
                handles.push(thread::Builder::new().spawn_scoped(scope, move || {
                    for index in range.step_by(workers) {
                        let block = read(index);
                        let failed = block.is_err();
                        if tx.send(block).is_err() || failed {
                            break;
                        }
                    }
                })?);
                receivers.push(rx);
            }
            // Each worker reads every nth object. Receive in the same rotation
            // so a later object can never jump ahead of a failed earlier one.
            for (_, rx) in indices.zip(receivers.iter().cycle()) {
                let block = rx.recv().map_err(|_| Error::Unavailable)??;
                consume(block)?;
            }
            Ok(())
        })();
        for handle in handles {
            if handle.join().is_err() {
                result = Err(Error::Unavailable);
            }
        }
        result
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    #[test]
    fn short_ranges_stay_serial_and_worker_count_is_capped() {
        for limit in [CHUNK_WORKERS, PAGE_WORKERS] {
            assert_eq!(worker_count(0, limit), 1);
            assert_eq!(worker_count(3, limit), 1);
            assert!((1..=4).contains(&worker_count(4, limit)));
            assert!((1..=limit).contains(&worker_count(u64::MAX, limit)));
        }
    }

    #[test]
    fn nonzero_ranges_arrive_in_order_with_bounded_read_ahead() -> Result<()> {
        for workers in 2..=PAGE_WORKERS {
            let consumed = AtomicUsize::new(0);
            let mut seen = Vec::new();
            read_ordered(
                11..34,
                workers,
                |i| {
                    // At most one chunk per worker and one at the consumer.
                    assert!(i as usize - 11 <= consumed.load(SeqCst) + workers);
                    Ok(i as u8)
                },
                |block| {
                    seen.push(block);
                    consumed.fetch_add(1, SeqCst);
                    Ok(())
                },
            )?;
            assert_eq!(seen, (11..34).collect::<Vec<u8>>());
        }
        Ok(())
    }

    #[test]
    fn failed_reads_and_writes_release_blocked_senders() {
        for fail_read in [true, false] {
            let reads = AtomicUsize::new(0);
            let mut seen = Vec::new();
            let result = read_ordered(
                0..1000,
                4,
                |i| {
                    reads.fetch_add(1, SeqCst);
                    if fail_read && i == 2 {
                        return Err(Error::Authentication);
                    }
                    Ok(i as u8)
                },
                |block| {
                    if block == 2 {
                        return Err(Error::Unavailable);
                    }
                    seen.push(block);
                    Ok(())
                },
            );
            assert!(matches!(
                (fail_read, result),
                (true, Err(Error::Authentication)) | (false, Err(Error::Unavailable))
            ));
            assert_eq!(seen, [0, 1]);
            assert!(reads.load(SeqCst) <= 7);
        }
    }

    #[test]
    fn worker_panics_fail_the_operation_and_join_all_workers() {
        let result = read_ordered(0..8, 4, |_| panic!("worker stopped"), |()| Ok(()));
        assert!(matches!(result, Err(Error::Unavailable)));
    }
}
