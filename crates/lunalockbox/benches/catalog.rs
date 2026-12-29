//! Measure metadata operations without payload I/O. Run with cargo bench --bench catalog.
#![forbid(unsafe_code)]

#[cfg(not(unix))]
fn main() {
    eprintln!("The local storage benchmark requires Unix.");
}

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use lunalockbox::{Edit, Import, Query, Vault, store::Local};
    use std::{fs, hint::black_box, io, time::Instant};
    use tempfile::tempdir_in;

    // Keep cargo test --all-targets free of benchmark writes.
    if !std::env::args_os().any(|arg| arg == "--bench") {
        return Ok(());
    }
    const ROUNDS: usize = 3;
    const REPEATS: usize = 10;
    const PASSWORD: &[u8] = b"public benchmark only";
    let base = std::env::var_os("LLB_BENCH_DIR").unwrap_or_else(|| ".".into());
    let artists: Vec<_> = (0..1_000).map(|n| format!("artist:{n:03}")).collect();
    let query = Query::parse("subject:landscape -status:draft")?;
    let report = |round: &str, size, bytes, [add, open, search, counts, edit]: [f64; 5]| {
        println!(
            "{round:5} {size:7} {bytes:13} {add:10.1} {open:9.1} {search:10.3} {counts:10.3} {edit:10.1}"
        );
    };
    println!("Empty files, one warm-up then {ROUNDS} measured rounds per size");
    println!(
        "Search and counts average {REPEATS} calls each. One edit batch changes 10% of files."
    );
    println!("round   files    head bytes     add ms   open ms  search ms  counts ms    edit ms");
    for size in [10_000_usize, 100_000] {
        // The multiplier is coprime to both sizes. Exercise unsorted imports
        // without including path or tag generation in the timed operations.
        let entries: Vec<_> = (0..size)
            .map(|i| {
                let path = format!("photos/{:06}.jpg", i * 7919 % size);
                let subject = ["subject:landscape", "subject:portrait"][i % 2];
                let status = if i.is_multiple_of(5) {
                    "status:draft"
                } else {
                    "status:ready"
                };
                (path, [artists[i % artists.len()].as_str(), subject, status])
            })
            .collect();
        let mut rows = Vec::with_capacity(ROUNDS);
        let mut bytes = 0;
        for round in 0..=ROUNDS {
            let trial = tempdir_in(&base)?;
            let dir = trial.path().join("vault");
            let mut vault = Vault::create(Local::create(&dir)?, PASSWORD)?;
            let start = Instant::now();
            vault.add_many(entries.iter().map(|(path, tags)| Import {
                modified: None,
                path,
                tags,
                size: 0,
                open: || Ok(io::empty()),
            }))?;
            let add = start.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(vault.checkpoint()?.generation(), 2);
            bytes = fs::metadata(dir.join(lunalockbox::store::HEAD))?.len();
            drop(vault);

            let start = Instant::now();
            let mut vault = Vault::open(Local::open(&dir)?, PASSWORD, None)?;
            let open = start.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(vault.files()?.len(), size);
            let start = Instant::now();
            for _ in 0..REPEATS {
                assert_eq!(vault.search(black_box(&query))?.count(), size * 2 / 5);
            }
            let search = start.elapsed().as_secs_f64() * 1000.0 / REPEATS as f64;
            let start = Instant::now();
            for _ in 0..REPEATS {
                let counts = vault.tag_counts(black_box(""))?;
                assert_eq!(counts.len(), artists.len() + 4);
                assert_eq!(counts["artist:000"], size / artists.len());
                assert_eq!(counts["subject:landscape"], size / 2);
                assert_eq!(counts["status:draft"], size / 5);
            }
            let counts = start.elapsed().as_secs_f64() * 1000.0 / REPEATS as f64;

            // Every tenth entry is a draft landscape. Remove only the status tag.
            let start = Instant::now();
            vault.edit_many(
                entries
                    .iter()
                    .step_by(10)
                    .map(|(path, tags)| Edit::SetTags {
                        path,
                        tags: &tags[..2],
                    }),
            )?;
            let edit = start.elapsed().as_secs_f64() * 1000.0;
            let edited = vault.checkpoint()?;
            assert_eq!(edited.generation(), 3);
            drop(vault);
            let vault = Vault::open(Local::open(&dir)?, PASSWORD, Some(edited))?;
            assert_eq!(vault.files()?.len(), size);
            assert_eq!(vault.search(&query)?.count(), size / 2);
            assert_eq!(vault.tag_counts("status:")?["status:draft"], size / 10);
            if round > 0 {
                let row = [add, open, search, counts, edit];
                report(&round.to_string(), size, bytes, row);
                rows.push(row);
            }
        }
        let median = std::array::from_fn(|column| {
            rows.sort_unstable_by(|a, b| a[column].total_cmp(&b[column]));
            rows[ROUNDS / 2][column]
        });
        report("med", size, bytes, median);
    }
    Ok(())
}
