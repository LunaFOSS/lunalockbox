//! End-to-end encrypted catalog benchmark. Run with cargo bench --bench vault_scale.
//! Append -- --smoke for 20k files or -- --large for 2M. The default is 1M.
#![forbid(unsafe_code)]

#[cfg(not(unix))]
fn main() {
    eprintln!("The local storage benchmark requires Unix.");
}

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use lunalockbox::{
        Edit, Import, Query, Result, Vault,
        store::{Local, Revision, Store},
    };
    use std::{
        io,
        sync::atomic::{AtomicUsize, Ordering::Relaxed},
        time::Instant,
    };

    // Count encrypted object transfers at the Store boundary. Local also does
    // internal filesystem operations, including a revision check at publish.
    #[derive(Default)]
    struct Traffic {
        reads: AtomicUsize,
        received: AtomicUsize,
        writes: AtomicUsize,
        sent: AtomicUsize,
    }
    impl Traffic {
        fn read(&self, bytes: &[u8]) {
            self.reads.fetch_add(1, Relaxed);
            self.received.fetch_add(bytes.len(), Relaxed);
        }
        fn write(&self, bytes: &[u8]) {
            self.writes.fetch_add(1, Relaxed);
            self.sent.fetch_add(bytes.len(), Relaxed);
        }
        fn report(&self, operation: &str, start: Instant) -> (usize, usize) {
            let ms = start.elapsed().as_secs_f64() * 1_000.0;
            let reads = self.reads.swap(0, Relaxed);
            let received = self.received.swap(0, Relaxed);
            let writes = self.writes.swap(0, Relaxed);
            let sent = self.sent.swap(0, Relaxed);
            println!("{operation:17} {ms:11.3} {reads:7} {received:12} {writes:7} {sent:12}");
            (writes, sent)
        }
        fn report_query(&self, operation: &str, start: Instant) {
            assert_eq!(self.reads.load(Relaxed), 0);
            assert_eq!(self.report(operation, start), (0, 0));
        }
    }
    struct Meter<'a>(Local, &'a Traffic);
    impl Store for Meter<'_> {
        fn prepare_create(&self) -> Result<()> {
            self.0.prepare_create()
        }
        fn prepare_update(&self) -> Result<()> {
            self.0.prepare_update()
        }
        fn parallel_reader(&self) -> Option<&(dyn Store + Sync)> {
            Some(self)
        }
        fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
            let bytes = self.0.read(name, limit)?;
            self.1.read(&bytes);
            Ok(bytes)
        }
        fn head(&self, limit: usize) -> Result<(Vec<u8>, Revision)> {
            let head = self.0.head(limit)?;
            self.1.read(&head.0);
            Ok(head)
        }
        fn create(&self, name: &str, bytes: &[u8]) -> Result<()> {
            self.1.write(bytes);
            self.0.create(name, bytes)
        }
        fn publish(&self, expected: Option<&Revision>, bytes: &[u8]) -> Result<Revision> {
            self.1.write(bytes);
            self.0.publish(expected, bytes)
        }
    }

    const PASSWORD: &[u8] = b"public benchmark only";
    const VOCABULARY: usize = 100_000;
    const PATTERNS: usize = 10_000;
    const BATCH: usize = 256;

    // Keep caller-owned paths in one buffer and share tag slices across imports.
    fn path(i: usize) -> String {
        format!("media/collection{:04}/{i:07}.jpg", i / 1_000)
    }
    let args = std::env::args_os().collect::<Vec<_>>();
    if !args.iter().any(|a| a == "--bench") {
        return Ok(());
    }
    let (files, mean) = if args.iter().any(|a| a == "--smoke") {
        (20_000, 100)
    } else if args.iter().any(|a| a == "--large") {
        (2_000_000, 125)
    } else {
        (1_000_000, 100)
    };
    let names: Vec<_> = (0..VOCABULARY).map(|n| format!("art:{n:05}")).collect();
    let mut counts = vec![0; VOCABULARY];
    let patterns: Vec<Vec<&str>> = (0..PATTERNS)
        .map(|i| {
            // One percent of rows have 500 tags. Half gain 50 in the large run.
            let len = match i * 37 % 100 {
                0 => 500,
                1..=9 => 200,
                10..=59 => 100 + 2 * (mean - 100),
                60..=89 => 70,
                _ => 60,
            };
            // Pick one from each common pair, one medium tag, then a
            // permutation of the rare pool. The stride is coprime to 99,892.
            let mut ids = vec![
                i % 2,
                2 + i / 2 % 2,
                4 + i / 4 % 2,
                6 + i / 8 % 2,
                8 + i % 100,
            ];
            ids.extend((0..len - 5).map(|j| 108 + (10 * i + j) * 7_919 % (VOCABULARY - 108)));
            ids.sort_unstable();
            assert!(ids.windows(2).all(|w| w[0] < w[1]));
            ids.into_iter()
                .map(|id| {
                    counts[id] += files / PATTERNS;
                    names[id].as_str()
                })
                .collect()
        })
        .collect();
    assert!(counts.iter().all(|&n| n > 0));
    assert_eq!(counts.iter().sum::<usize>(), files * mean);
    let pattern = |i: usize| (i % PATTERNS) * 7_919 % PATTERNS;
    let mut paths = String::with_capacity(files * 33);
    for i in 0..files {
        paths.push_str(&path(i));
        paths.push('\n');
    }

    println!(
        "{files} empty files, mean {mean} tags, {VOCABULARY} distinct, fresh sessions with OS caches enabled"
    );
    println!("operation                  ms   reads   bytes read  writes   bytes sent");
    let base = std::env::var_os("LLB_BENCH_DIR").unwrap_or_else(|| ".".into());
    let trial = tempfile::tempdir_in(base)?;
    let dir = trial.path().join("vault");
    let traffic = Traffic::default();
    let start = Instant::now();
    let mut vault = Vault::create(Meter(Local::create(&dir)?, &traffic), PASSWORD)?;
    traffic.report("create", start);
    let start = Instant::now();
    vault.add_many(paths.lines().enumerate().map(|(i, path)| Import {
        modified: None,
        path,
        tags: &patterns[pattern(i)],
        size: 0,
        open: || Ok(io::empty()),
    }))?;
    traffic.report("import", start);
    drop(vault);

    let start = Instant::now();
    let mut vault = Vault::open(Meter(Local::open(&dir)?, &traffic), PASSWORD, None)?;
    traffic.report("cold open", start);
    assert_eq!(vault.files()?.len(), files);
    let first = Query::parse("art:00000")?;
    let start = Instant::now();
    assert_eq!(vault.search(&first)?.take(50).count(), 50);
    traffic.report_query("first 50", start);
    for (label, expression) in [
        ("common", "(art:00000 OR art:00002) art:00004 -art:00006"),
        ("medium", "(art:00008 OR art:00009) -art:00004"),
        ("rare", "art:99999"),
    ] {
        let query = Query::parse(expression)?;
        let start = Instant::now();
        let hits: Vec<_> = vault.search(&query)?.map(|e| e.path()).collect();
        traffic.report_query(label, start);
        let expected: Vec<_> = patterns
            .iter()
            .map(|tags| {
                let has = |n: usize| tags.binary_search(&names[n].as_str()).is_ok();
                match label {
                    "common" => (has(0) || has(2)) && has(4) && !has(6),
                    "medium" => (has(8) || has(9)) && !has(4),
                    _ => has(99_999),
                }
            })
            .collect();
        assert!(!hits.is_empty());
        assert!(
            hits.into_iter().eq(paths
                .lines()
                .enumerate()
                .filter_map(|(i, p)| expected[pattern(i)].then_some(p)))
        );
    }
    let start = Instant::now();
    let actual = vault.tag_counts("")?;
    traffic.report_query("tag counts", start);
    assert!(
        actual
            .into_iter()
            .eq(names.iter().map(String::as_str).zip(counts))
    );
    let sample = path(0);
    let start = Instant::now();
    let detail = vault.tags(&sample)?;
    traffic.report_query("500-tag detail", start);
    assert_eq!(detail, patterns[0]);

    // --bulk exercises a selection spread across nearly every file page.
    if args.iter().any(|a| a == "--bulk") {
        let selection = Query::parse(r#"(tag="art:00000" OR art:00002) art:00004 -art:00006"#)?;
        let filtered = Query::parse(
            r#"(tag="art:00000" OR art:00002) art:00004 -art:00006 (ext:jpg OR ext:png) size:<2MiB"#,
        )?;
        let start = Instant::now();
        let selected: Vec<_> = vault
            .search(&selection)?
            .map(|e| e.path().to_string())
            .collect();
        assert_eq!(selected.len(), files * 3 / 16);
        println!("{} matches", selected.len());
        traffic.report_query("select+copy", start);
        let start = Instant::now();
        assert!(
            vault
                .search(&filtered)?
                .map(|e| e.path())
                .eq(selected.iter().map(String::as_str))
        );
        traffic.report_query("+extensions,size", start);
        let start = Instant::now();
        let facet = vault.select(&selection)?.tag_counts("");
        assert_eq!(facet["art:00004"], selected.len());
        traffic.report_query("filtered counts", start);
        drop(facet);
        let start = Instant::now();
        let tags = &["blue sky (day)"];
        vault.edit_many(selected.iter().map(|path| Edit::AddTags { path, tags }))?;
        traffic.report("add tag", start);
        let tag = Query::parse(r#"tag="blue sky (day)""#)?;
        assert!(
            vault
                .search(&tag)?
                .map(|e| e.path())
                .eq(selected.iter().map(String::as_str))
        );
        let start = Instant::now();
        let to: Vec<_> = selected.iter().map(|s| format!("choice/{s}")).collect();
        vault.edit_many(
            selected
                .iter()
                .zip(to.iter())
                .map(|(path, destination)| Edit::Rename { path, destination }),
        )?;
        traffic.report("move", start);
        assert!(
            vault
                .search(&tag)?
                .map(|e| e.path())
                .eq(to.iter().map(String::as_str))
        );
        let checkpoint = vault.checkpoint()?;
        drop(vault);
        let start = Instant::now();
        let mut vault = Vault::open(
            Meter(Local::open(&dir)?, &traffic),
            PASSWORD,
            Some(checkpoint),
        )?;
        assert!(
            vault
                .search(&tag)?
                .map(|e| e.path())
                .eq(to.iter().map(String::as_str))
        );
        traffic.report("reopen + check", start);
        let start = Instant::now();
        vault.edit_many(to.iter().map(|path| Edit::RemoveTags { path, tags }))?;
        traffic.report("remove tag", start);
        assert_eq!(vault.search(&tag)?.count(), 0);
        assert!(
            vault
                .search(&selection)?
                .map(|e| e.path())
                .eq(to.iter().map(String::as_str))
        );
        let start = Instant::now();
        vault.edit_many(to.iter().map(|path| Edit::Remove { path }))?;
        traffic.report("delete", start);
        let checkpoint = vault.checkpoint()?;
        drop(vault);
        let start = Instant::now();
        let vault = Vault::open(
            Meter(Local::open(&dir)?, &traffic),
            PASSWORD,
            Some(checkpoint),
        )?;
        assert_eq!(vault.files()?.len(), files - selected.len());
        assert_eq!(vault.search(&selection)?.count(), 0);
        traffic.report("reopen remaining", start);
        vault.verify()?;
        println!("verified remaining files: {}", vault.files()?.len());
        return Ok(());
    }

    let edit = |i| {
        let mut tags = patterns[pattern(i)].clone();
        tags.push("verified");
        (path(i), tags)
    };
    let (one, tags) = edit(1);
    let start = Instant::now();
    vault.set_tags(&one, &tags)?;
    let (writes, bytes) = traffic.report("add new tag", start);
    assert!((1..=5).contains(&writes) && bytes <= 4 * 1024 * 1024);
    let batch: Vec<_> = (0..BATCH).map(|i| edit(2 + i * files / BATCH)).collect();
    let start = Instant::now();
    vault.edit_many(
        batch
            .iter()
            .map(|(path, tags)| Edit::SetTags { path, tags }),
    )?;
    traffic.report("256 scattered", start);
    // Move the first path to the end so every file position changes.
    let moved = "sorted-last/renamed.jpg";
    let start = Instant::now();
    vault.rename(&sample, moved)?;
    let (writes, _) = traffic.report("move first to end", start);
    assert_eq!(writes, 3);
    let checkpoint = vault.checkpoint()?;
    drop(vault);

    let start = Instant::now();
    let vault = Vault::open(
        Meter(Local::open(&dir)?, &traffic),
        PASSWORD,
        Some(checkpoint),
    )?;
    traffic.report("reopen", start);
    assert_eq!(vault.files()?.len(), files);
    assert_eq!(vault.files()?.last().unwrap().path(), moved);
    assert_eq!(vault.tags(moved)?, patterns[0]);
    assert_eq!(vault.search(&Query::parse("verified")?)?.count(), BATCH + 1);
    assert_eq!(vault.tag_counts("ver")?["verified"], BATCH + 1);
    assert_eq!(vault.tags(&one)?, tags);
    for (path, tags) in &batch {
        assert_eq!(&vault.tags(path)?, tags);
    }
    vault.verify()?;
    Ok(())
}
