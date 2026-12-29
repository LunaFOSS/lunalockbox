//! Disposable Linux benchmark, driven by crates/lunalockbox-smb/tests/scale.py.
#![forbid(unsafe_code)]

#[cfg(not(all(target_os = "linux", feature = "cli")))]
fn main() -> Result<(), &'static str> {
    Err("This benchmark requires Linux and the default features.")
}

#[cfg(all(target_os = "linux", feature = "cli"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use lunalockbox::{
        Checkpoint, Edit, Import, Query, Result, Vault,
        store::{Local, Revision, Store},
    };
    use lunalockbox_smb::{Location, Smb};
    use std::{
        io::{self, Read},
        sync::atomic::{AtomicUsize, Ordering::Relaxed},
        time::Instant,
    };

    const PASSWORD: &[u8] = b"public benchmark only";
    const SAMPLE: usize = 512;
    fn size(i: usize) -> u64 {
        match i {
            0..448 => [4096, 32768, 98304][i % 3],
            448..SAMPLE => 4 * 1024 * 1024 + 131072,
            _ => 0,
        }
    }

    // Same paths, tag patterns and frequency distribution as vault_scale.rs.
    fn create(files: usize, directory: &str) -> Result<Vault<Local>> {
        let mean = if files == 2_000_000 { 125 } else { 100 };
        let names: Vec<_> = (0..100_000).map(|n| format!("art:{n:05}")).collect();
        let patterns: Vec<Vec<_>> = (0..10_000)
            .map(|i| {
                let len = match i * 37 % 100 {
                    0 => 500,
                    1..=9 => 200,
                    10..=59 => 100 + 2 * (mean - 100),
                    60..=89 => 70,
                    _ => 60,
                };
                let common = [
                    i % 2,
                    2 + i / 2 % 2,
                    4 + i / 4 % 2,
                    6 + i / 8 % 2,
                    8 + i % 100,
                ];
                common
                    .into_iter()
                    .chain((0..len - 5).map(|j| 108 + (10 * i + j) * 7_919 % 99_892))
                    .map(|n| names[n].as_str())
                    .collect()
            })
            .collect();
        assert_eq!(
            patterns.iter().map(Vec::len).sum::<usize>(),
            patterns.len() * mean
        );
        let paths: String = (0..files)
            .map(|i| format!("media/collection{:04}/{i:07}.jpg\n", i / 1_000))
            .collect();
        let mut vault = Vault::create(Local::create(directory)?, PASSWORD)?;
        let start = Instant::now();
        vault.add_many(paths.lines().enumerate().map(|(i, path)| {
            let len = size(i);
            Import {
                modified: None,
                path,
                tags: &patterns[i % 10_000 * 7_919 % 10_000],
                size: len,
                open: move || Ok(io::repeat(i as u8).take(len)),
            }
        }))?;
        println!(
            "import_ms={:.3} sample_bytes={}",
            start.elapsed().as_secs_f64() * 1000.0,
            (0..SAMPLE).map(size).sum::<u64>()
        );
        Ok(vault)
    }

    // Always generate a new local vault. Never accept an existing vault for cleanup.
    fn retention(files: usize, directory: &str) -> Result<()> {
        let mut vault = create(files, directory)?;
        let inventory = |stage: &str| -> Result<usize> {
            let (mut objects, mut bytes) = (0, 0);
            for entry in std::fs::read_dir(directory)? {
                let entry = entry?;
                if entry.file_name().len() == 64 {
                    objects += 1;
                    bytes += entry.metadata()?.len();
                }
            }
            println!("{stage} objects={objects} bytes={bytes}");
            Ok(objects)
        };
        inventory("initial")?;
        let paths: Vec<_> = vault
            .files()?
            .iter()
            .step_by(files / 256)
            .take(256)
            .map(|file| file.path().to_owned())
            .collect();
        let one = vault.files()?[1].path().to_owned();
        let tag = |path| Edit::AddTags {
            path,
            tags: &["review"],
        };
        let start = Instant::now();
        vault.edit_many([tag(&one)])?;
        println!("one_tag_ms={:.3}", start.elapsed().as_secs_f64() * 1000.0);
        inventory("one_tag")?;
        let start = Instant::now();
        for i in 0..4 {
            vault.edit_many(paths.iter().map(|path| {
                if i % 2 == 0 {
                    tag(path)
                } else {
                    Edit::RemoveTags {
                        path,
                        tags: &["review"],
                    }
                }
            }))?;
        }
        println!(
            "scattered_x4_ms={:.3}",
            start.elapsed().as_secs_f64() * 1000.0
        );
        inventory("scattered_x4")?;
        let start = Instant::now();
        vault.rename(&paths[0], "sorted-last/renamed.jpg")?;
        println!("rename_ms={:.3}", start.elapsed().as_secs_f64() * 1000.0);
        inventory("rename")?;
        // Remove half the sample in two batches, including 32 multi-chunk files.
        let remove: Vec<_> = vault
            .files()?
            .iter()
            .step_by(2)
            .take(SAMPLE / 2)
            .map(|entry| entry.path().to_owned())
            .collect();
        for batch in remove.chunks(128) {
            vault.edit_many(batch.iter().map(|path| Edit::Remove { path }))?;
        }
        let count = inventory("removals")?;
        let checkpoint = vault.checkpoint()?;
        drop(vault);
        let mut offline = Vault::open(
            Local::open_for_maintenance(directory)?,
            PASSWORD,
            Some(checkpoint),
        )?;
        let start = Instant::now();
        let plan = offline.prune_plan()?;
        let obsolete = plan.objects();
        println!(
            "preview_ms={:.3} obsolete={obsolete} obsolete_bytes={}",
            start.elapsed().as_secs_f64() * 1000.0,
            plan.bytes()
        );
        let start = Instant::now();
        plan.apply(checkpoint)?;
        println!("sweep_ms={:.3}", start.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(inventory("live")? + obsolete, count);
        assert_eq!(offline.files()?.len(), files - SAMPLE / 2);
        offline.verify()
    }

    #[derive(Default)]
    struct Traffic {
        reads: AtomicUsize,
        bytes: AtomicUsize,
    }
    impl Traffic {
        fn record(&self, bytes: usize) {
            self.reads.fetch_add(1, Relaxed);
            self.bytes.fetch_add(bytes, Relaxed);
        }
        fn report(&self, stage: &str, start: Instant) {
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            let reads = self.reads.swap(0, Relaxed);
            let bytes = self.bytes.swap(0, Relaxed);
            println!("{stage} ms={ms:.3} reads={reads} bytes={bytes}");
        }
    }
    struct Meter<'a, S>(S, &'a Traffic);
    impl<S: Store + Sync> Store for Meter<'_, S> {
        fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
            let data = self.0.read(name, limit)?;
            self.1.record(data.len());
            Ok(data)
        }
        fn head(&self, limit: usize) -> Result<(Vec<u8>, Revision)> {
            let head = self.0.head(limit)?;
            self.1.record(head.0.len());
            Ok(head)
        }
        fn parallel_reader(&self) -> Option<&(dyn Store + Sync)> {
            self.0.parallel_reader()?;
            Some(self)
        }
    }

    fn run(store: impl Store + Sync, files: usize, pin: Checkpoint, start: Instant) -> Result<()> {
        let traffic = Traffic::default();
        let vault = Vault::open(Meter(store, &traffic), PASSWORD, Some(pin))?;
        let common = Query::parse("art:00000")?;
        assert_eq!(vault.search(&common)?.take(50).count(), 50);
        traffic.report("first_50", start);
        assert!(vault.checkpoint()? == pin);
        assert_eq!(vault.files()?.len(), files);

        let query = Query::parse("(art:00000 OR art:00002) art:00004 -art:00006")?;
        let start = Instant::now();
        for _ in 0..100 {
            assert_eq!(vault.search(&query)?.count(), files * 3 / 16);
        }
        assert_eq!(traffic.reads.load(Relaxed), 0);
        traffic.report("search_x100", start);
        assert_eq!(vault.tag_counts("")?.len(), 100_000);

        let mut data = vec![0; size(SAMPLE - 1) as usize];
        let start = Instant::now();
        for (i, entry) in vault.files()?.iter().take(SAMPLE).enumerate() {
            let n = vault.read_at(entry.path(), 0, &mut data)?;
            assert_eq!(n as u64, size(i));
            assert!(data[..n].iter().all(|&b| b == i as u8));
        }
        traffic.report("sample", start);
        let start = Instant::now();
        vault.verify()?;
        traffic.report("verify", start);
        Ok(())
    }

    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [mode, count, location] = args.as_slice() else {
        return Err(
            "Expected create/local/retention FILES DIRECTORY, nas FILES URL or direct FILES PORT"
                .into(),
        );
    };
    let files = count.parse()?;
    if !matches!(files, 20_000 | 1_000_000 | 2_000_000) {
        return Err("Use 20000, 1000000 or 2000000 files".into());
    }
    println!("{mode} files={files}");
    if mode == "retention" {
        retention(files, location)?;
    } else if mode == "create" {
        create(files, location)?.checkpoint()?.save_new("pin")?;
    } else {
        let pin = Checkpoint::from_hex(std::fs::read_to_string("pin")?.trim_end())?;
        match mode.as_str() {
            "local" => {
                let start = Instant::now();
                run(Local::open(location)?, files, pin, start)?;
            }
            "nas" => {
                let url = Location::parse(location)?;
                let user = url
                    .username()
                    .ok_or("Include the read-only username in the URL")?;
                let password = lunalockbox_cli::prompt("SMB account password: ")?;
                if password.as_bytes() == PASSWORD {
                    return Err("Use a dedicated account with a private password".into());
                }
                let start = Instant::now();
                let store = Smb::connect(&url, user, &password)?;
                drop(password);
                run(store, files, pin, start)?;
            }
            "direct" => {
                // The automated loopback launcher pipes only a disposable credential.
                let port: u16 = location.parse()?;
                let url = Location::parse(&format!("smb://root@127.0.0.1:{port}/disposable/box/"))?;
                let password = io::read_to_string(io::stdin().take(128))?;
                let start = Instant::now();
                run(Smb::connect(&url, "root", &password)?, files, pin, start)?;
            }
            _ => return Err("Invalid mode".into()),
        }
    }
    let status = std::fs::read_to_string("/proc/self/status")?;
    println!(
        "{}",
        status
            .lines()
            .find(|s| s.starts_with("VmHWM:"))
            .ok_or("missing VmHWM")?
    );
    Ok(())
}
