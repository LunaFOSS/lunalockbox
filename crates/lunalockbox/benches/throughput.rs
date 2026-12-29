//! Local vault operations on disposable data. Run with cargo bench --bench throughput.
#![forbid(unsafe_code)]

#[cfg(not(unix))]
fn main() {
    eprintln!("The local storage benchmark requires Unix.");
}

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use lunalockbox::{CipherId, Vault, store::Local};
    use std::fs::{self, File};
    use std::io::Write;
    use std::time::Instant;
    use tempfile::tempdir_in;

    // Keep cargo test --all-targets free of benchmark writes.
    if !std::env::args_os().any(|arg| arg == "--bench") {
        return Ok(());
    }
    const MIB: usize = 1024 * 1024;
    const SIZE: usize = 64;
    const ROUNDS: usize = 5;
    const PASSWORD: &[u8] = b"public benchmark only";
    let ciphers = [
        CipherId::XChaCha20Poly1305,
        CipherId::Aes256GcmSiv,
        CipherId::Cascade,
    ];
    let base = std::env::var_os("LLB_BENCH_DIR").unwrap_or_else(|| ".".into());
    let root = tempdir_in(base)?;
    let input = root.path().join("input");
    let mut data = vec![0u8; SIZE * MIB];
    getrandom::fill(&mut data).expect("benchmark input generation failed");
    let mut file = File::create_new(&input)?;
    file.write_all(&data)?;
    file.sync_all()?;
    drop(file);

    let mut results = [const { Vec::new() }; 3];
    println!(
        "Available parallelism {}",
        std::thread::available_parallelism()?
    );
    println!("{SIZE} MiB, one warm-up then {ROUNDS} measured rounds per cipher");
    println!(
        "round cipher                 add MiB/s  verify MiB/s  extract MiB/s  open ms  4 KiB read ms  full read_at MiB/s"
    );
    let report = |round: &str, id: CipherId, [add, verify, extract, open, read, full]: [f64; 6]| {
        println!(
            "{round:5} {:22} {add:9.1} {verify:13.1} {extract:14.1} {open:8.1} {read:14.3} {full:19.1}",
            id.to_string()
        );
    };
    for round in 0..=ROUNDS {
        // Rotate the order and start every trial with an empty vault.
        for i in 0..ciphers.len() {
            let index = (i + round) % ciphers.len();
            let id = ciphers[index];
            let trial = tempdir_in(root.path())?;
            let dir = trial.path().join("vault");
            let output = trial.path().join("output");
            let mut vault = Vault::create_with_cipher(Local::create(&dir)?, PASSWORD, id)?;
            let source = File::open(&input)?;
            let start = Instant::now();
            vault.add("file", &["benchmark"], data.len() as u64, source)?;
            let add = SIZE as f64 / start.elapsed().as_secs_f64();
            drop(vault);

            let start = Instant::now();
            let vault = Vault::open(Local::open(&dir)?, PASSWORD, None)?;
            let open = start.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(vault.cipher()?, id);
            let start = Instant::now();
            vault.verify()?;
            let verify = SIZE as f64 / start.elapsed().as_secs_f64();
            let start = Instant::now();
            vault.extract("file", &output)?;
            let extract = SIZE as f64 / start.elapsed().as_secs_f64();

            // A small client read still authenticates a complete 1 MiB chunk.
            let mut sample = vec![[0u8; 4096]; SIZE];
            let start = Instant::now();
            for (chunk, buf) in sample.iter_mut().enumerate() {
                assert_eq!(vault.read_at("file", (chunk * MIB) as u64, buf)?, buf.len());
            }
            let read = start.elapsed().as_secs_f64() * 1000.0 / SIZE as f64;
            for (buf, block) in sample.iter().zip(data.as_chunks::<MIB>().0) {
                assert!(buf == &block[..buf.len()], "read range differs");
            }
            let mut buffer = fs::read(output)?;
            assert!(buffer == data, "extracted file differs");

            // Reuse the resident output buffer without retaining the expected bytes.
            buffer.fill(0);
            let start = Instant::now();
            let n = vault.read_at("file", 0, &mut buffer)?;
            let full = SIZE as f64 / start.elapsed().as_secs_f64();
            assert_eq!(n, data.len());
            assert!(buffer == data, "full read differs");
            if round > 0 {
                let row = [add, verify, extract, open, read, full];
                report(&round.to_string(), id, row);
                results[index].push(row);
            }
        }
    }
    for (id, mut rows) in ciphers.into_iter().zip(results) {
        let median = std::array::from_fn(|column| {
            rows.sort_unstable_by(|a, b| a[column].total_cmp(&b[column]));
            rows[ROUNDS / 2][column]
        });
        report("med", id, median);
    }
    Ok(())
}
