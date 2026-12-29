#![cfg(all(target_os = "linux", feature = "local"))]

use std::fs;
use std::path::Path;
use std::process::Command;

use lunalockbox::{CipherId, Error, Vault, store::Local};
use memmap2::MmapMut;
use rustix::process::{Pid, Resource, Rlimit, getppid, getrlimit, setrlimit};
use tempfile::tempdir;

const PARENT: &str = "LUNALOCKBOX_MEMLOCK_TEST_PARENT";
const CHECKED: &str = "verified key protection during create, open and read";
const BYPASSED: &str = "skipped because the kernel permitted mlock at zero quota";

#[test]
fn locked_key_memory_is_mandatory() {
    if let Ok(parent) = std::env::var(PARENT) {
        assert_eq!(parent, Pid::as_raw(getppid()).to_string());
        check_in_child();
        return;
    }

    // The quota applies process-wide. Only a dedicated child lowers it.
    let original = getrlimit(Resource::Memlock);
    let result = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "locked_key_memory_is_mandatory", "--nocapture"])
        .env(PARENT, std::process::id().to_string())
        .output()
        .unwrap();
    assert_eq!(getrlimit(Resource::Memlock), original);
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
    // A misspelled test filter can exit successfully without running the child.
    if stdout.contains(BYPASSED) {
        eprintln!("{BYPASSED}");
    } else {
        assert!(stdout.contains(CHECKED), "{stdout}");
    }
}

fn check_in_child() {
    // An unlocked AES vault still needs a locked subkey for each chunk.
    let root = tempdir().unwrap();
    let mut active = Vault::create_with_cipher(
        Local::create(root.path().join("active")).unwrap(),
        b"public quota test",
        CipherId::Aes256GcmSiv,
    )
    .unwrap();
    let mut buffer = vec![0xa5; 4 * 1024 * 1024];
    active
        .add("file", &[], buffer.len() as u64, &buffer[..])
        .unwrap();

    let zero = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Memlock, zero).unwrap();
    assert_eq!(getrlimit(Resource::Memlock), zero);

    // CAP_IPC_LOCK can bypass the quota. Probe the OS independently of the
    // vault's error handling before deciding whether this test applies.
    if MmapMut::map_anon(32).unwrap().lock().is_ok() {
        println!("{BYPASSED}");
        return;
    }

    assert!(matches!(
        active.read_at("file", 0, &mut buffer),
        Err(Error::Protection)
    ));
    assert!(buffer.iter().all(|&b| b == 0));
    assert!(matches!(active.verify(), Err(Error::Protection)));
    drop(active);

    let fresh = root.path().join("new");
    let password = b"public v1 test vector";
    let store = Local::create(&fresh).unwrap();
    assert!(matches!(
        Vault::create(store, password),
        Err(Error::Protection)
    ));
    assert_eq!(fs::read_dir(fresh).unwrap().count(), 0);

    // Use a disposable copy of the independently generated public fixture.
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1/tagged");
    let copy = root.path().join("existing");
    fs::create_dir(&copy).unwrap();
    let mut originals = Vec::new();
    for entry in fs::read_dir(fixture).unwrap() {
        let entry = entry.unwrap();
        let path = copy.join(entry.file_name());
        let bytes = fs::read(entry.path()).unwrap();
        fs::write(&path, &bytes).unwrap();
        originals.push((path, bytes));
    }
    let store = Local::open(&copy).unwrap();
    assert!(matches!(
        Vault::open(store, password, None),
        Err(Error::Protection)
    ));
    assert_eq!(fs::read_dir(copy).unwrap().count(), originals.len());
    for (path, bytes) in originals {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    println!("{CHECKED}");
}
