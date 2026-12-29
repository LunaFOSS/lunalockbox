//! Production writer checks for crates/lunalockbox-smb/tests/writes.py on disposable loopback Samba.
#![forbid(unsafe_code)]

use lunalockbox::{
    CipherId, Error, Result, Vault,
    store::{HEAD, HEAD_LIMIT, MaintenanceStore, Store},
};
use lunalockbox_smb::{Location, Smb};
use std::{env, fs, io, sync::Barrier, thread};

fn compete<T: Send>(
    together: bool,
    left: impl FnOnce() -> Result<T> + Send,
    right: impl FnOnce() -> Result<T>,
) -> (usize, T) {
    let start = Barrier::new(2);
    let results = if together {
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                start.wait();
                left()
            });
            start.wait();
            let other = right();
            (worker.join().unwrap(), other)
        })
    } else {
        (left(), right())
    };
    match results {
        (Ok(value), Err(Error::Conflict)) => (0, value),
        (Err(Error::Conflict), Ok(value)) if together => (1, value),
        (a, b) => panic!(
            "expected one winner and one conflict, got {:?} and {:?}",
            a.err(),
            b.err()
        ),
    }
}

// Give the reader the same account and even the writer's real revision.
// Neither may turn an ordinary connection into a writable one.
fn check_reader(url: &Location, account: &str, writer: &Smb) -> Result<()> {
    let reader = Smb::connect(url, "root", account)?;
    let (head, current) = writer.head(HEAD_LIMIT)?;
    let (bytes, token) = reader.head(HEAD_LIMIT)?;
    assert_eq!(bytes, head);
    assert!(current.is_writable() && !token.is_writable());
    assert!(matches!(reader.prepare_create(), Err(Error::ReadOnly)));
    assert!(matches!(reader.prepare_update(), Err(Error::ReadOnly)));
    assert!(matches!(
        reader.create(&"a".repeat(64), b"bad"),
        Err(Error::ReadOnly)
    ));
    assert!(matches!(reader.publish(None, b"bad"), Err(Error::ReadOnly)));
    assert!(matches!(
        reader.publish(Some(&current), b"bad"),
        Err(Error::ReadOnly)
    ));
    assert_eq!(writer.read(HEAD, HEAD_LIMIT)?, head);
    Ok(())
}

// Some servers refuse to replace a destination with an open read handle.
// A confirmed refusal must leave the old head intact and release the stage.
fn held_reader(port: u16, account: &str, writer: &Smb) -> Result<()> {
    use smb::{
        Client, Credentials, FileOpenOptions, GuestPolicy, SharePath, ShareTarget, SigningPolicy,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let client = Client::with_policies(SigningPolicy::Required, GuestPolicy::Deny);
    let file = runtime.block_on(async {
        let target = ShareTarget::new(format!("127.0.0.1:{port}"), "probe").unwrap();
        let share = client
            .connect_share(&target, Credentials::ntlm("root", account))
            .await
            .unwrap();
        share
            .open_file(
                &SharePath::new("races\\head.llb").unwrap(),
                FileOpenOptions::open_existing(),
            )
            .await
            .unwrap()
    });
    let (old, before) = writer.head(HEAD_LIMIT)?;
    let saved = writer.publish(Some(&before), b"reader");
    runtime.block_on(file.close()).unwrap();
    runtime.block_on(client.close()).unwrap();
    match saved {
        Ok(_) => assert_eq!(writer.read(HEAD, HEAD_LIMIT)?, b"reader"),
        Err(Error::Unavailable) => {
            assert_eq!(writer.read(HEAD, HEAD_LIMIT)?, old);
            writer.publish(Some(&before), b"reader")?;
        }
        Err(error) => return Err(error),
    }
    Ok(())
}

fn races(url: &Location, account: &str, port: u16) -> Result<()> {
    let a = Smb::connect_writable(url, "root", account)?;
    let b = Smb::connect_writable(url, "root", account)?;
    a.prepare_create()?;
    b.prepare_create()?;
    assert!(matches!(a.publish(None, &[]), Err(Error::InvalidInput)));
    assert!(matches!(
        b.publish(None, &vec![0; HEAD_LIMIT + 1]),
        Err(Error::TooLarge)
    ));
    assert!(matches!(a.create(HEAD, b"bad"), Err(Error::InvalidInput)));
    let (index, mut current) = compete(
        true,
        || a.publish(None, b"left"),
        || b.publish(None, b"next"),
    );
    assert!(matches!(b.publish(None, b"again"), Err(Error::Conflict)));
    let initial = [b"left", b"next"][index];
    assert_eq!(a.read(HEAD, HEAD_LIMIT)?, initial);
    assert!(matches!(
        a.publish(Some(&current), initial),
        Err(Error::Conflict)
    ));
    check_reader(url, account, &a)?;

    // All competing heads have the same length. Both clients read the old
    // revision before either publishes, even for staggered replacements.
    for round in 0..64 {
        let (old, first) = a.head(HEAD_LIMIT)?;
        let (other, second) = b.head(HEAD_LIMIT)?;
        assert!(first == current && second == current && current.is_writable());
        assert_eq!(old, other);
        let values = [[round; 4], [round + 64; 4]];
        let (winner, next) = compete(
            round % 2 == 0,
            || a.publish(Some(&first), &values[0]),
            || b.publish(Some(&second), &values[1]),
        );
        assert!(next != current && next.is_writable());
        let loser = [&a, &b][1 - winner];
        assert!(matches!(
            loser.publish(Some(&current), b"late"),
            Err(Error::Conflict)
        ));
        for reader in [&a, &b] {
            let (data, revision) = reader.head(HEAD_LIMIT)?;
            assert!(revision == next);
            assert_eq!(data, values[winner]);
        }
        current = next;
    }

    let name = "a".repeat(64);
    let (winner, ()) = compete(
        true,
        || a.create(&name, b"left"),
        || b.create(&name, b"next"),
    );
    assert_eq!(b.read(&name, 4)?, [b"left", b"next"][winner]);
    let reader = Smb::connect(url, "root", account)?;
    let mut item = None;
    reader.visit_objects(&mut |id, len, identity| {
        assert_eq!(id, [0xaa; 32]);
        assert_eq!(len, 4);
        assert!(item.replace((id, identity)).is_none());
        Ok(())
    })?;
    let (id, identity) = item.unwrap();
    assert!(matches!(
        reader.delete_object(&id, &identity),
        Err(Error::ReadOnly)
    ));
    // Even another object with the same size must have its own validator.
    let other = "b".repeat(64);
    a.create(&other, b"test")?;
    assert!(matches!(
        a.delete_object(&[0xbb; 32], &identity),
        Err(Error::Conflict)
    ));
    assert_eq!(a.read(&other, 4)?, b"test");
    a.delete_object(&id, &identity)?;
    assert!(b.read(&name, 4).is_err());
    assert!(b.delete_object(&id, &identity).is_err());
    println!("Passed read-only inventory and conditional same-handle deletion");
    held_reader(port, account, &a)?;
    println!(
        "Passed exclusive creation, 32 simultaneous and 32 staggered updates and 64 stale retries"
    );
    Ok(())
}

fn vault(url: &Location, account: &str) -> Result<()> {
    let password = b"disposable vault password";
    let writer = || Smb::connect_writable(url, "root", account);
    let mut a = Vault::create_with_cipher(writer()?, password, CipherId::Cascade)?;
    let paths = ["images/one", "images/two"];
    for path in paths {
        a.add(path, &["initial"], path.len() as u64, path.as_bytes())?;
    }
    let base = a.checkpoint()?;
    let mut b = Vault::open(writer()?, password, Some(base))?;
    assert!(b.checkpoint()? == base);
    let (winner, ()) = compete(
        true,
        || a.set_tags(paths[0], &["changed"]),
        || b.set_tags(paths[1], &["changed"]),
    );
    let sessions = [a, b];
    assert!(matches!(sessions[1 - winner].files(), Err(Error::Closed)));
    let pin = sessions[winner].checkpoint()?;
    assert_eq!(pin.generation(), base.generation() + 1);
    drop(sessions);

    let fresh = Vault::open(Smb::connect(url, "root", account)?, password, Some(pin))?;
    assert!(fresh.checkpoint()? == pin);
    assert_eq!(fresh.files()?.len(), paths.len());
    for (i, path) in paths.iter().enumerate() {
        assert_eq!(
            fresh.tags(path)?,
            [if i == winner { "changed" } else { "initial" }]
        );
        let mut bytes = vec![0; path.len()];
        assert_eq!(fresh.read_at(path, 0, &mut bytes)?, bytes.len());
        assert_eq!(bytes, path.as_bytes());
    }
    fresh.verify()?;
    println!("Passed concurrent Cascade edits, loser revocation and exact checkpoint recovery");
    let mut owner = Vault::open(writer()?, password, Some(pin))?;
    let mut stale = Vault::open(writer()?, password, Some(pin))?;
    let plan = owner.remote_prune_plan()?;
    assert!(plan.objects() > 0);
    plan.apply(pin)?;
    assert_eq!(owner.checkpoint()?.generation(), pin.generation() + 1);
    assert!(matches!(
        stale.set_tags(paths[0], &["old"]),
        Err(Error::Conflict)
    ));
    owner.verify()?;
    println!("Passed remote cleanup, live data verification and stale writer rejection");
    Ok(())
}

fn main() -> Result<()> {
    // Refuse to run outside an unprivileged user namespace with only loopback.
    let map = fs::read_to_string("/proc/self/uid_map")?;
    let mut ids = map.split_whitespace();
    assert_eq!(ids.next(), Some("0"));
    assert_ne!(ids.next(), Some("0"));
    let net = fs::read_to_string("/proc/net/dev")?;
    assert!(
        net.lines()
            .skip(2)
            .all(|line| line.trim_start().starts_with("lo:"))
    );
    let account = io::read_to_string(io::stdin())?;
    assert!(account.len() == 48 && account.bytes().all(|b| b.is_ascii_hexdigit()));
    let port: u16 = env::args().nth(1).unwrap().parse().unwrap();
    let url = |dir: &str| Location::parse(&format!("smb://root@127.0.0.1:{port}/probe/{dir}/"));
    races(&url("races")?, &account, port)?;
    vault(&url("vault")?, &account)
}
