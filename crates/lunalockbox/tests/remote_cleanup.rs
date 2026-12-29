//! Manual cleanup through the public provider contract.
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
};

use lunalockbox::{
    CipherId, Error, Result, Vault,
    store::{MaintenanceStore, Revision, Store},
};
use sha2::{Digest, Sha256};

const PW: &[u8] = b"disposable cleanup test";
const ORPHAN: [u8; 32] = [0; 32];

#[derive(Clone, Copy, Default)]
enum AtPublish {
    #[default]
    Normal,
    HoldWriter,
    WriterWins,
    LoseReply,
    LoseWrite,
    ReplaceObject,
    AddObject,
}

// A paused writer has already staged its chunks and pages. Its publication
// can race with the cleanup's conditional head update in either order.
#[derive(Default)]
struct Provider {
    head: RefCell<Vec<u8>>,
    data: RefCell<BTreeMap<[u8; 32], Vec<u8>>>,
    pending: RefCell<Option<(Revision, Vec<u8>)>>,
    action: Cell<AtPublish>,
    deletes: Cell<usize>,
    unsupported: Cell<bool>,
    duplicate: Cell<bool>,
    oversize: Cell<bool>,
    identity_bytes: Cell<usize>,
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

impl Provider {
    fn revision(&self) -> Revision {
        Revision(digest(&self.head.borrow()).to_vec())
    }

    fn finish_writer(&self) -> Result<Revision> {
        let (old, head) = self.pending.take().unwrap();
        self.publish(Some(&old), &head)
    }

    fn open(&self) -> Result<Vault<&Self>> {
        Vault::open(self, PW, None)
    }
}

impl Store for &Provider {
    fn read(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        let id: [u8; 32] = hex::decode(name).unwrap().try_into().unwrap();
        let data = self.data.borrow();
        let bytes = data.get(&id).ok_or(Error::NotFound)?;
        assert!(bytes.len() <= limit);
        Ok(bytes.clone())
    }

    fn head(&self, limit: usize) -> Result<(Vec<u8>, Revision)> {
        assert!(self.head.borrow().len() <= limit);
        Ok((self.head.borrow().clone(), self.revision()))
    }

    fn create(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let id: [u8; 32] = hex::decode(name).unwrap().try_into().unwrap();
        let mut data = self.data.borrow_mut();
        if data.contains_key(&id) {
            return Err(Error::Conflict);
        }
        data.insert(id, bytes.to_vec());
        Ok(())
    }

    fn publish(&self, old: Option<&Revision>, bytes: &[u8]) -> Result<Revision> {
        let action = self.action.take();
        if matches!(action, AtPublish::WriterWins) {
            self.finish_writer()?;
        }
        if old.is_none() != self.head.borrow().is_empty()
            || old.is_some_and(|token| token != &self.revision())
        {
            return Err(Error::Conflict);
        }
        match action {
            AtPublish::HoldWriter => {
                self.pending
                    .replace(Some((old.unwrap().clone(), bytes.to_vec())));
                return Err(Error::CommitUncertain);
            }
            AtPublish::LoseWrite => return Ok(Revision(digest(bytes).to_vec())),
            AtPublish::ReplaceObject => self.data.borrow_mut().get_mut(&ORPHAN).unwrap()[0] ^= 1,
            AtPublish::AddObject => {
                self.data.borrow_mut().insert([1; 32], vec![8; 99]);
            }
            _ => {}
        }
        self.head.replace(bytes.to_vec());
        if matches!(action, AtPublish::LoseReply) {
            return Err(Error::CommitUncertain);
        }
        Ok(self.revision())
    }
}

impl MaintenanceStore for &Provider {
    type Identity = [u8; 32];

    fn visit_objects(
        &self,
        visit: &mut dyn FnMut([u8; 32], u64, Self::Identity) -> Result<()>,
    ) -> Result<()> {
        for (&id, data) in &*self.data.borrow() {
            visit(id, data.len() as u64, digest(data))?;
            if self.duplicate.get() {
                visit(id, data.len() as u64, digest(data))?;
            }
        }
        Ok(())
    }

    fn identity_heap_bytes(&self, _: &Self::Identity) -> usize {
        if self.oversize.get() {
            usize::MAX
        } else {
            self.identity_bytes.get()
        }
    }

    fn prepare_cleanup(&self) -> Result<()> {
        if self.unsupported.get() {
            return Err(Error::Unsupported);
        }
        Ok(())
    }

    fn delete_object(&self, id: &[u8; 32], identity: &Self::Identity) -> Result<()> {
        self.deletes.set(self.deletes.get() + 1);
        let mut data = self.data.borrow_mut();
        if data.get(id).is_none_or(|bytes| digest(bytes) != *identity) {
            return Err(Error::Conflict);
        }
        data.remove(id);
        Ok(())
    }
}

#[test]
fn a_previewed_upload_cannot_both_commit_and_be_deleted() -> Result<()> {
    for writer_wins in [true, false] {
        let provider = Provider::default();
        let mut maintenance = Vault::create(&provider, PW)?;
        maintenance.add("kept", &["a b"], 1, &b"k"[..])?;
        let pin = maintenance.checkpoint()?;
        let mut writer = provider.open()?;
        provider.action.set(AtPublish::HoldWriter);
        assert!(matches!(
            writer.add("new", &[], 1, &b"n"[..]),
            Err(Error::CommitUncertain)
        ));
        let plan = maintenance.remote_prune_plan()?;
        assert!(plan.objects() >= 2);
        if writer_wins {
            provider.action.set(AtPublish::WriterWins);
            assert!(matches!(plan.apply(pin), Err(Error::Conflict)));
            assert_eq!(provider.deletes.get(), 0);
        } else {
            let count = plan.objects();
            plan.apply(pin)?;
            assert_eq!(provider.deletes.get(), count);
            assert!(matches!(provider.finish_writer(), Err(Error::Conflict)));
        }
        let vault = Vault::open(&provider, PW, Some(pin))?;
        assert_eq!(vault.checkpoint()?.generation(), pin.generation() + 1);
        assert_eq!(vault.files()?.len(), if writer_wins { 2 } else { 1 });
        assert_eq!(vault.tags("kept")?, ["a b"]);
        vault.verify()?;
    }
    Ok(())
}

#[test]
fn no_deletion_on_uncertain_publication_or_failed_head_readback() -> Result<()> {
    for action in [AtPublish::LoseReply, AtPublish::LoseWrite] {
        let provider = Provider::default();
        let mut vault = Vault::create(&provider, PW)?;
        let pin = vault.checkpoint()?;
        (&provider).create(&hex::encode(ORPHAN), &[1; 99])?;
        let plan = vault.remote_prune_plan()?;
        provider.action.set(action);
        assert!(matches!(plan.apply(pin), Err(Error::CommitUncertain)));
        assert!(matches!(vault.verify(), Err(Error::Closed)));
        assert_eq!(provider.deletes.get(), 0);
        assert!(provider.data.borrow().contains_key(&ORPHAN));
    }
    Ok(())
}

#[test]
fn only_previewed_objects_with_the_same_identity_can_be_deleted() -> Result<()> {
    for cipher in [
        CipherId::XChaCha20Poly1305,
        CipherId::Aes256GcmSiv,
        CipherId::Cascade,
    ] {
        let provider = Provider::default();
        let mut vault = Vault::create_with_cipher(&provider, PW, cipher)?;
        let initial = vault.checkpoint()?;
        vault.add("kept", &["x"], 3, &b"abc"[..])?;
        let pin = vault.checkpoint()?;
        (&provider).create(&hex::encode(ORPHAN), &[1; 99])?;
        let plan = vault.remote_prune_plan()?;
        assert_eq!((plan.objects(), plan.bytes()), (1, 99));
        assert!(matches!(plan.apply(initial), Err(Error::History)));
        let plan = vault.remote_prune_plan()?;
        provider.data.borrow_mut().get_mut(&ORPHAN).unwrap()[0] ^= 1;
        assert!(matches!(plan.apply(pin), Err(Error::Conflict)));
        assert_eq!(provider.deletes.get(), 0);
        assert!(provider.open()?.checkpoint()? == pin);

        let plan = vault.remote_prune_plan()?;
        provider.action.set(AtPublish::ReplaceObject);
        assert!(matches!(plan.apply(pin), Err(Error::CleanupIncomplete)));
        assert!(matches!(vault.verify(), Err(Error::Closed)));
        assert!(provider.data.borrow().contains_key(&ORPHAN));

        let mut retry = provider.open()?;
        let latest = retry.checkpoint()?;
        let plan = retry.remote_prune_plan()?;
        provider.action.set(AtPublish::AddObject);
        plan.apply(latest)?;
        assert!(provider.data.borrow().contains_key(&[1; 32]));
        assert!(!provider.data.borrow().contains_key(&ORPHAN));
        retry.verify()?;
    }
    Ok(())
}

#[test]
fn invalid_listings_and_live_damage_block_cleanup_no_ops_keep_the_checkpoint() -> Result<()> {
    let provider = Provider::default();
    let mut vault = Vault::create(&provider, PW)?;
    vault.add("live", &[], 3, &b"abc"[..])?;
    let pin = vault.checkpoint()?;
    vault.remote_prune_plan()?.apply(pin)?;
    assert!(provider.open()?.checkpoint()? == pin);
    provider.duplicate.set(true);
    assert!(vault.remote_prune_plan().is_err());
    provider.duplicate.set(false);
    (&provider).create(&hex::encode(ORPHAN), &[1; 99])?;
    provider.oversize.set(true);
    assert!(matches!(vault.remote_prune_plan(), Err(Error::TooLarge)));
    provider.oversize.set(false);
    provider.unsupported.set(true);
    assert!(matches!(
        vault.remote_prune_plan()?.apply(pin),
        Err(Error::Unsupported)
    ));
    assert!(provider.open()?.checkpoint()? == pin);
    provider.unsupported.set(false);
    let chunk = *provider
        .data
        .borrow()
        .iter()
        .find(|(_, data)| data.len() == 43)
        .unwrap()
        .0;
    let plan = vault.remote_prune_plan()?;
    provider.data.borrow_mut().get_mut(&chunk).unwrap()[0] ^= 1;
    assert!(matches!(plan.apply(pin), Err(Error::Authentication)));
    assert!(provider.open()?.checkpoint()? == pin);
    provider.data.borrow_mut().remove(&chunk);
    assert!(matches!(vault.remote_prune_plan(), Err(Error::Corrupt)));
    assert_eq!(provider.deletes.get(), 0);
    Ok(())
}

#[test]
fn large_inventories_only_remove_the_confirmed_batch() -> Result<()> {
    let provider = Provider::default();
    let mut vault = Vault::create(&provider, PW)?;
    for n in 0..3 {
        (&provider).create(&hex::encode([n; 32]), &[1; 99])?;
    }
    // Simulate large validators without allocating the payload.
    provider.identity_bytes.set(512 * 1024 * 1024);
    for remaining in (0..3).rev() {
        let pin = vault.checkpoint()?;
        let plan = vault.remote_prune_plan()?;
        assert_eq!(
            (plan.objects(), plan.bytes(), plan.deferred()),
            (1, 99, remaining)
        );
        plan.apply(pin)?;
        assert_eq!(provider.data.borrow().len(), remaining);
        assert_eq!(
            provider.open()?.checkpoint()?.generation(),
            pin.generation() + 1
        );
    }
    Ok(())
}
