//! Optional, manual cleanup for providers with conditional publication.

use super::Store;
use crate::Result;

/// Storage that can enumerate objects and delete a specific incarnation.
/// Normal reads and writes never need these capabilities.
///
/// Implementors must support [Store]'s conditional publication across all
/// writers. Immutable objects may only be introduced by exclusive creation
/// under fresh names. Object IDs are the decoded bytes of the reserved
/// 64-character lowercase hex names. Neither the head nor any control file
/// may be listed or deleted through these methods.
pub trait MaintenanceStore: Store {
    /// A bounded, opaque validator for conditional deletion of one object.
    type Identity: Eq;

    /// Visit each reserved object once, passing its ID, byte length and
    /// validator. Bound the listing as it is read. Stop on callback errors,
    /// malformed or incomplete responses, links and ambiguous entries.
    fn visit_objects(
        &self,
        visit: &mut dyn FnMut([u8; 32], u64, Self::Identity) -> Result<()>,
    ) -> Result<()>;

    /// Total additional heap space held by the validator, if any.
    fn identity_heap_bytes(&self, _: &Self::Identity) -> usize {
        0
    }

    /// Optionally reject providers that cannot enforce deletion conditions
    /// before publishing the cleanup generation. Never delete a candidate here.
    fn prepare_cleanup(&self) -> Result<()> {
        Ok(())
    }

    /// Delete only if the object still matches the previewed identity.
    /// Enforce the condition during deletion, e.g. by If-Match or by
    /// checking and deleting the same immutable object through one handle.
    /// Missing objects, an unsupported condition or uncertain completion
    /// must return an error. Never fall back to an unconditional path delete.
    fn delete_object(&self, id: &[u8; 32], identity: &Self::Identity) -> Result<()>;
}
