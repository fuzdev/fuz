//! The id a cell gets from the `nonce` its `cell_create` or `cell_clone` was
//! sent with.
//!
//! An id takes in the verb and the acting actor (the one `acting` names, or the
//! account's only actor), so one nonce sent by two actors, or to both verbs,
//! makes different cells. A deep clone's copied items get random ids.
//!
//! Twin of `fuz_app`'s `auth/cell_derived_id.ts`, which a client can call to know
//! the id before it sends the request. Don't change what either hashes: a request
//! resent across the change would make a second cell.

use uuid::Uuid;

use crate::cell_schema::CellNonce;

const CREATE_TAG: &[u8] = b"fuz-cell-create-v1";
const CLONE_TAG: &[u8] = b"fuz-cell-clone-v1";

/// Hash the tag, a zero byte, and each id and the nonce at 16 bytes, so that no
/// two inputs share an encoding, and make an RFC 9562 version 8 UUID of the
/// first 16 bytes.
fn derive_cell_id(tag: &[u8], ids: &[Uuid], nonce: CellNonce) -> Uuid {
    let mut hasher = blake3::Hasher::new();
    hasher.update(tag);
    hasher.update(&[0]);
    for id in ids {
        hasher.update(id.as_bytes());
    }
    hasher.update(nonce.as_bytes());
    let mut bytes = [0; 16];
    hasher.finalize_xof().fill(&mut bytes);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

/// The id of the cell a `cell_create` with this `nonce` makes. `actor_id` is the
/// acting actor.
#[must_use]
pub fn derive_cell_create_id(actor_id: Uuid, nonce: CellNonce) -> Uuid {
    derive_cell_id(CREATE_TAG, &[actor_id], nonce)
}

/// The id of the new root a `cell_clone` with this `nonce` makes. `actor_id` is
/// the acting actor, and `original_id` the cell cloned.
#[must_use]
pub fn derive_cell_clone_id(actor_id: Uuid, original_id: Uuid, nonce: CellNonce) -> Uuid {
    derive_cell_id(CLONE_TAG, &[actor_id, original_id], nonce)
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use uuid::Uuid;

    use super::{derive_cell_clone_id, derive_cell_create_id};
    use crate::cell_schema::CellNonce;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct VectorTable {
        #[serde(rename = "about")]
        _about: String,
        vectors: Vec<Vector>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Verb {
        Create,
        Clone,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Vector {
        name: String,
        verb: Verb,
        actor_id: Uuid,
        original_id: Option<Uuid>,
        nonce: CellNonce,
        id: Uuid,
    }

    /// `cell_derived_id_vectors.json`, a byte-identical copy of `fuz_app`'s
    /// `src/test/cell_derived_id_vectors.json`, which its twin's test reads. The
    /// ids were computed by neither spine.
    #[test]
    fn derives_the_shared_vectors() {
        let table: VectorTable =
            serde_json::from_str(include_str!("cell_derived_id_vectors.json")).expect("the table");
        assert!(!table.vectors.is_empty());
        for v in table.vectors {
            let id = match (v.verb, v.original_id) {
                (Verb::Create, None) => derive_cell_create_id(v.actor_id, v.nonce),
                (Verb::Clone, Some(original_id)) => {
                    derive_cell_clone_id(v.actor_id, original_id, v.nonce)
                }
                _ => panic!("{}: only a clone has an original", v.name),
            };
            assert_eq!(id, v.id, "{}", v.name);
            assert_eq!(id.get_version_num(), 8, "{}", v.name);
            assert_eq!(id.get_variant(), uuid::Variant::RFC4122, "{}", v.name);
        }
    }
}
