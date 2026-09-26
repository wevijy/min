// SPDX-License-Identifier: Apache-2.0
//! Leaves of an exported ratchet tree, read back field by field (RFC 9420
//! §7.2, §7.8).
//!
//! openmls exposes the extensions of our own leaf and of an UpdatePath leaf,
//! but not of other members' current leaves; a joiner checks V0 over the
//! whole tree of a Welcome through this.

use openmls::group::MlsGroup;
use openmls::prelude::{Capabilities, Credential, Extensions, LeafNode, ParentNode};
use openmls::treesync::LeafNodeSource;
use tls_codec::{Deserialize as _, Serialize as _, TlsDeserialize, TlsSize, VLBytes};

use crate::{codec_err, lib_err, RatchetError};

/// A leaf of an exported ratchet tree, in its TLS layout (RFC 9420 §7.2).
#[derive(TlsDeserialize, TlsSize)]
pub(crate) struct TreeLeaf {
    _encryption_key: VLBytes,
    _signature_key: VLBytes,
    _credential: Credential,
    _capabilities: Capabilities,
    _leaf_node_source: LeafNodeSource,
    pub(crate) extensions: Extensions<LeafNode>,
    _signature: VLBytes,
}

/// A node of an exported ratchet tree (RFC 9420 §7.8 `Node`).
#[derive(TlsDeserialize, TlsSize)]
#[repr(u8)]
enum TreeNode {
    #[tls_codec(discriminant = 1)]
    Leaf(Box<TreeLeaf>),
    #[tls_codec(discriminant = 2)]
    Parent(Box<ParentNode>),
}

/// Full leaves of `group`'s tree with their leaf indices.
pub(crate) fn tree_leaves(group: &MlsGroup) -> Result<Vec<(u32, TreeLeaf)>, RatchetError> {
    let bytes = group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .map_err(codec_err)?;
    let nodes = Vec::<Option<TreeNode>>::tls_deserialize_exact(bytes).map_err(codec_err)?;
    let mut leaves = Vec::new();
    for (node_index, node) in nodes.into_iter().enumerate() {
        if let Some(TreeNode::Leaf(leaf)) = node {
            let leaf_index = u32::try_from(node_index / 2).map_err(lib_err)?;
            leaves.push((leaf_index, *leaf));
        }
    }
    Ok(leaves)
}
