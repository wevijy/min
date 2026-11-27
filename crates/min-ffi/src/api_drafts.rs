// SPDX-License-Identifier: Apache-2.0
//! TASK-553: the draft of each chat, store-direct. A draft is written while
//! the user types, with or without a running node, so it goes straight to
//! the store (`min_store::drafts`) on the blocking pool; the node never
//! reads or writes drafts, so no node state lock is held.

use super::*;

/// The chat family a draft belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DraftChatKind {
    /// A 1:1 chat, by the peer's address.
    Direct,
    /// An MLS group, by its group id.
    Group,
    /// A channel, by its address.
    Channel,
}

impl From<DraftChatKind> for min_store::drafts::DraftKind {
    fn from(kind: DraftChatKind) -> Self {
        match kind {
            DraftChatKind::Direct => Self::Direct,
            DraftChatKind::Group => Self::Group,
            DraftChatKind::Channel => Self::Channel,
        }
    }
}

/// A saved draft: the typed text and the reply the UI encoded.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ChatDraft {
    /// What is typed in the field.
    pub text: String,
    /// The message being answered, in the UI's own encoding.
    pub reply: Option<String>,
}

/// TASK-572: one chat's draft text, for the chat list.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DraftText {
    /// The chat, as `draft_get` names it.
    pub chat_hex: String,
    /// What is typed in its field; never empty.
    pub text: String,
}

fn chat_bytes(chat_hex: &str) -> Result<Vec<u8>, FfiError> {
    let chat = hex::decode(chat_hex)
        .map_err(|e| FfiError::InvalidArgument(format!("draft chat is not hex: {e}")))?;
    if chat.is_empty() {
        return Err(FfiError::InvalidArgument("draft chat is empty".into()));
    }
    Ok(chat)
}

#[uniffi::export(async_runtime = "tokio")]
impl NodeApi {
    /// The draft of a chat, or `None`. `DekLocked` while the app is locked.
    pub async fn draft_get(
        &self,
        identity: String,
        kind: DraftChatKind,
        chat_hex: String,
    ) -> Result<Option<ChatDraft>, FfiError> {
        let chat = chat_bytes(&chat_hex)?;
        let draft = self
            .store_direct(&identity, "draft_get", move |store| {
                store.draft_get(kind.into(), &chat)
            })
            .await?;
        Ok(draft.map(|d| ChatDraft {
            text: d.text,
            reply: d.reply,
        }))
    }

    /// TASK-572: the text of every draft of `kind` that has some.
    /// `DekLocked` while the app is locked.
    pub async fn draft_texts(
        &self,
        identity: String,
        kind: DraftChatKind,
    ) -> Result<Vec<DraftText>, FfiError> {
        let texts = self
            .store_direct(&identity, "draft_texts", move |store| {
                store.draft_texts(kind.into())
            })
            .await?;
        Ok(texts
            .into_iter()
            .map(|(chat, text)| DraftText {
                chat_hex: hex::encode(chat),
                text,
            })
            .collect())
    }

    /// Save the draft of a chat; empty text with no reply deletes it.
    pub async fn draft_set(
        &self,
        identity: String,
        kind: DraftChatKind,
        chat_hex: String,
        text: String,
        reply: Option<String>,
    ) -> Result<(), FfiError> {
        let chat = chat_bytes(&chat_hex)?;
        let draft = min_store::drafts::Draft { text, reply };
        self.store_direct(&identity, "draft_set", move |store| {
            store.draft_set(kind.into(), &chat, &draft, min_store::now_ms())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scene() -> (Arc<NodeApi>, tokio::runtime::Runtime) {
        let dir = std::env::temp_dir().join(format!(
            "min-ffi-drafts-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).expect("scene dir");
        let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        (api, rt)
    }

    #[test]
    fn a_draft_survives_a_new_node_api_and_clears_when_empty() {
        let (api, rt) = scene();
        let peer = "ab".repeat(min_identity::ADDRESS_LEN);
        rt.block_on(api.draft_set(
            "alice".into(),
            DraftChatKind::Direct,
            peer.clone(),
            "half a thought".into(),
            Some("reply".into()),
        ))
        .unwrap();
        // A new process reads the same file.
        let again = NodeApi::new(api.config_dir.to_string_lossy().into_owned(), None).unwrap();
        let got = rt
            .block_on(again.draft_get("alice".into(), DraftChatKind::Direct, peer.clone()))
            .unwrap();
        assert_eq!(
            got,
            Some(ChatDraft {
                text: "half a thought".into(),
                reply: Some("reply".into())
            })
        );
        rt.block_on(again.draft_set(
            "alice".into(),
            DraftChatKind::Direct,
            peer.clone(),
            String::new(),
            None,
        ))
        .unwrap();
        let gone = rt
            .block_on(again.draft_get("alice".into(), DraftChatKind::Direct, peer))
            .unwrap();
        assert_eq!(gone, None);
    }

    #[test]
    fn a_chat_that_is_not_hex_is_refused() {
        let (api, rt) = scene();
        let err = rt
            .block_on(api.draft_get("alice".into(), DraftChatKind::Group, "zz".into()))
            .unwrap_err();
        assert!(matches!(err, FfiError::InvalidArgument(_)), "{err:?}");
    }
}
