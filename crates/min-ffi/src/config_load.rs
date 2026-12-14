// SPDX-License-Identifier: Apache-2.0
//! Loading `config.toml` for `NodeApi`: the default on a missing file, the
//! fallback on a parse error and its record (`FFI-CONFIG-ERRORS-SWALLOWED`)
//! with the error kind, and the app-held settings laid over the loaded config.
//! Moved out of `lib.rs` verbatim (TASK-322).

use super::*;

impl NodeApi {
    /// Load `config.toml` from `<config_dir>/config.toml`. Absence of the
    /// file → default (silent). A parse error → warn + default, so that
    /// an everyday typo does not block the node from starting.
    ///
    /// `FFI-CONFIG-ERRORS-SWALLOWED`: the fact of substitution is remembered in
    /// [`NodeApi::config_fallback`], otherwise it stays only in logcat.
    pub(super) fn load_config(&self) -> min_node::config::Config {
        let (config, fallback) =
            Self::load_config_reporting(&self.config_dir.join(NODE_CONFIG_FILE));
        self.remember_config_fallback(fallback);
        config
    }

    /// `FFI-CONFIG-ERRORS-SWALLOWED`: the same fallback as before (`warn` +
    /// default, the node starts — the decision 2026-09-01, fail-closed
    /// rejected), but now it RETURNS the fact of substitution, not only
    /// prints it.
    ///
    /// A pair, not a `Result`: the caller always needs the config — and on a substitution
    /// too. A `Result` would force everyone to decide again whether to start, and
    /// exactly this way the rejected fail-closed would come back.
    pub(super) fn load_config_reporting(
        path: &std::path::Path,
    ) -> (min_node::config::Config, Option<ConfigFallback>) {
        match min_node::config::Config::load_or_default(path) {
            Ok(cfg) => (cfg, None),
            Err(e) => {
                let kind = Self::config_error_kind(&e);
                tracing::warn!(error = %e, kind,
                    path = %path.display(),
                    "failed to parse config.toml, falling back to defaults");
                (
                    min_node::config::Config::default(),
                    Some(ConfigFallback {
                        kind: kind.to_string(),
                        detail: e.to_string(),
                        path: path.display().to_string(),
                    }),
                )
            }
        }
    }

    /// Remember the outcome of the last load. `None` is written too — otherwise
    /// a config corrected by the user would leave the banner hanging forever.
    pub(super) fn remember_config_fallback(&self, fallback: Option<ConfigFallback>) {
        if let Ok(mut guard) = self.config_fallback.lock() {
            *guard = fallback;
        }
    }

    /// `NODE-CONFIG-ERRORS-UNTYPED`: the short name of the refusal reason — the discriminator
    /// "typo in the file" versus "the file asks for something unsupported", taken by
    /// the VALUE of the error, not by a substring of its text.
    ///
    /// The parsing is exhaustive on purpose: a new `ConfigError` variant will not slip
    /// silently into the "other" branch — it will not compile here.
    ///
    /// ⚠️ It does NOT change the fallback. `load_config_reporting` substituted the config
    /// with defaults before and still does — the fork `FFI-CONFIG-ERRORS-SWALLOWED`
    /// was decided on 2026-09-01 in favour of option 3 ("say it in the
    /// interface"), and this discriminator is WHAT is said there: it goes
    /// into [`ConfigFallback::kind`] and out via
    /// [`NodeApi::config_fallback`].
    pub(super) fn config_error_kind(err: &min_node::config::ConfigError) -> &'static str {
        use min_node::config::ConfigError;
        match err {
            ConfigError::Read { .. } => "read",
            ConfigError::Malformed { .. } => "malformed",
            ConfigError::Unsupported { .. } => "unsupported",
        }
    }

    /// TASK-592: switch the unasked personal announce on. Not exported to
    /// the app, which never announces: groups still find their members by
    /// announce (TASK-596), and their tests ask for it here.
    pub fn set_personal_announce(&self, on: bool) {
        self.personal_announce
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// META-1: lay the app-held settings over the loaded `config.toml`.
    pub(super) fn with_app_overrides(
        &self,
        mut config: min_node::config::Config,
    ) -> min_node::config::Config {
        let hex = match self.propagation_node_hex.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        if let Some(hex) = hex {
            let hex = hex.trim();
            config.propagation.node_dest_hex = (!hex.is_empty()).then(|| hex.to_string());
        }
        // TASK-592: a person's phone does not put its name and permanent
        // address on the air unasked. Contacts made by card meet on the
        // pair's addresses; the mailbox is pulled, not pushed.
        config.announce.personal = self
            .personal_announce
            .load(std::sync::atomic::Ordering::Relaxed);
        // Nor does it answer a path request for that address: the answer is
        // the same card, given to whoever holds the address.
        config.announce.answers_permanent = config.announce.personal;
        config
    }
}
