// SPDX-License-Identifier: Apache-2.0
package org.min.android.node

/**
 * `FFI-CONFIG-ERRORS-SWALLOWED`: how to show "the node works, but not on your
 * settings".
 *
 * The decision of 2026-09-01 — option 3, "say it in the interface": fail-closed
 * was rejected ("refusing to start at all — may be the wrong fix, and people
 * would wait for a release"), so the node ALWAYS starts, and a mismatch between the request and
 * reality must be visible. Until now the fact went into `warn!` in
 * logcat, that is, to the developer and nobody else.
 *
 * Rust gives a machine discriminator (`ConfigFallback.kind`, the same three branches of
 * `min_node::config::ConfigError`); the wording is here. Parsing is done by a pure
 * function, not inside `@Composable`: a gate inside a composable cannot be measured
 * (the same argument as for [saveOutOfChatAllowed]).
 */
enum class ConfigFallbackReason {
    /** The file exists but did not read: permissions, a broken medium, not UTF-8. */
    READ,

    /** The TOML did not fit the schema — a typo. Fixed by correcting a letter. */
    MALFORMED,

    /** The file parsed, no typos — it asks for something the node cannot do. */
    UNSUPPORTED,

    /**
     * Rust named a branch that does not exist here yet.
     *
     * The branch must exist and must show the banner: a new `ConfigError` variant
     * would otherwise slip into "we show nothing", and the regression would be exactly
     * the same — silently a wrong config.
     */
    UNKNOWN,
}

/**
 * Parse `kind` from the FFI. Case and whitespace are normalised — the value arrives from the
 * other side of the seam, and adapting to its formatting is cheaper than
 * catching an empty banner.
 */
fun configFallbackReason(kind: String): ConfigFallbackReason =
    when (kind.trim().lowercase()) {
        "read" -> ConfigFallbackReason.READ
        "malformed" -> ConfigFallbackReason.MALFORMED
        "unsupported" -> ConfigFallbackReason.UNSUPPORTED
        else -> ConfigFallbackReason.UNKNOWN
    }
