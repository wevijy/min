// SPDX-License-Identifier: Apache-2.0
//! The backup bundle: its two wire versions, the passphrase rule, and the export and import exports.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J); only visibility changed.

use super::*;

/// The version of the inner-bundle LAYOUT. The outer `MNB1` envelope
/// ([`min_crypto::backup`]) versions the crypto parameters independently.
/// The bundle stores ONLY entropy (not raw keys) ⇒ the identity is re-derived on restore
/// via `min_identity::mnemonic::derive_seeds` — any change to the derivation MUST bump
/// these bytes (format and algorithm are coupled).
///
/// **V2**, the only version written and read: `ver(2) || entropy_len(u8) ||
/// entropy(N) || dek(32) || name_len(u16 BE) || name || db`. `entropy_len` is
/// 32 (24 words) and is validated on decode; 16 (a 12-word phrase) is refused
/// since TASK-390. V1 (no `entropy_len`, 16 bytes only) is refused as an
/// unsupported version (TASK-174).
pub(super) const BACKUP_BUNDLE_VER_V2: u8 = 2;
/// Floor of the backup-passphrase policy (see `ensure_strong_backup_passphrase`).
/// Mirrored by Kotlin (`BackupPasswordPolicy`) — defense in depth.
pub(super) const BACKUP_PASS_MIN_LEN: usize = 12;
pub(super) const BACKUP_PASS_MIN_CLASSES: usize = 2;
/// Length from which the diversity requirement is waived: a phrase of words
/// typed in lowercase only fails the class rule although it is strong.
/// The number comes from a measurement — see `ensure_strong_backup_passphrase`.
pub(super) const BACKUP_PASS_LEN_WAIVES_CLASSES: usize = 20;
/// Most common password roots (`BACKUP-PASS-NO-DICTIONARY-CHECK`): a
/// passphrase whose letters, lowercased and stripped of digits and symbols,
/// are exactly one of these is a leaked-list word padded up to the floor.
/// Mirrored by Kotlin's `BackupPasswordPolicy.COMMON_ROOTS`; a JVM test
/// compares the two lists. Leetspeak (`Passw0rd`) is not covered.
pub(super) const BACKUP_PASS_COMMON_ROOTS: &[&str] = &[
    "password",
    "passwd",
    "pass",
    "qwerty",
    "qwertyuiop",
    "asdfgh",
    "asdfghjkl",
    "zxcvbnm",
    "qazwsx",
    "abc",
    "abcdef",
    "admin",
    "administrator",
    "letmein",
    "welcome",
    "iloveyou",
    "monkey",
    "dragon",
    "master",
    "login",
    "secret",
    "sunshine",
    "princess",
    "football",
    "shadow",
    "superman",
    "trustno",
    // Russian words as they are typed on a Latin keyboard: the layout form
    // (`gfhjkm` is `пароль` typed with the Russian layout off; letters only,
    // so `k.,jdm` becomes `kjdm`) and the transliteration. The Cyrillic
    // keyboard rows map onto `qwerty`, `qwertyuiop` and `asdfghjkl` above.
    // No double quotes in comments here: the JVM parity test reads them.
    "gfhjkm",
    "ghbdtn",
    "parol",
    "privet",
    "lyubov",
    "kjdm",
    "solnyshko",
    "cjkysirj",
];
/// Cap on the identity name in the bundle (anti-DoS on decode: the HMAC is already valid,
/// but this is cheap insurance against a surprise allocation on a corrupt-but-valid blob).
pub(super) const BACKUP_NAME_MAX: usize = 256;
/// V2 header MIN (without the entropy bytes): `ver(1) || entropy_len(1) || dek(32)
/// || name_len(u16)` = 36; full = 36 + entropy_len.
pub(super) const BACKUP_BUNDLE_HEAD_V2_MIN: usize = 1 + 1 + 32 + 2;

/// Result of phase 1 ([`backup_import_parse`]) — the decrypted
/// contents BEFORE they are written to disk. It carries sensitive `dek`/`entropy`
/// (unavoidable for two-phase: it closes the brick window between writing the files
/// and storing the DEK in Keystore — the Kotlin side puts `dek` into Keystore BETWEEN
/// parse and apply).
#[derive(uniffi::Record)]
pub struct BackupContent {
    /// M2: the UI shows dest_hash and waits for confirmation before apply.
    pub identity: IdentityInfo,
    /// Identity name stored in the backup; the name the identity is restored
    /// under.
    pub name: String,
    /// Device-DEK from the backup. Kotlin MUST write it to Keystore as the
    /// device-DEK BEFORE [`backup_import_apply`] — otherwise messages.db is
    /// unreadable (brick, the same class as the #1 re-wrap invariant).
    pub dek: Vec<u8>,
    /// 16B BIP39 entropy: `.seed` + re-derivation of the identity on apply.
    pub entropy: Vec<u8>,
    /// messages.db verbatim (empty = the store has not been created yet).
    pub db: Vec<u8>,
}

/// TASK-302: the key material prints as its length only.
impl std::fmt::Debug for BackupContent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupContent")
            .field("identity", &self.identity)
            .field("name", &self.name)
            .field("dek", &Redacted(self.dek.len()))
            .field("entropy", &Redacted(self.entropy.len()))
            .field("db", &Redacted(self.db.len()))
            .finish()
    }
}

/// A secret in `Debug` output: its length, never its bytes.
struct Redacted(usize);

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<redacted {} bytes>", self.0)
    }
}

/// Backup-passphrase policy. The threshold was chosen by **measurement**, not by eye.
///
/// In the AND-gate (V2), the scenario the format was changed for is "the file leaked AND
/// the mnemonic is known". Here all the strength rests on the password alone:
/// the attacker pays one Argon2id (`m=19456, t=2, p=1`) per guess.
/// Measured on a desktop: **87 guesses/s per core**; hence the time to brute-force the
/// FLOOR of the policy (the weakest password it lets through):
///
/// | policy floor | 1 core | farm of 10^4 cores |
/// |---|---|---|
/// | ≥10 chars, ≥2 classes | 697 368 years | 70 years |
/// | **≥12 chars, ≥2 classes (taken)** | 10^9 years | **90 379 years** |
/// | ≥14 chars, ≥3 classes (was) | 10^15 years | 10^11 years |
///
/// **Taken: ≥12 characters + ≥2 of 4 classes** — the lower of the two thresholds the
/// user named on 2026-08-18 ("12 or 14"); the aim of relaxing it was
/// memorability.
///
/// **The policy floor is not the main risk, and the measurement showed it.** What people
/// actually type costs far less than its own length:
///
/// | what people type | variants | farm of 10^4 cores |
/// |---|---|---|
/// | "Password123!" — a word + suffix | 10^9 | **10 minutes** |
/// | 3 words from a 10k dictionary | 10^12 | 7 days |
/// | 4 words from a 10k dictionary | 10^16 | 191 years |
///
/// "Password123!" — 11 characters and 3 classes, i.e. the class counter would let it through
/// even under the previous policy. So the diversity rule does not protect; it pushes toward
/// exactly this shape. Hence the hint in the UI
/// asks the user to type WORDS.
///
/// And for the same reason the class requirement is **waived from length 20**: a phrase of
/// four words is typed in lowercase only ("horsebatterystapleclip"), does not satisfy the
/// rule and would be rejected — yet it costs 191 years, against 10 minutes for a password
/// the rule lets through.
/// The threshold 20 is taken from the same table: it cuts out three-word phrases (~16
/// characters, 7 days) and
/// lets four-word ones through. The dictionary estimator (zxcvbn) is NOT pulled in;
/// instead a common word
/// padded with digits or symbols up to the floor is rejected
/// (`BACKUP_PASS_COMMON_ROOTS`).
/// (`BACKUP_PASS_COMMON_ROOTS`).
///
/// The reverse direction (a file and a password but no mnemonic) hits
/// 2^128 and does not depend on this policy.
pub(super) fn ensure_strong_backup_passphrase(p: &str) -> Result<(), FfiError> {
    let len = p.chars().count();
    let lower = p.chars().any(|c| c.is_lowercase());
    let upper = p.chars().any(|c| c.is_uppercase());
    let digit = p.chars().any(|c| c.is_ascii_digit());
    // A space is a symbol: the UI hint invites spaced words, and Kotlin's
    // `BackupPasswordPolicy` counts it the same way.
    let symbol = p.chars().any(|c| !c.is_alphanumeric());
    let classes = [lower, upper, digit, symbol]
        .into_iter()
        .filter(|present| *present)
        .count();
    let diverse_enough =
        classes >= BACKUP_PASS_MIN_CLASSES || len >= BACKUP_PASS_LEN_WAIVES_CLASSES;
    if len < BACKUP_PASS_MIN_LEN || !diverse_enough {
        return Err(FfiError::InvalidArgument(
            "backup passphrase too weak: need >=12 chars and >=2 of \
             {lowercase, uppercase, digit, symbol}, or >=20 chars"
                .into(),
        ));
    }
    let root: String = p
        .chars()
        .filter(|c| c.is_alphabetic())
        .flat_map(char::to_lowercase)
        .collect();
    if BACKUP_PASS_COMMON_ROOTS.contains(&root.as_str()) {
        return Err(FfiError::InvalidArgument(
            "backup passphrase too weak: a common word padded with digits or symbols".into(),
        ));
    }
    Ok(())
}

/// Encode a V2 bundle; the entropy is 32 bytes (24 words).
pub(super) fn backup_bundle_encode(
    entropy: &[u8],
    dek: &[u8; 32],
    name: &str,
    db: &[u8],
) -> Result<Vec<u8>, FfiError> {
    let name_b = name.as_bytes();
    // `BACKUP-NAME-LEN-ASYMMETRIC-EXPORT`: the `BACKUP_NAME_MAX` ceiling was in
    // decode ONLY (`:491`, `:535`), while `validate_identity_name` did not check the
    // length at all. 257…65535 produced a bundle that rejected its own import; at
    // 65536, `name_b.len() as u16` was silently truncated and the "name/DB" boundary
    // inside the bundle shifted. For a messenger, where backup is the only path to
    // restoring an identity, this is a silent loss of the account.
    if name_b.len() > BACKUP_NAME_MAX {
        return Err(FfiError::InvalidArgument(format!(
            "backup bundle name too long ({} > {BACKUP_NAME_MAX})",
            name_b.len()
        )));
    }
    // PROD-FFI-PANIC: instead of `panic!` (the UniFFI barrier does catch such a panic,
    // but surfaces it as an untyped `InternalException`, not as `FfiError`)
    // we return an error to the caller. The real path (`backup_export`)
    // already validates the length, so this is defense in depth.
    if entropy.len() != mnemonic::PHRASE_ENTROPY_LEN {
        return Err(FfiError::InvalidArgument(format!(
            "backup_bundle_encode: unsupported entropy length {} (expected {})",
            entropy.len(),
            mnemonic::PHRASE_ENTROPY_LEN
        )));
    }
    let mut out =
        Vec::with_capacity(BACKUP_BUNDLE_HEAD_V2_MIN + entropy.len() + name_b.len() + db.len());
    out.push(BACKUP_BUNDLE_VER_V2);
    out.push(entropy.len() as u8);
    out.extend_from_slice(entropy);
    out.extend_from_slice(dek);
    out.extend_from_slice(&(name_b.len() as u16).to_be_bytes());
    out.extend_from_slice(name_b);
    out.extend_from_slice(db);
    Ok(out)
}

pub(super) struct BundleParts {
    /// TASK-390: 32 bytes, checked on decode.
    pub(super) entropy: Vec<u8>,
    pub(super) dek: [u8; 32],
    pub(super) name: String,
    pub(super) db: Vec<u8>,
}

/// TASK-302: the key material prints as its length only.
impl std::fmt::Debug for BundleParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BundleParts")
            .field("entropy", &Redacted(self.entropy.len()))
            .field("dek", &Redacted(self.dek.len()))
            .field("name", &self.name)
            .field("db", &Redacted(self.db.len()))
            .finish()
    }
}

pub(super) fn backup_bundle_decode(buf: &[u8]) -> Result<BundleParts, FfiError> {
    if buf.is_empty() {
        return Err(FfiError::InvalidArgument("backup bundle truncated".into()));
    }
    let ver = buf[0];
    match ver {
        BACKUP_BUNDLE_VER_V2 => backup_bundle_decode_v2(buf),
        // TASK-683: a layout past ours is a newer Min's.
        newer if newer > BACKUP_BUNDLE_VER_V2 => Err(FfiError::NeedsNewerApp(format!(
            "backup bundle version {newer}"
        ))),
        _ => Err(FfiError::InvalidArgument(format!(
            "unsupported backup bundle version {ver}"
        ))),
    }
}

pub(super) fn backup_bundle_decode_v2(buf: &[u8]) -> Result<BundleParts, FfiError> {
    if buf.len() < BACKUP_BUNDLE_HEAD_V2_MIN {
        return Err(FfiError::InvalidArgument("backup bundle truncated".into()));
    }
    let entropy_len = buf[1] as usize;
    if entropy_len != mnemonic::PHRASE_ENTROPY_LEN {
        return Err(FfiError::InvalidArgument(format!(
            "backup bundle V2: unsupported entropy_len {entropy_len} (expected {})",
            mnemonic::PHRASE_ENTROPY_LEN
        )));
    }
    let head_full = BACKUP_BUNDLE_HEAD_V2_MIN + entropy_len;
    if buf.len() < head_full {
        return Err(FfiError::InvalidArgument(
            "backup bundle truncated (entropy)".into(),
        ));
    }
    let entropy = buf[2..2 + entropy_len].to_vec();
    let dek_off = 2 + entropy_len;
    let mut dek = [0u8; 32];
    dek.copy_from_slice(&buf[dek_off..dek_off + 32]);
    let nl_off = dek_off + 32;
    let name_len = u16::from_be_bytes([buf[nl_off], buf[nl_off + 1]]) as usize;
    if name_len > BACKUP_NAME_MAX {
        return Err(FfiError::InvalidArgument(format!(
            "backup bundle name too long ({name_len} > {BACKUP_NAME_MAX})"
        )));
    }
    let name_end = head_full + name_len;
    if buf.len() < name_end {
        return Err(FfiError::InvalidArgument(
            "backup bundle truncated (name)".into(),
        ));
    }
    let name = String::from_utf8(buf[head_full..name_end].to_vec())
        .map_err(|_| FfiError::InvalidArgument("backup bundle name not utf-8".into()))?;
    validate_identity_name(&name)?;
    Ok(BundleParts {
        entropy,
        dek,
        name,
        db: buf[name_end..].to_vec(),
    })
}

/// IDEXPORT #3 export — build the **AND-gate** backup of identity `name`.
/// `device_dek` (from Keystore on the Kotlin side) unseals `<name>.seed`.
/// Restore requires BOTH the backup passphrase AND the identity's mnemonic: a leaked
/// file is useless without the owner's passphrase. The cost: losing the passphrase kills
/// the copy even with an intact mnemonic (decision of 2026-08-12).
///
/// **Contract:** the node for `name` MUST be stopped (or have T5 `journal_mode=DELETE`
/// applied) — `messages.db` is read as a file, otherwise the WAL tail
/// would not be included (T5 closes this before S4-smoke; S2-unit has no writer).
#[uniffi::export]
pub fn backup_export(
    config_dir: String,
    name: String,
    device_dek: Vec<u8>,
    passphrase: String,
) -> Result<Vec<u8>, FfiError> {
    backup_head(&config_dir, &name, device_dek, &passphrase)
}

/// The `MNB1` blob of identity `name`: entropy, DEK, name and a snapshot of
/// `messages.db`, under the AND gate. [`backup_export`] returns it bare;
/// `backup_export_fd` puts it at the head of a stream of files.
pub(super) fn backup_head(
    config_dir: &str,
    name: &str,
    device_dek: Vec<u8>,
    passphrase: &str,
) -> Result<Vec<u8>, FfiError> {
    validate_identity_name(name)?;
    ensure_strong_backup_passphrase(passphrase)?;
    // SEC-4-cleanup #2: wrap the FFI-input DEK in Zeroizing — the Vec heap
    // is zeroed on drop (otherwise a plaintext leak at the FFI border).
    let device_dek = Zeroizing::new(device_dek);
    let dek = <[u8; 32]>::try_from(device_dek.as_slice())
        .map_err(|_| FfiError::InvalidArgument("device DEK must be exactly 32 bytes".into()))?;
    let dek = Zeroizing::new(dek);
    let base = PathBuf::from(config_dir);

    // SEC-13: hashed-stem path.
    let seed_path = seed_file_path(&base, name)?;
    if !seed_path.exists() {
        return Err(FfiError::NotFound(format!(
            "{name}: no sealed seed — backup requires a model-A (mnemonic) identity"
        )));
    }
    let seed_blob = std::fs::read(&seed_path).map_err(|e| FfiError::Io(e.to_string()))?;
    let entropy_v = at_rest::unseal(
        &seed_blob,
        &dek,
        MNEMONIC_AT_REST_DOMAIN,
        MNEMONIC_AT_REST_PLACE,
    )?;
    // TASK-390: 24-word phrases only, so the sealed entropy is 32 bytes;
    // an identity made with a 12-word phrase has no backup.
    if entropy_v.len() != mnemonic::PHRASE_ENTROPY_LEN {
        return Err(FfiError::Identity(format!(
            "sealed entropy bad len {} (expected {})",
            entropy_v.len(),
            mnemonic::PHRASE_ENTROPY_LEN
        )));
    }

    let db_path = base.join(name).join("messages.db");
    // SEC: snapshot via VACUUM INTO (respects SQLite locks) — a direct
    // fs::read on a live node could return a torn state mid-transaction
    // (a backup with a broken or incomplete DB).
    let db = if db_path.exists() {
        min_store::db_snapshot_bytes(&db_path, Some(&dek))
            .map_err(|e| FfiError::Io(e.to_string()))?
    } else {
        Vec::new()
    };

    let bundle = backup_bundle_encode(&entropy_v, &dek, name, &db)?;
    backup::wrap(&bundle, passphrase, &entropy_v).map_err(FfiError::from)
}

/// TASK-390: entropy of a 24-word phrase, or a refusal naming the length.
pub(super) fn phrase_entropy_array(
    entropy: &[u8],
) -> Result<&[u8; mnemonic::PHRASE_ENTROPY_LEN], FfiError> {
    entropy.try_into().map_err(|_| {
        FfiError::InvalidArgument(format!(
            "backup entropy must be {} bytes (got {})",
            mnemonic::PHRASE_ENTROPY_LEN,
            entropy.len()
        ))
    })
}

pub(super) fn phrase_entropy(phrase: &str) -> Result<Vec<u8>, FfiError> {
    mnemonic::phrase_to_entropy(phrase)
        .map(|e| e.to_vec())
        .map_err(|e| FfiError::InvalidArgument(format!("invalid mnemonic: {e}")))
}

/// IDEXPORT #3 restore phase 1 — decrypt the backup WITHOUT writing to disk.
/// Kotlin: show `identity` (M2 fingerprint confirm) → write
/// `dek` to Keystore → [`backup_import_apply`]. Two-phase removes the
/// brick window of the DEK handoff.
#[uniffi::export]
pub fn backup_import_parse(
    blob: Vec<u8>,
    passphrase: String,
    mnemonic: String,
) -> Result<BackupContent, FfiError> {
    let entropy = phrase_entropy(&mnemonic)?;
    let bundle = backup::unwrap(&blob, &passphrase, &entropy)?;
    let parts = backup_bundle_decode(&bundle)?;
    let (sign_seed, enc_seed) = mnemonic::derive_seeds(phrase_entropy_array(&parts.entropy)?);
    let id = PrivateIdentity::from_seeds(sign_seed, enc_seed);
    Ok(BackupContent {
        identity: build_identity_info(&parts.name, &id, None)?,
        name: parts.name,
        dek: parts.dek.to_vec(),
        entropy: parts.entropy.to_vec(),
        db: parts.db,
    })
}

/// File name of an identity's database in its store directory.
pub(super) const STORE_DB_FILE: &str = "messages.db";
/// TASK-684: extension of what a restore builds beside the live account:
/// the store directory `<hashed stem>.restoring` and the identity and seed
/// files `<path>.restoring`, all in `config_dir`.
pub(super) const RESTORE_STAGED_EXT: &str = "restoring";
/// TASK-684: extension the live store directory is moved to while the new
/// one takes its place: `<hashed stem>.replaced` in `config_dir`.
pub(super) const RESTORE_REPLACED_EXT: &str = "replaced";
/// Suffixes, after [`STORE_DB_FILE`], of what belongs to the database
/// itself and is replaced with it. Everything else in the store directory
/// (the own-prekey and pair-secret sidecars, the PN files) is kept, as the
/// restore in place kept it.
const STORE_DB_FAMILY: [&str; 5] = [
    "",
    "-wal",
    "-shm",
    "-journal",
    min_store::files::FILES_DIR_SUFFIX,
];

fn io_err(e: std::io::Error) -> FfiError {
    FfiError::Io(e.to_string())
}

/// `path` with `.ext` appended to its file name.
pub(super) fn with_ext(path: &std::path::Path, ext: &str) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".");
    p.push(ext);
    PathBuf::from(p)
}

/// Remove the file or directory at `path`; absent is fine.
fn remove_any(path: &std::path::Path) -> Result<(), FfiError> {
    let removed = if path.is_dir() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    };
    match removed {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io_err(e)),
        _ => Ok(()),
    }
}

/// TASK-684: finish a swap that left `replaced` behind. With no
/// `store_dir` the old store goes back in place: the restore died between
/// its two renames. Otherwise the new store is in place; the old one's
/// sidecars the new directory does not have are carried into it, and the
/// rest of the old one goes.
fn finish_store_swap(
    store_dir: &std::path::Path,
    replaced: &std::path::Path,
) -> Result<(), FfiError> {
    if !replaced.exists() {
        return Ok(());
    }
    if !store_dir.exists() {
        return std::fs::rename(replaced, store_dir).map_err(io_err);
    }
    for entry in std::fs::read_dir(replaced).map_err(io_err)? {
        let name = entry.map_err(io_err)?.file_name();
        let family = STORE_DB_FAMILY.iter().any(|suffix| {
            let mut member = std::ffi::OsString::from(STORE_DB_FILE);
            member.push(suffix);
            member == name
        });
        let target = store_dir.join(&name);
        if !family && !target.exists() {
            std::fs::rename(replaced.join(&name), target).map_err(io_err)?;
        }
    }
    remove_any(replaced)
}

/// TASK-684: put the store built in `staging` in place of `store_dir` by
/// renames alone. A failed second rename puts the old store back.
fn swap_store_dir(
    store_dir: &std::path::Path,
    staging: &std::path::Path,
    replaced: &std::path::Path,
) -> Result<(), FfiError> {
    if !store_dir.exists() {
        return std::fs::rename(staging, store_dir).map_err(io_err);
    }
    std::fs::rename(store_dir, replaced).map_err(io_err)?;
    if let Err(e) = std::fs::rename(staging, store_dir) {
        let _ = std::fs::rename(replaced, store_dir);
        return Err(io_err(e));
    }
    finish_store_swap(store_dir, replaced)
}

/// IDEXPORT #3 restore phase 2 — write the restored identity.
/// Call AFTER writing `content.dek` to Keystore. Write order:
/// **db → seed → identity LAST** (the presence of `<name>.identity` is the
/// "restore complete" marker; a crash before it ⇒ next boot = first install,
/// a clean retry of import without the brick-guard deadlock). `force=false` +
/// existing `<name>.identity` → `AlreadyExists` (the replace/add policy is decided
/// in the UI, S3).
#[uniffi::export]
pub fn backup_import_apply(
    config_dir: String,
    content: BackupContent,
    force: bool,
) -> Result<(), FfiError> {
    apply_restore(&config_dir, &content, force, |_, _| Ok(())).map(|_| ())
}

/// The body of [`backup_import_apply`]: `restore_files` puts the backup's
/// sealed files into the files directory, given that directory and the
/// held files the restored database names. Files the database names and
/// the directory does not have are marked dropped. Returns how many were.
pub(super) fn apply_restore(
    config_dir: &str,
    content: &BackupContent,
    force: bool,
    restore_files: impl FnOnce(
        &std::path::Path,
        &std::collections::HashMap<[u8; min_crypto::file_seal::FILE_ID_LEN], u64>,
    ) -> Result<(), FfiError>,
) -> Result<u64, FfiError> {
    validate_identity_name(&content.name)?;
    let dek = <[u8; 32]>::try_from(content.dek.as_slice())
        .map_err(|_| FfiError::InvalidArgument("backup DEK must be exactly 32 bytes".into()))?;
    let entropy = phrase_entropy_array(&content.entropy)?;
    let base = PathBuf::from(config_dir);

    // SEC-13: hashed-stem paths. Here — a direct helper (no &self).
    let id_path = identity_file_path(&base, &content.name)?;
    if id_path.exists() && !force {
        return Err(FfiError::AlreadyExists(id_path.display().to_string()));
    }

    let seed_path = seed_file_path(&base, &content.name)?;

    // TASK-684: the new account is built beside the live one, on the same
    // filesystem: the database, its files, the seed and the identity. The
    // live one is touched only once all of that succeeded, and then by
    // renames alone; a restore that fails before that leaves it as it was.
    //
    // The store folder stays under the human-readable name (`<name>/messages.db`) — a leak
    // of the same level as `<name>.identity`, but the Store API (Store::open
    // via store_path) has no SEC-13 in scope of this iteration (carry).
    // What the restore stages is named by the hashed stem.
    let store_dir = base.join(&content.name);
    let stem = hashed_stem(&name_salt(&base)?, &content.name);
    let staging = base.join(format!("{stem}.{RESTORE_STAGED_EXT}"));
    let replaced = base.join(format!("{stem}.{RESTORE_REPLACED_EXT}"));
    let seed_staged = with_ext(&seed_path, RESTORE_STAGED_EXT);
    let id_staged = with_ext(&id_path, RESTORE_STAGED_EXT);
    // What a restore that died left: a swap to finish, staging to drop.
    finish_store_swap(&store_dir, &replaced)?;
    let staged = [&staging, &seed_staged, &id_staged];
    for path in staged {
        remove_any(path)?;
    }

    let build = || -> Result<u64, FfiError> {
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&staging)
                .map_err(io_err)?;
        }
        // 1) messages.db verbatim. Empty ⇒ none (Store::open will create it).
        // TASK-303 FFI3-2: a store already there is replaced either way;
        // `force` guards the identity only. Without the identity that store
        // is a restore that died before its marker or an orphan under a DEK
        // gone with its identity, and a backup without a database used to
        // leave it next to the new identity.
        let db_path = staging.join(STORE_DB_FILE);
        let mut missing = 0;
        if !content.db.is_empty() {
            NodeApi::atomic_write_0600(&db_path, &content.db)?;
            let mut store = min_store::Store::open(&db_path, Some(dek)).map_err(FfiError::from)?;
            // TASK-409: the copy's MLS states may sit behind generations
            // already sent; the 1:1 ones go, the groups owe a rotation.
            store.forget_restored_states().map_err(FfiError::from)?;
            let held = store
                .files_held()
                .map_err(|e| FfiError::Store(e.to_string()))?
                .into_iter()
                .map(|h| (h.file_id, h.sealed_len))
                .collect();
            // TASK-338: the files go with the database they belong to.
            restore_files(&min_store::files::files_dir_for(&db_path), &held)?;
            missing = store
                .files_mark_missing(min_store::now_ms())
                .map_err(|e| FfiError::Store(e.to_string()))?;
        }
        // 2) seed = entropy under the backup DEK (MNEMONIC_AT_REST_DOMAIN).
        let seed_blob = at_rest::seal(
            &entropy[..],
            &dek,
            MNEMONIC_AT_REST_DOMAIN,
            MNEMONIC_AT_REST_PLACE,
        );
        NodeApi::atomic_write_0600(&seed_staged, &seed_blob)?;
        // 3) identity (re-derived from entropy, model-A).
        let (sign_seed, enc_seed) = mnemonic::derive_seeds(entropy);
        let id = PrivateIdentity::from_seeds(sign_seed, enc_seed);
        // SEC-4: private_bytes() = Zeroizing<[u8;64]>; the local binding
        // keeps the Zeroizing wrapper until the end of the statement (zeroed on
        // drop), `&id_priv[..]` coerces to &[u8] for at_rest::seal.
        let id_priv = id.private_bytes();
        let id_blob = at_rest::seal(&id_priv[..], &dek, ID_AT_REST_DOMAIN, ID_AT_REST_PLACE);
        NodeApi::atomic_write_0600(&id_staged, &id_blob)?;
        Ok(missing)
    };
    // Write order on the live side: db → seed → identity LAST, the
    // presence of `<name>.identity` being the "restore complete" marker.
    let committed = build().and_then(|missing| {
        swap_store_dir(&store_dir, &staging, &replaced)?;
        std::fs::rename(&seed_staged, &seed_path).map_err(io_err)?;
        std::fs::rename(&id_staged, &id_path).map_err(io_err)?;
        Ok(missing)
    });
    if committed.is_err() {
        for path in staged {
            let _ = remove_any(path);
        }
    }
    committed
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    /// A byte no field but the secrets carries, in the form `Debug` prints it.
    const MARK: u8 = 0xA7;
    const MARK_PRINTED: &str = "167";
    /// Words no field but the mnemonic carries.
    const MNEMONIC: &str = "zebra zebra zebra";

    #[test]
    fn bundle_parts_debug_does_not_print_the_key_material() {
        let parts = BundleParts {
            entropy: vec![MARK; 16],
            dek: [MARK; 32],
            name: "alice".into(),
            db: Vec::new(),
        };
        let printed = format!("{parts:?}");
        assert!(printed.contains("alice"), "control: the name prints");
        assert!(
            !printed.contains(MARK_PRINTED),
            "key material printed: {printed}"
        );
    }

    #[test]
    fn backup_content_debug_does_not_print_the_key_material() {
        let content = BackupContent {
            identity: IdentityInfo {
                name: "alice".into(),
                identity_hash_hex: String::new(),
                destination_hash_hex: String::new(),
                public_key_hex: String::new(),
                hybrid_identity_hex: String::new(),
                mnemonic: Some(MNEMONIC.into()),
            },
            name: "alice".into(),
            dek: vec![MARK; 32],
            entropy: vec![MARK; 16],
            db: Vec::new(),
        };
        let printed = format!("{content:?}");
        assert!(printed.contains("alice"), "control: the name prints");
        assert!(
            !printed.contains(MARK_PRINTED),
            "key material printed: {printed}"
        );
    }

    #[test]
    fn identity_info_debug_does_not_print_the_mnemonic() {
        let info = IdentityInfo {
            name: "alice".into(),
            identity_hash_hex: String::new(),
            destination_hash_hex: String::new(),
            public_key_hex: String::new(),
            hybrid_identity_hex: String::new(),
            mnemonic: Some(MNEMONIC.into()),
        };
        let printed = format!("{info:?}");
        assert!(printed.contains("alice"), "control: the name prints");
        assert!(
            !printed.contains("zebra"),
            "the mnemonic printed: {printed}"
        );
    }
}
