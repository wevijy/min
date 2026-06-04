//! FT-net4 bug-2/7: sealed inbound spool — codec + seal-to-self.
//!
//! Когда DEK залочен (app в фоне), входящее LXMF уже расшифровано в RAM
//! (identity-ключами, не DEK), но `inbox_insert` не может записать в Store
//! (`Err(Locked)`). Вместо drop сериализуем поля в [`SpoolRecord`], шифруем
//! **публичным** ключом собственной identity (`identity_crypto::encrypt` —
//! seal-to-self, секрета для записи не нужно) и кладём raw-байты в
//! `Store::spool_append`. На foreground (DEK есть) `drain` расшифровывает
//! приватным ключом и переносит в inbox. См. `plans/sealed-inbound-spool.md`.
//!
//! Формат (versioned, length-prefixed; локальный, НЕ wire ⇒ без golden-cross):
//! ```text
//! ver(1)=1 | source_hash(16) | received_at(i64 BE,8) | lxmf_ts(f64 BE,8)
//!   | ttl: flag(1) [+ u32 BE]
//!   | title: flag(1) [+ u32 BE len + bytes]
//!   | reply_quote: flag(1) [+ u32 BE len + bytes]
//!   | content: u32 BE len + bytes   (always last)
//! ```

use min_crypto::identity_crypto::{self, IdentityCryptoError};
use min_identity::{PrivateIdentity, PublicIdentity};
use thiserror::Error;

const SPOOL_VER: u8 = 1;

#[derive(Debug, Error)]
pub enum SpoolError {
    #[error("spool record truncated/bad: {0}")]
    BadRecord(&'static str),
    #[error("unsupported spool version {0}")]
    BadVersion(u8),
    #[error("spool decrypt failed: {0}")]
    Decrypt(#[from] IdentityCryptoError),
}

/// Достаточный для восстановления `inbox_insert`(+meta) снимок входящего LXMF.
/// Поля 1:1 с тем, что пишет `handlers.rs` (inbox_insert + set_expires +
/// set_reply_quote + set_lxmf_timestamp).
#[derive(Debug, Clone, PartialEq)]
pub struct SpoolRecord {
    pub source_hash: [u8; 16],
    pub title: Option<Vec<u8>>,
    pub content: Vec<u8>,
    pub received_at: i64,
    pub ttl_secs: Option<u32>,
    pub reply_quote: Option<Vec<u8>>,
    pub lxmf_timestamp: f64,
}

impl SpoolRecord {
    /// Сериализовать в length-prefixed байты (см. модульный формат).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(34 + self.content.len());
        out.push(SPOOL_VER);
        out.extend_from_slice(&self.source_hash);
        out.extend_from_slice(&self.received_at.to_be_bytes());
        out.extend_from_slice(&self.lxmf_timestamp.to_be_bytes());
        match self.ttl_secs {
            Some(t) => {
                out.push(1);
                out.extend_from_slice(&t.to_be_bytes());
            }
            None => out.push(0),
        }
        put_opt_blob(&mut out, self.title.as_deref());
        put_opt_blob(&mut out, self.reply_quote.as_deref());
        // content — всегда, последним.
        out.extend_from_slice(&(self.content.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.content);
        out
    }

    /// Разобрать обратно. Loud на любой обрезке/мусоре (не silent-default).
    pub fn decode(buf: &[u8]) -> Result<Self, SpoolError> {
        let mut c = Cursor { buf, pos: 0 };
        let ver = c.u8()?;
        if ver != SPOOL_VER {
            return Err(SpoolError::BadVersion(ver));
        }
        let source_hash = c.array16()?;
        let received_at = i64::from_be_bytes(c.take(8)?.try_into().unwrap());
        let lxmf_timestamp = f64::from_be_bytes(c.take(8)?.try_into().unwrap());
        let ttl_secs = if c.u8()? == 1 {
            Some(u32::from_be_bytes(c.take(4)?.try_into().unwrap()))
        } else {
            None
        };
        let title = c.opt_blob()?;
        let reply_quote = c.opt_blob()?;
        let clen = u32::from_be_bytes(c.take(4)?.try_into().unwrap()) as usize;
        let content = c.take(clen)?.to_vec();
        Ok(SpoolRecord { source_hash, title, content, received_at, ttl_secs, reply_quote, lxmf_timestamp })
    }
}

/// Запечатать запись для самого себя: encode → `identity_crypto::encrypt` к
/// СВОЕМУ публичному ключу. Для записи нужен лишь pubkey ⇒ безопасно при
/// залоченном DEK (секрета в RAM не требуется сверх уже присутствующего).
pub fn seal_to_self(self_public: &PublicIdentity, rec: &SpoolRecord) -> Vec<u8> {
    identity_crypto::encrypt(self_public, &rec.encode())
}

/// Распечатать (drain на foreground): `identity_crypto::decrypt` своим
/// приватным ключом → decode.
pub fn unseal(me: &PrivateIdentity, sealed: &[u8]) -> Result<SpoolRecord, SpoolError> {
    let plain = identity_crypto::decrypt(me, sealed)?;
    SpoolRecord::decode(&plain)
}

fn put_opt_blob(out: &mut Vec<u8>, blob: Option<&[u8]>) {
    match blob {
        Some(b) => {
            out.push(1);
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            out.extend_from_slice(b);
        }
        None => out.push(0),
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], SpoolError> {
        let end = self.pos.checked_add(n).ok_or(SpoolError::BadRecord("overflow"))?;
        if end > self.buf.len() {
            return Err(SpoolError::BadRecord("truncated"));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, SpoolError> {
        Ok(self.take(1)?[0])
    }
    fn array16(&mut self) -> Result<[u8; 16], SpoolError> {
        Ok(self.take(16)?.try_into().unwrap())
    }
    fn opt_blob(&mut self) -> Result<Option<Vec<u8>>, SpoolError> {
        if self.u8()? == 1 {
            let len = u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as usize;
            Ok(Some(self.take(len)?.to_vec()))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(content: &[u8], title: Option<&[u8]>, ttl: Option<u32>, rq: Option<&[u8]>) -> SpoolRecord {
        SpoolRecord {
            source_hash: [0xAB; 16],
            title: title.map(|t| t.to_vec()),
            content: content.to_vec(),
            received_at: 1_700_000_000_123,
            ttl_secs: ttl,
            reply_quote: rq.map(|r| r.to_vec()),
            lxmf_timestamp: 1_700_000_000.5,
        }
    }

    #[test]
    fn codec_roundtrip_all_combos() {
        let cases = [
            sample(b"hello mesh", Some(b"Title"), Some(3600), Some(b"quoted")),
            sample(b"", None, None, None),
            sample(&[0u8; 500], Some(b""), Some(0), Some(b"")),
            sample(&[0xFF; 32], None, Some(u32::MAX), None),
        ];
        for rec in cases {
            let bytes = rec.encode();
            let back = SpoolRecord::decode(&bytes).unwrap();
            assert_eq!(rec, back);
        }
    }

    #[test]
    fn seal_to_self_roundtrip() {
        let me = PrivateIdentity::generate();
        let rec = sample(b"secret while locked", Some(b"Alice"), Some(60), None);
        let sealed = seal_to_self(&me.public(), &rec);
        // Запечатано публичным, распечатано приватным — тем же identity.
        let back = unseal(&me, &sealed).unwrap();
        assert_eq!(rec, back);
    }

    #[test]
    fn unseal_wrong_identity_fails() {
        let me = PrivateIdentity::generate();
        let other = PrivateIdentity::generate();
        let sealed = seal_to_self(&me.public(), &sample(b"x", None, None, None));
        assert!(unseal(&other, &sealed).is_err());
    }

    #[test]
    fn decode_truncated_is_loud() {
        let bytes = sample(b"payload", Some(b"t"), Some(1), None).encode();
        for cut in [0, 1, 10, bytes.len() - 1] {
            assert!(SpoolRecord::decode(&bytes[..cut]).is_err(), "cut={cut} should fail");
        }
    }

    #[test]
    fn decode_bad_version_rejected() {
        let mut bytes = sample(b"p", None, None, None).encode();
        bytes[0] = 2;
        assert!(matches!(SpoolRecord::decode(&bytes), Err(SpoolError::BadVersion(2))));
    }
}
