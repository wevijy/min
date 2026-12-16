// SPDX-License-Identifier: Apache-2.0
//! TASK-776/778: the more roads to a node a link names
//! (`plans/transport-candidates-2026-12.md` §7): `--also <[host:]port[/wifi|/cell]>`.
//!
//! Profile 0 is the link's `h`/`p`; each `--also` is profile `i`, written as
//! `h<i>=&p<i>=` with an optional network mark `m<i>=`. The wrapper, pin and
//! SNI are inherited from profile 0: the same node, key and certificate on
//! another port or address.

use std::fmt;

/// Most profiles one link carries, profile 0 included (§7.1).
pub(crate) const MAX_NODE_PROFILES: usize = 8;

/// The network a profile is meant for (§7.1, `m<i>=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetMark {
    /// Only on Wi-Fi.
    Wifi,
    /// Only on a cellular network.
    Cell,
}

impl NetMark {
    /// The mark as the link writes it.
    fn code(self) -> &'static str {
        match self {
            Self::Wifi => "w",
            Self::Cell => "c",
        }
    }

    /// The mark as `--also` writes it.
    fn word(self) -> &'static str {
        match self {
            Self::Wifi => "wifi",
            Self::Cell => "cell",
        }
    }
}

/// One `--also`: another road to the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AlsoProfile {
    /// The host; `None` is the node's own `--host`, and `min serve` then
    /// listens on [`Self::port`] itself.
    pub(crate) host: Option<String>,
    pub(crate) port: u16,
    pub(crate) mark: Option<NetMark>,
}

impl AlsoProfile {
    /// Parse `[host:]port[/wifi|/cell]`; an IPv6 host is bracketed.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (road, mark) = match text.split_once('/') {
            Some((road, "wifi")) => (road, Some(NetMark::Wifi)),
            Some((road, "cell")) => (road, Some(NetMark::Cell)),
            Some((_, other)) => {
                return Err(format!("network mark {other:?}: use /wifi or /cell"));
            }
            None => (text, None),
        };
        let (host, port) = match road.rsplit_once(':') {
            Some((host, port)) => (Some(host), port),
            None => (None, road),
        };
        let port: u16 = port
            .parse()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("{road:?}: the port must be in 1..65535"))?;
        let host = match host {
            Some("") => return Err(format!("{road:?}: empty host")),
            Some(h) if h.contains(':') && !(h.starts_with('[') && h.ends_with(']')) => {
                return Err(format!("{road:?}: bracket an IPv6 host, [addr]:port"));
            }
            Some(h) => Some(h.to_owned()),
            None => None,
        };
        Ok(Self { host, port, mark })
    }
}

impl fmt::Display for AlsoProfile {
    /// The form [`AlsoProfile::parse`] reads back.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(host) = &self.host {
            write!(f, "{host}:")?;
        }
        write!(f, "{}", self.port)?;
        if let Some(mark) = self.mark {
            write!(f, "/{}", mark.word())?;
        }
        Ok(())
    }
}

/// Refuse a list of more roads than a link carries.
pub(crate) fn check_count(also: &[AlsoProfile]) -> anyhow::Result<()> {
    if also.len() + 1 > MAX_NODE_PROFILES {
        anyhow::bail!(
            "--also: at most {} more roads — a link carries {MAX_NODE_PROFILES} in all",
            MAX_NODE_PROFILES - 1
        );
    }
    Ok(())
}

/// Refuse roads on an unwrapped link: without a node key nothing binds a
/// second road to the node the person approves, and a phone refuses such
/// a link whole (`plans/transport-candidates-2026-12.md` §7.1).
pub(crate) fn check_wrapped(also: &[AlsoProfile], wrapped: bool) -> anyhow::Result<()> {
    if !also.is_empty() && !wrapped {
        anyhow::bail!("--also needs the wrapper (`t1`): a plain link carries one road only");
    }
    Ok(())
}

/// The keys of profiles 1… for a link whose profile 0 is at `host`.
pub(crate) fn link_suffix(
    host: &str,
    also: &[AlsoProfile],
    encode: impl Fn(&str) -> String,
) -> String {
    let mut out = String::new();
    for (i, profile) in also.iter().enumerate() {
        let n = i + 1;
        let host = profile.host.as_deref().unwrap_or(host);
        out.push_str(&format!("&h{n}={}&p{n}={}", encode(host), profile.port));
        if let Some(mark) = profile.mark {
            out.push_str(&format!("&m{n}={}", mark.code()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn also_reads_port_host_and_mark() {
        let p = |s| AlsoProfile::parse(s).unwrap();
        assert_eq!(
            p("443/wifi"),
            AlsoProfile {
                host: None,
                port: 443,
                mark: Some(NetMark::Wifi)
            }
        );
        assert_eq!(
            p("198.51.100.9:24123"),
            AlsoProfile {
                host: Some("198.51.100.9".into()),
                port: 24123,
                mark: None
            }
        );
        assert_eq!(
            p("[2001:db8::1]:443/cell"),
            AlsoProfile {
                host: Some("[2001:db8::1]".into()),
                port: 443,
                mark: Some(NetMark::Cell)
            }
        );
        for text in ["443/wifi", "198.51.100.9:24123", "[2001:db8::1]:443/cell"] {
            assert_eq!(p(text).to_string(), text, "written back as read");
        }
    }

    #[test]
    fn also_refuses_what_a_link_cannot_carry() {
        for bad in [
            "0",
            "65536",
            "443/lte",
            ":443",
            "2001:db8::1:443",
            "host:",
            "",
        ] {
            assert!(AlsoProfile::parse(bad).is_err(), "{bad:?} accepted");
        }
        let seven = vec![AlsoProfile::parse("443").unwrap(); MAX_NODE_PROFILES - 1];
        assert!(check_count(&seven).is_ok());
        let eight = vec![AlsoProfile::parse("443").unwrap(); MAX_NODE_PROFILES];
        assert!(check_count(&eight).is_err());
        assert!(
            check_wrapped(&seven, false).is_err(),
            "a plain link has one road"
        );
        assert!(check_wrapped(&seven, true).is_ok());
        assert!(check_wrapped(&[], false).is_ok());
    }
}
