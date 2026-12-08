use std::fmt;

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::timestamp;

/// The stage of a prerelease. The variant order is the order of precedence: an alpha comes before a
/// beta, a beta before a release candidate, and every one of them before the release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Stage {
    Alpha(u32),
    Beta(u32),
    Rc(u32),
    Release,
}

/// A client version such as `0.11.0` or `0.11.0-rc.1`: three canonical `u32` numbers and
/// optionally `-alpha.<n>`, `-beta.<n>` or `-rc.<n>`. The derived order is the semver precedence of
/// this grammar, so `0.11.0-rc.1` is older than `0.11.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientVersion {
    major: u32,
    minor: u32,
    patch: u32,
    stage: Stage,
}

fn canonical(part: &str) -> Option<u32> {
    part.parse::<u32>().ok().filter(|n| n.to_string() == part)
}

impl ClientVersion {
    /// The version of a claim's `client` field: `open-pact-client 1.2.3`, with nothing else.
    pub fn parse_claim(client: &str) -> Option<ClientVersion> {
        client.strip_prefix("open-pact-client ")?.parse().ok()
    }
}

impl std::str::FromStr for ClientVersion {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let bad = || {
            format!(
                "{text:?} is not a client version: use <major>.<minor>.<patch>, optionally with -alpha.<n>, -beta.<n> or -rc.<n>"
            )
        };
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (text, None),
        };
        let numbers: Vec<u32> = core
            .split('.')
            .map(canonical)
            .collect::<Option<_>>()
            .ok_or_else(bad)?;
        let [major, minor, patch] = numbers[..] else {
            return Err(bad());
        };
        let stage = match pre {
            None => Stage::Release,
            Some(pre) => {
                let (name, number) = pre.split_once('.').ok_or_else(bad)?;
                let number = canonical(number).ok_or_else(bad)?;
                match name {
                    "alpha" => Stage::Alpha(number),
                    "beta" => Stage::Beta(number),
                    "rc" => Stage::Rc(number),
                    _ => return Err(bad()),
                }
            }
        };
        Ok(ClientVersion {
            major,
            minor,
            patch,
            stage,
        })
    }
}

impl fmt::Display for ClientVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        match self.stage {
            Stage::Alpha(n) => write!(f, "-alpha.{n}"),
            Stage::Beta(n) => write!(f, "-beta.{n}"),
            Stage::Rc(n) => write!(f, "-rc.{n}"),
            Stage::Release => Ok(()),
        }
    }
}

impl TryFrom<String> for ClientVersion {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
    }
}

impl From<ClientVersion> for String {
    fn from(version: ClientVersion) -> String {
        version.to_string()
    }
}

impl Serialize for ClientVersion {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ClientVersion {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// The instant at which access of an older client ends, as the manifest writes it: an RFC 3339
/// date and time, or a plain date `YYYY-MM-DD`, which stands for the end of that day in UTC. The
/// text is kept as written, so the manifest keeps its bytes when it is written back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deadline {
    text: String,
    at: OffsetDateTime,
}

impl Deadline {
    pub fn at(&self) -> OffsetDateTime {
        self.at
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl std::str::FromStr for Deadline {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let bad = || {
            format!(
                "{text:?} is not a deadline: use an RFC 3339 date and time, or a date such as 2026-12-15"
            )
        };
        let at = if text.len() == 10 {
            // The shared parser reads a padded field such as `2026- 1-01`; here only `YYYY-MM-DD`.
            let shaped = text.bytes().enumerate().all(|(i, b)| {
                if i == 4 || i == 7 {
                    b == b'-'
                } else {
                    b.is_ascii_digit()
                }
            });
            shaped
                .then(|| timestamp::parse_date(text))
                .flatten()
                .and_then(|day| day.next_day())
                .map(|day| day.midnight().assume_utc())
        } else {
            timestamp::parse_rfc3339(text)
        };
        Ok(Deadline {
            text: text.to_owned(),
            at: at.ok_or_else(bad)?,
        })
    }
}

impl Serialize for Deadline {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.text)
    }
}

impl<'de> Deserialize<'de> for Deadline {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// `min_client = { version = "0.11.0", by = "2026-12-15" }`: the gateway accepts `version` or newer.
/// An older client is warned until `by` and denied from then on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinClient {
    pub version: ClientVersion,
    pub by: Deadline,
}

impl MinClient {
    /// How the client stands at `now`: `None` when it meets the minimum, else the time left until
    /// `by` (`Some(Duration)`), or `Err(by)` once the deadline is over.
    pub fn standing(
        &self,
        client: ClientVersion,
        now: OffsetDateTime,
    ) -> Option<Result<Duration, OffsetDateTime>> {
        if client >= self.version {
            return None;
        }
        let by = self.by.at();
        Some(if now < by { Ok(by - now) } else { Err(by) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> ClientVersion {
        text.parse().unwrap()
    }

    #[test]
    fn versions_order_like_semver_for_the_accepted_grammar() {
        let ascending = [
            "0.9.0",
            "0.10.0-alpha.1",
            "0.10.0-alpha.2",
            "0.10.0-beta.1",
            "0.10.0-rc.1",
            "0.10.0-rc.2",
            "0.10.0",
            "0.10.1",
            "0.11.0-rc.1",
            "0.11.0",
            "1.9.0",
            "1.10.0",
            "2.0.0",
        ];
        for pair in ascending.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
        assert_eq!(v("0.11.0"), v("0.11.0"));
    }

    #[test]
    fn a_prerelease_is_older_than_its_release() {
        assert!(v("0.11.0-rc.1") < v("0.11.0"));
    }

    #[test]
    fn only_the_canonical_grammar_parses() {
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.2.x",
            "1.2.3-",
            "1.2.3-rc",
            "1.2.3-rc.01",
            "1.2.3-dev.1",
            "1.2.3+build",
            " 1.2.3",
            "v1.2.3",
            "-1.2.3",
            "99999999999.0.0",
        ] {
            assert!(bad.parse::<ClientVersion>().is_err(), "{bad:?}");
        }
        for good in [
            "0.0.0",
            "1.2.3",
            "1.2.3-alpha.1",
            "1.2.3-beta.10",
            "1.2.3-rc.0",
        ] {
            assert_eq!(v(good).to_string(), good);
        }
    }

    #[test]
    fn a_claim_names_its_version_after_the_program() {
        assert_eq!(
            ClientVersion::parse_claim("open-pact-client 1.2.3-rc.1"),
            Some(v("1.2.3-rc.1"))
        );
        for bad in [
            "1.2.3",
            "open-pact-client",
            "open-pact-client  1.2.3",
            "other 1.2.3",
        ] {
            assert_eq!(ClientVersion::parse_claim(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_plain_date_ends_at_the_end_of_that_day() {
        let day: Deadline = "2026-12-15".parse().unwrap();
        assert_eq!(
            day.at(),
            timestamp::parse_rfc3339("2026-12-16T00:00:00Z").unwrap()
        );
        let instant: Deadline = "2026-12-15T10:30:00+01:00".parse().unwrap();
        assert_eq!(
            instant.at(),
            timestamp::parse_rfc3339("2026-12-15T09:30:00Z").unwrap()
        );
        assert_eq!(instant.as_str(), "2026-12-15T10:30:00+01:00");
        for bad in [
            "",
            "tomorrow",
            "2026-13-01",
            "2026-12-15T10:30",
            "15.12.2026",
            "2026- 1-01",
            "2026-1-1 ",
            "+026-12-15",
        ] {
            assert!(bad.parse::<Deadline>().is_err(), "{bad:?}");
        }
    }
}
