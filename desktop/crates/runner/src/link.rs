//! The `open-pact://join?invitation=<opi1>` link that the company sign-in page opens. The link
//! only fills in the invitation: the owner still reviews the company and presses "Sign and join".

use std::fmt;

use percent_encoding::percent_decode_str;

use crate::words::{EN, LinkWords};

/// The URL scheme that the desktop app registers.
pub const SCHEME: &str = "open-pact";

/// The longest link the app reads. An invitation is a few hundred bytes.
const MAX_LINK: usize = 4096;

/// How many links wait while the app opens or waits for the command line tool.
const PENDING_MAX: usize = 4;

/// What the system gave the app. A link longer than `MAX_LINK` is not kept: only the fact that it
/// came, so that the window can say "The link is too long."
#[derive(Clone, Debug, PartialEq)]
pub enum Incoming {
    Link(String),
    TooLong,
}

/// The links that the system gave the app and the window has not read yet. It is bounded: a link
/// longer than `MAX_LINK` is stored as `Incoming::TooLong` without its text, and when more than
/// `PENDING_MAX` wait, the oldest go and the newest stay.
#[derive(Clone)]
pub struct LinkQueue {
    sender: async_channel::Sender<Incoming>,
    receiver: async_channel::Receiver<Incoming>,
}

impl Default for LinkQueue {
    fn default() -> Self {
        let (sender, receiver) = async_channel::bounded(PENDING_MAX);
        Self { sender, receiver }
    }
}

impl LinkQueue {
    pub fn push(&self, link: String) {
        let mut item = if link.len() > MAX_LINK {
            Incoming::TooLong
        } else {
            Incoming::Link(link)
        };
        while let Err(async_channel::TrySendError::Full(back)) = self.sender.try_send(item) {
            let _ = self.receiver.try_recv();
            item = back;
        }
    }

    /// The reading end. Every clone reads from the same queue.
    pub fn receiver(&self) -> async_channel::Receiver<Incoming> {
        self.receiver.clone()
    }
}

/// The text that stands for a join link where the app shows a command: the link holds a one-time
/// invitation, which must not stay in a list that the user can copy into a report.
pub const HIDDEN_LINK: &str = "open-pact://join?invitation=<hidden>";

#[derive(Clone, Debug, PartialEq)]
pub enum LinkError {
    NotJoin,
    NoInvitation,
    TooLong,
    Invalid(String),
}

impl LinkError {
    /// The text for the error line, in the language of `words`.
    pub fn text(&self, words: &LinkWords) -> String {
        match self {
            LinkError::NotJoin => words.not_join.to_owned(),
            LinkError::NoInvitation => words.no_invitation.to_owned(),
            LinkError::TooLong => words.too_long.to_owned(),
            LinkError::Invalid(why) => (words.invalid)(why),
        }
    }
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(&EN.link))
    }
}

/// The opi1 text of `open-pact://join?invitation=<opi1>`, percent-decoded and checked. The scheme
/// and the host `join` are compared without regard to case; the first `invitation` parameter wins.
pub fn invitation(link: &str) -> Result<String, LinkError> {
    if link.len() > MAX_LINK {
        return Err(LinkError::TooLong);
    }
    let (scheme, rest) = link.trim().split_once(':').ok_or(LinkError::NotJoin)?;
    if !scheme.eq_ignore_ascii_case(SCHEME) {
        return Err(LinkError::NotJoin);
    }
    let rest = rest.strip_prefix("//").ok_or(LinkError::NotJoin)?;
    let (target, query) = rest.split_once('?').unwrap_or((rest, ""));
    // At most one trailing slash: `join//` is not the link that the gateway page writes.
    let target = target.strip_suffix('/').unwrap_or(target);
    if !target.eq_ignore_ascii_case("join") {
        return Err(LinkError::NotJoin);
    }
    let query = query.split('#').next().unwrap_or_default();
    let value = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("invitation="))
        .filter(|value| !value.is_empty())
        .ok_or(LinkError::NoInvitation)?;
    let text = percent_decode_str(value)
        .decode_utf8()
        .map_err(|_| LinkError::Invalid("the text is not UTF-8".into()))?;
    let text = text.trim();
    let decoded =
        open_pact_core::Invitation::decode(text).map_err(|e| LinkError::Invalid(e.to_string()))?;
    // The text that the decoder accepted may differ from its canonical form (the decoder skips
    // spaces). What the app keeps, shows and hands on is the encoding of what it decoded.
    Ok(decoded.encode())
}

/// The link for an invitation that `invitation` accepted, written as the gateway page writes it.
pub fn link(opi1: &str) -> String {
    format!("{SCHEME}://join?invitation={}", opi1.replace(':', "%3A"))
}

/// The host of a gateway URL, with its port when it has one, read from the parsed URL: never the
/// user name or password that the address may hold. It is what the review screen shows, so that
/// the owner sees which company server the link names. `None`: the address cannot be read.
pub fn gateway_host(gateway: &str) -> Option<String> {
    let url = url::Url::parse(gateway).ok()?;
    let host = url.host_str()?.to_owned();
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

/// Registers the scheme for the current user. The command is `"<exe>" "%1"`, so a click on a join
/// link starts a new process that gets the link as its first argument. Each value is written only
/// when it differs, so a start changes nothing in the usual case. HKCU needs no administrator.
#[cfg(windows)]
pub fn register_windows(exe: &std::path::Path) -> std::io::Result<()> {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    fn set(key: &RegKey, name: &str, value: &str) -> std::io::Result<()> {
        if key.get_value::<String, _>(name).ok().as_deref() != Some(value) {
            key.set_value(name, &value)?;
        }
        Ok(())
    }
    let classes = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey(r"Software\Classes\open-pact")?
        .0;
    set(&classes, "", "URL:open-pact")?;
    set(&classes, "URL Protocol", "")?;
    let command = classes.create_subkey(r"shell\open\command")?.0;
    set(&command, "", &format!("\"{}\" \"%1\"", exe.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use open_pact_core::{Invitation, InvitationCode, LogKey, PublicKey, dev_key};

    fn opi1() -> String {
        let key = PublicKey::from(&dev_key::generate());
        let log = LogKey::new(
            "pact.example.com/log",
            &PublicKey::from(&dev_key::generate()),
        );
        Invitation::new(
            "https://pact.example.com",
            &key,
            &log,
            InvitationCode::from_bytes([7; 32]),
        )
        .encode()
    }

    #[test]
    fn a_link_that_the_gateway_page_built_gives_its_invitation() {
        let text = opi1();
        assert_eq!(invitation(&link(&text)).unwrap(), text);
        assert!(link(&text).contains("opi1%3A"));
    }

    #[test]
    fn a_raw_colon_and_other_spellings_work() {
        let text = opi1();
        let raw = format!("open-pact://join?invitation={text}");
        assert_eq!(invitation(&raw).unwrap(), text);
        let upper = format!("OPEN-PACT://JOIN?invitation={text}");
        assert_eq!(invitation(&upper).unwrap(), text);
        let slash = format!("open-pact://join/?invitation={text}");
        assert_eq!(invitation(&slash).unwrap(), text);
        let before = format!("open-pact://join?source=page&invitation={text}&invitation=opi1:x");
        assert_eq!(invitation(&before).unwrap(), text);
        let fragment = format!("open-pact://join?invitation={text}#top");
        assert_eq!(invitation(&fragment).unwrap(), text);
        let spaced = format!("  open-pact://join?invitation={text}\r\n");
        assert_eq!(invitation(&spaced).unwrap(), text);
    }

    #[test]
    fn a_link_that_is_not_a_join_link_is_refused() {
        let text = opi1();
        for other in [
            format!("http://join?invitation={text}"),
            format!("https://pact.example.com/join?invitation={text}"),
            format!("open-pact://admin?invitation={text}"),
            format!("open-pact:join?invitation={text}"),
            format!("open-pact://joined?invitation={text}"),
            "open-pact".to_owned(),
            String::new(),
        ] {
            assert_eq!(invitation(&other), Err(LinkError::NotJoin), "{other}");
        }
    }

    #[test]
    fn a_link_without_a_usable_invitation_is_refused() {
        assert_eq!(invitation("open-pact://join"), Err(LinkError::NoInvitation));
        assert_eq!(
            invitation("open-pact://join?"),
            Err(LinkError::NoInvitation)
        );
        assert_eq!(
            invitation("open-pact://join?invitation="),
            Err(LinkError::NoInvitation)
        );
        assert_eq!(
            invitation("open-pact://join?other=1"),
            Err(LinkError::NoInvitation)
        );
        let opi2 = opi1().replacen("opi1:", "opi2:", 1);
        assert!(matches!(
            invitation(&format!("open-pact://join?invitation={opi2}")),
            Err(LinkError::Invalid(_))
        ));
        assert!(matches!(
            invitation("open-pact://join?invitation=opi1%3A%21%21"),
            Err(LinkError::Invalid(_))
        ));
        assert!(matches!(
            invitation("open-pact://join?invitation=%FF%FE"),
            Err(LinkError::Invalid(_))
        ));
    }

    #[test]
    fn only_one_trailing_slash_is_allowed() {
        let text = opi1();
        let one = format!("open-pact://join/?invitation={text}");
        assert_eq!(invitation(&one).unwrap(), text);
        let two = format!("open-pact://join//?invitation={text}");
        assert_eq!(invitation(&two), Err(LinkError::NotJoin));
        assert_eq!(
            invitation(&format!("open-pact://join///?invitation={text}")),
            Err(LinkError::NotJoin)
        );
    }

    #[test]
    fn the_invitation_comes_back_in_its_canonical_form() {
        let text = opi1();
        let (head, tail) = text.split_at(20);
        let spaced = format!("open-pact://join?invitation={head}%20{tail}");
        let kept = invitation(&spaced).unwrap();
        assert_eq!(kept, text, "the space is not kept");
        // The link that the app hands on is built from it and holds no space.
        assert!(!link(&kept).contains("%20") && !link(&kept).contains(' '));
        assert_eq!(invitation(&link(&kept)).unwrap(), text);
    }

    #[test]
    fn the_queue_keeps_the_newest_links_and_drops_a_long_one() {
        let queue = LinkQueue::default();
        let reader = queue.receiver();
        queue.push("a".repeat(MAX_LINK + 1));
        assert_eq!(
            reader.try_recv().unwrap(),
            Incoming::TooLong,
            "a long link is queued as a note, not as its text"
        );
        for n in 0..10 {
            queue.push(format!("open-pact://join?n={n}"));
        }
        let kept: Vec<Incoming> = std::iter::from_fn(|| reader.try_recv().ok()).collect();
        let wanted: Vec<Incoming> = (6..10)
            .map(|n| Incoming::Link(format!("open-pact://join?n={n}")))
            .collect();
        assert_eq!(kept, wanted);
        let at_limit = "b".repeat(MAX_LINK);
        queue.push(at_limit.clone());
        assert_eq!(reader.try_recv().unwrap(), Incoming::Link(at_limit));
        // A long link in a full queue takes the place of the oldest, and keeps no text.
        for n in 0..4 {
            queue.push(format!("open-pact://join?n={n}"));
        }
        queue.push("c".repeat(MAX_LINK + 1));
        let kept: Vec<Incoming> = std::iter::from_fn(|| reader.try_recv().ok()).collect();
        assert_eq!(kept.len(), 4);
        assert_eq!(kept[3], Incoming::TooLong);
    }

    #[test]
    fn a_link_of_5000_bytes_is_too_long() {
        let long = format!("open-pact://join?invitation={}", "a".repeat(5000));
        assert_eq!(invitation(&long), Err(LinkError::TooLong));
    }

    #[test]
    fn the_review_shows_the_host_of_the_gateway() {
        for (gateway, shown) in [
            ("https://pact.example.com", Some("pact.example.com")),
            ("https://pact.example.com/", Some("pact.example.com")),
            (
                "http://pact.example.com:8080/x?y",
                Some("pact.example.com:8080"),
            ),
            (
                "https://alice:secret@pact.example.com:8443/x",
                Some("pact.example.com:8443"),
            ),
            ("https://alice@pact.example.com", Some("pact.example.com")),
            ("https://pact.example.com:443", Some("pact.example.com")),
            ("https://[::1]:8443", Some("[::1]:8443")),
            ("pact.example.com", None),
        ] {
            assert_eq!(gateway_host(gateway).as_deref(), shown, "{gateway}");
        }
    }

    #[test]
    fn a_refused_link_is_worded_in_both_languages() {
        let czech = &crate::words::CS.link;
        assert_eq!(LinkError::TooLong.to_string(), "The link is too long.");
        assert_eq!(LinkError::TooLong.text(czech), "Odkaz je příliš dlouhý.");
        assert_eq!(
            LinkError::Invalid("x".into()).text(czech),
            "Odkaz neobsahuje platnou pozvánku: x"
        );
    }
}
