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
pub const PENDING_MAX: usize = 4;

/// What the system gave the app. A link longer than `MAX_LINK` is not kept: only the fact that it
/// came, so that the window can say "The link is too long."
#[derive(Clone, Debug, PartialEq)]
pub enum Incoming {
    Link(String),
    TooLong,
}

/// The links that the system gave the app and the window has not read yet. It is bounded: a link
/// longer than `MAX_LINK` is stored as `Incoming::TooLong` without its text. Two ways in: `try_push`
/// refuses the next link when the queue is full and keeps every link it holds; `push_newest` drops
/// the oldest link to make room. Each method's doc says which path may use it.
#[derive(Clone, Debug)]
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
    fn incoming(link: String) -> Incoming {
        if link.len() > MAX_LINK {
            Incoming::TooLong
        } else {
            Incoming::Link(link)
        }
    }

    /// Keeps `link` only when a slot is free, and says whether it did. No link is dropped for it:
    /// a sender that is told `false` still has the link and can show it to the owner. Use it for
    /// every link that a sender is told about (the command line, a second process on Windows): a
    /// link that the window has confirmed to a sender is never evicted.
    pub fn try_push(&self, link: String) -> bool {
        self.sender.try_send(Self::incoming(link)).is_ok()
    }

    /// Keeps `link`; when the queue is full the oldest link goes, so the newest link always gets
    /// in. Use it only for a link that no sender is told about: macOS hands its links to the app
    /// with no answer to the sender, so a dropped link there cannot be confirmed as lost. Any link
    /// a sender is told about must go through `try_push`.
    pub fn push_newest(&self, link: String) {
        let mut item = Self::incoming(link);
        while let Err(async_channel::TrySendError::Full(back)) = self.sender.try_send(item) {
            // An empty queue means another reader took the item; the send goes on.
            self.receiver.try_recv().ok();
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

/// Where the app registers the scheme on Windows.
#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Registration {
    /// The machine install names this app, so the user's key is not written. `user_key_names_app`
    /// says that a user key which names this app was deleted, because it would shadow the machine key.
    Machine { user_key_names_app: bool },
    /// No machine install names this app, so the user's key names it.
    User,
}

/// The exe of a registered command such as `"C:\app\open-pact.exe" "%1"`, or `None` without a quoted path.
#[cfg(any(windows, test))]
fn command_path(command: &str) -> Option<&str> {
    let rest = command.trim_start().strip_prefix('"')?;
    rest.split_once('"').map(|(path, _)| path)
}

/// Two Windows paths name one file when they differ only in the `\\?\` prefix, the slash kind or the case.
#[cfg(any(windows, test))]
fn same_windows_path(a: &str, b: &str) -> bool {
    fn fold(path: &str) -> String {
        path.strip_prefix(r"\\?\")
            .unwrap_or(path)
            .replace('/', r"\")
            .to_ascii_lowercase()
    }
    fold(a) == fold(b)
}

/// The command with the path it quotes replaced by its canonical form, so that two spellings of one
/// file compare equal. Only a local absolute path is canonicalized: a relative path depends on the
/// folder of the process, and a UNC path keeps its text. A path that cannot be canonicalized keeps
/// its text too.
#[cfg(any(windows, test))]
fn canonical_command(command: Option<String>) -> Option<String> {
    let command = command?;
    let Some(path) = command_path(&command) else {
        return Some(command);
    };
    if !std::path::Path::new(path).is_absolute() || path.starts_with(r"\\") {
        return Some(command);
    }
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return Some(command);
    };
    let quoted = format!("\"{path}\"");
    Some(command.replacen(&quoted, &format!("\"{}\"", canonical.display()), 1))
}

/// Whether the command quotes the file `exe`.
#[cfg(any(windows, test))]
fn names_exe(command: Option<&str>, exe: &str) -> bool {
    command
        .and_then(command_path)
        .is_some_and(|path| same_windows_path(path, exe))
}

/// Decides the registration from the commands that the machine and the user keys hold now.
#[cfg(any(windows, test))]
pub fn registration(machine: Option<&str>, user: Option<&str>, exe: &str) -> Registration {
    if names_exe(machine, exe) {
        Registration::Machine {
            user_key_names_app: names_exe(user, exe),
        }
    } else {
        Registration::User
    }
}

/// Registers the scheme. The command is `"<exe>" "%1"`, so a click on a join link starts a new
/// process that gets the link as its first argument. When the machine install (the MSI) already
/// names this exe, the machine key does the work and HKCU stays empty for the scheme. Otherwise the
/// command goes to HKCU, as before. Each value is written only when it differs, so a start changes
/// nothing in the usual case. HKCU needs no administrator.
#[cfg(windows)]
pub fn register_windows(exe: &std::path::Path) -> std::io::Result<Registration> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    const CLASS: &str = r"Software\Classes\open-pact";
    const COMMAND: &str = r"Software\Classes\open-pact\shell\open\command";

    fn set(key: &RegKey, name: &str, value: &str) -> std::io::Result<()> {
        if key.get_value::<String, _>(name).ok().as_deref() != Some(value) {
            key.set_value(name, &value)?;
        }
        Ok(())
    }
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let user = RegKey::predef(HKEY_CURRENT_USER);
    let read = |root: &RegKey| {
        root.open_subkey(COMMAND)
            .and_then(|key| key.get_value::<String, _>(""))
            .ok()
    };
    let canonical = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let exe_text = canonical.display().to_string();
    let machine_command = canonical_command(read(&machine));
    // The user key matters only when the machine key names this exe, so it is read only then.
    let user_command = if names_exe(machine_command.as_deref(), &exe_text) {
        canonical_command(read(&user))
    } else {
        None
    };
    let plan = registration(
        machine_command.as_deref(),
        user_command.as_deref(),
        &exe_text,
    );
    match plan {
        Registration::Machine { user_key_names_app } => {
            if user_key_names_app {
                user.delete_subkey_all(CLASS)?;
            }
        }
        Registration::User => {
            let classes = user.create_subkey(CLASS)?.0;
            set(&classes, "", "URL:open-pact")?;
            set(&classes, "URL Protocol", "")?;
            let command = classes.create_subkey(r"shell\open\command")?.0;
            set(&command, "", &format!("\"{}\" \"%1\"", exe.display()))?;
        }
    }
    Ok(plan)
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

    /// A link that has no free slot is refused, never taken in place of an older one.
    #[test]
    fn a_full_queue_refuses_a_link_and_keeps_every_link_it_holds() {
        let queue = LinkQueue::default();
        let reader = queue.receiver();
        let link = |n: usize| format!("open-pact://join?n={n}");
        for n in 0..PENDING_MAX {
            assert!(queue.try_push(link(n)), "slot {n} is free");
        }
        assert!(!queue.try_push(link(PENDING_MAX)));
        assert!(!queue.try_push(link(PENDING_MAX + 1)));
        let kept: Vec<Incoming> = std::iter::from_fn(|| reader.try_recv().ok()).collect();
        let wanted: Vec<Incoming> = (0..PENDING_MAX).map(|n| Incoming::Link(link(n))).collect();
        assert_eq!(kept, wanted);
        // A read frees a slot.
        assert!(queue.try_push(link(9)));
        // A long link takes a slot as a note.
        let long = LinkQueue::default();
        assert!(long.try_push("a".repeat(MAX_LINK + 1)));
        assert_eq!(long.receiver().try_recv().unwrap(), Incoming::TooLong);
    }

    /// The command-line link goes in before the receiver of second processes starts. Four links
    /// handed over after it fill the queue; the one that does not fit is refused to its sender, and
    /// no link that was confirmed (the start link and the first three) is dropped.
    #[test]
    fn four_handed_over_links_and_a_start_link_never_drop_a_confirmed_link() {
        let queue = LinkQueue::default();
        let reader = queue.receiver();
        let link = |n: usize| format!("open-pact://join?n={n}");
        assert!(queue.try_push(link(0)), "the start link");
        let confirmed: Vec<bool> = (1..=PENDING_MAX).map(|n| queue.try_push(link(n))).collect();
        assert_eq!(confirmed, vec![true, true, true, false]);
        let kept: Vec<Incoming> = std::iter::from_fn(|| reader.try_recv().ok()).collect();
        let wanted: Vec<Incoming> = (0..PENDING_MAX).map(|n| Incoming::Link(link(n))).collect();
        assert_eq!(kept, wanted);
    }

    /// The macOS path: a full queue drops its oldest link, and the newest link gets in.
    #[test]
    fn a_full_queue_with_push_newest_keeps_the_newest_link() {
        let queue = LinkQueue::default();
        let reader = queue.receiver();
        let link = |n: usize| format!("open-pact://join?n={n}");
        for n in 0..PENDING_MAX {
            queue.push_newest(link(n));
        }
        queue.push_newest(link(PENDING_MAX));
        let kept: Vec<Incoming> = std::iter::from_fn(|| reader.try_recv().ok()).collect();
        let wanted: Vec<Incoming> = (1..=PENDING_MAX).map(|n| Incoming::Link(link(n))).collect();
        assert_eq!(kept, wanted);
    }

    #[test]
    fn a_long_link_is_queued_as_a_note_without_its_text() {
        let queue = LinkQueue::default();
        assert!(queue.try_push("a".repeat(MAX_LINK + 1)));
        assert_eq!(queue.receiver().try_recv().unwrap(), Incoming::TooLong);
        let at_limit = "b".repeat(MAX_LINK);
        assert!(queue.try_push(at_limit.clone()));
        assert_eq!(
            queue.receiver().try_recv().unwrap(),
            Incoming::Link(at_limit)
        );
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
        assert_eq!(
            LinkError::TooLong.to_string(),
            "The link is too long. Ask IT for a new link."
        );
        assert_eq!(
            LinkError::TooLong.text(czech),
            "Odkaz je příliš dlouhý. Požádejte IT o nový odkaz."
        );
        assert_eq!(
            LinkError::Invalid("x".into()).text(czech),
            "Pozvánka v odkazu nefunguje: x. Požádejte IT o novou."
        );
    }

    const EXE: &str = r"C:\Program Files\open-pact-client\open-pact.exe";

    fn command(exe: &str) -> String {
        format!("\"{exe}\" \"%1\"")
    }

    #[test]
    fn a_machine_key_that_names_this_app_leaves_the_user_key_unwritten() {
        let machine = command(EXE);
        assert_eq!(
            registration(Some(&machine), None, EXE),
            Registration::Machine {
                user_key_names_app: false
            }
        );
        let other_user = command(r"C:\Users\me\AppData\Local\Programs\open-pact\open-pact.exe");
        assert_eq!(
            registration(Some(&machine), Some(&other_user), EXE),
            Registration::Machine {
                user_key_names_app: false
            }
        );
    }

    #[test]
    fn a_user_key_that_names_this_app_is_removed_when_the_machine_key_does() {
        let machine = command(EXE);
        let user = command(EXE);
        assert_eq!(
            registration(Some(&machine), Some(&user), EXE),
            Registration::Machine {
                user_key_names_app: true
            }
        );
    }

    #[test]
    fn a_registered_path_compares_by_the_file_it_names() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("open-pact.exe");
        std::fs::write(&exe, b"").unwrap();
        let canonical = std::fs::canonicalize(&exe).unwrap();
        let dotted = dir
            .path()
            .join("..")
            .join(dir.path().file_name().unwrap())
            .join("open-pact.exe");
        let machine = canonical_command(Some(command(&dotted.display().to_string())));
        assert_eq!(
            registration(machine.as_deref(), None, &canonical.display().to_string()),
            Registration::Machine {
                user_key_names_app: false
            }
        );
        let gone = command(r"C:\gone\open-pact.exe");
        assert_eq!(canonical_command(Some(gone.clone())), Some(gone));
    }

    #[test]
    fn a_relative_registered_path_keeps_its_text_and_is_not_removed() {
        let relative = command("open-pact.exe");
        assert_eq!(
            canonical_command(Some(relative.clone())),
            Some(relative.clone())
        );
        assert_eq!(
            registration(Some(&command(EXE)), Some(&relative), EXE),
            Registration::Machine {
                user_key_names_app: false
            }
        );
    }

    #[test]
    fn a_machine_key_that_names_another_exe_leaves_the_user_to_register() {
        let machine = command(r"C:\Users\me\AppData\Local\Programs\open-pact\open-pact.exe");
        assert_eq!(registration(Some(&machine), None, EXE), Registration::User);
        let user = command(EXE);
        assert_eq!(
            registration(Some(&machine), Some(&user), EXE),
            Registration::User
        );
    }

    #[test]
    fn a_missing_machine_key_leaves_the_user_to_register() {
        assert_eq!(registration(None, None, EXE), Registration::User);
        let user = command(EXE);
        assert_eq!(registration(None, Some(&user), EXE), Registration::User);
    }

    #[test]
    fn the_same_exe_matches_across_the_extended_prefix_the_slash_kind_and_the_case() {
        let machine = r#""C:/program files/OPEN-PACT-CLIENT/open-pact.exe" "%1""#;
        assert_eq!(
            registration(
                Some(machine),
                None,
                r"\\?\C:\Program Files\open-pact-client\open-pact.exe"
            ),
            Registration::Machine {
                user_key_names_app: false
            }
        );
    }

    #[test]
    fn a_command_without_a_quoted_path_names_no_exe() {
        assert_eq!(command_path("C:\\app\\open-pact.exe %1"), None);
        assert_eq!(command_path(""), None);
        assert_eq!(registration(Some("garbage"), None, EXE), Registration::User);
    }
}
