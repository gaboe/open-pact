//! The schedule sentence of a signed manifest, read back into its parts so that the words of a
//! language can say it again. The client library writes it in English (`Schedule` in the core), and
//! the status JSON carries only that text, so the parts are read from it. A sentence that does not
//! fit stays English.

/// What the schedule asks: where the device must be, and how often it sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Policy<'a> {
    /// The flat form: one probe or none, and one interval.
    Flat {
        probe: Option<Probe<'a>>,
        minutes: u32,
    },
    /// The place form: one clause for each part, in the order the library writes them.
    Clauses(Vec<Clause<'a>>),
}

/// The address that a VPN probe asks, and the name that it must answer with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe<'a> {
    pub name: Option<&'a str>,
    pub address: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Clause<'a> {
    /// On the company VPN: how often it checks and how often it sends at the least.
    Vpn {
        /// One or more addresses, joined with " or " in the sentence; any one answering counts.
        probes: Vec<Probe<'a>>,
        check_minutes: u32,
        send_minutes: u32,
    },
    /// On any network.
    Always { minutes: u32 },
}

/// What the library writes after "and at once when".
const AGAIN: &str = "and at once when a result gets worse or a failing control passes again";

/// The schedule sentence without its first words, and whether it ended with a full stop. The
/// place form ends with one and the flat form does not.
pub fn parse(text: &str) -> Option<(Policy<'_>, bool)> {
    let (body, dot) = match text.strip_suffix('.') {
        Some(body) => (body, true),
        None => (text, false),
    };
    flat(body)
        .or_else(|| clauses(body))
        .map(|policy| (policy, dot))
}

/// "minute", "hour", "5 minutes", "1 hour", "2 hours": the way the library words an interval.
fn minutes(text: &str) -> Option<u32> {
    match text {
        "minute" => Some(1),
        "hour" => Some(60),
        _ => {
            let (number, unit) = text.split_once(' ')?;
            let number: u32 = number.parse().ok()?;
            match unit {
                "minute" | "minutes" => Some(number),
                "hour" | "hours" => number.checked_mul(60),
                _ => None,
            }
        }
    }
}

fn probe(text: &str) -> Probe<'_> {
    match text.split_once(" at ") {
        Some((name, address)) => Probe {
            name: Some(name),
            address,
        },
        None => Probe {
            name: None,
            address: text,
        },
    }
}

fn flat(body: &str) -> Option<Policy<'_>> {
    let again = format!(", {AGAIN}");
    if let Some(rest) = body.strip_prefix("only while ") {
        let rest = rest.strip_suffix(again.as_str())?;
        let (head, interval) = rest.rsplit_once(", every ")?;
        let probe = match head.split_once(" answers at ") {
            Some((name, address)) => Probe {
                name: Some(name),
                address,
            },
            None => Probe {
                name: None,
                address: head.strip_suffix(" answers")?,
            },
        };
        return Some(Policy::Flat {
            probe: Some(probe),
            minutes: minutes(interval)?,
        });
    }
    let interval = body
        .strip_prefix("every ")?
        .strip_suffix(format!(" on any network{again}").as_str())?;
    Some(Policy::Flat {
        probe: None,
        minutes: minutes(interval)?,
    })
}

fn clauses(body: &str) -> Option<Policy<'_>> {
    body.split("; ")
        .map(clause)
        .collect::<Option<Vec<_>>>()
        .filter(|clauses| !clauses.is_empty())
        .map(Policy::Clauses)
}

fn clause(text: &str) -> Option<Clause<'_>> {
    if let Some(rest) = text.strip_prefix("on the company VPN (") {
        let (probe_text, rest) = rest.split_once(") checks every ")?;
        let (check, send) = rest.split_once(
            ", sends at once on connect or when a result gets worse or a failing control passes again, and at least every ",
        )?;
        return Some(Clause::Vpn {
            probes: probe_text.split(" or ").map(probe).collect(),
            check_minutes: minutes(check)?,
            send_minutes: minutes(send)?,
        });
    }
    let interval = text
        .strip_prefix("on any network every ")?
        .strip_suffix(format!(", {AGAIN}").as_str())?;
    Some(Clause::Always {
        minutes: minutes(interval)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flat_forms_are_read_back() {
        let named = "only while vpn.example.test answers at 192.0.2.1:443, every 55 minutes, and at once when a result gets worse or a failing control passes again";
        assert_eq!(
            parse(named),
            Some((
                Policy::Flat {
                    probe: Some(Probe {
                        name: Some("vpn.example.test"),
                        address: "192.0.2.1:443"
                    }),
                    minutes: 55
                },
                false
            ))
        );
        let bare = "only while [::1]:443 answers, every 5 minutes, and at once when a result gets worse or a failing control passes again";
        assert!(matches!(
            parse(bare),
            Some((
                Policy::Flat {
                    probe: Some(Probe { name: None, .. }),
                    minutes: 5
                },
                false
            ))
        ));
        let any = "every 1 hour on any network, and at once when a result gets worse or a failing control passes again";
        assert_eq!(
            parse(any),
            Some((
                Policy::Flat {
                    probe: None,
                    minutes: 60
                },
                false
            ))
        );
    }

    #[test]
    fn the_place_form_is_read_back_clause_by_clause() {
        let both = "on the company VPN (vpn.example.org at 10.0.0.1:443) checks every 5 minutes, sends at once on connect or when a result gets worse or a failing control passes again, and at least every hour; on any network every 24 hours, and at once when a result gets worse or a failing control passes again.";
        let (policy, dot) = parse(both).expect("a place form");
        assert!(dot);
        assert_eq!(
            policy,
            Policy::Clauses(vec![
                Clause::Vpn {
                    probes: vec![Probe {
                        name: Some("vpn.example.org"),
                        address: "10.0.0.1:443"
                    }],
                    check_minutes: 5,
                    send_minutes: 60
                },
                Clause::Always { minutes: 1440 },
            ])
        );
    }

    #[test]
    fn the_place_form_reads_several_probes() {
        let both = "on the company VPN (vpn.example.org at 10.0.0.1:443 or 10.0.0.1:53) checks every 5 minutes, sends at once on connect or when a result gets worse or a failing control passes again, and at least every hour.";
        let (policy, _) = parse(both).expect("a place form");
        let Policy::Clauses(clauses) = policy else {
            panic!("the place form has clauses")
        };
        let Clause::Vpn { probes, .. } = &clauses[0] else {
            panic!("the first clause is the VPN part")
        };
        assert_eq!(
            probes,
            &vec![
                Probe {
                    name: Some("vpn.example.org"),
                    address: "10.0.0.1:443"
                },
                Probe {
                    name: None,
                    address: "10.0.0.1:53"
                },
            ]
        );
    }

    #[test]
    fn a_sentence_that_is_not_a_schedule_is_not_read() {
        assert_eq!(
            parse("none; the signed manifest defines no automatic sending"),
            None
        );
        assert_eq!(
            parse(
                "every 3 fortnights on any network, and at once when a result gets worse or a failing control passes again"
            ),
            None
        );
        assert_eq!(parse("unknown without a signed manifest"), None);
    }
}
