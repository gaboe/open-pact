//! Czech wording. The formal "vy" form, with imperatives where a text asks the user to act.

use super::{ChromeWords, FailingWords, LinkWords, MenuWords, TimeWords, UpdateWords, Words};
use time::macros::format_description;

pub const WORDS: Words = Words {
    menu: MenuWords {
        quit: |name: &str| format!("Ukončit {name}"),
        window: "Okno",
        minimize: "Minimalizovat",
        close_window: "Zavřít okno",
    },
    chrome: ChromeWords {
        terminal: "TERMINÁL",
        show: "zobrazit",
        hide: "skrýt",
        no_operations: "Zatím žádné operace.",
        running: "probíhá…",
        failed: "selhalo:",
        working: "Pracuje se…",
        waiting_for_job: "Čeká se na naplánovanou úlohu…",
        old_zip_copy: |path: &str| {
            format!(
                "Starší kopie open-pact je v {path}. Ukončete ji a přesuňte do Koše: po dalším otevření vrátí naplánovanou úlohu k nástroji příkazové řádky v ~/.local/bin, který aktualizace balíčku neobnovují."
            )
        },
        save_failed: |error: &str| format!("Volbu jazyka se nepodařilo uložit: {error}"),
        load_failed: |error: &str| format!("Uloženou volbu jazyka se nepodařilo načíst: {error}"),
        settings_folder_unknown: "složka nastavení není známa",
        settings_damaged: "soubor nastavení je poškozen",
    },
    update: UpdateWords {
        available: |version: &str| format!("open-pact desktop {version} je k dispozici"),
        running: |version: &str| format!("Aktualizuje se open-pact desktop na verzi {version}"),
        failed: |version: &str, error: &str| {
            format!("Aktualizace na verzi {version} se nezdařila: {error}")
        },
        done: |version: &str| {
            format!("open-pact desktop {version} je nainstalován. Aplikaci znovu otevřete.")
        },
        update_button: "Aktualizovat",
        retry_button: "Zkusit znovu",
        cli_available: |latest: &str| format!("Příkazový nástroj {latest} je k dispozici"),
        app_update_brings_cli: ". Novou verzi nástroje nainstaluje aktualizace aplikace.",
    },
    link: LinkWords {
        not_join: "Odkaz není odkaz open-pact pro připojení.",
        no_invitation: "Odkaz neobsahuje pozvánku.",
        too_long: "Odkaz je příliš dlouhý.",
        invalid: |why: &str| format!("Odkaz neobsahuje platnou pozvánku: {why}"),
        gateway: |host: &str| format!("Brána {host}"),
        unreadable_address: "adresa, kterou aplikace nedokáže přečíst",
        already_joined: "Toto zařízení se už připojilo k firmě. Odkaz pro připojení nebyl použit.",
        unreadable_title: "Toto zařízení nelze přečíst",
        unreadable_body: "Aplikace nepozná, zda se toto zařízení už připojilo k firmě, protože jeho uložený stav nelze přečíst. Důvod je uveden níže. Opravte ho, nebo se obraťte na IT, a potom zkontrolujte znovu.",
        check_again: "Zkontrolovat znovu",
        unreadable: |why: &str| format!("Uložený stav tohoto zařízení nelze přečíst: {why}"),
        changed_while_read: "uložený stav se při čtení změnil; zkontrolujte znovu",
        link_unused_unreadable: |why: &str| {
            format!(
                "Odkaz pro připojení nebyl použit, protože uložený stav tohoto zařízení nelze přečíst: {why}"
            )
        },
        reopens_with_invitation: "Aplikace se znovu otevře s vaší pozvánkou.",
        invitation_instruction: "Vložte řádek s pozvánkou, který vám poslalo IT. Začíná na opi1: a platí jednou.",
    },
    failing: FailingWords {
        label: "Selhávající kontroly",
        line: |control: &str, since: &str, elapsed: Option<&str>, deadline: &str| {
            let elapsed = elapsed.map_or_else(String::new, |text| format!(" ({text})"));
            format!("{control}: Selhává od {since}{elapsed} · Termín {deadline}")
        },
        // The non-breaking spaces keep "(3 dny 4 h)" on one line in the detail.
        elapsed: |days: i64, hours: i64| {
            format!(
                "{days}\u{a0}{}\u{a0}{hours}\u{a0}h",
                plural(days, "den", "dny", "dní")
            )
        },
        no_deadline: "–",
    },
    time: TimeWords {
        date_time: |time| {
            time.format(format_description!(
                "[day padding:none]. [month padding:none]. [year] [hour]:[minute]"
            ))
            .ok()
        },
        duration: |number: &str, unit: &str| {
            let count = number.parse::<i64>().unwrap_or(0);
            match unit {
                "s" => Some(format!("{number} s")),
                "m" => Some(format!("{number} min")),
                "h" => Some(format!("{number} h")),
                "d" => Some(format!("{number} {}", plural(count, "den", "dny", "dní"))),
                _ => None,
            }
        },
        offset: super::utc_offset,
    },
};

/// The Czech form that goes with `n`: 1 takes `one`, 2 to 4 take `few` (but not 12 to 14), and
/// every other number takes `many`.
pub fn plural(n: i64, one: &'static str, few: &'static str, many: &'static str) -> &'static str {
    if n == 1 {
        one
    } else if (2..=4).contains(&n.rem_euclid(10)) && !(12..=14).contains(&n.rem_euclid(100)) {
        few
    } else {
        many
    }
}

#[cfg(test)]
mod tests {
    use super::plural;

    #[test]
    fn czech_plural_follows_the_last_digits() {
        let form = |n| plural(n, "den", "dny", "dní");
        assert_eq!(form(0), "dní");
        assert_eq!(form(1), "den");
        assert_eq!(form(2), "dny");
        assert_eq!(form(4), "dny");
        assert_eq!(form(5), "dní");
        assert_eq!(form(11), "dní");
        assert_eq!(form(12), "dní");
        assert_eq!(form(21), "dní");
        assert_eq!(form(22), "dny");
    }
}
