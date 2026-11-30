//! Czech wording. The formal "vy" form, with imperatives where a text asks the user to act.

use super::{
    ChromeWords, FailingWords, LinkWords, MenuWords, NoteWords, RemoveWords, SetupWords, TimeWords,
    UpdateWords, Words,
};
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
    remove: RemoveWords {
        button: "Odebrat open-pact",
        title: "Odebrat open-pact z tohoto počítače",
        intro: "Odebere se to, co na tento počítač dal váš vlastní klient. Nikdy nežádá o práva správce. Firma se o tom nedozví. Požádejte IT, aby toto zařízení zrušilo.",
        nothing_left: "Pro tento účet už není co z open-pact odebrat.",
        list_heading: "Odebrání provede všechno z tohoto seznamu",
        cancel: "Zrušit",
        run: "Odebrat vše",
        lost_title: "Odebrání open-pact se zastavilo",
        lost_body: |error: &str| {
            format!(
                "{error}. Aplikace nepozná, co zbylo. Než odeberete cokoli dalšího, vytvořte nový seznam."
            )
        },
        new_list: "Vytvořit nový seznam",
        done_heading: "Hotovo",
        left_heading: "Po odebrání tu ještě zůstává",
        close: "Zavřít",
        unconfirmed: "Odebrání proběhlo. Výsledek není potvrzen.",
        removed: "open-pact je odebrán.",
        partly_removed: "Část open-pact tu ještě zůstává.",
        kept: |path: &str| {
            format!("Ponecháno {path}: už to není složka ze seznamu, který jste schválili.")
        },
        read_again_failed: |error: &str| {
            format!("Počítač se nepodařilo znovu přečíst, proto výsledek není potvrzen: {error}")
        },
    },
    notes: NoteWords {
        scoop: "Aplikaci odeberete příkazem scoop uninstall open-pact-desktop. Odebere obě aplikace, klientskou i správcovskou.",
        windows_installer: "Aplikaci odeberete tak, že ve Windows v Nastavení, Aplikace, Nainstalované aplikace odinstalujete open-pact client. Systém se zeptá na správce. Instalační balíček MSI obsahuje strojového klienta i tuto aplikaci, takže odinstalace odebere obojí. Správcovská aplikace v balíčku MSI není a zůstane. Dřív než IT odinstaluje tento balíček MSI, odebere úlohu SYSTEM: viz docs/windows-machine-install.md, část Remove the package.",
        windows_folder: |folder: &str| {
            format!(
                "Aplikaci odeberete tak, že ji ukončíte a ze složky {folder} smažete tyto soubory: open-pact.exe, open-pact-admin.exe a open-pact-client.exe. Všechny ostatní soubory v té složce ponechte. Správcovská aplikace se odebere s nimi."
            )
        },
        mac_bundle: |app: &str| {
            format!(
                "Aplikaci odeberete tak, že ji ukončíte a přesunete {app} do Koše. Správcovská aplikace je samostatná aplikace a zůstane."
            )
        },
        mac_package: |app: &str, paths: &str, receipt: &str| {
            format!(
                "Tuto aplikaci nainstaloval balíček. Odeberete ji tak, že ji ukončíte a jako správce spustíte tyto dva příkazy: sudo rm -rf {app} {paths} a sudo pkgutil --forget {receipt}. Správcovská aplikace je samostatný balíček a zůstane."
            )
        },
        other: |path: &str| {
            format!("Aplikace běží z {path}. Smažte ji sami, až ji nebudete potřebovat.")
        },
        cli_copy: |path: &str| {
            format!(
                "Kopie nástroje příkazové řádky {path} zůstává. Smažte ji, až ji nebudete potřebovat."
            )
        },
        path_windows: |folder: &str| {
            format!(
                "Pokud jste nechali aplikaci přidat {folder} do proměnné PATH, odeberte ji ve Windows v Nastavení, Systém, Informace, Upřesnit nastavení systému, Proměnné prostředí."
            )
        },
        path_line: |comment: &str, profile: &str| {
            format!(
                "Řádek, který končí {comment} v souboru {profile}, přidává nástroj do proměnné PATH. Smažte ten řádek, až ho nebudete potřebovat."
            )
        },
    },
    setup: SetupWords {
        plan_heading: "Podpis provede všechno z tohoto seznamu",
        schedule_note: |policy: &str| {
            format!("{policy} Automatické odesílání můžete později vypnout na obrazovce stavu.")
        },
        no_schedule: "Firma nedefinovala automatické odesílání. Výsledky odesíláte ručně tlačítkem Check now.",
        approve_title: "Dokončete nastavení tohoto zařízení",
        approve_body: "IT toto zařízení schválilo. Kroky, které následují, se neschvalovaly spolu s podpisem, proto je schvalte teď. Zatím se nic neprovedlo.",
        approve_heading: "Provede se všechno z tohoto seznamu",
        approve_later: "Teď ne",
        approve_run: "Provést vše",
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
