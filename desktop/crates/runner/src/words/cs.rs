//! Czech wording. The formal "vy" form, with imperatives where a text asks the user to act.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use super::{CONNECT_WAIT_MINUTES, Clause, Policy, Probe};
use super::{
    CheckWords, ChromeWords, EngineWords, EntraWords, FailingWords, FleetWords, IssueWords,
    LinkWords, MenuWords, NoteWords, OpenStep, RemoveWords, ScheduleWords, ScreenWords, SentWords,
    SetupWords, StatusWords, ThemeWords, TimeWords, TrayWords, UpdateWords, Words,
};
use crate::lang::Lang;
use time::macros::format_description;

pub const WORDS: Words = Words {
    lang: Lang::Cs,
    tray: TrayWords {
        state_ok: "Automatické kontroly běží",
        state_not_responding: "Automatické kontroly neběží",
        state_turned_off: "Automatické kontroly jsou vypnuté",
        state_not_set_up: "Nenastaveno",
        state_blocked: "Brána toto zařízení odmítla",
        last_check: |when: &str| format!("Poslední kontrola: {when}"),
        last_check_unknown: "Poslední kontrola: neznámý čas",
        no_check_yet: "Zatím žádná kontrola",
        check_now: "Zkontrolovat teď",
        checking: "Kontroluji…",
        open_app: "Otevřít OpenPact",
        hide: "Skrýt ikonu v liště",
    },
    entra: EntraWords {
        on: |tenant: &str, auto_approve: bool| {
            let approval = if auto_approve {
                "zařízení se schvalují automaticky"
            } else {
                "zařízení čekají na schválení"
            };
            format!("Firemní přihlášení: zapnuto · tenant {tenant}… · {approval}")
        },
        off: "Firemní přihlášení: vypnuto",
        unknown: "Firemní přihlášení: stav neznámý (brána ho nehlásí)",
        copy_join_link: "Kopírovat odkaz pro připojení",
    },
    sent: SentWords {
        link: "Zobrazit, co se odeslalo",
        title: "Odeslaná data",
        sent_to: |gateway: &str| format!("Odesláno na: {gateway}"),
        empty: "Zatím se nic neodeslalo.",
        damaged: "Část záznamu se nepodařilo přečíst. Níže jsou odeslání, která se přečíst podařilo.",
        checks: |count: usize| {
            format!(
                "{count} {}",
                plural(
                    i64::try_from(count).unwrap_or(i64::MAX),
                    "kontrola",
                    "kontroly",
                    "kontrol"
                )
            )
        },
        accepted: "Přijato",
        denied: "Odmítnuto",
        no_verdict: "Odpověď nepotvrzena",
        what_sent: "Co se odeslalo",
        gateway_answer: "Odpověď brány",
        raw_form: "Původní podoba",
        fingerprint: "Otisk (sha256)",
        unreadable: "Výsledek v tomto odeslání se nepodařilo ověřit. Jeho původní podoba je níže.",
        show_older: "Zobrazit starší",
        unknown_destination: "neznámý",
        foreign_claim: "Výsledek v tomto odeslání nepochází z identity tohoto zařízení, a proto se nezobrazuje. Jeho původní podoba je níže.",
        earlier_identity: "Podepsáno jiným klíčem zařízení, než je teď zaregistrovaný.",
        no_enrolment: "Tento počítač není registrovaný, a proto se výsledek v tomto odeslání k němu nepřiřazuje a nezobrazuje se. Jeho původní podoba je níže.",
    },
    menu: MenuWords {
        check_updates: "Vyhledat aktualizace…",
        quit: |name: &str| format!("Ukončit {name}"),
        window: "Okno",
        minimize: "Minimalizovat",
        close_window: "Zavřít okno",
    },
    theme: ThemeWords {
        label: "Vzhled",
        light: "Světlý",
        dark: "Tmavý",
        system: "Podle systému",
        save_failed: |error: &str| format!("Aplikace nemohla uložit volbu vzhledu: {error}"),
    },
    chrome: ChromeWords {
        terminal: "PODROBNOSTI PRO IT",
        show: "zobrazit",
        hide: "skrýt",
        copy: "Kopírovat",
        copied: "Zkopírováno",
        copy_failed: "Kopírování selhalo",
        no_operations: "Zatím nic neproběhlo.",
        running: "probíhá…",
        exit_code: |code| format!("Kód ukončení {code}"),
        exit_killed: "Ukončení: zastaveno aplikací",
        exit_signal: "Ukončení: signálem",
        not_started: "Nespuštěno",
        failed: "selhalo:",
        working: "Pracuje se…",
        waiting_for_job: "Čeká se na automatickou kontrolu…",
        old_zip_copy: |path: &str| {
            format!(
                "Starší kopie open-pact je v {path}. Ukončete ji a přesuňte ji do Koše. Když ji znovu otevřete, automatické kontroly přestanou dostávat aktualizace."
            )
        },
        language_label: "Jazyk",
        save_failed: |error: &str| format!("Aplikace nemohla uložit volbu jazyka: {error}"),
        load_failed: |error: &str| {
            format!("Aplikace nemohla načíst uloženou volbu jazyka: {error}")
        },
        settings_folder_unknown: "složka nastavení není známa",
        settings_damaged: "soubor nastavení je poškozen",
        busy: "Počkejte, až skončí aktuální krok.",
        background_stopped: "Aplikace přestala pracovat na pozadí. Ukončete ji a znovu ji otevřete.",
        runtime_failed: |error: &str| {
            format!(
                "Aplikaci nelze spustit: {error}. Ukončete ji a znovu ji otevřete. Pokud se to opakuje, informujte IT."
            )
        },
        operations: &[
            ("Open", "Otevření"),
            ("Install", "Instalace"),
            ("Join preview", "Načtení pozvánky"),
            ("Join", "Registrace"),
            ("Resume join", "Pokračování registrace"),
            ("Restart as administrator", "Restart jako správce"),
            ("Status", "Stav"),
            ("Check", "Kontrola"),
            ("Company rules version", "Verze pravidel firmy"),
            ("Accept preview", "Načtení nových pravidel"),
            ("Accept", "Souhlas s novými pravidly"),
            ("Schedule on", "Zapnutí automatických kontrol"),
            ("Schedule off", "Vypnutí automatických kontrol"),
            (
                "Update the command line tool",
                "Aktualizace pomocného programu",
            ),
            ("Remove preview", "Seznam k odebrání"),
            ("Menu bar item", "Ikona v řádku nabídek"),
            (
                "Move the scheduled task to the job program",
                "Přesun úlohy na pozadí",
            ),
            ("Remove open-pact", "Odebrání open-pact"),
            ("Company rules", "Pravidla firmy"),
            (
                "Install for the whole computer",
                "Instalace pro celý počítač",
            ),
            ("Sent data", "Odeslaná data"),
            (
                "Receive links of a second start",
                "Příjem odkazů z druhého spuštění",
            ),
            ("Remove another copy", "Odebrání jiné kopie"),
            (
                "Replace the installed command line tool",
                "Výměna pomocného programu",
            ),
            (
                "Move the scheduled job to the installed command line tool",
                "Přesun úlohy na pozadí",
            ),
            (
                "Install the command line tool",
                "Nastavení pomocného programu",
            ),
            (
                "Schedule on --system (administrator)",
                "Nastavení úlohy pro celý počítač (správce)",
            ),
            (
                "Register open-pact:// links",
                "Registrace odkazů open-pact://",
            ),
            (
                "Register the restart after an upgrade",
                "Znovuotevření po aktualizaci",
            ),
        ],
    },
    update: UpdateWords {
        available: |version: &str| format!("Je k dispozici nová verze open-pact ({version})"),
        running: |version: &str| format!("Aktualizuje se open-pact na verzi {version}…"),
        still_running: |version: &str| {
            format!(
                "Instalátor open-pact {version} stále běží. Může to trvat několik minut. Aplikace ukáže výsledek, až skončí."
            )
        },
        failed: |version: &str, error: &str| {
            format!("Aktualizace na verzi {version} se nezdařila: {error}")
        },
        done: |version: &str| format!("open-pact {version} je nainstalován."),
        restart_windows: |version: &str| {
            format!(
                "open-pact {version} je nainstalován. Restartujte Windows, aby se aktualizace dokončila."
            )
        },
        elevated: |version: &str| {
            format!(
                "open-pact {version} je k dispozici. Tato aplikace běží jako správce a neaktualizuje se sama. Zavřete ji a otevřete znovu bez práv správce."
            )
        },
        scoop_global: |version: &str| {
            format!(
                "open-pact {version} je k dispozici. Toto je globální instalace přes Scoop, aplikace ji proto neaktualizuje. Spusťte v PowerShellu jako správce příkaz \"scoop update open-pact-desktop --global\"."
            )
        },
        update_button: "Aktualizovat",
        whats_new_button: "Co je nového",
        whats_new_title: |version| format!("Co je nového ve verzi {version}"),
        updated: |version| format!("Aktualizováno na {version}"),
        close_button: "Zavřít",
        notes_loading: "Načítám poznámky k vydání…",
        notes_unavailable: "Poznámky k vydání nejsou dostupné.",
        release_page_button: "Otevřít stránku vydání",
        retry_button: "Zkusit znovu",
        restart_button: "Restartovat open-pact",
        check_newer: |version: &str| format!("open-pact {version} je k dispozici."),
        check_newer_detail: |current: &str| format!("Máte verzi {current}."),
        check_later_button: "Později",
        check_installed: |version: &str| {
            format!("open-pact {version} je nainstalován. Otevřete aplikaci znovu.")
        },
        check_current: "open-pact je aktuální.",
        check_current_detail: |current: &str| format!("Máte verzi {current}."),
        check_failed: "Nelze vyhledat aktualizace.",
        check_ok_button: "OK",
        cli_available: |latest: &str| {
            format!("Je k dispozici nová verze pomocného programu ({latest})")
        },
        app_update_brings_cli: ". Získáte ji aktualizací aplikace.",
        no_usable_version: "Aktualizace nebyla nalezena. Zkuste to později.",
        no_installer: "Tento počítač nelze aktualizovat z aplikace. Požádejte IT o novou verzi.",
        uac_cancelled: "potvrzení správce bylo zrušeno, a nic se tedy nenainstalovalo",
        not_recorded: "výsledek se nepodařilo zaznamenat",
        uac_cancelled_task: "potvrzení správce bylo zrušeno, a úloha pro celý počítač se tedy nenastavila",
        not_published: "Scoop ponechal starou verzi, pravděpodobně proto, že balíček ještě není zveřejněn. Zkuste to později",
    },
    link: LinkWords {
        not_join: "Tento odkaz není pozvánka open-pact.",
        no_invitation: "Odkaz neobsahuje pozvánku. Požádejte IT o nový odkaz.",
        too_long: "Odkaz je příliš dlouhý. Požádejte IT o nový odkaz.",
        invalid: |why: &str| format!("Pozvánka v odkazu nefunguje: {why}. Požádejte IT o novou."),
        gateway: |host: &str| format!("Firemní server: {host}"),
        unreadable_address: "neznámá adresa",
        already_joined: "Tento počítač je už registrovaný u firmy, proto aplikace odkaz nepoužila.",
        unreadable_title: "Aplikace nemůže načíst svá uložená data",
        unreadable_body: "Aplikace nepozná, zda je tento počítač už registrovaný, protože nemůže načíst svá uložená data. Důvod je níže. Stiskněte Zkontrolovat znovu. Pokud problém trvá, informujte IT.",
        check_again: "Zkontrolovat znovu",
        unreadable: |why: &str| format!("Aplikace nemohla načíst svá uložená data: {why}"),
        changed_while_read: "uložená data se během čtení změnila; zkontrolujte znovu",
        link_unused_unreadable: |why: &str| {
            format!(
                "Aplikace pozvánku z odkazu nepoužila, protože nemohla načíst svá uložená data: {why}"
            )
        },
        reopens_with_invitation: "Aplikace se znovu otevře s vaší pozvánkou.",
        invitation_instruction: "Otevřete v prohlížeči odkaz na registraci, který vám poslalo IT, a přihlaste se. Stránka otevře open-pact i s pozvánkou.",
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
        detail: |since: &str, elapsed: Option<&str>, deadline: &str| {
            let elapsed = elapsed.map_or_else(String::new, |text| format!(" ({text})"));
            format!("Selhává od {since}{elapsed} · Termín {deadline}")
        },
    },
    fleet: FleetWords {
        devices_heading: "Zařízení",
        compliant: "V pořádku",
        in_grace: "V odkladu",
        non_compliant: "Nevyhovuje",
        inactive: "Neaktivní",
        waiting: "Čekají",
        no_waiting: "Žádné zařízení nečeká na schválení.",
        latest_results: "Poslední výsledky",
        no_results: "Zatím žádné výsledky.",
        no_failing: "Žádné zařízení nemá selhávající kontrolu.",
        time_over: "Čas na nápravu vypršel",
        deadline: |time: &str| format!("Termín {time}"),
        fail: "Selhává",
        grace: "Odklad",
        more: |count: usize| format!("Dalších {count}"),
        show_all: |count: usize| format!("Zobrazit všech {count}"),
        close: "Zavřít",
    },
    remove: RemoveWords {
        button: "Odebrat open-pact",
        title: "Odebrat open-pact z tohoto počítače",
        intro: "Tímto odeberete open-pact z vašeho uživatelského účtu na tomto počítači. Práva správce nepotřebujete. Firma se o odebrání nedozví: požádejte IT, aby tento počítač odebralo i ze seznamu firmy.",
        nothing_left: "Pro váš účet už není co odebrat.",
        list_heading: "Odebrání provede tyto kroky",
        cancel: "Zrušit",
        run: "Odebrat vše",
        lost_title: "Odebírání open-pact se zastavilo",
        lost_body: |error: &str| {
            format!(
                "{}. Aplikace nepozná, co tu ještě zůstalo. Než odeberete cokoli dalšího, stiskněte Vytvořit nový seznam.",
                error.trim_end_matches('.')
            )
        },
        new_list: "Vytvořit nový seznam",
        done_heading: "Hotovo",
        left_heading: "Stále na tomto počítači",
        close: "Zavřít",
        unconfirmed: "Odebrání proběhlo, ale aplikace nemůže výsledek potvrdit.",
        removed: "open-pact je odebrán.",
        partly_removed: "Část open-pact tu ještě zůstává.",
        kept: |path: &str| {
            format!("Ponecháno {path}: není to složka ze seznamu, který jste schválili.")
        },
        read_again_failed: |error: &str| {
            format!(
                "Aplikace nemohla počítač znovu zkontrolovat, proto výsledek není potvrzen: {error}"
            )
        },
    },
    notes: NoteWords {
        scoop: "Aplikaci odeberete příkazem scoop uninstall open-pact-desktop. Odebere aplikaci open-pact i aplikaci pro správu (pro IT).",
        windows_installer: "Aplikaci odeberete v Nastavení Windows > Aplikace > Nainstalované aplikace: odinstalujte open-pact client. Windows požádá o správce. Nejdřív to řekněte IT: IT musí před odinstalací odebrat úlohu pro celý počítač (docs/windows-machine-install.md, část Remove the package).",
        windows_folder: |folder: &str| {
            format!(
                "Aplikaci odeberete tak, že ji ukončíte a ze složky {folder} smažete soubory open-pact.exe, open-pact-admin.exe, open-pact-client.exe a open-pact-client-job.exe. Ostatní soubory ve složce nemažte."
            )
        },
        mac_bundle: |app: &str| {
            format!("Aplikaci odeberete tak, že ji ukončíte a přesunete {app} do Koše.")
        },
        mac_package: |app: &str, paths: &str, receipt: &str| {
            format!(
                "Tuto aplikaci nainstalovalo IT jako balíček. Odebrání svěřte IT, nebo jako správce spusťte tyto dva příkazy: sudo rm -rf {app} {paths} a sudo pkgutil --forget {receipt}."
            )
        },
        other: |path: &str| {
            format!("Aplikace běží z {path}. Smažte ji, až ji nebudete potřebovat.")
        },
        cli_copy: |path: &str| {
            format!("Pomocný program {path} zůstává. Smažte ho, až ho nebudete potřebovat.")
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
        plan_heading: "Po stisknutí Souhlasit a zaregistrovat aplikace provede tyto kroky:",
        schedule_note: |policy: &str| {
            format!("{policy} Váš souhlas zahrnuje tyto automatické kontroly.")
        },
        no_schedule: "Firma nezapnula automatické kontroly. Výsledek odešlete tlačítkem Zkontrolovat teď.",
        approve_title: "Dokončete nastavení tohoto počítače",
        approve_body: "IT tento počítač schválilo. Několik kroků nastavení ještě potřebuje váš souhlas. Zatím se nic neprovedlo.",
        approve_heading: "Aplikace provede tyto kroky:",
        approve_later: "Teď ne",
        approve_run: "Provést tyto kroky",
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
        short_date_time: |time| {
            time.format(format_description!(
                "[day padding:none]. [month padding:none]. [hour]:[minute]"
            ))
            .ok()
        },
        date: |time| {
            time.format(format_description!(
                "[day padding:none]. [month padding:none]. [year]"
            ))
            .ok()
        },
        short_date: |time| {
            time.format(format_description!(
                "[day padding:none]. [month padding:none]."
            ))
            .ok()
        },
    },
    status: StatusWords {
        check_now: "Zkontrolovat teď",
        checking: "Kontroluji…",
        check_accepted: |at: &str| format!("Zkontrolováno v {at}. Firma výsledek přijala."),
        check_rejected: |at: &str| {
            format!(
                "Zkontrolováno v {at}. Firma výsledek nepřijala, viz položky na této obrazovce."
            )
        },
        check_failed: "Kontrola neskončila.",
        check_failed_busy: "Kontrola neskončila. Jiná úloha aplikace ještě běží.",
        system_job_works: |at: &str| {
            format!("Úloha na pozadí běží jako systém. Poslední kontrola: {at}.")
        },
        system_job_late: "Úloha na pozadí zatím kontrolu nedokončila. Za chvíli obnovte stav.",
        refresh_status: "Obnovit stav",
        show_every_check: "Zobrazit všechny výsledky",
        hide_every_check: "Skrýt všechny výsledky",
        other_systems_rules: |count: i64| {
            format!(
                "+ {count} {} pro jiné systémy",
                plural(count, "pravidlo", "pravidla", "pravidel")
            )
        },
        hide_other_systems: "Skrýt pravidla pro jiné systémy",
        schedule_details: |policy: &str, on: Option<bool>| {
            format!(
                "Automatické kontroly: {}. Plán podle pravidel firmy: {}.",
                match on {
                    Some(true) => "zapnuté",
                    Some(false) => "vypnuté",
                    None => "neznámé",
                },
                policy.trim_end_matches('.')
            )
        },
        last_result: "Poslední výsledek",
        last_scheduled_result: "Poslední automatický výsledek",
        none_saved_yet: "Zatím žádný",
        approval: "Schválení od IT",
        scheduled_job: "Úloha na pozadí",
        menu_bar: "Zobrazit v řádku nabídek",
        menu_bar_failed: |error: &str| {
            format!("Ikonu v řádku nabídek se nepodařilo změnit: {error}")
        },
        install_job_administrator: "Nastavit (jako správce)",
        what_is_checked: "Pravidla firmy",
        signed_by_you: "Odsouhlasili jste verzi",
        every_check: "Všechny výsledky",
        remove_copy: "Odebrat",
        runs: "spustí",
        job_runs_stays: |path: &str, stays: &str| {
            format!("Úloha na pozadí spouští {path}. Zůstane {stays}.")
        },
        stays_until_switch: "dokud ji nepřevezme úloha pro celý počítač",
        stays_while_job_runs: "dokud ji používá úloha na pozadí",
        all_users_machine_client: "kopie pro celý počítač, kterou nainstalovalo IT",
        other_copy: |copy: &str, runs_only: &str| {
            format!(
                "Na tomto počítači je další kopie pomocného programu open-pact: {copy}. Úloha na pozadí používá jen {runs_only}. Odeberte druhou kopii."
            )
        },
        install_for_computer_administrator: "Nainstalovat pro celý počítač (jako správce)",
        press_install_for_computer: "Stiskněte Nainstalovat pro celý počítač (jako správce) v řádku Úloha na pozadí. Windows se může zeptat na správce dvakrát: jednou kvůli instalátoru a jednou kvůli úloze pro celý počítač.",
        update_through_msi: "Pomocný program pro celý počítač pochází z instalačního balíčku open-pact (MSI). Aktualizujte open-pact přes instalační balíček.",
        client_by_it: "Pomocný program pro celý počítač není připraven. Nastavit ho může IT. Přesné kroky jsou v podrobnostech pro IT.",
        administrator_by_it: "Tato změna vyžaduje práva správce. Skript pro IT je v podrobnostech.",
        machine_copy: |path: &str| format!("Kopie pro celý počítač, spravuje ji IT: {path}"),
        output_of_removal: "Co odebrání provedlo",
        revoked_title: "IT tento počítač odebralo",
        revoked_body: "Tento počítač už nemá přístup k VPN. Pokud jde o omyl, obraťte se na IT.",
        rejected_title: "Firma odmítla poslední kontrolu",
        rejected_no_reason: |sent: &str| {
            format!("Odesláno {sent}. Firma neuvedla důvod. Informujte IT.")
        },
        rejected_fix: |sent: &str| {
            format!("Odesláno {sent}. Opravte položky níže a potom stiskněte Zkontrolovat teď.")
        },
        changed_title: "Firma změnila svá pravidla",
        changed_body: "Projděte si nová pravidla. Souhlasem zaznamenáte, že je přijímáte. Potom aplikace hned zkontroluje tento počítač a odešle výsledek.",
        change_names: &[
            ("disclosed_metadata", "Co kontrola odesílá"),
            ("claim_retention", "Jak dlouho se výsledky uchovávají"),
            ("claim_recipients", "Kdo výsledky dostává"),
            ("data_controller", "Kdo odpovídá za data"),
            ("issuer", "Kdo pravidla vydal"),
            ("valid_from", "Pravidla platí od"),
            ("claim_max_age", "Platnost výsledku"),
            ("unknown_grace", "Lhůta na opravu neznámého výsledku"),
            ("min_trust_level", "Minimální ochrana klíče počítače"),
            ("schedule", "Automatické kontroly"),
            ("log_witnesses", "Kdo potvrzuje záznamy firmy"),
            ("log_witness_quorum", "Kolik jich musí záznamy potvrdit"),
            (
                "log_allows_split_views",
                "Záznamy se smí mezi počítači lišit",
            ),
            ("log_checkpoint_max_age", "Jak staré smějí záznamy být"),
        ],
        new_item: "nové",
        was_item: |old: &str| format!("bylo {old}"),
        removed_item: "odebráno",
        widened_note: "Nová pravidla mění, kdy aplikace kontroluje nebo odesílá výsledky. Když jsou automatické kontroly zapnuté, po vašem souhlasu se řídí novými pravidly.",
        sending_not_on: "Manifest je podepsaný, ale automatické kontroly se nezapnuly.",
        widened_on_note: "Souhlasem se automatické kontroly zapnou s ukázaným plánem.",
        later: "Později",
        review_and_sign: "Zkontrolovat a souhlasit",
        company_rules: "Pravidla firmy",
        rules_title: "Pravidla vaší firmy",
        rules_current: "Pravidla, se kterými jste souhlasili",
        rules_history: "Dřívější verze",
        rules_signed_here: "Tyto jste podepsali",
        rules_accepted_in_log: "Váš souhlas je v logu",
        rules_published: "Zveřejněno firmou; souhlas tohoto zařízení se v logu neukazuje",
        rules_not_in_log: "Odpověď brány k této verzi nenese důkaz z logu",
        rules_not_stored: "Gateway tuto verzi neukazuje",
        rules_failed_unreadable: "Kontrola selhala: text nelze přečíst",
        rules_failed_hash: "Kontrola selhala: text neodpovídá svému otisku",
        rules_in_force: "Platí dle serveru",
        rules_first_version: "První verze",
        rules_no_change: "Beze změny pravidel",
        rules_more: "Starší verze nejsou zobrazeny.",
        rules_unavailable: "Server firmy historii zatím nenabízí. Požádejte IT o aktualizaci.",
        rules_alarm_title: "Historie neprošla kontrolou logu",
        rules_dates: "Data, čísla verzí i to, která verze platí, pocházejí ze serveru firmy. Log potvrzuje text, ne je.",
        rules_state_in_force: "Platí",
        rules_state_waiting: "Čeká nová verze",
        rules_state_unknown: "Stav neznámý",
        rules_unknown_status: "Poslední kontrola stavu u serveru firmy nepotvrdila, že tato pravidla platí.",
        rules_unknown_differs: "Server firmy nyní hlásí jako platnou jinou verzi. Obnovte stav.",
        rules_unknown_other_version: "Poslední kontrola se týkala jiné verze pravidel. Pro potvrzení spusťte kontrolu znovu.",
        rules_split_views: "Nastavení logu vaší firmy dovoluje rozdělené pohledy: log nemusí podepsat nezávislý svědek, takže tato historie nemůže dokázat, že ostatní zařízení vidí totéž.",
        rules_no_earlier: "Dřívější ověřená verze se nezobrazuje",
        rules_fingerprint: "Otisk",
        rules_waiting_title: "Čeká nová verze pravidel",
        rules_waiting_body: "Přečtěte si, co se mění, a odsouhlaste to.",
        rules_agreed: |number: i64| format!("Souhlasili jste s verzí {number}"),
        rules_agreed_unknown: "Odsouhlasená verze není známa",
        rules_verified: "Ověřeno",
        rules_card_version: |number: i64| format!("verze {number}"),
        rules_valid_from: |date: &str| format!("platí verze z {date}"),
        rules_new_version: "Nová verze",
        rules_waiting_pill: "Čeká na souhlas",
        rules_waiting_pill_dated: |date: &str| format!("Čeká na souhlas · do {date}"),
        pending_notice_title: "Odsouhlaste nová pravidla firmy.",
        pending_notice_title_dated: |date: &str| {
            // A short Czech date ends in a dot already.
            format!(
                "Odsouhlaste nová pravidla do {date}{}",
                if date.ends_with('.') { "" } else { "." }
            )
        },
        pending_notice_body: "Přečtěte si, co se mění.",
        rules_checks_heading: "Co firma kontroluje",
        rules_col_rule: "Pravidlo",
        rules_col_requires: "Firma vyžaduje",
        rules_col_fix: "Čas na opravu",
        rules_this_computer: "tento počítač",
        rules_count: |count: usize| {
            format!(
                "{count} {}",
                plural(
                    i64::try_from(count).unwrap_or(i64::MAX),
                    "pravidlo",
                    "pravidla",
                    "pravidel"
                )
            )
        },
        rules_reference: "Zdroj:",
        rules_no_description: "Firma k tomuto pravidlu nenapsala žádné vysvětlení.",
        rules_none_here: "Pro tento systém firma nic nevyžaduje.",
        rule_about: &[
            (
                "os_auto_updates",
                "Aktualizace, které se musí spouštět ručně, na počítači často čekají celé týdny. Automatické aktualizace rychle doplní opravy chyb zabezpečení. Proto firma žádá, aby se instalovaly samy.",
            ),
            (
                "antimalware_realtime",
                "Bez průběžné ochrany se škodlivý program najde, až když někdo spustí kontrolu. Do té doby může dělat škodu. Proto firma žádá, aby antivirus hlídal soubory neustále.",
            ),
            (
                "antimalware_active_threats",
                "Hrozba, kterou antivirus našel a neodstranil, je pořád nebezpečná. Proto firma žádá, aby na počítači žádná taková hrozba nezůstala.",
            ),
            (
                "work_account",
                "Účet s právy správce dovolí škodlivému programu změnit celý systém. Proto firma žádá, abyste na běžnou práci používali účet bez práv správce.",
            ),
            (
                "uptime_days",
                "Některé aktualizace se dokončí až po restartu. Počítač, který se nikdy nerestartuje, zůstane bez nich. Firma proto žádá, abyste počítač restartovali pravidelně.",
            ),
            (
                "disk_encryption",
                "Kdo najde ztracený nebo ukradený počítač, získá všechny jeho soubory, když disk není zašifrovaný. Proto firma žádá, aby byl disk zašifrovaný. Slouží k tomu FileVault na Macu, BitLocker ve Windows a LUKS v Linuxu.",
            ),
            (
                "firewall",
                "Firewall zastaví síťová připojení, která počítač nemá přijímat. Bez něj se k počítači může dostat kdokoli ve stejné síti, třeba v kavárně. Proto firma žádá, aby byl firewall zapnutý.",
            ),
            (
                "sip_enabled",
                "Ochrana integrity systému (SIP) brání programům měnit nejdůležitější části macOS. Bez ní může škodlivý program systém upravit. Proto firma žádá, aby zůstala zapnutá.",
            ),
            (
                "gatekeeper",
                "Gatekeeper před prvním spuštěním ověří, že aplikace z internetu pochází od známého vývojáře a že ji zkontroloval Apple. Proto firma žádá, aby Gatekeeper zůstal zapnutý. Jednotlivou aplikaci můžete i tak povolit ručně.",
            ),
            (
                "screen_lock",
                "Odemčený počítač bez dozoru dá přístup komukoli, kdo je poblíž. Proto firma žádá, aby se obrazovka po krátké době sama zamkla.",
            ),
            (
                "os_supported",
                "Pro starý systém už výrobce nevydává aktualizace a jeho chyby zabezpečení tak nikdo neopraví. Proto firma žádá, abyste používali verzi systému, která je ještě podporovaná.",
            ),
            (
                "os_patch_age_days",
                "Počítač, který se dlouho neaktualizoval, nemá nejnovější opravy zabezpečení. Proto firma žádá, aby se systém aktualizoval pravidelně.",
            ),
            (
                "password_set",
                "Účet bez hesla pustí dovnitř každého, kdo má počítač v ruce. Proto firma žádá, aby měl váš účet heslo.",
            ),
            (
                "auto_login",
                "Při automatickém přihlášení se k vašim souborům dostane každý, kdo počítač zapne, i bez hesla. Proto firma žádá, aby bylo automatické přihlášení vypnuté.",
            ),
            (
                "secure_boot",
                "Secure Boot zajistí, že se při startu načte jen důvěryhodný software. Bez něj může škodlivý program nahradit startovací software dřív, než naběhne systém. Proto firma žádá, aby byl zapnutý.",
            ),
            (
                "antimalware_active",
                "Počítač bez fungujícího antiviru se nebrání známým škodlivým programům. Proto firma žádá, aby na něm antivirus běžel.",
            ),
            (
                "preboot_auth",
                "Disk, který se odemkne sám, nechrání nic, když počítač drží někdo cizí. Proto firma žádá, aby se před odemčením disku zadávalo heslo nebo PIN.",
            ),
            (
                "antimalware_signature_age_days",
                "Antivirus se starými definicemi nepozná nové škodlivé programy. Plánovaná kontrola používá jasnou odpověď pro stejnou verzi XProtect až 6 hodin; ručně spuštěná kontrola se Apple zeptá vždy.",
            ),
            (
                "antimalware_full_scan_age_days",
                "Úplná kontrola může najít škodlivý program, který průběžná ochrana přehlédla. Proto firma žádá, aby se spouštěla pravidelně.",
            ),
            (
                "web_protection",
                "Prohlížeč bez ochrany nechá otevřít podvodné a škodlivé stránky. Proto firma žádá, aby měl váš prohlížeč zapnutou ochranu před nebezpečnými weby.",
            ),
            (
                "log_oldest_record_days",
                "Když je historie protokolu událostí krátká, nedá se zjistit, co se na počítači dělo před incidentem. Proto firma žádá, aby se protokol uchovával dostatečně dlouho.",
            ),
            (
                "process_audit",
                "Windows umí zapsat záznam pokaždé, když se spustí program. Po incidentu je pak vidět, co na počítači běželo. Proto firma žádá, aby byl tento záznam zapnutý.",
            ),
            (
                "remote_wipe",
                "Ztracený počítač jde vymazat na dálku jen tehdy, když je to předem nastavené. Proto firma žádá, aby byla zapnutá funkce vzdáleného vymazání. Na Macu se to dělá přes Najít.",
            ),
            (
                "powershell_logging",
                "Škodlivé programy často běží jako skripty v PowerShellu. Záznam těchto skriptů pomůže po incidentu zjistit, co se stalo. Proto firma žádá, aby bylo protokolování PowerShellu zapnuté.",
            ),
            (
                "log_cleared",
                "Útočník, který smaže protokol událostí, skryje, co na počítači udělal. Proto firma sleduje, kdy byl protokol naposledy vymazán.",
            ),
            (
                "password_min_length",
                "Krátká hesla se snadno uhodnou. Proto firma žádá, aby mělo vaše heslo předepsanou minimální délku.",
            ),
        ],
        rules_sent_heading: "Co se odesílá a komu",
        rules_sent_what: "Co se odesílá",
        rules_sent_to: "Komu",
        rules_sent_keep: "Jak dlouho",
        rules_kept_for: |time: &str| format!("firma výsledky uchovává {time}"),
        rules_schedule: |policy: &str| {
            format!("{policy} Souhlas s pravidly zahrnuje tyto automatické kontroly.")
        },
        rules_history_heading: "Historie verzí",
        rules_version_name: |number: i64| format!("Verze {number}"),
        rules_version_unknown: "Verze neznámá",
        rules_against: |number: i64| format!("Porovnáno s verzí {number}"),
        rules_added: "Přidáno",
        rules_changed: "Změněno",
        rules_removed: "Odebráno",
        rules_remove_hint: "Pro návrat budete potřebovat novou pozvánku od IT.",
        back_to_status: "Zpět",
        rules_not_checked: |reason: &str| format!("Historii nelze ověřit: {reason}"),
        accepted_result: "přijato",
        denied_result: "odmítnuto",
        warnings_result: "přijato s upozorněním",
    },
    issue: IssueWords {
        last_denied: |at: &str| format!("Firma {at} odmítla přístup."),
        last_accepted: |at: &str| format!("Firma {at} přijala poslední kontrolu."),
        last_other: |at: &str, other: &str| format!("Poslední výsledek {at}: {other}."),
        no_result_yet: "Na tomto počítači zatím není zaznamenáno žádné odeslání.",
        all_good: "Vše v pořádku",
        action_needed: "Je potřeba něco udělat",
        not_on_vpn: "Nejste připojeni k firemní VPN",
        fix_one: "Opravte 1 věc",
        fix_many: |count: i64| format!("Opravte {count} {}", plural(count, "věc", "věci", "věcí")),
        ring_rules: |count: i64| plural(count, "pravidlo", "pravidla", "pravidel"),
        ring_things: |count: i64| plural(count, "věc", "věci", "věcí"),
        fix_below: "Opravte položky níže a potom stiskněte Zkontrolovat teď.",
        fix_below_one: "Opravte položku níže a potom stiskněte Zkontrolovat teď.",
        fix_below_unfixed: "Opravte položky bez označení Opraveno a pak stiskněte Zkontrolovat teď.",
        fix_below_system: "Opravte položky níže.",
        fix_below_one_system: "Opravte položku níže.",
        fix_below_unfixed_system: "Opravte položky bez označení Opraveno.",
        connect_vpn: "Připojte se k firemní VPN, aby se další kontrola dostala k firmě.",
        tell_it_now: "Ihned informujte IT",
        keep_checkpoint: "Něco na tomto počítači neodpovídá záznamům firmy. Nic nemažte ani nepřeinstalovávejte. Ihned informujte IT.",
        not_checked_yet: "Zatím nekontrolováno",
        press_check_now: "Stiskněte Zkontrolovat teď a zjistěte, zda tento počítač splňuje pravidla firmy.",
        access_ends: |left: &str, when: &str| {
            format!("Opravte do {when} ({left}), jinak přestane fungovat VPN")
        },
        would_also_block: |left: &str, when: &str| {
            format!("Také by zablokovalo VPN: {when} ({left})")
        },
        also_blocks_since: |when: &str| format!("Také by blokoval VPN od {when}"),
        access_ended: |when: &str| format!("Přístup k VPN skončil {when}"),
        refused_by_gateway: |when: &str| format!("Firma to odmítla {when}"),
        now_on_device: |value: &str, checked: &str| {
            format!("Teď na počítači: {value} (zkontrolováno {checked})")
        },
        now_read_here: |value: &str| format!("Teď na počítači: {value} (přečteno teď)"),
        required_row: |required: &str| format!("Firma vyžaduje: {required}"),
        lock_sum: |source, first, after: &str, password: Option<&str>, total: &str| {
            use crate::words::{LockFirst, LockSource};
            let start = match (source, first) {
                (Some(LockSource::Battery), LockFirst::Display) => {
                    "Na baterii: dřív nastane monitor"
                }
                (Some(LockSource::Adapter), LockFirst::Display) => {
                    "Na adaptéru: dřív nastane monitor"
                }
                (None, LockFirst::Display) => "Dřív nastane monitor",
                (Some(LockSource::Battery), LockFirst::ScreenSaver) => {
                    "Na baterii: dřív nastane spořič"
                }
                (Some(LockSource::Adapter), LockFirst::ScreenSaver) => {
                    "Na adaptéru: dřív nastane spořič"
                }
                (None, LockFirst::ScreenSaver) => "Dřív nastane spořič",
                (Some(LockSource::Ups), LockFirst::Display) => {
                    "Na záložním zdroji: dřív nastane monitor"
                }
                (Some(LockSource::Ups), LockFirst::ScreenSaver) => {
                    "Na záložním zdroji: dřív nastane spořič"
                }
            };
            let more = password.unwrap_or("0");
            format!("{start} {after} + heslo {more} = {total}.")
        },
        lock_now: |text: &str| {
            format!("Vaše nastavení teď: {text} Odešlete je tlačítkem Zkontrolovat teď.")
        },
        lock_never_now: |text: &str| {
            format!(
                "Vaše nastavení teď: {text} Zapněte vyžadování hesla po spuštění spořiče obrazovky nebo vypnutí displeje."
            )
        },
        lock_never: |source| {
            use crate::words::LockSource;
            match source {
                Some(LockSource::Battery) => {
                    "Na baterii: tento Mac se automaticky nezamyká.".into()
                }
                Some(LockSource::Adapter) => {
                    "Na napájecím adaptéru: tento Mac se automaticky nezamyká.".into()
                }
                Some(LockSource::Ups) => {
                    "Na záložním zdroji: tento Mac se automaticky nezamyká.".into()
                }
                None => "tento Mac se automaticky nezamyká.".into(),
            }
        },
        lock_counted: |minutes: &str| format!("(počítá se jako {minutes})"),
        lock_read_saver: |value: &str, is_default: bool| {
            if is_default {
                format!("Spořič obrazovky: {value} (výchozí hodnota macOS, nenastaveno)")
            } else {
                format!("Spořič obrazovky: {value}")
            }
        },
        lock_read_saver_off: "Spořič obrazovky: vypnutý",
        lock_read_display: |source, value: &str| {
            use crate::words::LockSource;
            match source {
                Some(LockSource::Battery) => format!("Vypnout monitor na baterii: {value}"),
                Some(LockSource::Adapter) => format!("Vypnout monitor na adaptéru: {value}"),
                Some(LockSource::Ups) => format!("Vypnout monitor na záložním zdroji: {value}"),
                None => format!("Vypnout monitor: {value}"),
            }
        },
        lock_read_password: |value: &str| format!("Prodleva před požadováním hesla: {value}"),
        lock_read_immediate: "Požadovat hned",
        lock_read_never: "nikdy",
        lock_fix: |w, steps| {
            use crate::status_text::lock_span;
            use crate::words::{LockFix, LockSource};
            let mut sentences: Vec<String> = steps
                .iter()
                .map(|step| match step {
                    LockFix::Saver(secs) => {
                        let span = lock_span(w, *secs);
                        format!(
                        "V Nastavení systému > Tapeta > Spořič obrazovky… > Prodleva před spuštěním nastavte {span} nebo méně (na macOS 15 a starších: Nastavení systému > Zamknutá obrazovka > Spustit spořič obrazovky, je‑li počítač nečinný)."
                        )
                    }
                    LockFix::Display(source, secs) => {
                        let span = lock_span(w, *secs);
                        let row = match source {
                            Some(LockSource::Battery) => {
                                "Při napájení z baterie vypnout monitor, je‑li počítač nečinný"
                            }
                            Some(LockSource::Adapter) => {
                                "Při napájení z adaptéru vypnout monitor, je‑li počítač nečinný"
                            }
                            Some(LockSource::Ups) => {
                                "Při napájení z UPS vypnout monitor, je‑li počítač nečinný"
                            }
                            None => "Vypnout monitor, je‑li počítač nečinný",
                        };
                        format!("V Nastavení systému > Zamknutá obrazovka nastavte „{row}“ na {span} nebo méně.")
                    }
                    LockFix::Password => "V Nastavení systému > Zamknutá obrazovka nastavte prodlevu před požadováním hesla po spuštění spořiče obrazovky nebo vypnutí monitoru na „Požadovat hned“.".into(),
                })
                .collect();
            sentences.push("Zeptejte se IT, jakou nejdelší dobu povoluje.".into());
            sentences.join(" ")
        },
        company_rejected: |when: &str| format!("Kontrola firmy: odmítnuto {when}"),
        company_answered: |when: &str| format!("Kontrola firmy: odpověď {when}"),
        fixed_waiting: "Opraveno, čeká na kontrolu firmy",
        to_fix: "K opravě",
        needs_admin: "Potřebuje správce",
        why_label: "Proč",
        fix_label: "Co nastavit",
        copy_command: "Kopírovat příkaz",
        run_command: "Spustit jako správce",
        run_unknown: "Nepotvrzeno: aplikace nemohla zjistit, jak příkaz skončil.",
        run_restart: "Restartujte počítač. Nová doba zamknutí platí až po restartu.",
        run_not_needed: "Nic se nezměnilo: tento počítač už tu má vlastní nastavení a aplikace ho zachovala. Jestli stačí, ukáže kontrola.",
        run_could_not_read: "Windows neumožnil open-pact přečíst aktuální hodnotu, proto se nic nezměnilo. Spusťte příkaz níže v PowerShellu jako správce.",
        recovery_question: "Je obnovovací klíč systémového disku uložený mimo tento počítač? Když PIN zapomenete, disk otevře jen tento klíč.",
        recovery_saved: "Ano, je uložený",
        recovery_not_yet: "Ještě ne",
        continue_in_bitlocker: "Windows teď PIN při spuštění nabízejí. Pokud jste ho ještě nenastavili, otevřete Šifrování jednotky BitLocker, nastavte ho tam a potom spusťte kontrolu znovu.",
        run_failed: |code: i32| format!("Příkaz skončil s kódem {code}."),
        open_settings: "Otevřít nastavení",
        now_label: "Teď na počítači",
        required_label: "Firma vyžaduje",
        checked_at: |when: &str| format!("zkontrolováno {when}"),
        read_now_note: "přečteno teď",
        fixes_wait: "Opravy čekají na kontrolu firmy",
        pending_title: "Odsouhlaste nová pravidla firmy",
        pending_body: "Firma vyžaduje souhlas.",
        pending_body_dated: |date: &str| {
            format!("Firma vyžaduje souhlas do {date}. Potom skončí přístup k firemní síti.")
        },
        nearest_deadline: |date: &str| format!("Nejbližší termín {date}."),
        resolve_many: |count: i64| {
            format!("Vyřešte {count} {}", plural(count, "věc", "věci", "věcí"))
        },
        could_not_be_read: |name: &str| format!("Aplikace nemohla zkontrolovat: {name}"),
        finding: |name: &str, value: &str, required: &str| {
            format!("{name}: {value}, musí být {required}")
        },
        at_least: |sentence: &str, limit: &str| format!("{sentence}, potřeba alespoň {limit}"),
        at_most: |sentence: &str, limit: &str| format!("{sentence}, povoleno nejvýše {limit}"),
        five_minutes_or_less: "5 minut nebo méně",
        install_job: "Nastavit",
        turn_off_job: "Odebrat úlohu",
        retry: "Zkusit znovu",
        review_changes: "Zobrazit změny",
        set_min_length: |length: &str| format!("Nastavit minimální délku na {length}…"),
        not_changed: "Nezměněno.",
        policy_changed: "Pravidlo hesla se změnilo, než jste potvrdili. Nic se nezměnilo. Zkuste to znovu.",
        unconfirmed: "Změněno, ale aplikace to nemohla potvrdit. Potvrďte stiskem Zkontrolovat teď.",
        result_unknown: "Nepotvrzeno: aplikace nemohla zjistit, zda se pravidlo změnilo. Stiskněte Zkontrolovat teď.",
        another_change: "Právě běží jiná změna délky hesla. Za chvíli to zkuste znovu.",
        password_hint_no_button: "Toto je pravidlo tohoto počítače, ne vaše heslo. Požádejte toho, kdo počítač spravuje, nebo ho nastavte v konfiguračním profilu.",
        job_check: "Úloha na pozadí",
        machine_client: "Kopie pro celý počítač",
        control_names: &[
            ("os_auto_updates", "Automatické aktualizace"),
            (
                "antimalware_realtime",
                "Ochrana před malwarem v reálném čase",
            ),
            ("antimalware_active_threats", "Nalezené hrozby"),
            ("disk_encryption", "Šifrování disku"),
            ("firewall", "Brána firewall"),
            ("sip_enabled", "Ochrana integrity systému (SIP)"),
            ("gatekeeper", "Gatekeeper"),
            ("screen_lock", "Zámek obrazovky"),
            ("os_supported", "Podporovaná verze systému"),
            ("os_patch_age_days", "Aktualizace systému"),
            ("password_set", "Heslo"),
            ("password_min_length", "Minimální délka hesla"),
            ("auto_login", "Automatické přihlášení"),
            ("secure_boot", "Bezpečné spouštění (Secure Boot)"),
            ("antimalware_active", "Antivirus"),
            ("preboot_auth", "Heslo při spuštění"),
            ("antimalware_signature_age_days", "Aktualizace antiviru"),
            (
                "antimalware_full_scan_age_days",
                "Poslední úplná kontrola na viry",
            ),
            ("web_protection", "Ochrana při prohlížení webu"),
            ("log_oldest_record_days", "Historie protokolu událostí"),
            ("process_audit", "Auditování procesů"),
            ("remote_wipe", "Vzdálené vymazání"),
            ("powershell_logging", "Protokolování PowerShellu"),
            ("log_cleared", "Vymazání protokolu událostí"),
        ],
        measures: &[
            ("password_min_length", "Minimální délka hesla je {}"),
            (
                "os_patch_age_days",
                "Dní od poslední aktualizace systému: {}",
            ),
            (
                "antimalware_signature_age_days",
                "Dní od poslední aktualizace antiviru: {}",
            ),
            (
                "antimalware_full_scan_age_days",
                "Dní od poslední úplné kontroly na viry: {}",
            ),
            (
                "log_oldest_record_days",
                "Dní historie v protokolu událostí: {}",
            ),
        ],
        approved: "Schváleno",
        approved_last_known: "Schváleno (naposledy známý stav, teď neověřeno)",
        waiting_for_it: "Čeká na IT",
        removed_by_it: "Odebralo IT",
        not_enrolled: "Neregistrováno",
        job_turned_off: "Vypnuto",
        job_not_set_up: "Nenastaveno",
        job_installed_not_checked: "Nastaveno (zatím neověřeno)",
        job_unknown: "Neznámé",
        job_needs_update: "Potřebuje opravu",
        job_needs_installation: "Nenastaveno",
        job_installed: "Funguje",
        job_leftover: "Zbylá úloha (odeberte ji)",
        same_list: "Shodují se s aktuálními pravidly firmy",
        list_differs: "Firma pravidla změnila",
        library: LIBRARY,
    },
    check: CheckWords {
        translated: true,
        grace_ended: "Lhůta na opravu vypršela",
        grace_ends: |left: &str, when: &str| format!("Opravte {left} ({when})"),
        in_days: |days: i64| format!("za {days} {}", plural(days, "den", "dny", "dní")),
        in_one_day: "za 1 den",
        in_day_and_hours: |hours: i64| format!("za 1 den {hours} h"),
        in_hours: |hours: i64| format!("za {hours} h"),
        in_minutes: |minutes: i64| format!("za {minutes} min"),
        app_version: "Verze aplikace",
        app_version_detail: "Firma nemůže přečíst verzi aplikace. Aktualizujte open-pact nebo informujte IT.",
        version_too_old: |version: &str, minimum: &str| {
            format!("Verze aplikace {version}; vyžadována je verze {minimum} nebo novější")
        },
        not_reported_on: |os: &str| format!("Nezkontrolováno, ale na {os} povinné"),
        new_rule_waits: "Nové pravidlo firmy. Projděte si ho a odsouhlaste ho.",
        unreadable_value: "Nepodařilo se zkontrolovat",
        age_days: |days: i64| format!("stáří {days} {}", plural(days, "den", "dny", "dní")),
        days: |days: i64| format!("{days} {}", plural(days, "den", "dny", "dní")),
        characters: |count: i64| format!("{count} {}", plural(count, "znak", "znaky", "znaků")),
        minutes: |minutes: i64| {
            format!("{minutes} {}", plural(minutes, "minuta", "minuty", "minut"))
        },
        at_most: |limit: &str| format!("nejvýše {limit}"),
        at_least: |limit: &str| format!("alespoň {limit}"),
        must_be: |label: &str, wanted: &str| format!("{label}, musí být {wanted}"),
        one_of: |list: &str| format!("jedna z hodnot {list}"),
        or_else: |limit: &str, other: &str| format!("{limit}, nebo {other}"),
        not_required: "nevyžaduje se",
        on_systems: |systems: &str| format!("na {systems}"),
        time_to_fix: |span: &str| format!("lhůta na opravu {span}"),
        reports: |values: &str| format!("hlásí {values}"),
        whole_number: |min: &str, max: &str| format!("celé číslo od {min} do {max}"),
        utc_time: "čas v UTC",
        check_version: |version: &str| format!("verze kontroly {version}"),
        check_name: |name: &str| format!("kontrola {name}"),
        names: &[
            ("Disk encryption", "Šifrování disku"),
            ("Firewall", "Brána firewall"),
            (
                "System Integrity Protection",
                "Ochrana integrity systému (SIP)",
            ),
            ("Gatekeeper", "Gatekeeper"),
            ("Screen lock", "Zámek obrazovky"),
            ("OS updates", "Aktualizace systému"),
            ("Supported OS", "Podporovaná verze systému"),
            ("Automatic OS updates", "Automatické aktualizace"),
            ("Antimalware active", "Antivirus zapnutý"),
            (
                "Antimalware real-time",
                "Ochrana proti malwaru v reálném čase",
            ),
            ("Antimalware signatures", "Aktualizace antiviru"),
            ("Malware scan age", "Poslední úplná kontrola na viry"),
            ("Active threats", "Aktivní hrozby"),
            ("Pre-boot login", "Heslo při spuštění"),
            ("BitLocker startup PIN", "PIN BitLockeru při spuštění"),
            ("Cumulative update age", "Stáří kumulativní aktualizace"),
            ("System update age", "Stáří aktualizace systému"),
            (
                "Event log history (Security and System)",
                "Historie protokolů Security a System",
            ),
            (
                "PowerShell script block logging",
                "Protokolování bloků skriptů PowerShellu",
            ),
            ("Process creation auditing", "Audit vytváření procesů"),
            ("Password policy", "Minimální délka hesla"),
            ("Password set", "Heslo"),
            ("Automatic login", "Automatické přihlášení"),
            ("Secure boot", "Bezpečné spouštění"),
            ("Work account", "Typ účtu"),
            ("Uptime", "Doba od restartu"),
            ("Web protection", "Ochrana při prohlížení webu"),
            ("Oldest log record", "Historie protokolu událostí"),
            ("Log cleared", "Vymazání protokolu událostí"),
            ("Process audit", "Auditování procesů"),
            ("Remote wipe", "Vzdálené vymazání"),
            ("PowerShell logging", "Protokolování PowerShellu"),
        ],
        values: &[
            ("Locks within 5 min", "Zamkne se do 5 min"),
            ("Locks within 15 min", "Zamkne se do 15 min"),
            (
                "Locks after more than 5, up to 15 min",
                "Zamyká se po více než 5, nejvýše 15 min",
            ),
            (
                "Locks after more than 15 min",
                "Zamkne se až po více než 15 min",
            ),
            ("≤ 5 min", "do 5 min"),
            ("> 5, ≤ 15 min", "nad 5, do 15 min"),
            ("> 15 min", "nad 15 min"),
            ("Never locks", "Nikdy se nezamyká"),
            ("User secret", "Heslo nebo PIN"),
            ("Hardware only", "Jen čip, bez hesla"),
            ("Administrator", "Správce"),
            ("Standard user", "Standardní uživatel"),
            ("Never cleared", "Nikdy nevymazáno"),
            (
                "Complete since the system was installed",
                "Úplné od instalace systému",
            ),
            ("On", "Zapnuto"),
            ("Off", "Vypnuto"),
            ("Yes", "Ano"),
            ("No", "Ne"),
            ("Full", "Úplné"),
            ("Partial", "Částečné"),
            ("None", "Žádné"),
            ("Unknown", "Neznámé"),
            ("Not applicable", "Neuplatňuje se"),
            ("n/a", "neuplatňuje se"),
        ],
        lines: &[
            ("The disk is encrypted", "Disk je šifrovaný"),
            ("The firewall is on", "Firewall je zapnutý"),
            (
                "System Integrity Protection is on",
                "Ochrana integrity systému (SIP) je zapnutá",
            ),
            ("Gatekeeper is on", "Gatekeeper je zapnutý"),
            (
                "The screen locks after a short idle time",
                "Obrazovka se zamkne po krátké nečinnosti",
            ),
            (
                "How old the last system update is",
                "Jak stará je poslední aktualizace systému",
            ),
            (
                "The OS version still gets vendor updates",
                "Verze systému stále dostává aktualizace od výrobce",
            ),
            (
                "The OS installs updates by itself",
                "Systém instaluje aktualizace sám",
            ),
            (
                "An antimalware program is installed and on",
                "Antimalwarový program je nainstalovaný a zapnutý",
            ),
            (
                "The antimalware program scans files as they open",
                "Antimalwarový program kontroluje soubory při otevření",
            ),
            (
                "How old the antimalware signatures are",
                "Jak staré jsou signatury antimalwaru",
            ),
            (
                "How old the antimalware signatures are; on macOS 0 only when softwareupdate --list --include-config-data clearly shows no XProtect update pending and the version 1 value is known; with an XProtect update pending or an unclear or failed query, the version 1 value; the scheduled job reuses a clear answer for the same XProtect version for up to 6 hours, and a check that a person starts always asks Apple",
                "Jak staré jsou signatury antimalwaru; na macOS je hodnota 0 jen při jasném potvrzení, že nečeká aktualizace XProtectu, a při známé hodnotě verze 1; při čekající aktualizaci nebo nejasném či neúspěšném dotazu zůstává hodnota verze 1; plánovaná kontrola používá jasnou odpověď pro stejnou verzi XProtectu nejdéle 6 hodin a ručně spuštěná kontrola se Apple zeptá vždy",
            ),
            (
                "Days since the last Windows Defender full scan",
                "Dny od posledního úplného skenu Windows Defenderu",
            ),
            (
                "Days since the last Windows Defender full scan or macOS XProtect Remediator scan (canceled runs do not count)",
                "Dny od posledního úplného skenu Windows Defenderu nebo skenu macOS XProtect Remediator (zrušená spuštění se nepočítají)",
            ),
            (
                "Threats the antimalware program has not cleaned",
                "Hrozby, které antimalwarový program neodstranil",
            ),
            (
                "Windows count of active threats; macOS 0 or unknown from XProtect Remediator",
                "Počet aktivních hrozeb ve Windows; na macOS 0 nebo neznámé z XProtect Remediator",
            ),
            (
                "A secret is needed before the disk unlocks",
                "Před odemčením disku je potřeba tajemství",
            ),
            (
                "The shortest password the device accepts",
                "Nejkratší heslo, které počítač přijme",
            ),
            ("The account has a password", "Účet má heslo"),
            (
                "The device signs in without a password",
                "Počítač se přihlašuje bez hesla",
            ),
            (
                "Only trusted software starts the device",
                "Počítač při startu spouští jen důvěryhodný software",
            ),
            (
                "Whether the work account is an administrator",
                "Zda je pracovní účet správce",
            ),
            (
                "Days since the device last restarted",
                "Dny od posledního restartu počítače",
            ),
            (
                "Browser blocks known bad sites",
                "Prohlížeč blokuje známé škodlivé weby",
            ),
            (
                "How far back the system log reaches",
                "Jak daleko do minulosti sahá systémový protokol",
            ),
            (
                "When someone last cleared the security log",
                "Kdy někdo naposledy vymazal bezpečnostní protokol",
            ),
            (
                "Windows logs which programs start",
                "Windows zaznamenává, které programy se spouštějí",
            ),
            (
                "Can the device be erased from a distance",
                "Lze počítač vymazat na dálku",
            ),
            ("Scripts are logged", "Skripty se protokolují"),
        ],
    },
    screen: ScreenWords {
        install_title: "Nastavení open-pact",
        install_intro: "Aplikace zkopíruje svůj pomocný program na stálé místo v tomto počítači. Kontroly pak fungují, i když aplikaci přesunete nebo aktualizujete.",
        bundled_tool: "Přiložený pomocný program",
        command_line_tool: "Pomocný program",
        version: "Verze",
        system_job_here: "IT nastavilo automatické kontroly pro celý počítač. Tato kopie je nespouští.",
        system_job_elsewhere: "Pokud IT nastaví automatické kontroly pro celý počítač, použijí místo této kopie kopii od IT.",
        also_terminal: "Přidat i do Terminálu (pro IT a vývojáře)",
        path_note: "Můžete to přeskočit. Pokud to zapnete, otevřete po nastavení nové okno Terminálu.",
        install_continue: "Nastavit a pokračovat",
        install_runs: "zkopíruje pomocný program a potom spustí",
        join_title: "Registrace u firmy",
        invitation_label: "Pozvánka",
        invitation_disclosure: "Mám řádek s pozvánkou",
        invitation_source: "Pozvánku vám pošle IT firmy, pro kterou pracujete. Je to odkaz open-pact://join… nebo text začínající opi1:.",
        continue_button: "Pokračovat",
        and_more: |count: usize| format!("a dalších {count}"),
        show_all: "Zobrazit vše",
        asks_to_check: |name: &str| format!("{name} chce kontrolovat tento počítač"),
        company_key: "Identita firmy",
        key_matches: "odpovídá vaší pozvánce",
        key_differs: "neodpovídá vaší pozvánce. Nepokračujte a informujte IT.",
        sent_to_company: |list: &str| format!("Každá kontrola odešle firmě: {list}."),
        cancel: "Zrušit",
        sign_and_join: "Souhlasit a zaregistrovat",
        needs_admin_title: "Jsou potřeba práva správce",
        needs_admin_body: |tail: &str| {
            format!(
                "Registrace ve Windows jednou potřebuje práva správce. Nic se neodeslalo. Stiskněte Restartovat jako správce a přihlaste se svým běžným účtem. Pokud Windows žádá heslo jiné osoby, obraťte se na IT. {tail}"
            )
        },
        paste_again: "Potom vložte pozvánku znovu.",
        restart_as_admin: "Restartovat jako správce",
        joining_title: "Registrace u firmy",
        closing_safe: "Toto okno můžete zavřít. Později aplikaci znovu otevřete a uvidíte, zda IT počítač schválilo.",
        device_code: |code: &str| format!("Kód počítače {code}. Pošlete ho IT."),
        system_wait: "Automatické kontroly čekají na IT. IT musí nainstalovat kopii pro celý počítač nebo odebrat starou úlohu. Potom stiskněte Nastavit.",
        loading_title: "Otevírá se open-pact",
        open_step: |step: OpenStep| match step {
            OpenStep::Tool => "Kontroluje se pomocný program",
            OpenStep::Gateway => "Spojení s firmou a načtení stavu počítače",
            OpenStep::Job => "Přesouvá se úloha na pozadí",
            OpenStep::Copies => "Hledají se další kopie pomocného programu",
        },
        package_tool_missing: |path: &str| {
            format!("Pomocný program uvnitř aplikace chybí: {path}. Nainstalujte open-pact znovu.")
        },
    },
    engine: EngineWords {
        tool_replaced: |path: &str, version: &str| format!("{path} je nyní {version}"),
        device_key_file: |path: &str, reason: Option<&str>| {
            let why = match reason {
                Some("no_usable_tpm") => " Důvod: nebyl nalezen použitelný TPM.",
                Some("software_key_asked") => {
                    " Důvod: požádali jste o klíč v souboru (--software-key)."
                }
                Some("existing_file") => " Důvod: tento počítač už měl tento soubor s klíčem.",
                _ => "",
            };
            format!("Klíč počítače je uložený v souboru {path}.{why}")
        },
        #[cfg(feature = "client")]
        retarget_done: |done: open_pact_client::Retarget| {
            match done {
                open_pact_client::Retarget::Changed => "Úloha na pozadí nyní spouští program úloh.",
                open_pact_client::Retarget::NotWindows => {
                    "Nejde o Windows, takže není co přesouvat."
                }
                open_pact_client::Retarget::NoTask => {
                    "Úloha na pozadí pro tento domov nebyla nalezena."
                }
                open_pact_client::Retarget::Disabled => {
                    "Úloha na pozadí je vypnutá, proto se nezměnila."
                }
                open_pact_client::Retarget::SystemTask => {
                    "Úloha pro celý počítač zůstává beze změny."
                }
                open_pact_client::Retarget::NotConsoleClient => {
                    "Úloha na pozadí už spouští jiný program, proto se nezměnila."
                }
                open_pact_client::Retarget::NoJobProgram => {
                    "Program úloh není vedle konzolového klienta, proto se úloha nezměnila."
                }
            }
            .to_owned()
        },
        system_job_finished: "Krok správce skončil. Hlavní obrazovka ukáže, zda úloha pro celý počítač funguje.",
        computer_installed: "open-pact je nainstalován pro celý počítač. Hlavní obrazovka ukáže, zda lze úlohu pro celý počítač nastavit.",
        computer_install_restart: "open-pact je nainstalován pro celý počítač. Restartujte Windows, aby se instalace dokončila.",
        verdicts: &[
            ("no known problem", "žádný známý problém"),
            ("action needed", "je třeba zasáhnout"),
            ("alarm", "vážný problém"),
            ("unknown", "neznámé"),
        ],
        not_installed: "pomocný program ještě není nastaven",
        accepted: "přijato",
        opened: |verdict: &str, others: usize| {
            format!("{verdict}, další kopie pomocného programu: {others}")
        },
        preview: |company: &str, matches: bool| {
            format!(
                "{company}, identita firmy {}",
                if matches {
                    "se shoduje"
                } else {
                    "se neshoduje"
                }
            )
        },
        needs_admin: "potřebuje práva správce; nic nebylo odesláno",
        removing_program: "Odinstalovávám program…",
        program_left: "Odebrat program (MSI)",
        restarted: "spustila se kopie aplikace se správcovskými právy",
        denied: |reasons: &str| format!("zamítnuto: {reasons}"),
        check_failed: |why: &str| format!("kontrola selhala: {why}"),
        changes: |count: usize| {
            let count = i64::try_from(count).unwrap_or(i64::MAX);
            format!("{count} {}", plural(count, "změna", "změny", "změn"))
        },
        steps_notes: |steps: usize, notes: usize| format!("kroků: {steps}, poznámek: {notes}"),
        steps_done_left: |done: usize, left: usize| {
            format!("hotových kroků: {done}, zbývá: {left}")
        },
        failed: |why: &str| format!("selhalo: {why}"),
        manifest_changed: "firma změnila pravidla; nic jste neodsouhlasili",
        waits_for_approval: |steps: usize| format!("kroků čekajících na schválení: {steps}"),
        joined: |approval| {
            use open_pact_core::DeviceStatus;
            match approval {
                Some(DeviceStatus::Approved) => "zaregistrováno, schváleno",
                Some(DeviceStatus::Pending) => "zaregistrováno, čeká na schválení",
                Some(DeviceStatus::Revoked) => "zaregistrováno, zrušeno",
                None => "zaregistrováno",
            }
            .into()
        },
        unknown: |why: &str| format!("neznámé: {why}"),
    },
    schedule: ScheduleWords {
        prefix: "Automatické kontroly: ",
        render: Some(policy),
    },
};

/// The words that end a schedule: a result that gets worse, or a failing control that passes again,
/// sends at once.
const AT_ONCE: &str =
    "a ihned, když se výsledek zhorší nebo když pravidlo, které nevyhovovalo, znovu vyhovuje";

/// "každou hodinu", "každé 2 hodiny", "každých 55 minut": how often, from the minutes.
fn every(minutes: u32) -> String {
    let (count, one, few, many) = if minutes.is_multiple_of(60) {
        (minutes / 60, "hodinu", "hodiny", "hodin")
    } else {
        (minutes, "minutu", "minuty", "minut")
    };
    match count {
        1 => format!("každou {one}"),
        2..=4 => format!("každé {count} {few}"),
        _ => format!("každých {count} {many}"),
    }
}

fn probe(probe: &Probe) -> String {
    match probe.name {
        Some(name) => format!("{name} na {}", probe.address),
        None => probe.address.to_owned(),
    }
}

/// The addresses of the VPN part, joined with " nebo ".
fn probe_list(probes: &[Probe]) -> String {
    probes.iter().map(probe).collect::<Vec<_>>().join(" nebo ")
}

fn clause(clause: &Clause) -> String {
    match clause {
        Clause::Vpn {
            probes,
            check_minutes,
            send_minutes,
        } => format!(
            "ve firemní VPN ({}) kontroluje {}; když zjistí připojení, provede kontrolu a odešle výsledek hned, ledaže firma odpověděla před méně než {} min; odesílá také, když se výsledek zhorší nebo když pravidlo, které nevyhovovalo, znovu vyhovuje, a nejméně {}",
            probe_list(probes),
            every(*check_minutes),
            CONNECT_WAIT_MINUTES,
            every(*send_minutes)
        ),
        Clause::Always { minutes } => format!("v jakékoli síti {}, {AT_ONCE}", every(*minutes)),
    }
}

/// The schedule sentence of a signed manifest, in Czech.
fn policy(policy: &Policy) -> String {
    match policy {
        Policy::Flat {
            probe: Some(place),
            minutes,
        } => format!(
            "{}, dokud jste ve firemní VPN ({}), {AT_ONCE}",
            every(*minutes),
            probe(place)
        ),
        Policy::Flat {
            probe: None,
            minutes,
        } => format!("{} v jakékoli síti, {AT_ONCE}", every(*minutes)),
        Policy::Clauses(clauses) => clauses.iter().map(clause).collect::<Vec<_>>().join("; "),
    }
}

/// The Czech text of what the client library sends in English: see `IssueWords::library`.
const LIBRARY: &[(&str, &str)] = &[
    // The messages of the issues.
    (
        "Saved scheduled log alarm: {}",
        "Automatická kontrola našla problém se záznamy firmy: {}",
    ),
    (
        "This device is not enrolled.",
        "Tento počítač není registrovaný u firmy.",
    ),
    (
        "The signed local manifest is unavailable: {}",
        "Aplikace nemůže načíst pravidla, se kterými jste souhlasili: {}",
    ),
    (
        "Automatic sending is on, but the signed manifest has no schedule.",
        "Automatické kontroly jsou zapnuté, ale pravidla firmy neurčují, kdy je spouštět.",
    ),
    (
        "Automatic sending is off, but the signed manifest has a schedule.",
        "Automatické kontroly jsou vypnuté, ale pravidla firmy pro ně určují plán.",
    ),
    (
        "Turn automatic sending on.",
        "Zapněte automatické kontroly.",
    ),
    (
        "No automatic claim runs until sending is on.",
        "Dokud automatické kontroly nezapnete, žádná neběží.",
    ),
    (
        "The OS job could not be inspected.",
        "Aplikace nemohla zkontrolovat úlohu na pozadí.",
    ),
    (
        "The gateway enforces a manifest you have not signed.",
        "Firma změnila svá pravidla. S novými pravidly jste ještě nesouhlasili.",
    ),
    (
        "The signed VPN probe failed.",
        "Aplikace se nedostane do firemní sítě.",
    ),
    (
        "Live approval and manifest agreement could not be confirmed.",
        "Aplikace se nespojila s firmou, a proto nemohla ověřit váš stav.",
    ),
    (
        "An installation record remains while automatic sending is off.",
        "Automatické kontroly jsou vypnuté, ale jejich nastavení na počítači zůstalo.",
    ),
    (
        "The job last reported a changed manifest: {}",
        "Poslední automatická kontrola našla nová pravidla firmy: {}",
    ),
    (
        "This device waits for IT approval.",
        "Tento počítač čeká na schválení od IT.",
    ),
    (
        "IT revoked this device. It cannot send claims. Contact IT.",
        "IT tento počítač odebralo. Nemůže odesílat výsledky. Obraťte se na IT.",
    ),
    ("damaged: {}", "poškozeno: {}"),
    (
        "The local claim log has {} damaged records; the latest outcome is unknown.",
        "Záznam odeslaných výsledků je poškozený (počet záznamů: {}). Poslední výsledek není známý.",
    ),
    (
        "No claim response is recorded yet.",
        "Zatím není zaznamenána žádná odpověď firmy.",
    ),
    (
        "The last claim response is unconfirmed.",
        "Odpověď mohla přijít, ale aplikace to nemohla potvrdit.",
    ),
    (
        "The gateway denied the last claim without a reason.",
        "Firma odmítla poslední kontrolu a neuvedla důvod.",
    ),
    (
        "The saved claim belongs to another device.",
        "Uložený výsledek patří jinému počítači.",
    ),
    (
        "The recorded claim is stale or has a future time.",
        "Uložený výsledek je příliš starý nebo má chybný čas.",
    ),
    (
        "The saved claim signature could not be verified.",
        "Aplikace nemohla ověřit uložený výsledek.",
    ),
    (
        "The machine client is not installed.",
        "Kopie pro celý počítač není nainstalovaná.",
    ),
    (
        "The machine client is not protected.",
        "Kopie pro celý počítač není chráněná proti změnám.",
    ),
    (
        "The machine client cannot be read.",
        "Aplikace nemůže načíst kopii pro celý počítač.",
    ),
    (
        "The machine client is older than this client.",
        "Kopie pro celý počítač je starší než tato aplikace.",
    ),
    (
        "A SYSTEM task for this home is not the machine client's. open-pact does not change it.",
        "V cestě je jiná úloha pro celý počítač pro tento účet. open-pact ji nemění. Informujte IT.",
    ),
    (
        "Automatic sending is on, but its job needs installation or update.",
        "Automatické kontroly jsou zapnuté, ale na tomto počítači nejsou nastavené.",
    ),
    (
        "A job or saved state remains while automatic sending is off.",
        "Automatické kontroly jsou vypnuté, ale jejich úloha na pozadí na počítači zůstala.",
    ),
    (
        "Automatic sending waits for the SYSTEM job.",
        "Automatické kontroly čekají, až IT nastaví úlohu pro celý počítač.",
    ),
    // Their fixes.
    (
        "Keep the last checkpoint and tell IT.",
        "Nic nemažte ani nepřeinstalovávejte. Ihned informujte IT.",
    ),
    ("Get an invitation from IT.", "Požádejte IT o pozvánku."),
    (
        "Finish the manifest review.",
        "Projděte si nová pravidla a odsouhlaste je.",
    ),
    (
        "Turn automatic sending off.",
        "Vypněte automatické kontroly.",
    ),
    (
        "Inspect automatic sending before relying on it.",
        "Požádejte IT, aby automatické kontroly prověřilo.",
    ),
    (
        "Review the changes and sign if you agree.",
        "Projděte si nová pravidla a pokud s nimi souhlasíte, odsouhlaste je.",
    ),
    (
        "Connect the company network and retry.",
        "Připojte se k firemní síti a stiskněte Zkusit znovu.",
    ),
    (
        "Connect the company VPN, then retry.",
        "Připojte se k firemní VPN a stiskněte Zkusit znovu.",
    ),
    (
        "Remove the job and its saved state.",
        "Stiskněte Odebrat úlohu.",
    ),
    (
        "Refresh status online, then review the manifest if it still differs.",
        "Stiskněte Zkusit znovu. Pokud se pravidla stále liší, stiskněte Zobrazit změny.",
    ),
    (
        "Continue enrolment and wait for IT.",
        "Dokončete registraci a počkejte na IT.",
    ),
    (
        "Keep the file and tell IT.",
        "Soubor nemažte. Informujte IT.",
    ),
    (
        "Keep the log and tell IT.",
        "Záznam nemažte. Informujte IT.",
    ),
    (
        "Run the signed checks and send the first claim.",
        "Stiskněte Zkontrolovat teď a odešlete první výsledek.",
    ),
    (
        "Refresh with a new check. Keep the log if the failure repeats.",
        "Stiskněte Zkontrolovat teď. Pokud se to opakuje, záznam nemažte a informujte IT.",
    ),
    (
        "Tell IT and retry the check.",
        "Informujte IT a potom stiskněte Zkontrolovat teď.",
    ),
    (
        "Check the device clock, then send a new claim.",
        "Zkontrolujte, že má počítač správné datum a čas, a stiskněte Zkontrolovat teď.",
    ),
    (
        "From an elevated prompt, install the job for the signed schedule.",
        "Stiskněte Nastavit (jako správce).",
    ),
    (
        "Install the job for the signed schedule.",
        "Nainstalujte úlohu na pozadí podle plánu firmy.",
    ),
    (
        "Fix the reported item. Tell IT if the cause is unclear.",
        "Opravte tuto položku. Pokud nevíte jak, informujte IT.",
    ),
    (
        "Update open-pact-client to the required version or newer.",
        "Aktualizujte open-pact na nejnovější verzi.",
    ),
    // Their deadlines.
    ("Review now.", "Udělejte to hned."),
    ("Not applicable before enrolment.", ""),
    ("Before the next claim.", "Před další kontrolou."),
    (
        "No automatic claim can run under this manifest.",
        "Dokud to neopravíte, automatické kontroly nemohou běžet.",
    ),
    (
        "Before relying on automatic sending.",
        "Než se budete spoléhat na automatické kontroly.",
    ),
    (
        "Unknown; new controls can already be in grace.",
        "Neznámé. Nová pravidla už mohou mít termín.",
    ),
    (
        "Unknown while the consistency proof is unavailable.",
        "Neznámé, dokud firma nepotvrdí své záznamy.",
    ),
    (
        "No grace deadline follows from the VPN probe.",
        "Lhůtu na opravu to nezkracuje.",
    ),
    (
        "Unknown while the gateway cannot be reached.",
        "Neznámé, dokud se aplikace nespojí s firmou.",
    ),
    ("No grace deadline.", "Bez termínu."),
    (
        "Unknown; the saved job note has no grace deadline.",
        "Neznámé.",
    ),
    (
        "IT has not supplied an approval deadline.",
        "IT neurčilo termín.",
    ),
    ("Revoked now.", "Přístup skončil."),
    (
        "Revoked now if the saved state is current.",
        "Přístup pravděpodobně skončil.",
    ),
    (
        "Review before trusting this evidence.",
        "Než se na tento výsledek spolehnete, zeptejte se IT.",
    ),
    (
        "Review before trusting claim history.",
        "Než se spolehnete na dřívější výsledky, zeptejte se IT.",
    ),
    (
        "Unknown until the gateway answers a claim.",
        "Neznámé, dokud firma neodpoví na kontrolu.",
    ),
    (
        "Unknown; a lost response does not prove rejection.",
        "Neznámé. Chybějící odpověď neznamená, že firma kontrolu odmítla.",
    ),
    (
        "The gateway denied that claim at the recorded time.",
        "Firma tuto kontrolu odmítla.",
    ),
    (
        "Claim validity ends at {}.",
        "Poslední výsledek platí do {}.",
    ),
    (
        "Before the next automatic claim can run.",
        "Před další automatickou kontrolou.",
    ),
    (
        "Exact deadline unknown; the gateway warning gives no time.",
        "Přesný termín není známý.",
    ),
    (
        "Exact deadline unknown; the claim time is unreadable.",
        "Přesný termín není známý.",
    ),
    // The fix that goes with a failing check.
    (
        "Run the client as a SYSTEM scheduled task or an administrator. Check that the Windows security provider and event logs are available.",
        "Tato kontrola potřebuje úlohu pro celý počítač. Stiskněte Nastavit (jako správce) v řádku Úloha na pozadí: Windows se jednou zeptá na správce. Pokud tlačítko chybí, obraťte se na IT.",
    ),
    (
        "Run the client as a SYSTEM scheduled task or an administrator, by installing it for the whole computer. Check that the Windows security provider and event logs are available.",
        "Tato kontrola potřebuje úlohu pro celý počítač. Stiskněte Nainstalovat pro celý počítač (jako správce) v řádku Úloha na pozadí: Windows se může zeptat na správce dvakrát, jednou kvůli instalátoru a jednou kvůli úloze pro celý počítač. Pokud tlačítko chybí, obraťte se na IT.",
    ),
    (
        "This check could not read the setting. Run the check again; if it stays unknown, tell IT.",
        "Tato kontrola nedokázala přečíst nastavení. Spusťte kontrolu znovu; pokud zůstane neznámé, obraťte se na IT.",
    ),
    (
        "Turn on Find My Mac: System Settings > Apple Account > iCloud > Find My Mac.",
        "Zapněte Najít můj Mac: Nastavení systému > Účet Apple > iCloud > Najít můj Mac.",
    ),
    (
        "This platform does not provide a built-in remote erase check.",
        "Tento systém nemá vestavěné vzdálené vymazání, které by aplikace mohla zkontrolovat. Informujte IT.",
    ),
    (
        "Enable real-time or on-access protection in the operating system antivirus settings.",
        "Zapněte ochranu v reálném čase nebo při přístupu v nastavení antiviru operačního systému.",
    ),
    (
        "Review antivirus threats and complete their remediation.",
        "Zkontrolujte hrozby nalezené antivirem a dokončete jejich odstranění.",
    ),
    (
        "Enable FileVault: System Settings > Privacy & Security > FileVault.",
        "Zapněte FileVault: Nastavení systému > Soukromí a zabezpečení > FileVault.",
    ),
    (
        "Ask IT, or follow your distribution's documentation for LUKS disk encryption and the unlock at boot.",
        "Zeptejte se IT, nebo se řiďte dokumentací své distribuce k šifrování disku pomocí LUKS a odemykání při startu.",
    ),
    (
        "Turn System Integrity Protection back on: start in Recovery, open Terminal and run 'csrutil enable', then restart.",
        "Znovu zapněte System Integrity Protection: spusťte Mac v režimu zotavení, otevřete Terminál, spusťte 'csrutil enable' a restartujte.",
    ),
    (
        "Turn Gatekeeper back on: run 'sudo spctl --global-enable' in Terminal.",
        "Znovu zapněte Gatekeeper: v Terminálu spusťte 'sudo spctl --global-enable'.",
    ),
    (
        "This control applies only to macOS, so it needs no fix on this system.",
        "Toto pravidlo platí jen pro Mac. Nemusíte nic dělat.",
    ),
    (
        "Turn on Windows Defender Firewall: Settings > Privacy & security > Windows Security > Firewall & network protection.",
        "Zapněte Windows Defender Firewall: Nastavení > Ochrana osobních údajů a zabezpečení > Zabezpečení Windows > Brána firewall a ochrana sítě.",
    ),
    (
        "Enable a firewall: run 'sudo ufw enable' or 'sudo systemctl enable --now firewalld'.",
        "Zapněte firewall: spusťte 'sudo ufw enable' nebo 'sudo systemctl enable --now firewalld'.",
    ),
    (
        "Shorten the time before the screen locks: in System Settings > Lock Screen, set 'Require password after screen saver begins or display is turned off' to a shorter time. Immediately is the usual fix. Ask IT for the longest time it allows.",
        "Zkraťte dobu do zamknutí obrazovky: v Nastavení systému > Zamknutá obrazovka nastavte 'Prodleva před požadováním hesla po spuštění spořiče obrazovky nebo vypnutí monitoru' na kratší dobu. Obvyklá oprava je Požadovat hned. Zeptejte se IT, jakou nejdelší dobu povoluje.",
    ),
    (
        "The two times add up: the screen locks after the screen saver starts or the display turns off (whichever is first) plus the delay before a password is needed. Set the screen saver in System Settings > Wallpaper > Screen Saver… > Start Screen Saver… (on macOS 15 and older: System Settings > Lock Screen > Start Screen Saver when inactive). Set the display in System Settings > Lock Screen: 'Turn display off when inactive' (on a MacBook: 'Turn display off on power adapter when inactive' and 'Turn display off on battery when inactive'). Set the password delay there: 'Require password after screen saver begins or display is turned off'. Setting the password to Immediately is the usual fix. Ask IT for the longest time it allows.",
        "Obě doby se sčítají: obrazovka se zamkne po spuštění spořiče obrazovky nebo vypnutí monitoru (podle toho, co nastane dřív) plus prodleva, než Mac chce heslo. Spořič nastavte v Nastavení systému > Tapeta > Spořič obrazovky… > Prodleva před spuštěním (na macOS 15 a starších: Nastavení systému > Zamknutá obrazovka > Spustit spořič obrazovky, je‑li počítač nečinný). Monitor nastavte v Nastavení systému > Zamknutá obrazovka: 'Vypnout monitor, je‑li počítač nečinný' (na MacBooku: 'Při napájení z adaptéru vypnout monitor, je‑li počítač nečinný' a 'Při napájení z baterie vypnout monitor, je‑li počítač nečinný'). Prodlevu hesla nastavte tam: 'Prodleva před požadováním hesla po spuštění spořiče obrazovky nebo vypnutí monitoru'. Obvyklá oprava je nastavit heslo na „Požadovat hned“. Zeptejte se IT, jakou nejdelší dobu povoluje.",
    ),
    // The causes of a failing value, and the steps that the client library builds from them.
    (
        "The automatic screen lock is turned off in {}.",
        "Automatické zamykání obrazovky je v prostředí {} vypnuté.",
    ),
    (
        "The screen locks {} after the last input.",
        "Obrazovka se zamkne po {} bez vstupu.",
    ),
    (
        "The limit of {} applies after the next restart.",
        "Limit {} začne platit až po příštím restartu.",
    ),
    (
        "The screen turns off after {}, and only then Windows asks for sign-in.",
        "Obrazovka se vypne po {} a teprve potom Windows chce přihlášení.",
    ),
    (
        "When plugged in, the screen turns off after {}, and only then Windows asks for sign-in.",
        "Při napájení ze sítě se obrazovka vypne po {} a teprve potom Windows chce přihlášení.",
    ),
    (
        "On battery, the screen turns off after {}, and only then Windows asks for sign-in.",
        "Na baterii se obrazovka vypne po {} a teprve potom Windows chce přihlášení.",
    ),
    (
        "The screen turns off after {} and Windows asks for sign-in {} later: {} in total.",
        "Obrazovka se vypne po {} a Windows chce přihlášení až po dalších {}: celkem {}.",
    ),
    (
        "When plugged in, the screen turns off after {} and Windows asks for sign-in {} later: {} in total.",
        "Při napájení ze sítě se obrazovka vypne po {} a Windows chce přihlášení až po dalších {}: celkem {}.",
    ),
    (
        "On battery, the screen turns off after {} and Windows asks for sign-in {} later: {} in total.",
        "Na baterii se obrazovka vypne po {} a Windows chce přihlášení až po dalších {}: celkem {}.",
    ),
    (
        "The computer goes to sleep after {}, and only then Windows asks for sign-in.",
        "Počítač se uspí po {} a teprve potom Windows chce přihlášení.",
    ),
    (
        "When plugged in, the computer goes to sleep after {}, and only then Windows asks for sign-in.",
        "Při napájení ze sítě se počítač uspí po {} a teprve potom Windows chce přihlášení.",
    ),
    (
        "On battery, the computer goes to sleep after {}, and only then Windows asks for sign-in.",
        "Na baterii se počítač uspí po {} a teprve potom Windows chce přihlášení.",
    ),
    (
        "Turning off the screen or sleep does not lock this computer either.",
        "Počítač nezamkne ani vypnutí obrazovky, ani režim spánku.",
    ),
    (
        "Turning off the screen or sleep does not lock some accounts on this computer either.",
        "Některé účty v tomto počítači nezamkne ani vypnutí obrazovky, ani režim spánku.",
    ),
    (
        "When plugged in, turning off the screen or sleep does not lock this computer either.",
        "Při napájení ze sítě počítač nezamkne ani vypnutí obrazovky, ani režim spánku.",
    ),
    (
        "When plugged in, turning off the screen or sleep does not lock some accounts on this computer either.",
        "Při napájení ze sítě některé účty v tomto počítači nezamkne ani vypnutí obrazovky, ani režim spánku.",
    ),
    (
        "On battery, turning off the screen or sleep does not lock this computer either.",
        "Na baterii počítač nezamkne ani vypnutí obrazovky, ani režim spánku.",
    ),
    (
        "On battery, turning off the screen or sleep does not lock some accounts on this computer either.",
        "Na baterii některé účty v tomto počítači nezamkne ani vypnutí obrazovky, ani režim spánku.",
    ),
    (
        "The lock limit is set, but Windows counts it only after a restart. Restart the computer, then check again.",
        "Limit zamknutí je nastavený, ale Windows ho počítají až po restartu. Restartujte počítač a pak zkontrolujte znovu.",
    ),
    (
        "Without administrator rights, ask IT: a policy sets the screen saver, so you cannot change it in the settings.",
        "Bez práv správce se zeptejte IT: spořič obrazovky nastavuje zásada, takže ho v nastavení nezměníte.",
    ),
    (
        "This computer must lock after {} min or less. Run the command below as an administrator. Windows then locks after {} min without input, and also when the screen turns off. It applies to every user of this computer. Restart the computer after it.",
        "Počítač se musí zamknout nejpozději po {} min. Spusťte příkaz níže jako správce. Windows se pak zamkne po {} min bez vstupu a také při vypnutí obrazovky. Platí to pro všechny uživatele počítače. Potom počítač restartujte.",
    ),
    (
        "The longest time that Windows accepts is {} min, so the command writes that.",
        "Nejdelší čas, který Windows přijmou, je {} min, proto ho příkaz zapíše.",
    ),
    (
        "Without administrator rights, use the screen saver instead.",
        "Bez práv správce použijte místo toho spořič obrazovky.",
    ),
    (
        "Windows on this computer has no minimum password length, so a local account can have a short password or none.",
        "Windows v tomto počítači nemají nastavenou minimální délku hesla, takže místní účet může mít krátké heslo nebo žádné.",
    ),
    (
        "The minimum password length of local accounts on this computer is {}.",
        "Minimální délka hesla místních účtů v tomto počítači je {}.",
    ),
    (
        "This is a rule of this computer, not your password. Run the command below as an administrator: it sets the minimum password length of local accounts to {}.",
        "Toto je pravidlo tohoto počítače, ne vaše heslo. Spusťte příkaz níže jako správce: nastaví minimální délku hesla místních účtů na {}.",
    ),
    (
        "Your current password stays valid. The minimum counts when a local account gets a new password.",
        "Současné heslo platí dál. Minimum se použije, až místní účet dostane nové heslo.",
    ),
    (
        "The rule covers only local accounts. It does not apply to the password of a Microsoft account or to a Windows Hello PIN, and this check does not read them.",
        "Pravidlo platí jen pro místní účty. Nevztahuje se na heslo účtu Microsoft ani na PIN Windows Hello a tato kontrola je nečte.",
    ),
    (
        "If this check fails again later, a policy of an organization sets the minimum. Ask whoever manages this computer.",
        "Pokud tato kontrola později znovu selže, nastavuje minimum zásada organizace. Požádejte toho, kdo počítač spravuje.",
    ),
    (
        "The client does not read the screen lock of {}. It reads GNOME and KDE only.",
        "Klient neumí přečíst zámek obrazovky v prostředí {}. Čte pouze GNOME a KDE.",
    ),
    (
        "These devices hold data and have no encryption layer: {}.",
        "Tato zařízení drží data bez šifrovací vrstvy: {}.",
    ),
    (
        "Neither firewalld nor ufw reports a state.",
        "Ani firewalld, ani ufw nehlásí stav.",
    ),
    (
        "The ClamAV service is not running.",
        "Služba ClamAV neběží.",
    ),
    (
        "A display manager logs a user in without a password.",
        "Správce přihlášení přihlašuje uživatele bez hesla.",
    ),
    (
        "{} no longer receives security updates.",
        "{} už nedostává bezpečnostní aktualizace.",
    ),
    (
        "The client does not check the support end of {}.",
        "Klient nekontroluje konec podpory pro {}.",
    ),
    (
        "Turn on the automatic screen lock. GNOME: Settings > Privacy > Screen Lock, turn on Automatic Screen Lock, and set the delay. KDE: System Settings > Screen Locking, turn on Lock screen automatically. Ask IT for the longest time it allows.",
        "Zapněte automatické zamykání obrazovky. GNOME: Nastavení > Soukromí > Zamykání obrazovky, zapněte Automatické zamykání obrazovky a nastavte prodlevu. KDE: Nastavení systému > Zamykání obrazovky, zapněte Zamykat obrazovku automaticky. Zeptejte se IT, jakou nejdelší dobu povoluje.",
    ),
    (
        "No firewall service reports a state. Install and turn on one. Ubuntu: run 'sudo apt install ufw' and then 'sudo ufw enable'. Fedora: run 'sudo dnf install firewalld' and then 'sudo systemctl enable --now firewalld'.",
        "Žádná služba firewallu nehlásí stav. Nainstalujte a zapněte jednu. Ubuntu: spusťte 'sudo apt install ufw' a poté 'sudo ufw enable'. Fedora: spusťte 'sudo dnf install firewalld' a poté 'sudo systemctl enable --now firewalld'.",
    ),
    (
        "Ask IT, or follow your distribution's documentation for ClamAV.",
        "Zeptejte se IT, nebo se řiďte dokumentací své distribuce k ClamAV.",
    ),
    (
        "Upgrade to a release that still receives security updates. Ubuntu: run 'sudo do-release-upgrade'. Fedora: follow the Fedora upgrade guide, or ask IT.",
        "Přejděte na vydání, které ještě dostává bezpečnostní aktualizace. Ubuntu: spusťte 'sudo do-release-upgrade'. Fedora: postupujte podle průvodce upgradem Fedory, nebo se zeptejte IT.",
    ),
    (
        "A device with the root or swap has no LUKS encryption, so no passphrase is asked at boot.",
        "Zařízení s kořenovým systémem nebo odkládacím prostorem nemá šifrování LUKS, takže se při startu nežádá heslo.",
    ),
    (
        "A key without a PIN (TPM2, FIDO2 or Clevis) unlocks a volume with the root or swap at boot, so no passphrase is asked.",
        "Svazek s kořenovým systémem nebo odkládacím prostorem se při startu odemyká klíčem bez PIN (TPM2, FIDO2 nebo Clevis), a heslo se proto nežádá.",
    ),
    (
        "The kernel command line names a LUKS device, so the client cannot read how it unlocks.",
        "Příkazový řádek jádra jmenuje zařízení LUKS, takže klient nemůže přečíst, jak se odemyká.",
    ),
    (
        "The crypttab entry tries an empty passphrase at boot, so the client cannot read how it unlocks.",
        "Záznam v /etc/crypttab zkouší při startu prázdné heslo, takže klient nemůže přečíst, jak se odemyká.",
    ),
    (
        "The automatic update timer {} is not turned on.",
        "Časovač automatických aktualizací {} není zapnutý.",
    ),
    (
        "{} downloads updates but does not install them.",
        "{} stahuje aktualizace, ale neinstaluje je.",
    ),
    (
        "ClamAV has no virus database on this computer.",
        "ClamAV na tomto počítači nemá virovou databázi.",
    ),
    (
        "The ClamAV virus database is from {}.",
        "Virová databáze ClamAV je z {}.",
    ),
    (
        "Safe Browsing is turned off in {}, profile {}.",
        "Bezpečné prohlížení je v {} vypnuté, profil {}.",
    ),
    (
        "The computer has {} apps. The client does not read a browser that is installed that way.",
        "Počítač má aplikace {}. Klient nečte prohlížeč, který je nainstalovaný tímto způsobem.",
    ),
    (
        "The client finds no browser in the places it reads.",
        "Klient nenajde prohlížeč na místech, která čte.",
    ),
    (
        "The oldest journal entry that this account can read is from {}.",
        "Nejstarší záznam deníku, který tento účet může číst, je z {}.",
    ),
    (
        "The screen never goes idle, because Blank Screen is set to Never. The automatic lock never starts.",
        "Obrazovka nikdy nepřejde do nečinnosti, protože vypnutí obrazovky je nastavené na Nikdy. Automatické zamykání se nikdy nespustí.",
    ),
    (
        "The session names no desktop, so the client cannot tell which screen lock to read. It reads GNOME and KDE only.",
        "Relace nejmenuje žádné prostředí, takže klient nepozná, který zámek obrazovky číst. Čte pouze GNOME a KDE.",
    ),
    (
        "The package manager lists security updates that are not installed.",
        "Správce balíčků uvádí bezpečnostní aktualizace, které nejsou nainstalované.",
    ),
    (
        "The last full upgrade in the package history is from {}.",
        "Poslední úplný upgrade v historii balíčků je z {}.",
    ),
    (
        "Ask IT, or follow your distribution's documentation for security updates.",
        "Zeptejte se IT, nebo se řiďte dokumentací své distribuce k bezpečnostním aktualizacím.",
    ),
    (
        "Ask IT, or follow your distribution's documentation for Safe Browsing in browsers.",
        "Zeptejte se IT, nebo se řiďte dokumentací své distribuce k bezpečnému prohlížení v prohlížečích.",
    ),
    (
        "Ask IT, or follow your distribution's documentation for reading the whole system journal.",
        "Zeptejte se IT, nebo se řiďte dokumentací své distribuce ke čtení celého systémového deníku.",
    ),
    (
        "Run the client as root, for example with sudo, so that it can read this value. Ask IT if the check must run as a standard user.",
        "Spusťte klienta jako root, například přes sudo, aby mohl tuto hodnotu přečíst. Pokud kontrola musí běžet jako běžný uživatel, zeptejte se IT.",
    ),
    (
        "Shorten the time before the screen locks. GNOME: the check adds two times. Set Screen Blank in Settings > Power (Blank Screen in older versions) and Automatic Screen Lock Delay in Settings > Privacy > Screen Lock to short times. KDE: System Settings > Screen Locking, set the time before the lock starts to a short time. Ask IT for the longest time it allows.",
        "Zkraťte dobu, za kterou se obrazovka zamkne. GNOME: kontrola sčítá dvě doby. Nastavte Vypnutí obrazovky v Nastavení > Napájení (ve starších verzích Zhasnutí obrazovky) a Prodlevu automatického zamknutí obrazovky v Nastavení > Soukromí > Zamykání obrazovky na krátké doby. KDE: Nastavení systému > Zamykání obrazovky, nastavte dobu před zamknutím na krátkou dobu. Zeptejte se IT, jakou nejdelší dobu povoluje.",
    ),
    (
        "The screen never goes idle, so the automatic lock never starts. GNOME: in Settings > Power, set Screen Blank (Blank Screen in older versions) to a time other than Never, and in Settings > Privacy > Screen Lock, set Automatic Screen Lock Delay to a short time. Ask IT for the longest time it allows.",
        "Obrazovka nikdy nepřejde do nečinnosti, takže se automatické zamykání nikdy nespustí. GNOME: v Nastavení > Napájení nastavte Vypnutí obrazovky (ve starších verzích Zhasnutí obrazovky) na jinou dobu než Nikdy a v Nastavení > Soukromí > Zamykání obrazovky nastavte Prodlevu automatického zamknutí obrazovky na krátkou dobu. Zeptejte se IT, jakou nejdelší dobu povoluje.",
    ),
    (
        "The automatic screen lock is off, and the screen never goes idle. GNOME: in Settings > Privacy > Screen Lock, turn on Automatic Screen Lock. In Settings > Power, set Screen Blank (Blank Screen in older versions) to a time other than Never. Then set Automatic Screen Lock Delay to a short time. The screen must lock after {} min or less.",
        "Automatické zamykání obrazovky je vypnuté a obrazovka nikdy nepřejde do nečinnosti. GNOME: v Nastavení > Soukromí > Zamykání obrazovky zapněte Automatické zamykání obrazovky. V Nastavení > Napájení nastavte Vypnutí obrazovky (ve starších verzích Zhasnutí obrazovky) na jinou dobu než Nikdy. Potom nastavte Prodlevu automatického zamknutí obrazovky na krátkou dobu. Obrazovka se musí zamknout nejpozději po {} min.",
    ),
    (
        "The automatic screen lock is off, and the screen never goes idle. GNOME: in Settings > Privacy > Screen Lock, turn on Automatic Screen Lock. In Settings > Power, set Screen Blank (Blank Screen in older versions) to a time other than Never. Then set Automatic Screen Lock Delay to a short time. Ask IT for the longest time it allows.",
        "Automatické zamykání obrazovky je vypnuté a obrazovka nikdy nepřejde do nečinnosti. GNOME: v Nastavení > Soukromí > Zamykání obrazovky zapněte Automatické zamykání obrazovky. V Nastavení > Napájení nastavte Vypnutí obrazovky (ve starších verzích Zhasnutí obrazovky) na jinou dobu než Nikdy. Potom nastavte Prodlevu automatického zamknutí obrazovky na krátkou dobu. Zeptejte se IT, jakou nejdelší dobu povoluje.",
    ),
    (
        "Shorten the time before the screen locks. GNOME: the check adds two times. Set Screen Blank in Settings > Power (Blank Screen in older versions) and Automatic Screen Lock Delay in Settings > Privacy > Screen Lock to short times. KDE: System Settings > Screen Locking, set the time before the lock starts to a short time. The screen must lock after {} min or less.",
        "Zkraťte dobu, za kterou se obrazovka zamkne. GNOME: kontrola sčítá dvě doby. Nastavte Vypnutí obrazovky v Nastavení > Napájení (ve starších verzích Zhasnutí obrazovky) a Prodlevu automatického zamknutí obrazovky v Nastavení > Soukromí > Zamykání obrazovky na krátké doby. KDE: Nastavení systému > Zamykání obrazovky, nastavte dobu před zamknutím na krátkou dobu. Obrazovka se musí zamknout nejpozději po {} min.",
    ),
    (
        "The screen never goes idle, so the automatic lock never starts. GNOME: in Settings > Power, set Screen Blank (Blank Screen in older versions) to a time other than Never, and in Settings > Privacy > Screen Lock, set Automatic Screen Lock Delay to a short time. The screen must lock after {} min or less.",
        "Obrazovka nikdy nepřejde do nečinnosti, takže se automatické zamykání nikdy nespustí. GNOME: v Nastavení > Napájení nastavte Vypnutí obrazovky (ve starších verzích Zhasnutí obrazovky) na jinou dobu než Nikdy a v Nastavení > Soukromí > Zamykání obrazovky nastavte Prodlevu automatického zamknutí obrazovky na krátkou dobu. Obrazovka se musí zamknout nejpozději po {} min.",
    ),
    (
        "Turn on the automatic screen lock. GNOME: Settings > Privacy > Screen Lock, turn on Automatic Screen Lock, and set the delay. KDE: System Settings > Screen Locking, turn on Lock screen automatically. The screen must lock after {} min or less.",
        "Zapněte automatické zamykání obrazovky. GNOME: Nastavení > Soukromí > Zamykání obrazovky, zapněte Automatické zamykání obrazovky a nastavte prodlevu. KDE: Nastavení systému > Zamykání obrazovky, zapněte Zamykat obrazovku automaticky. Obrazovka se musí zamknout nejpozději po {} min.",
    ),
    (
        "Turn off automatic login. GNOME: Settings > Users, unlock, and set Automatic Login to Off. KDE: System Settings > Login Screen (SDDM), and clear the automatic login user. LightDM: remove the autologin-user line from /etc/lightdm/lightdm.conf or from the file in /etc/lightdm/lightdm.conf.d. Ask IT if the login setup is managed.",
        "Vypněte automatické přihlašování. GNOME: Nastavení > Uživatelé, odemkněte a nastavte Automatické přihlášení na Vypnuto. KDE: Nastavení systému > Přihlašovací obrazovka (SDDM), a zrušte uživatele pro automatické přihlášení. LightDM: odeberte řádek autologin-user ze souboru /etc/lightdm/lightdm.conf nebo ze souboru v /etc/lightdm/lightdm.conf.d. Pokud je přihlašování spravované, zeptejte se IT.",
    ),
    (
        "Restart this computer, then run the check again. Some updates need a restart.",
        "Restartujte tento počítač a potom kontrolu spusťte znovu. Některé aktualizace vyžadují restart.",
    ),
    (
        "Only a check that runs as an administrator can read this value. This check ran without those rights.",
        "Tuto hodnotu může přečíst jen kontrola spuštěná jako správce. Tato kontrola běžela bez těchto práv.",
    ),
    (
        "A policy locks this computer after {}. The screen saver does not count.",
        "Počítač se podle zásady zamyká po {}. Spořič obrazovky se nepočítá.",
    ),
    (
        "The screen saver is (None).",
        "Není vybraný žádný spořič obrazovky.",
    ),
    (
        "The screen saver is turned off.",
        "Spořič obrazovky je vypnutý.",
    ),
    (
        "The screen saver does not ask for a password. 'On resume, display logon screen' is off.",
        "Spořič obrazovky po skončení nežádá heslo. Volba, která po obnovení zobrazí přihlašovací obrazovku, je vypnutá.",
    ),
    (
        "The screen saver never starts. Its wait is 0.",
        "Spořič obrazovky se nikdy nespustí. Jeho čekání je 0.",
    ),
    (
        "The screen saver starts after {}.",
        "Spořič obrazovky se spustí po {}.",
    ),
    (
        "Windows cannot open the screen saver program, so no screen saver starts.",
        "Windows nemůže otevřít soubor spořiče obrazovky, takže se žádný spořič nespustí.",
    ),
    (
        "A policy sets this screen saver setting, so the Screen saver dialog does not change it.",
        "Toto nastavení spořiče obrazovky určuje zásada, takže ho dialog Spořič obrazovky nezmění.",
    ),
    (
        "A policy sets this screen saver setting, so the Screen saver dialog does not change it. Ask IT to change the policy so that the screen locks after the longest time that IT allows, or less.",
        "Toto nastavení spořiče obrazovky určuje zásada, takže ho dialog Spořič obrazovky nezmění. Požádejte IT, aby zásadu změnilo tak, aby se obrazovka zamkla nejpozději po nejdelší době, kterou IT povoluje.",
    ),
    (
        "Only an administrator can read this value, and this app cannot install the computer-wide task here. Ask IT to run the client as a SYSTEM scheduled task or as an administrator.",
        "Tuto hodnotu přečte jen správce a tato aplikace tu nemůže nainstalovat úlohu pro celý počítač. Požádejte IT, aby klienta spouštělo jako úlohu SYSTEM nebo jako správce.",
    ),
    (
        "This client cannot read whether a password is set, so the value stays unknown. Tell IT: a rule that requires it cannot pass.",
        "Tento klient neumí zjistit, zda je heslo nastavené, takže hodnota zůstane neznámá. Řekněte to IT: pravidlo, které ji vyžaduje, nelze splnit.",
    ),
    (
        "Find My Mac is turned off, so Activation Lock does not hold.",
        "Najít můj Mac je vypnutý, takže aktivační zámek neplatí.",
    ),
    (
        "This account is an administrator.",
        "Tento účet je správce.",
    ),
    (
        "Make this account a standard user: System Settings > Users & Groups > the (i) next to the account > turn off 'Allow this user to administer this computer'. Keep a second administrator first.",
        "Převeďte tento účet na standardního uživatele: Nastavení systému > Uživatelé a skupiny > (i) u účtu > vypněte 'Povolit tomuto uživateli správu počítače'. Nejdřív nechte jiného správce.",
    ),
    ("FileVault is off.", "FileVault je vypnutý."),
    ("The firewall is turned off.", "Brána firewall je vypnutá."),
    (
        "System Integrity Protection is turned off.",
        "Ochrana integrity systému (SIP) je vypnutá.",
    ),
    (
        "Gatekeeper is turned off, so apps are not checked before they open.",
        "Gatekeeper je vypnutý, takže se aplikace před otevřením nekontrolují.",
    ),
    (
        "The automatic update switch 'Check for updates' is turned off.",
        "Přepínač automatických aktualizací 'Vyhledat aktualizaci' je vypnutý.",
    ),
    (
        "The automatic update switch 'Install system data files and security updates' is turned off.",
        "Přepínač automatických aktualizací 'Instalovat systémové soubory a bezpečnostní aktualizace' je vypnutý.",
    ),
    (
        "This Mac runs macOS {}. That version is no longer supported.",
        "Tento Mac běží na macOS {}. Tato verze už není podporovaná.",
    ),
    (
        "Automatic login is on for the account {}.",
        "Automatické přihlášení je zapnuté pro účet {}.",
    ),
    (
        "The XProtect antivirus files are missing.",
        "Soubory antivirové ochrany XProtect na tomto Macu chybí.",
    ),
    (
        "XProtect, the built-in antivirus, is turned off.",
        "Vestavěná antivirová ochrana XProtect je vypnutá.",
    ),
    (
        "System Integrity Protection is on, but the protection {} is turned off.",
        "Ochrana integrity systému je zapnutá, ale ochrana {} je vypnutá.",
    ),
    (
        "The XProtect scan service is not registered or did not run normally.",
        "Skenovací služba XProtect není zaregistrovaná nebo neběží normálně.",
    ),
    (
        "The oldest unified log record is from {}.",
        "Nejstarší záznam unified logu je z {}.",
    ),
    (
        "The last macOS update in the install history is {}, from {}.",
        "Poslední aktualizace macOS v historii instalací je {}, z {}.",
    ),
    (
        "The install history holds no macOS update.",
        "Historie instalací neobsahuje žádnou aktualizaci macOS.",
    ),
    (
        "The installed XProtect data is version {}, from {}.",
        "Nainstalovaná data XProtect jsou verze {}, z {}.",
    ),
    (
        "Software Update has an XProtect update that is not installed: {}.",
        "Softwarová aktualizace nabízí aktualizaci XProtect, která není nainstalovaná: {}.",
    ),
    (
        "The last XProtect scan ran on {}.",
        "Poslední sken XProtect proběhl {}.",
    ),
    (
        "The unified log holds no XProtect scan that ran to its end in the last 7 days.",
        "Unified log neobsahuje žádný dokončený sken XProtect za posledních 7 dní.",
    ),
    (
        "Safe Browsing is turned off in {}.",
        "Bezpečné procházení je v prohlížeči {} vypnuté.",
    ),
    (
        "A company policy turns Safe Browsing off in {}. The settings of the browser do not change it.",
        "Zásada firmy vypíná Bezpečné procházení v prohlížeči {}. Nastavení prohlížeče ji nezmění.",
    ),
    (
        "The settings of {} cannot be read.",
        "Nastavení prohlížeče {} nejde přečíst.",
    ),
    (
        "The scheduled check does not read the browser settings of your profile. Only a check that you start in this app names the browser.",
        "Plánovaná kontrola nečte nastavení prohlížečů ve vašem profilu. Prohlížeč pojmenuje jen kontrola, kterou spustíte v této aplikaci.",
    ),
    (
        "Tell IT: a company policy turns this protection off, so the settings of the browser do not change it.",
        "Zeptejte se IT: ochranu vypíná zásada firmy, takže ji nastavení prohlížeče nezmění.",
    ),
    (
        "This client cannot measure this on a Mac. Tell IT; running the check again does not change the result.",
        "Tento klient to na Macu změřit nedokáže. Zeptejte se IT; opakovaná kontrola výsledek nezmění.",
    ),
    (
        "Install the macOS updates: System Settings > General > Software Update. Then run the check again. If it stays unknown, tell IT.",
        "Nainstalujte aktualizace macOS: Nastavení systému > Obecné > Aktualizace softwaru. Potom spusťte kontrolu znovu. Pokud zůstane neznámá, informujte IT.",
    ),
    (
        "Install the latest macOS update: System Settings > General > Software Update. Then run the check again.",
        "Nainstalujte nejnovější aktualizaci macOS: Nastavení systému > Obecné > Aktualizace softwaru. Potom spusťte kontrolu znovu.",
    ),
    (
        "Install the pending XProtect update: System Settings > General > Software Update.",
        "Nainstalujte čekající aktualizaci XProtect: Nastavení systému > Obecné > Aktualizace softwaru.",
    ),
    (
        "Restart this Mac: Apple menu > Restart.",
        "Restartujte tento Mac: nabídka Apple > Restartovat.",
    ),
    (
        "Restart this computer, then run the check again.",
        "Restartujte tento počítač a potom spusťte kontrolu znovu.",
    ),
    (
        "macOS runs this scan on its own. Leave the Mac on and connected to power. Nothing to set.",
        "macOS tento sken spouští sám. Nechte Mac zapnutý a připojený k napájení. Nic nastavovat nemusíte.",
    ),
    (
        "Turn on Safe Browsing in Google Chrome: Settings > Privacy and security > Security > Standard protection or Enhanced protection.",
        "Zapněte Bezpečné procházení v Google Chrome: Nastavení > Ochrana osobních údajů a zabezpečení > Zabezpečení > Standardní ochrana nebo Rozšířená ochrana.",
    ),
    (
        "Turn on SmartScreen in Microsoft Edge: Settings > Privacy, search, and services > Microsoft Defender SmartScreen.",
        "Zapněte SmartScreen v Microsoft Edge: Nastavení > Ochrana osobních údajů, vyhledávání a služby > Microsoft Defender SmartScreen.",
    ),
    (
        "Turn on Safe Browsing in Brave: Settings > Privacy and security > Security.",
        "Zapněte Bezpečné procházení v Brave: Nastavení > Soukromí a zabezpečení > Zabezpečení.",
    ),
    (
        "Turn on the warnings against deceptive content in Firefox: Settings > Privacy & Security > Deceptive Content and Dangerous Software Protection. If it is off again after a restart, delete the 'browser.safebrowsing' lines from the file user.js in the Firefox profile folder. about:support shows where it is.",
        "Zapněte varování před klamavým obsahem ve Firefoxu: Nastavení > Ochrana soukromí a zabezpečení > Ochrana před klamavým obsahem a nebezpečným softwarem. Pokud je po restartu zase vypnuté, smažte řádky 'browser.safebrowsing' ze souboru user.js ve složce profilu Firefoxu. Kde je, ukáže about:support.",
    ),
    (
        "Open the browser once, then press Check now in this app.",
        "Otevřete prohlížeč jednou a potom v této aplikaci stiskněte Zkontrolovat teď.",
    ),
    (
        "Press Check now in this app.",
        "V této aplikaci stiskněte Zkontrolovat teď.",
    ),
    (
        "Turn on FileVault: System Settings > Privacy & Security > FileVault > Turn On…",
        "Zapněte FileVault: Nastavení systému > Soukromí a zabezpečení > FileVault > Zapnout…",
    ),
    (
        "Turn on the Firewall switch: System Settings > Network > Firewall.",
        "Zapněte přepínač Firewall: Nastavení systému > Síť > Firewall.",
    ),
    (
        "Turn on 'Check for updates': System Settings > General > Software Update > Automatic Updates (i).",
        "Zapněte 'Vyhledat aktualizaci': Nastavení systému > Obecné > Aktualizace softwaru > Automatické aktualizace (i).",
    ),
    (
        "Turn on 'Install system data files and security updates': System Settings > General > Software Update > Automatic Updates (i).",
        "Zapněte 'Instalovat systémové soubory a bezpečnostní aktualizace': Nastavení systému > Obecné > Aktualizace softwaru > Automatické aktualizace (i).",
    ),
    (
        "Turn on automatic updates: System Settings > General > Software Update > Automatic Updates (i).",
        "Zapněte automatické aktualizace: Nastavení systému > Obecné > Aktualizace softwaru > Automatické aktualizace (i).",
    ),
    (
        "Install macOS 14 or newer: System Settings > General > Software Update.",
        "Nainstalujte macOS 14 nebo novější: Nastavení systému > Obecné > Aktualizace softwaru.",
    ),
    (
        "Turn off automatic login: System Settings > Users & Groups > Automatically log in as > Off.",
        "Vypněte automatické přihlášení: Nastavení systému > Uživatelé a skupiny > Automaticky se přihlašovat jako > Vypnuto.",
    ),
    (
        "Install the macOS updates: System Settings > General > Software Update. They restore the XProtect files.",
        "Nainstalujte aktualizace macOS: Nastavení systému > Obecné > Aktualizace softwaru. Obnoví soubory XProtect.",
    ),
    (
        "Tell IT: macOS turns XProtect off only by a change of an administrator.",
        "Zeptejte se IT: macOS vypíná XProtect jen změnou správce.",
    ),
    (
        "This Mac has no antivirus switch. Install the macOS updates: System Settings > General > Software Update.",
        "Tento Mac nemá přepínač antiviru. Nainstalujte aktualizace macOS: Nastavení systému > Obecné > Aktualizace softwaru.",
    ),
    (
        "macOS keeps its log by size. No setting changes it. Tell IT.",
        "macOS uchovává protokol podle velikosti. Žádné nastavení ho nemění. Zeptejte se IT.",
    ),
    (
        "Open the screen saver settings: Settings > Personalization > Lock screen > Screen saver. Choose a screen saver other than (None). Set Wait to {} min or less. Turn on 'On resume, display logon screen'. Select OK.",
        "Otevřete nastavení spořiče obrazovky (tlačítko Otevřít nastavení, nebo Nastavení > Přizpůsobení > Zamykací obrazovka > Spořič obrazovky). Vyberte libovolný spořič. Nastavte čekání na {} min nebo méně. Zapněte volbu, která po obnovení zobrazí přihlašovací obrazovku. Potvrďte tlačítkem OK.",
    ),
    (
        "Open the screen saver settings: Settings > Personalization > Lock screen > Screen saver. Choose a screen saver other than (None). Set Wait to the longest time that IT allows, or less. Turn on 'On resume, display logon screen'. Select OK.",
        "Otevřete nastavení spořiče obrazovky (tlačítko Otevřít nastavení, nebo Nastavení > Přizpůsobení > Zamykací obrazovka > Spořič obrazovky). Vyberte libovolný spořič. Nastavte čekání na nejdelší dobu, kterou IT povoluje, nebo méně. Zapněte volbu, která po obnovení zobrazí přihlašovací obrazovku. Potvrďte tlačítkem OK.",
    ),
    (
        "A policy locks this computer, so the screen saver does not count. Ask IT to set the policy to {} min or less, or set it as an administrator with the command below.",
        "Počítač zamyká zásada, takže spořič obrazovky se nepočítá. Požádejte IT, aby zásadu nastavilo na {} min nebo méně, nebo ji nastavte jako správce příkazem níže.",
    ),
    (
        "A policy locks this computer, so the screen saver does not count. Ask IT to shorten the time that the policy allows.",
        "Počítač zamyká zásada, takže spořič obrazovky se nepočítá. Požádejte IT, aby zkrátilo dobu, kterou zásada povoluje.",
    ),
    (
        "The Security log keeps {} d of history and the System log {} d. The shorter one counts.",
        "Protokol Security uchovává historii {} d a protokol System {} d. Počítá se kratší.",
    ),
    (
        "The Security log is limited to {} MB and keeps {} d of history. The System log is limited to {} MB and keeps {} d. The shorter one counts.",
        "Protokol Security má nejvýše {} MB a uchovává historii {} d. Protokol System má nejvýše {} MB a uchovává {} d. Počítá se kratší.",
    ),
    (
        "A log was cleared on {}.",
        "Protokol událostí byl vymazán {}.",
    ),
    (
        "Auditing of successful process creation is off.",
        "Audit úspěšného vytvoření procesu je vypnutý.",
    ),
    (
        "Process creation events do not include the command line.",
        "Události o vytvoření procesu neobsahují příkazový řádek.",
    ),
    (
        "Script block logging is not set. The PowerShell command history (PSReadLine) is a different setting and does not count.",
        "Protokolování bloků skriptů není nastavené. Historie příkazů PowerShellu (PSReadLine) je jiné nastavení a nepočítá se.",
    ),
    (
        "Script block logging is turned off for this computer.",
        "Protokolování bloků skriptů je pro tento počítač vypnuté.",
    ),
    (
        "Script block logging is turned off for a user of this computer.",
        "Protokolování bloků skriptů je vypnuté pro uživatele tohoto počítače.",
    ),
    (
        "The last cumulative update (build {}) was installed on {}.",
        "Poslední kumulativní aktualizace (sestavení {}) byla nainstalována {}.",
    ),
    (
        "The client found no cumulative update of this Windows build.",
        "Klient nenašel pro toto sestavení Windows žádnou kumulativní aktualizaci.",
    ),
    (
        "Windows updates are paused until {}.",
        "Aktualizace Windows jsou pozastavené do {}.",
    ),
    (
        "Windows updates are paused.",
        "Aktualizace Windows jsou pozastavené.",
    ),
    (
        "A policy turns off automatic updates.",
        "Automatické aktualizace vypíná zásada.",
    ),
    (
        "The Windows Update agent has automatic updates turned off.",
        "Služba Windows Update má automatické aktualizace vypnuté.",
    ),
    (
        "Windows version {} ({}) was supported until {}.",
        "Verze Windows {} (edice {}) byla podporována do {}.",
    ),
    (
        "Windows version {} (build {}, edition {}) is not in the table of this client.",
        "Verze Windows {} (sestavení {}, edice {}) není v tabulce tohoto klienta.",
    ),
    (
        "BitLocker is not turned on for the system drive.",
        "BitLocker není pro systémový disk zapnutý.",
    ),
    (
        "BitLocker protection is suspended: the system drive is encrypted, but its key is stored in the clear.",
        "Ochrana BitLockerem je pozastavená: systémový disk je zašifrovaný, ale jeho klíč je uložený nezašifrovaně.",
    ),
    (
        "BitLocker has not finished encrypting the system drive. It is working, or its work is paused.",
        "BitLocker ještě nedokončil šifrování systémového disku. Pracuje, nebo je jeho práce pozastavená.",
    ),
    (
        "BitLocker has not finished decrypting the system drive. It is working, or its work is paused.",
        "BitLocker ještě nedokončil dešifrování systémového disku. Pracuje, nebo je jeho práce pozastavená.",
    ),
    (
        "BitLocker is on, but the TPM chip unlocks the system drive by itself. Windows starts with no PIN, so anyone who has this computer gets to the sign-in screen with the drive already unlocked.",
        "BitLocker je zapnutý, ale systémový disk odemyká samotný čip TPM. Windows se spustí bez PINu, takže kdokoli, kdo má tento počítač, se dostane na přihlašovací obrazovku s už odemčeným diskem.",
    ),
    (
        "A startup PIN is set, but a protector with the TPM chip alone is still there, so Windows starts without the PIN.",
        "PIN při spuštění je nastavený, ale zůstal ochránce jen s čipem TPM, takže Windows se spustí bez PINu.",
    ),
    (
        "Windows Firewall is off for the domain network.",
        "Brána firewall je vypnutá pro doménovou síť.",
    ),
    (
        "Windows Firewall is off for the private network.",
        "Brána firewall je vypnutá pro soukromou síť.",
    ),
    (
        "Windows Firewall is off for the public network.",
        "Brána firewall je vypnutá pro veřejnou síť.",
    ),
    (
        "Real-time protection of Microsoft Defender is off.",
        "Ochrana v reálném čase v programu Microsoft Defender je vypnutá.",
    ),
    (
        "Microsoft Defender is not the main antivirus. Its mode is {}.",
        "Microsoft Defender není hlavní antivirus. Jeho režim je {}.",
    ),
    (
        "Windows Security lists antivirus products: {}. None of them has protection turned on.",
        "Zabezpečení Windows eviduje antivirové produkty: {}. Žádný z nich nemá ochranu zapnutou.",
    ),
    (
        "Microsoft Defender reports active threats: {}.",
        "Microsoft Defender hlásí aktivní hrozby: {}.",
    ),
    (
        "The virus definitions of Microsoft Defender are from {}.",
        "Virové definice programu Microsoft Defender jsou z {}.",
    ),
    (
        "The last full scan of Microsoft Defender ended on {}.",
        "Poslední úplná kontrola programu Microsoft Defender skončila {}.",
    ),
    (
        "Microsoft Defender has no finished full scan on record.",
        "Microsoft Defender nemá zaznamenanou žádnou dokončenou úplnou kontrolu.",
    ),
    (
        "Check apps and files (SmartScreen) is turned off.",
        "Kontrola aplikací a souborů (SmartScreen) je vypnutá.",
    ),
    (
        "Check apps and files (SmartScreen) is turned off by a policy.",
        "Kontrola aplikací a souborů (SmartScreen) je vypnutá zásadou.",
    ),
    (
        "Protection against dangerous websites is off in {}.",
        "Ochrana před nebezpečnými weby je vypnutá v prohlížeči {}.",
    ),
    (
        "Protection against dangerous websites is off in {} (profile folder {}).",
        "Ochrana před nebezpečnými weby je vypnutá v prohlížeči {} (složka profilu {}).",
    ),
    (
        "Protection against dangerous websites is turned off by a policy in {}.",
        "Ochrana před nebezpečnými weby je v prohlížeči {} vypnutá zásadou.",
    ),
    (
        "The client could not read the protection of {}.",
        "Klient nemohl přečíst nastavení ochrany v prohlížeči {}.",
    ),
    (
        "Windows signs in automatically: the setting AutoAdminLogon is on.",
        "Windows se přihlašuje automaticky: nastavení AutoAdminLogon je zapnuté.",
    ),
    (
        "Secure Boot is turned off in the firmware.",
        "Bezpečné spouštění (Secure Boot) je ve firmwaru vypnuté.",
    ),
    (
        "The client found no Secure Boot state. This computer probably starts in legacy BIOS mode.",
        "Klient nenašel stav Secure Boot. Počítač se pravděpodobně spouští v režimu Legacy BIOS.",
    ),
    (
        "The computer last started on {}.",
        "Počítač byl naposledy spuštěn {}.",
    ),
    (
        "Raise the maximum size of the Security and System event logs: open Event Viewer > Windows Logs > Security (then System) > Properties > Maximum log size and enter a larger number. Do not lower a size that is already larger. History that is gone does not come back.",
        "Zvyšte nejvyšší velikost protokolů událostí Security a System: otevřete Prohlížeč událostí > Protokoly systému Windows > Security (potom System) > Vlastnosti > Maximální velikost protokolu a zadejte větší číslo. Velikost, která je už větší, nesnižujte. Historie, která zmizela, se nevrátí.",
    ),
    (
        "Raise the maximum size of the Security and System event logs: open Event Viewer > Windows Logs > Security (then System) > Properties > Maximum log size and enter a larger number. Do not lower a size that is already larger. History that is gone does not come back. With nothing overwritten, the check passes on {}.",
        "Zvyšte nejvyšší velikost protokolů událostí Security a System: otevřete Prohlížeč událostí > Protokoly systému Windows > Security (potom System) > Vlastnosti > Maximální velikost protokolu a zadejte větší číslo. Velikost, která je už větší, nesnižujte. Historie, která zmizela, se nevrátí. Když se už nic nepřepíše, kontrola projde {}.",
    ),
    (
        "At this size the logs do not hold {} days of history.",
        "Při této velikosti se do protokolů nevejde {} dní historie.",
    ),
    (
        "When the {} log is full, Windows overwrites its oldest events.",
        "Když je protokol {} plný, Windows přepisuje jeho nejstarší události.",
    ),
    (
        "The {} log keeps its old events, so when it is full Windows refuses new events unless archiving is set.",
        "Protokol {} uchovává staré události, takže když je plný, Windows odmítne nové události, pokud není zapnuté archivování.",
    ),
    (
        "Paste the command below into PowerShell run as an administrator.",
        "Vložte příkaz níže do PowerShellu spuštěného jako správce.",
    ),
    (
        "It sets the maximum size to {} and deletes nothing.",
        "Nastaví nejvyšší velikost na {} a nic nesmaže.",
    ),
    (
        "The two logs can then take up to {} MB of disk.",
        "Oba protokoly pak mohou zabrat až {} MB disku.",
    ),
    (
        "History that is gone does not come back, so this control still fails right after the change.",
        "Historie, která zmizela, se nevrátí, takže kontrola hned po změně ještě neprojde.",
    ),
    (
        "If you make the change today, the control can pass on {} at the earliest.",
        "Pokud změnu uděláte dnes, kontrola může projít nejdříve {}.",
    ),
    (
        "A policy sets the maximum size of the {} log to {} MB, so a change on this computer has no effect.",
        "Maximální velikost protokolu {} určuje zásada na {} MB, takže změna v tomto počítači nemá účinek.",
    ),
    (
        "Ask the person who manages the policy to set at least {} MB.",
        "Požádejte toho, kdo zásadu spravuje, aby nastavil aspoň {} MB.",
    ),
    (
        "After that the history grows by one day each day.",
        "Potom historie každý den o den naroste.",
    ),
    (
        "The company policy sets the maximum size of the {} log to {} MB, and it applies after the Event Log service restarts or the computer restarts.",
        "Maximální velikost protokolu {} určuje podniková zásada na {} MB a uplatní se po restartu služby Protokol událostí Windows nebo po restartu počítače.",
    ),
    (
        "The company policy sets the maximum size of the {} log to {} MB, and it applies after the Event Log service restarts or the computer restarts. The log grows too fast for {} days of history, and no size that this app can ask for holds them. Tell IT.",
        "Maximální velikost protokolu {} určuje podniková zásada na {} MB a uplatní se po restartu služby Protokol událostí Windows nebo po restartu počítače. Protokol se plní tak rychle, že žádná velikost, kterou může tato aplikace požádat, nestačí na {} dní historie. Řekněte IT.",
    ),
    (
        "Until then the log is limited to {} MB.",
        "Do té doby je protokol omezen na {} MB.",
    ),
    (
        "Restart the computer. After that, the size of the policy holds {} days of history.",
        "Restartujte počítač. Potom velikost ze zásady postačí na {} dní historie.",
    ),
    (
        "Until the restart the log holds {} days of history, but the size of the policy does not.",
        "Do restartu se do protokolu vejde {} dní historie, ale velikost ze zásady na to nestačí.",
    ),
    (
        "The app cannot tell yet how fast the event logs fill, because the records of a log cover less than an hour or their times do not follow each other. Check again later.",
        "Aplikace zatím nepozná, jak rychle se protokoly událostí plní, protože záznamy některého protokolu zabírají méně než hodinu nebo na sebe jejich časy nenavazují. Zkontrolujte to znovu později.",
    ),
    (
        "The logs are large enough for {} days of history. Now only time helps: the history grows by one day each day. Do not clear the logs. The control can pass on {} at the earliest. You do not need to do anything else.",
        "Protokoly jsou dost velké na {} dní historie. Teď už pomůže jen čas: historie každý den o den naroste. Protokoly nemažte. Kontrola může projít nejdříve {}. Nic dalšího dělat nemusíte.",
    ),
    (
        "This computer writes so many events that even {} MB, the largest size that this app sets, does not hold {} days of history. Tell IT.",
        "Tento počítač zapisuje tolik událostí, že ani {} MB, největší velikost, kterou tato aplikace nastaví, nestačí na {} dní historie. Řekněte to IT.",
    ),
    (
        "A log was cleared, and nothing on this computer resets this result. Tell IT why the log was cleared.",
        "Protokol byl vymazán a nic v tomto počítači tento výsledek nevrátí. Řekněte IT, proč byl protokol vymazán.",
    ),
    (
        "The check reads the audit policy for process creation and the registry value ProcessCreationIncludeCmdLine_Enabled. Run the command below in an administrator terminal to set what is missing. It works on Windows Home, which has no Group Policy editor. Windows Pro, Enterprise and Education can use Group Policy instead.",
        "Kontrola čte zásadu auditu vytváření procesů a hodnotu registru ProcessCreationIncludeCmdLine_Enabled. Chybějící nastavení zapnete příkazem níže v terminálu správce. Funguje i ve Windows Home, který nemá Editor zásad skupiny. Windows Pro, Enterprise a Education mohou použít místo toho zásady skupiny.",
    ),
    (
        "Run the command below in an administrator terminal. It turns on script block logging for this computer, also on Windows Home. On Windows Pro, Enterprise and Education you can use Group Policy instead: Administrative Templates > Windows Components > Windows PowerShell > Turn on PowerShell Script Block Logging.",
        "Spusťte příkaz níže v terminálu správce. Zapne protokolování bloků skriptů pro tento počítač, i ve Windows Home. Ve Windows Pro, Enterprise a Education můžete místo toho použít zásady skupiny: Šablony pro správu > Součásti systému Windows > Windows PowerShell > Zapnout protokolování bloků skriptů PowerShellu.",
    ),
    (
        "Open Windows Update, select Check for updates, install everything and restart. The check counts the days since the last cumulative update. It does not look for single KB updates.",
        "Otevřete Windows Update, vyberte Vyhledat aktualizace, nainstalujte vše a restartujte počítač. Kontrola počítá dny od poslední kumulativní aktualizace. Jednotlivé aktualizace KB nehledá.",
    ),
    (
        "Open Windows Update and select Resume updates.",
        "Otevřete Windows Update a vyberte Obnovit aktualizace.",
    ),
    (
        "A policy turns off automatic updates. Ask IT to remove it. On a computer that you manage yourself, run the command below in an administrator terminal.",
        "Automatické aktualizace vypíná zásada. Požádejte IT, aby ji odstranilo. Na počítači, který spravujete sami, spusťte příkaz níže v terminálu správce.",
    ),
    (
        "The Windows Update agent has automatic updates set to Disabled. Updates are not paused, so Resume updates does not change it. Ask IT to set the policy 'Configure Automatic Updates' to a value other than Disabled. Then open Windows Update and select Check for updates.",
        "Služba Windows Update má automatické aktualizace nastavené na Zakázáno. Aktualizace nejsou pozastavené, takže Obnovit aktualizace to nezmění. Požádejte IT, aby zásadu „Konfigurace automatických aktualizací“ nastavilo na jinou hodnotu než Zakázáno. Potom otevřete Windows Update a vyberte Vyhledat aktualizace.",
    ),
    (
        "Open Windows Update and select Resume updates if updates are paused. A policy of IT can also turn automatic updates off. Ask IT.",
        "Otevřete Windows Update a vyberte Obnovit aktualizace, pokud jsou aktualizace pozastavené. Automatické aktualizace může vypnout i zásada od IT. Zeptejte se IT.",
    ),
    (
        "This version of Windows no longer gets security updates. Open Windows Update and install the feature update (for example 25H2). If none is offered, tell IT.",
        "Tato verze Windows už nedostává aktualizace zabezpečení. Otevřete Windows Update a nainstalujte aktualizaci funkcí (například 25H2). Pokud žádná není nabídnutá, řekněte to IT.",
    ),
    (
        "This client does not know this version of Windows. Tell IT.",
        "Tento klient tuto verzi Windows nezná. Řekněte to IT.",
    ),
    (
        "Windows Home: open Settings > Privacy & security > Device encryption and turn it on. Windows Pro, Enterprise and Education: open BitLocker Drive Encryption and select Turn on BitLocker for the system drive.",
        "Windows Home: otevřete Nastavení > Ochrana osobních údajů a zabezpečení > Šifrování zařízení a zapněte ho. Windows Pro, Enterprise a Education: otevřete Šifrování jednotky BitLocker a u systémového disku vyberte Zapnout BitLocker.",
    ),
    (
        "Open Settings > Privacy & security > Device encryption and turn it on. If the page is missing, this computer does not support Device encryption on Windows Home. Tell IT.",
        "Otevřete Nastavení > Ochrana osobních údajů a zabezpečení > Šifrování zařízení a zapněte ho. Pokud stránka chybí, tento počítač nepodporuje šifrování zařízení ve Windows Home. Řekněte to IT.",
    ),
    (
        "Open BitLocker Drive Encryption and select Turn on BitLocker for the system drive. Save the recovery key where IT tells you. If a policy blocks it, tell IT.",
        "Otevřete Šifrování jednotky BitLocker a u systémového disku vyberte Zapnout BitLocker. Obnovovací klíč uložte tam, kam vám řekne IT. Pokud to blokuje zásada, řekněte to IT.",
    ),
    (
        "Open BitLocker Drive Encryption and select Resume protection for the system drive. If the option is missing or protection is suspended again, tell IT.",
        "Otevřete Šifrování jednotky BitLocker a u systémového disku vyberte Obnovit ochranu. Pokud volba chybí nebo se ochrana znovu pozastaví, řekněte to IT.",
    ),
    (
        "Restart the computer: a suspension that Windows made for an update ends after a restart. If protection stays suspended, open Settings > Privacy & security > Device encryption and check that it is on, or tell IT.",
        "Restartujte počítač: pozastavení, které Windows udělaly kvůli aktualizaci, po restartu skončí. Pokud ochrana zůstane pozastavená, otevřete Nastavení > Ochrana osobních údajů a zabezpečení > Šifrování zařízení a zkontrolujte, že je zapnuté, nebo to řekněte IT.",
    ),
    (
        "BitLocker has not finished. Open BitLocker Drive Encryption (Windows Home: Settings > Privacy & security > Device encryption) and look at the system drive. If it shows progress, keep the computer on and on power until it ends. If its work is paused, ask IT before you resume it.",
        "BitLocker ještě neskončil. Otevřete Šifrování jednotky BitLocker (Windows Home: Nastavení > Ochrana osobních údajů a zabezpečení > Šifrování zařízení) a podívejte se na systémový disk. Pokud ukazuje průběh, nechte počítač zapnutý a připojený k napájení, dokud neskončí. Pokud je jeho práce pozastavená, zeptejte se IT, než ji obnovíte.",
    ),
    (
        "BitLocker is turning itself off, or its work is paused. Open BitLocker Drive Encryption (Windows Home: Settings > Privacy & security > Device encryption) and look at the system drive. If it shows progress, wait until it ends, then turn BitLocker on again. If its work is paused, ask IT before you resume it.",
        "BitLocker se vypíná, nebo je jeho práce pozastavená. Otevřete Šifrování jednotky BitLocker (Windows Home: Nastavení > Ochrana osobních údajů a zabezpečení > Šifrování zařízení) a podívejte se na systémový disk. Pokud ukazuje průběh, počkejte, až skončí, a potom BitLocker znovu zapněte. Pokud je jeho práce pozastavená, zeptejte se IT, než ji obnovíte.",
    ),
    (
        "BitLocker is not fully on for the system drive: it is working, its work is paused, or protection is suspended. Open BitLocker Drive Encryption (Windows Home: Settings > Privacy & security > Device encryption) and look at the system drive. Wait while it shows progress. If its work is paused or protection is suspended, ask IT.",
        "BitLocker není pro systémový disk plně zapnutý: pracuje, jeho práce je pozastavená, nebo je pozastavená ochrana. Otevřete Šifrování jednotky BitLocker (Windows Home: Nastavení > Ochrana osobních údajů a zabezpečení > Šifrování zařízení) a podívejte se na systémový disk. Dokud ukazuje průběh, čekejte. Pokud je jeho práce nebo ochrana pozastavená, zeptejte se IT.",
    ),
    (
        "BitLocker is off, so there is no startup PIN. First turn on BitLocker for the system drive, as the Disk encryption control says.",
        "BitLocker je vypnutý, takže není co chránit PINem. Nejdřív zapněte BitLocker pro systémový disk, jak říká kontrola Šifrování disku.",
    ),
    (
        "BitLocker protection is suspended, so Windows does not ask for the startup PIN. First resume protection for the system drive, as the Disk encryption control says. A PIN that is set stays.",
        "Ochrana BitLockerem je pozastavená, takže Windows se na PIN při spuštění neptá. Nejdřív obnovte ochranu systémového disku, jak říká kontrola Šifrování disku. Nastavený PIN zůstane.",
    ),
    (
        "You set a PIN that BitLocker asks for each time this computer starts. It is not the Windows Hello PIN or the account password.",
        "Nastavíte PIN, na který se BitLocker zeptá při každém spuštění počítače. Není to PIN Windows Hello ani heslo účtu.",
    ),
    (
        "First save the recovery key: open BitLocker Drive Encryption, select Back up your recovery key for the system drive, and keep the key outside this computer. If you forget the PIN, only this key opens the drive.",
        "Nejdřív uložte obnovovací klíč: otevřete Šifrování jednotky BitLocker, u systémového disku vyberte zálohování obnovovacího klíče a klíč uložte mimo tento počítač. Když PIN zapomenete, disk otevře jen tento klíč.",
    ),
    (
        "Then select Run as administrator, or run the command below in PowerShell as administrator. It makes Windows offer a startup PIN and changes nothing on the drive.",
        "Potom vyberte Spustit jako správce, nebo spusťte příkaz níže v PowerShellu jako správce. Windows pak PIN při spuštění nabídnou a na disku se nic nezmění.",
    ),
    (
        "In BitLocker Drive Encryption, select Change how drive is unlocked at startup for the system drive, then Enter a PIN. Use digits only, 6 to 20 of them, or more than 6 if Windows asks for it.",
        "V Šifrování jednotky BitLocker u systémového disku vyberte změnu způsobu odemknutí při spuštění a potom zadání PINu. Použijte jen číslice, 6 až 20, nebo víc než 6, pokud to Windows vyžadují.",
    ),
    (
        "Do not continue on a tablet without a keyboard, or when your only keyboard is a Bluetooth one: you could not type the PIN. Tell IT.",
        "Nepokračujte na tabletu bez klávesnice ani tehdy, když máte jen Bluetooth klávesnici: PIN byste neměli jak zadat. Řekněte to IT.",
    ),
    (
        "Restart the computer and type the PIN. If the number keys do not work, use F1 to F9 for 1 to 9 and F10 for 0. Then run the check again.",
        "Restartujte počítač a zadejte PIN. Když číselné klávesy nefungují, použijte F1 až F9 pro 1 až 9 a F10 pro 0. Potom spusťte kontrolu znovu.",
    ),
    (
        "If BitLocker does not offer a PIN, tell IT.",
        "Pokud BitLocker PIN nenabídne, řekněte to IT.",
    ),
    (
        "Windows Home cannot set a startup PIN. Windows Pro can. Ask IT whether you need Windows Pro or an exception.",
        "Windows Home nemůže PIN při spuštění nastavit. Windows Pro ano. Zeptejte se IT, jestli potřebujete Windows Pro, nebo výjimku.",
    ),
    (
        "The system drive has no BitLocker recovery key, so a forgotten PIN would lock you out for good. Do not set a PIN yet. Ask IT to add a recovery key first.",
        "Systémový disk nemá obnovovací klíč BitLockeru, takže zapomenutý PIN by vás natrvalo odřízl od dat. PIN zatím nenastavujte. Požádejte IT, aby nejdřív přidalo obnovovací klíč.",
    ),
    (
        "A policy on this computer does not allow a startup PIN. This app does not change a policy that somebody set. Ask IT to change 'Require additional authentication at startup'.",
        "Zásada v tomto počítači nepovoluje PIN při spuštění. Tato aplikace nemění zásadu, kterou někdo nastavil. Požádejte IT, aby změnilo zásadu „Při spuštění vyžadovat další ověření“.",
    ),
    (
        "A startup PIN is set, but a protector with the TPM chip alone still unlocks the drive. Ask IT to remove the protector with the TPM chip alone, after the PIN works and the recovery key is saved.",
        "PIN při spuštění je nastavený, ale disk dál odemyká ochránce jen s čipem TPM. Požádejte IT, aby ochránce jen s čipem TPM odstranilo, až PIN funguje a obnovovací klíč je uložený.",
    ),
    (
        "This is not the Windows Hello PIN or the account password. It is the PIN BitLocker asks for before Windows starts. Ask IT to set it. Windows Home cannot set a startup PIN.",
        "Toto není PIN Windows Hello ani heslo účtu. Je to PIN, který BitLocker žádá před spuštěním Windows. Požádejte IT, aby ho nastavilo. Windows Home nemůže PIN při spuštění nastavit.",
    ),
    (
        "Open Windows Security > Firewall & network protection, select each network that is off, and turn Microsoft Defender Firewall on. Or run the command below in an administrator terminal. A policy or another firewall product can keep it off.",
        "Otevřete Zabezpečení Windows > Brána firewall a ochrana sítě, vyberte každou vypnutou síť a zapněte bránu Microsoft Defender Firewall. Nebo spusťte příkaz níže v terminálu správce. Vypnutou ji může držet zásada nebo jiný firewall.",
    ),
    (
        "Open Windows Security > Virus & threat protection > Manage settings and turn Real-time protection on.",
        "Otevřete Zabezpečení Windows > Ochrana před viry a hrozbami > Spravovat nastavení a zapněte Ochranu v reálném čase.",
    ),
    (
        "This check measures Microsoft Defender, and Defender does not run in normal mode. Turning on protection in another antivirus does not change this result. Tell IT: IT decides whether Defender goes back to normal mode.",
        "Tato kontrola měří Microsoft Defender a Defender neběží v normálním režimu. Zapnutí ochrany v jiném antiviru tento výsledek nezmění. Řekněte to IT: IT rozhodne, jestli se Defender vrátí do normálního režimu.",
    ),
    (
        "Open Windows Security > Virus & threat protection and turn real-time protection on. If another antivirus product protects this computer, open that product and turn its protection on.",
        "Otevřete Zabezpečení Windows > Ochrana před viry a hrozbami a zapněte ochranu v reálném čase. Pokud počítač chrání jiný antivirus, otevřete ten produkt a zapněte jeho ochranu.",
    ),
    (
        "Open Windows Security > Virus & threat protection > Current threats (or Protection history), select the threat and then Actions > Remove. Then run a Quick scan.",
        "Otevřete Zabezpečení Windows > Ochrana před viry a hrozbami > Aktuální hrozby (nebo Historie ochrany), vyberte hrozbu a potom Akce > Odebrat. Potom spusťte Rychlou kontrolu.",
    ),
    (
        "Open Windows Security > Virus & threat protection > Protection updates and select Check for updates. Or run the command below in a PowerShell terminal.",
        "Otevřete Zabezpečení Windows > Ochrana před viry a hrozbami > Aktualizace ochrany a vyberte Vyhledat aktualizace. Nebo spusťte příkaz níže v terminálu PowerShell.",
    ),
    (
        "Open Windows Security > Virus & threat protection > Scan options, select Full scan and then Scan now. Keep the computer on and on power until it ends.",
        "Otevřete Zabezpečení Windows > Ochrana před viry a hrozbami > Možnosti kontroly, vyberte Úplná kontrola a potom Zkontrolovat. Nechte počítač zapnutý a připojený k napájení, dokud neskončí.",
    ),
    (
        "Open Windows Security > App & browser control > Reputation-based protection and turn on Check apps and files.",
        "Otevřete Zabezpečení Windows > Ovládací prvky aplikací a prohlížeče > Ochrana na základě reputace a zapněte Kontrolu aplikací a souborů.",
    ),
    (
        "A policy turns off SmartScreen (Check apps and files). Ask IT to remove it.",
        "SmartScreen (Kontrolu aplikací a souborů) vypíná zásada. Požádejte IT, aby ji odstranilo.",
    ),
    (
        "Chrome: open Settings > Privacy and security > Security and select Standard protection.",
        "Chrome: otevřete Nastavení > Soukromí a zabezpečení > Zabezpečení a vyberte Standardní ochrana.",
    ),
    (
        "Edge: open Settings > Privacy, search, and services > Security and turn on Microsoft Defender SmartScreen.",
        "Edge: otevřete Nastavení > Ochrana osobních údajů, vyhledávání a služby > Zabezpečení a zapněte Microsoft Defender SmartScreen.",
    ),
    (
        "Brave: open Settings > Privacy and security > Security and turn on Safe Browsing.",
        "Brave: otevřete Nastavení > Soukromí a zabezpečení > Zabezpečení a zapněte Bezpečné prohlížení.",
    ),
    (
        "Firefox: open Settings > Privacy & Security > Security and turn on Block dangerous and deceptive content.",
        "Firefox: otevřete Nastavení > Soukromí a zabezpečení > Zabezpečení a zapněte Blokovat nebezpečný a klamavý obsah.",
    ),
    (
        "Press Win+R, run netplwiz and turn on 'Users must enter a user name and password to use this computer'. Select OK. If that box is missing, first turn off 'For improved security, only allow Windows Hello sign-in' in Settings > Accounts > Sign-in options. As an administrator you can also run the commands below.",
        "Stiskněte Win+R, spusťte netplwiz a zapněte volbu „Pro používání tohoto počítače musí uživatelé zadat jméno a heslo“. Potvrďte tlačítkem OK. Pokud volba chybí, nejdřív vypněte volbu „Pro lepší zabezpečení povolit na tomto zařízení jen přihlášení Windows Hello“ v Nastavení > Účty > Možnosti přihlášení. Jako správce můžete také spustit příkazy níže.",
    ),
    (
        "Restart into the firmware settings and turn on Secure Boot. In Windows 11: Settings > System > Recovery > Advanced startup > Restart now > Troubleshoot > Advanced options > UEFI Firmware Settings. Or run the command below in an administrator terminal: it restarts the computer at once, so save your work first.",
        "Restartujte do nastavení firmwaru a zapněte Secure Boot. Ve Windows 11: Nastavení > Systém > Obnovení > Upřesněné spuštění > Restartovat teď > Odstranit potíže > Upřesnit možnosti > Nastavení firmwaru UEFI. Nebo spusťte příkaz níže v terminálu správce: počítač se hned restartuje, proto si předtím uložte práci.",
    ),
    (
        "This computer probably starts in legacy BIOS mode, which has no Secure Boot. Tell IT.",
        "Počítač se pravděpodobně spouští v režimu Legacy BIOS, který Secure Boot nemá. Řekněte to IT.",
    ),
    (
        "Make a second administrator account first: open Settings > Accounts > Other users > Add account, select it and Change account type > Administrator. Sign out, sign in to the second account and check that it works. In that account open Settings > Accounts > Other users, select the account that you used before and Change account type > Standard user. Then sign out and sign in to the standard account for daily work.",
        "Nejdřív vytvořte druhý účet správce: otevřete Nastavení > Účty > Ostatní uživatelé > Přidat účet, vyberte ho a Změnit typ účtu > Správce. Odhlaste se, přihlaste se k druhému účtu a ověřte, že funguje. V tomto účtu otevřete Nastavení > Účty > Ostatní uživatelé, vyberte účet, který jste používali dříve, a Změnit typ účtu > Standardní uživatel. Potom se odhlaste a pro běžnou práci se přihlaste ke standardnímu účtu.",
    ),
    (
        "Restart the computer: Start > Power > Restart. Shut down does not reset this value when Fast Startup is on.",
        "Restartujte počítač: Start > Napájení > Restartovat. Vypnutí hodnotu neresetuje, když je zapnuté Rychlé spuštění.",
    ),
    (
        "Turn on Check apps and files in Windows Security > App & browser control > Reputation-based protection. Then turn on protection against dangerous websites in each browser that is off: Chrome, Edge, Brave or Firefox. A policy of IT can keep it off.",
        "Zapněte Kontrolu aplikací a souborů v Zabezpečení Windows > Ovládací prvky aplikací a prohlížeče > Ochrana na základě reputace. Potom zapněte ochranu před nebezpečnými weby v každém vypnutém prohlížeči: Chrome, Edge, Brave nebo Firefox. Vypnutou ji může držet zásada od IT.",
    ),
    (
        "Raise the maximum size of the Security and System event logs in Event Viewer > Windows Logs > Security (then System) > Properties > Maximum log size. History that is gone does not come back.",
        "Zvyšte nejvyšší velikost protokolů událostí Security a System v Prohlížeči událostí > Protokoly systému Windows > Security (potom System) > Vlastnosti > Maximální velikost protokolu. Historie, která zmizela, se nevrátí.",
    ),
    (
        "A policy turns off the protection against dangerous websites in {}. Ask IT to remove it.",
        "Ochranu před nebezpečnými weby v prohlížeči {} vypíná zásada. Požádejte IT, aby ji odstranilo.",
    ),
    (
        "Turn on protection against dangerous websites in {}.",
        "Zapněte ochranu před nebezpečnými weby v prohlížeči {}.",
    ),
    (
        "Chrome, profile folder {}: open Chrome with that profile. Open Settings > Privacy and security > Security and select Standard protection.",
        "Chrome, složka profilu {}: otevřete Chrome s tímto profilem. Otevřete Nastavení > Soukromí a zabezpečení > Zabezpečení a vyberte Standardní ochrana.",
    ),
    (
        "Edge, profile folder {}: open Edge with that profile. Open Settings > Privacy, search, and services > Security and turn on Microsoft Defender SmartScreen.",
        "Edge, složka profilu {}: otevřete Edge s tímto profilem. Otevřete Nastavení > Ochrana osobních údajů, vyhledávání a služby > Zabezpečení a zapněte Microsoft Defender SmartScreen.",
    ),
    (
        "Brave, profile folder {}: open Brave with that profile. Open Settings > Privacy and security > Security and turn on Safe Browsing.",
        "Brave, složka profilu {}: otevřete Brave s tímto profilem. Otevřete Nastavení > Soukromí a zabezpečení > Zabezpečení a zapněte Bezpečné prohlížení.",
    ),
    (
        "Firefox, profile folder {}: open Firefox with that profile. Open Settings > Privacy & Security > Security and turn on Block dangerous and deceptive content. If it turns off again, a file user.js in the profile folder or a policy sets it: tell IT.",
        "Firefox, složka profilu {}: otevřete Firefox s tímto profilem. Otevřete Nastavení > Soukromí a zabezpečení > Zabezpečení a zapněte Blokovat nebezpečný a klamavý obsah. Pokud se znovu vypne, nastavuje ho soubor user.js ve složce profilu nebo zásada: řekněte to IT.",
    ),
    (
        "The client could not read the settings of {}. Check by hand that protection against dangerous websites is on, or tell IT.",
        "Klient nemohl přečíst nastavení prohlížeče {}. Zkontrolujte ručně, že je ochrana před nebezpečnými weby zapnutá, nebo to řekněte IT.",
    ),
    (
        "Shorten the automatic screen lock: Settings > Privacy > Screen Lock (GNOME) or System Settings > Screen Locking (KDE). Ask IT for the longest time it allows.",
        "Zkraťte automatické zamykání obrazovky: Nastavení > Soukromí > Zamykání obrazovky (GNOME) nebo Nastavení systému > Zamykání obrazovky (KDE). Zeptejte se IT, jakou nejdelší dobu povoluje.",
    ),
    (
        "Upgrade to a supported Windows version: Settings > Windows Update.",
        "Přejděte na podporovanou verzi Windows: Nastavení > Windows Update.",
    ),
    (
        "Upgrade to a release that still receives security updates.",
        "Přejděte na vydání, které stále dostává bezpečnostní aktualizace.",
    ),
    (
        "Install updates: System Settings > General > Software Update.",
        "Nainstalujte aktualizace: Nastavení systému > Obecné > Aktualizace softwaru.",
    ),
    (
        "Install updates: Settings > Windows Update.",
        "Nainstalujte aktualizace: Nastavení > Windows Update.",
    ),
    (
        "This is a rule of this computer, not your password. The open-pact app can raise it with an admin prompt, or ask whoever manages this computer.",
        "Toto je pravidlo tohoto počítače, ne vaše heslo: počítač zatím přijme i krátké heslo. Stiskněte Nastavit minimální délku, nebo požádejte toho, kdo počítač spravuje. Současné heslo platí, dokud ho nezměníte.",
    ),
    (
        "This is a rule of this computer, not your password. Open Local Security Policy (on Windows Pro, Enterprise or Education, not Home) > Account Policies > Password Policy > Minimum password length, set it to at least {}, with 'Relax minimum password length limits' enabled (needs Windows 10 version 2004 or later), or ask whoever manages this computer. Windows Home has no Local Security Policy.",
        "Toto je pravidlo tohoto počítače, ne vaše heslo. Otevřete Místní zásady zabezpečení (ve Windows Pro, Enterprise nebo Education, ne v Home) > Zásady účtu > Zásady hesla > Minimální délka hesla, nastavte alespoň na {} se zapnutou možností „Relax minimum password length limits“ (vyžaduje Windows 10 verze 2004 nebo novější), nebo požádejte toho, kdo počítač spravuje. Windows Home nemá Místní zásady zabezpečení.",
    ),
    (
        "Windows allows at most 128 characters for this rule. Ask the company to lower this requirement.",
        "Windows u tohoto pravidla povoluje nejvýše 128 znaků. Požádejte firmu, aby tento požadavek snížila.",
    ),
    (
        "This is a rule of this computer, not your password. Ask whoever manages this computer.",
        "Toto je pravidlo tohoto počítače, ne vaše heslo. Požádejte toho, kdo počítač spravuje.",
    ),
    (
        "Set 'minlen' in /etc/security/pwquality.conf and make sure PAM uses pam_pwquality.",
        "Nastavte 'minlen' v /etc/security/pwquality.conf a ujistěte se, že PAM používá pam_pwquality.",
    ),
    (
        "Set a login password: System Settings > Users & Groups.",
        "Nastavte přihlašovací heslo v Nastavení systému > Uživatelé a skupiny.",
    ),
    (
        "Set a sign-in password: Settings > Accounts > Sign-in options > Password.",
        "Nastavte přihlašovací heslo: Nastavení > Účty > Možnosti přihlášení > Heslo.",
    ),
    (
        "Set a login password: run 'passwd'.",
        "Nastavte přihlašovací heslo: spusťte 'passwd'.",
    ),
    (
        "Turn off automatic sign-in: Settings > Accounts > Sign-in options.",
        "Vypněte automatické přihlášení: Nastavení > Účty > Možnosti přihlášení.",
    ),
    (
        "Turn off automatic login: Settings > Users > Automatic Login (GNOME) or System Settings > Login Screen (KDE).",
        "Vypněte automatické přihlášení: Nastavení > Uživatelé > Automatické přihlášení (GNOME) nebo Nastavení systému > Přihlašovací obrazovka (KDE).",
    ),
    (
        "Enable Secure Boot in the UEFI firmware settings.",
        "Požádejte IT o zapnutí Secure Boot.",
    ),
    (
        "Enable Secure Boot in the UEFI firmware settings and use a signed bootloader.",
        "Požádejte IT o zapnutí Secure Boot.",
    ),
    (
        "Install macOS security updates and restore the XProtect scan service if it was disabled.",
        "Nainstalujte aktualizace macOS: Nastavení systému > Obecné > Aktualizace softwaru. Pokud to zůstane červené, informujte IT.",
    ),
    (
        "Turn on real-time protection: Windows Security > Virus & threat protection.",
        "Zapněte ochranu v reálném čase: Zabezpečení Windows > Ochrana před viry a hrozbami.",
    ),
    (
        "Enable FileVault in System Settings > Privacy & Security > FileVault.",
        "Zapněte FileVault v Nastavení systému > Soukromí a zabezpečení > FileVault.",
    ),
    (
        "Install any available updates in System Settings > General > Software Update. Under Automatic Updates, keep “Install system data files and security updates” on.",
        "Nainstalujte dostupné aktualizace v Nastavení systému > Obecné > Aktualizace softwaru. V části Automatické aktualizace nechte zapnuté „Instalovat systémové soubory a\u{a0}bezpečnostní aktualizace“.",
    ),
    (
        "Enable Safe Browsing in every installed Chrome, Edge, Brave, or Firefox browser. Safari is not checked because its settings need Full Disk Access. On macOS the scheduled check reuses the value of the last accepted check run in the foreground, such as Check now in the app. It does so only when no company policy decides and only while that value is younger than the time that results stay valid.",
        "Zapněte Bezpečné procházení v každém nainstalovaném prohlížeči Chrome, Edge, Brave nebo Firefox. Safari se nekontroluje, protože jeho nastavení vyžaduje Úplný přístup k disku. Plánovaná kontrola v macOS znovu použije hodnotu z poslední přijaté kontroly spuštěné na popředí, například Zkontrolovat teď. Učiní tak jen tehdy, když nerozhoduje firemní politika, a jen dokud je hodnota mladší než doba platnosti výsledku.",
    ),
    (
        "Update Microsoft Defender security intelligence in Windows Security > Virus & threat protection.",
        "Aktualizujte Microsoft Defender: Zabezpečení Windows > Ochrana před viry a hrozbami > Aktualizace ochrany.",
    ),
    (
        "Run a Microsoft Defender full scan in Windows Security > Virus & threat protection > Scan options.",
        "Spusťte úplnou kontrolu Microsoft Defenderu: Zabezpečení Windows > Ochrana před viry a hrozbami > Možnosti kontroly.",
    ),
    (
        "Enable successful Audit Process Creation and Include command line in process creation events in Group Policy.",
        "Požádejte IT, aby ve skupinových zásadách zapnulo audit úspěšného i neúspěšného vytvoření procesu a zaznamenávání příkazového řádku v událostech vytvoření procesu.",
    ),
    (
        "Enable Turn on PowerShell Script Block Logging in Group Policy > Windows Components > Windows PowerShell.",
        "Požádejte IT o zapnutí protokolování PowerShellu.",
    ),
    (
        "Review Security event 1102 and System event 104 in Event Viewer. Investigate why the logs were cleared.",
        "Někdo vymazal protokol událostí tohoto počítače. Informujte IT.",
    ),
    (
        "Review journald storage limits and access to the system journal.",
        "Požádejte IT o delší historii systémového protokolu.",
    ),
    (
        "Review Windows audit and PowerShell logging policy and event history.",
        "Požádejte IT o kontrolu nastavení protokolování ve Windows.",
    ),
    // The list of what removing open-pact does, and its notes.
    (
        "Turn off automatic sending: remove the {}.",
        "Vypnout automatické kontroly: odebrat {}.",
    ),
    (
        "Remove the menu bar item ({}).",
        "Odebrat ikonu v řádku nabídek ({}).",
    ),
    (
        "Delete the device key ({}). This device can no longer sign claims.",
        "Smazat klíč počítače ({}). Počítač pak nemůže odesílat výsledky.",
    ),
    (
        "Delete the client files in {}: {}. Then delete the folders {} when they are empty.",
        "Smazat soubory open-pact v {}: {}. Potom smazat prázdné složky {}.",
    ),
    (
        "Delete the client files in {}: {}.",
        "Smazat soubory open-pact v {}: {}.",
    ),
    ("Delete the empty folder {}.", "Smazat prázdnou složku {}."),
    (
        "Keep {}: it is not a file of open-pact.",
        "Ponechat {}: není to soubor open-pact.",
    ),
    (
        "The lock file {} stays. It is empty. Every command of open-pact for this home uses it, so it is never deleted. Delete it by hand when you do not use open-pact on this computer anymore.",
        "Prázdný soubor {} zůstává. Smažte ho, až open-pact na tomto počítači nebudete používat.",
    ),
    (
        "{} still lists this device ({}). It is not revoked. Ask IT to revoke it.",
        "{} stále uvádí tento počítač ({}). Požádejte IT, aby ho odebralo.",
    ),
    (
        "Settings, Apps, open-pact client, Uninstall",
        "Nastavení, Aplikace, open-pact client, Odinstalovat",
    ),
    (
        "sudo apt remove open-pact-client (Debian, Ubuntu) or sudo dnf remove open-pact-client (Fedora)",
        "sudo apt remove open-pact-client (Debian, Ubuntu) nebo sudo dnf remove open-pact-client (Fedora)",
    ),
    (
        "Then remove the program itself: {words}.",
        "Potom odeberte program: {}.",
    ),
    (
        "The TPM key stays: this account cannot delete it. Only {words} may remove it, with `{} delete-device-key`.",
        "Klíč počítače v bezpečnostním čipu (TPM) zůstává, protože ho váš účet nemůže smazat. Požádejte IT o smazání: {}, `{} delete-device-key`.",
    ),
    (
        "the account that made the key, or SYSTEM",
        "účet, který klíč vytvořil, nebo SYSTEM",
    ),
    (
        "the account with the SID {} (the account that made the key), or SYSTEM",
        "účet s identifikátorem SID {} (účet, který klíč vytvořil), nebo SYSTEM",
    ),
    (
        "A SYSTEM job ({}) runs for this device.",
        "Pro tento počítač běží úloha pro celý počítač ({}).",
    ),
    (
        "A SYSTEM job runs for this device.",
        "Pro tento počítač běží úloha pro celý počítač.",
    ),
    ("It stays.", "Zůstane."),
    (
        "This client never removes it or its state.",
        "Tato aplikace ji neodebírá. Odebírá ji IT.",
    ),
    (
        "IT removes it before the MSI is uninstalled, because the MSI uninstall does not remove it: see docs/windows-machine-install.md, section Remove the package.",
        "IT ji odebere před odinstalací balíčku MSI, protože odinstalace MSI ji neodebere: viz docs/windows-machine-install.md, část Remove the package.",
    ),
    (
        "This account cannot read SYSTEM jobs.",
        "Váš účet nevidí úlohy pro celý počítač.",
    ),
    (
        "If the SYSTEM job {} runs for this device, {words}",
        "Pokud pro toto zařízení běží úloha SYSTEM {}, {}",
    ),
    ("it stays.", "zůstane."),
    (
        "State of the SYSTEM job {} is left under %ProgramData%\\open-pact\\system.",
        "Stav úlohy SYSTEM {} zůstává v %ProgramData%\\open-pact\\system.",
    ),
    ("{} is not a key name", "{} není název klíče"),
    (
        "the list names {}, which is not inside the client home",
        "seznam uvádí {}, což je mimo složku open-pact",
    ),
    (
        "the list names {}, which is not this client home",
        "seznam uvádí {}, což není tato složka open-pact",
    ),
    (
        "The job {} is not in the list you approved.",
        "Úloha {} není v seznamu, který jste schválili.",
    ),
    (
        "A device key is here that the list you approved does not name.",
        "Počítač má klíč, který není na seznamu, který jste schválili.",
    ),
    (
        "The device key is not the one in the list you approved.",
        "Klíč zařízení není ten ze seznamu, který jste schválili.",
    ),
    (
        "The home folder is not the one in the list you approved.",
        "Složka open-pact není ta ze seznamu, který jste schválili.",
    ),
    ("Nothing was removed.", "Nic nebylo odebráno."),
    (
        "Run uninstall again for a new list.",
        "Stiskněte Vytvořit nový seznam.",
    ),
    (
        "read who the home folder is",
        "zjištění, komu patří složka open-pact",
    ),
    (
        "Sign the manifest {} with your owner key {}.",
        "Zaznamenat váš souhlas s pravidly firmy (verze {}, váš klíč {}).",
    ),
    (
        "Create the device key in the Secure Enclave ({} names it). A Mac without one gets a key file instead.",
        "Vytvořit klíč tohoto počítače v bezpečnostním čipu Macu ({}). Mac bez něj dostane místo toho soubor s klíčem.",
    ),
    (
        "Create the device key in the TPM ({} names it).",
        "Vytvořit klíč tohoto počítače v bezpečnostním čipu (TPM, {}).",
    ),
    (
        "Create the device key as a file: {}.",
        "Vytvořit klíč tohoto počítače v souboru: {}.",
    ),
    (
        "Enrol this device at {} and wait until IT approves it.",
        "Zaregistrovat tento počítač u {} a počkat na schválení od IT.",
    ),
    (
        "Enrol this device at {}. This command does not wait for IT to approve it.",
        "Zaregistrovat tento počítač u {}. IT ho schválí později.",
    ),
    (
        "After IT approves it, turn on automatic sending. {schedule}. The job is the {}.",
        "Až IT počítač schválí, aplikace spustí kontroly. {}.",
    ),
    (
        "After IT approves it, stop the job that runs now: turn off automatic sending. The job is the {} (this account cannot read SYSTEM jobs, so it cannot check that job: IT verifies it from an elevated prompt before it is removed).",
        "Až IT počítač schválí, vypnout staré automatické kontroly ({}). IT úlohu pro celý počítač před odebráním zkontroluje.",
    ),
    (
        "After IT approves it, stop the job that runs now: turn off automatic sending. The job is the {}.",
        "Až IT počítač schválí, vypnout staré automatické kontroly ({}).",
    ),
    (
        "Run the checks and send the first claim.",
        "Provést první kontrolu a odeslat výsledek.",
    ),
    (
        "Send the first check under the manifest {}.",
        "Odeslat první výsledek podle odsouhlasených pravidel ({}).",
    ),
    (
        "The manifest hash that you gave differs from the signed manifest.",
        "Pravidla, která jste prohlíželi, nejsou ta, se kterými jste souhlasili. Projděte si je znovu.",
    ),
    (
        "You signed it after you approved the first send.",
        "Souhlasili jste s nimi až po schválení prvního výsledku.",
    ),
    (
        "No approval of the first send is saved for this device.",
        "Odeslání prvního výsledku jste ještě neschválili.",
    ),
    ("Nothing was sent yet.", "Zatím nebylo nic odesláno."),
    (
        "What this device would do changed after you read the list. Read the new list and approve it again: {}. Nothing was done.",
        "Kroky se po přečtení změnily. Přečtěte si nový seznam a znovu ho schvalte: {}. Nic se neprovedlo.",
    ),
    ("Check the invitation", "Ověření pozvánky"),
    (
        "Review and sign the manifest",
        "Projití a odsouhlasení pravidel",
    ),
    ("Enrol this device", "Registrace počítače"),
    ("Wait for IT approval", "Čekání na schválení od IT"),
    ("Set up this device", "Nastavení počítače"),
    ("First check and claim", "První kontrola"),
    (
        "Waiting for the scheduled job",
        "Čekání na automatickou kontrolu",
    ),
    ("manifest_hash", "verze pravidel"),
    (
        "device_pseudonym",
        "pseudonymní ID počítače, které firma může spojit se záznamem tohoto počítače",
    ),
    ("device_key", "klíč počítače"),
    ("nonce", "jednorázový kód"),
    ("time", "čas"),
    ("client_version", "verze aplikace"),
    ("os", "operační systém"),
    ("trust_level", "úroveň ochrany klíče počítače"),
    ("vpn_certificate_request", "žádost o certifikát VPN"),
    ("virtualized", "zda jde o virtuální počítač"),
    ("log_checkpoint", "pozice v záznamech firmy"),
    ("report only", "jen se zjišťuje"),
    (
        "unknown without a signed manifest",
        "neznámé, dokud neodsouhlasíte pravidla",
    ),
    (
        "none; the signed manifest defines no automatic sending",
        "vypnuto: firma nenastavila automatické kontroly",
    ),
    (
        "An accepted saved response does not prove a verified certificate install.",
        "Přijatý výsledek nedokazuje, že se certifikát VPN nainstaloval.",
    ),
    (
        "Exact grace deadlines are unavailable; the gateway returns text, not first-failure times.",
        "Přesné termíny na opravu nejsou známé.",
    ),
    (
        "Automatic sending consent is unknown because device.json is damaged.",
        "Aplikace nepozná, zda jste automatické kontroly zapnuli, protože soubor nastavení je poškozený.",
    ),
    (
        "busy: another command changed this device during status",
        "obsazeno: jiná akce změnila open-pact během čtení; zkuste to znovu",
    ),
    (
        "Local mode makes no network or OS job queries.",
        "Aplikace se kvůli tomuto zobrazení nespojila s firmou.",
    ),
    (
        "Approval, manifest agreement, and live VPN state can have changed.",
        "Schválení, pravidla a stav VPN se mezitím mohly změnit.",
    ),
    (
        "Gateway refresh failed: {}",
        "Aplikace se nespojila s firmou: {}",
    ),
    (
        "The gateway company key differs from the pinned key.",
        "Klíč firmy se liší od klíče uloženého při registraci. Nepokračujte a informujte IT.",
    ),
    (
        "The gateway manifest signature did not verify.",
        "Aplikace nemohla ověřit pravidla firmy. Informujte IT.",
    ),
    (
        "No consistency proof from the gateway: {}",
        "Firma nemohla potvrdit své záznamy: {}",
    ),
    (
        "no consistency proof from the gateway: {}",
        "firma nemohla potvrdit své záznamy: {}",
    ),
    (
        "the company key changed: pinned {}, gateway now shows {}",
        "identita firmy se změnila: dříve {}, nyní {}",
    ),
    (
        "the log key changed: pinned {}, gateway now shows {}",
        "klíč záznamů firmy se změnil: dříve {}, nyní {}",
    ),
    (
        "SYSTEM job; installation and protected state not inspected",
        "úloha pro celý počítač; nezkontrolováno",
    ),
    (
        "a SYSTEM task that is not the machine client's; OS checked now",
        "v cestě je jiná úloha pro celý počítač",
    ),
    (
        "The scheduled job is out of date. Run `{} schedule on`.",
        "Úloha na pozadí je zastaralá. Stiskněte Nastavit.",
    ),
    (
        "Task Scheduler could not be read ({}). The job is unconfirmed. Ask IT to inspect the task from an elevated PowerShell prompt.",
        "Plánovač úloh se nepodařilo přečíst ({}). Úloha není potvrzena. Požádejte IT, aby úlohu zkontrolovalo z příkazového řádku PowerShell spuštěného jako správce.",
    ),
    (
        "The job record says the job runs {}, which is not the machine package. This is not confirmed: run status from an elevated prompt to check it.",
        "Záznam o úloze říká, že úloha spouští {}, což není balíček pro celý počítač. Není to potvrzeno: ověřte to spuštěním stavu z příkazového řádku správce.",
    ),
    (
        "SYSTEM job installation is unconfirmed. Ask IT to inspect the task from an elevated PowerShell prompt.",
        "Instalace úlohy pro celý počítač (SYSTEM) není potvrzena. Požádejte IT, aby úlohu zkontrolovalo z příkazového řádku PowerShell spuštěného jako správce.",
    ),
    (
        "A SYSTEM task {} for this home runs {}, not the machine client at {}.",
        "Úloha pro celý počítač (SYSTEM) {} pro tuto domovskou složku spouští {}, ne kopii pro celý počítač v {}.",
    ),
    ("open-pact does not change it.", "open-pact ji nemění."),
    (
        "Turning off the computer-wide task needs administrator rights.",
        "Vypnutí úlohy pro celý počítač vyžaduje práva správce.",
    ),
    (
        "Changing the computer-wide task needs administrator rights.",
        "Změna úlohy pro celý počítač vyžaduje práva správce.",
    ),
    (
        "Remove it from an elevated PowerShell prompt:",
        "Odeberte ji z příkazového řádku PowerShell spuštěného jako správce:",
    ),
    ("Then:", "Potom:"),
    ("Then run:", "Potom spusťte:"),
    (
        "Install or repair the machine client first, as the machine client fix says.",
        "Nejdřív nainstalujte nebo opravte kopii pro celý počítač, jak říká oprava kopie pro celý počítač.",
    ),
    (
        "Then run its `schedule on --system` from an elevated PowerShell prompt.",
        "Potom z příkazového řádku PowerShell spuštěného jako správce spusťte jeho `schedule on --system`.",
    ),
    (
        "Run `{} status --online` to check the machine client.",
        "Spusťte `{} status --online` a zkontrolujte kopii pro celý počítač.",
    ),
    (
        "Install or repair it first when it is missing.",
        "Pokud chybí, nejdřív ji nainstalujte nebo opravte.",
    ),
    (
        "The machine client is not installed at {}.",
        "Kopie pro celý počítač není nainstalovaná v {}.",
    ),
    (
        "Install it from an elevated Windows PowerShell 5.1 prompt (powershell.exe, not pwsh):",
        "Nainstalujte ji z příkazového řádku Windows PowerShell 5.1 spuštěného jako správce (powershell.exe, ne pwsh):",
    ),
    ("{} is not protected ({}).", "{} není chráněn ({})."),
    (
        "Ask IT, or uninstall the machine client and install it again with this block:",
        "Požádejte IT, nebo kopii pro celý počítač odinstalujte a znovu nainstalujte tímto blokem:",
    ),
    (
        "The machine client at {} is version {}, and this client is version {}.",
        "Kopie pro celý počítač v {} má verzi {} a tato aplikace má verzi {}.",
    ),
    (
        "Upgrade it from an elevated Windows PowerShell 5.1 prompt (powershell.exe, not pwsh):",
        "Aktualizujte ho z příkazového řádku Windows PowerShell 5.1 spuštěného jako správce (powershell.exe, ne pwsh):",
    ),
    (
        "If you just installed an update, restart Windows.",
        "Pokud jste právě nainstalovali aktualizaci, restartujte Windows.",
    ),
    (
        "Cannot read the machine client: {}.",
        "Kopii pro celý počítač nelze přečíst: {}.",
    ),
    (
        "For IT deployment, deploy the verified MSI with your deployment tool. Microsoft does not support the winget command-line tool as SYSTEM, even when Intune or Group Policy starts it.",
        "Pro nasazení přes IT nasaďte ověřený balíček MSI svým nástrojem pro nasazení. Microsoft nepodporuje nástroj winget příkazové řádky jako SYSTEM, ani když ho spouští Intune nebo zásady skupiny.",
    ),
    (
        "The state folder {} stays. The next `schedule on --system` writes new job state in it and sets its permissions again.",
        "Složka stavu {} zůstává. Další `schedule on --system` do ní zapíše nový stav úlohy a znovu nastaví její oprávnění.",
    ),
    (
        "The old copy in {} stays. Remove that folder after you removed every open-pact SYSTEM task on this device.",
        "Stará kopie v {} zůstává. Tu složku odeberte až poté, co odeberete každou úlohu pro celý počítač (SYSTEM) open-pact na tomto zařízení.",
    ),
    ("Missing command stderr", "Příkazu chybí chybový výstup"),
    ("Missing command stdout", "Příkazu chybí standardní výstup"),
    ("Missing command stdin", "Příkazu chybí vstup"),
    (
        "stderr reader stopped",
        "Čtení chybového výstupu se zastavilo",
    ),
    ("stdin writer stopped", "Zápis vstupu se zastavil"),
    (
        "{} did not finish within {} seconds and was stopped.",
        "{} trval déle než {} s, proto ho aplikace zastavila. Zkuste to znovu.",
    ),
    ("Invalid JSON from {}: {}", "Neplatný JSON od {}: {}"),
    (
        "Command exited Some({}): {}",
        "Příkaz skončil s kódem {}: {}",
    ),
    ("Command exited None: {}", "Příkaz skončil bez kódu: {}"),
    (
        "{}: {}. Install the command and retry.",
        "{}: {}. Nainstalujte příkaz a zkuste to znovu.",
    ),
    (
        "Cannot find the user home directory",
        "Domovská složka uživatele nebyla nalezena",
    ),
    (
        "Cannot find the app folder",
        "Složka aplikace nebyla nalezena",
    ),
    (
        "Cannot find Contents folder",
        "Složka Contents nebyla nalezena",
    ),
    ("Invalid install destination", "Neplatné místo instalace"),
    (
        "Installed CLI version does not match the bundled CLI",
        "Nainstalovaný pomocný program nemá verzi, kterou aplikace potřebuje. Ukončete aplikaci a znovu ji otevřete.",
    ),
    (
        "Invalid CLI location",
        "Pomocný program je na neočekávaném místě",
    ),
    (
        "Cannot locate the home directory",
        "Domovská složka nebyla nalezena",
    ),
    (
        "The profile of the user who runs this app was not found, so the SYSTEM job cannot know whose profile to use.",
        "Aplikace nenašla váš uživatelský profil, a proto nemůže nastavit úlohu pro celý počítač. Informujte IT.",
    ),
    // The texts that the engine of the app writes: its errors, its warnings and the output of a
    // removal. The engine stores them in English, and the words of the shown language say them.
    (
        "This app runs as administrator, so it does not install anything for the whole computer. Close it and open it again without administrator rights.",
        "Tato aplikace běží jako správce, a proto nenastavuje celý počítač. Zavřete ji a otevřete znovu bez práv správce.",
    ),
    (
        "{} is the copy that the scheduled job runs, so it is not removed.",
        "{} je kopie, kterou používá úloha na pozadí, proto zůstane.",
    ),
    (
        "The machine client is managed by an administrator and is not removed here.",
        "Kopii pro celý počítač spravuje IT, proto ji aplikace neodebere.",
    ),
    ("Done.", "Hotovo."),
    (
        "The restart as administrator was cancelled or did not start: {words}",
        "Aplikace se nerestartovala jako správce: {}",
    ),
    (
        "The scheduled job still runs {}, not the installed command line tool: {words}",
        "Úloha na pozadí stále používá {}, ne nainstalovaný pomocný program: {}",
    ),
    (
        "The tool is installed, but Terminal setup failed: {words}. Add {} to your PATH by hand.",
        "Nástroj je nainstalován, ale nastavení Terminálu selhalo: {}. Přidejte {} do PATH ručně.",
    ),
    (
        "The invitation was refused. It has expired or it was already used. Get a new invitation from the join page and try again.",
        "Pozvánka byla odmítnuta. Vypršela, nebo už byla použita. Získejte novou pozvánku na stránce pro připojení a zkuste to znovu.",
    ),
    // The notes of the Terminal strip that the app writes itself.
    (
        "The machine install registers open-pact:// links (HKLM)",
        "Instalace pro celý počítač registruje odkazy open-pact:// (HKLM)",
    ),
    (
        "open-pact:// links open this app",
        "Odkazy open-pact:// otevírají tuto aplikaci",
    ),
    (
        "Windows reopens this app after an upgrade",
        "Windows po aktualizaci aplikaci znovu otevře",
    ),
];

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
    use crate::words::CS;

    #[test]
    fn a_lost_removal_ends_its_error_with_one_period() {
        assert_eq!(
            (CS.remove.lost_body)("Nic nebylo odebráno."),
            "Nic nebylo odebráno. Aplikace nepozná, co tu ještě zůstalo. Než odeberete cokoli dalšího, stiskněte Vytvořit nový seznam."
        );
    }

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
