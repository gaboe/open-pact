//! Czech wording. The formal "vy" form, with imperatives where a text asks the user to act.

use super::{
    CheckWords, ChromeWords, FailingWords, IssueWords, LinkWords, MenuWords, NoteWords,
    RemoveWords, ScreenWords, SetupWords, StatusWords, TimeWords, UpdateWords, Words,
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
        short_date_time: |time| {
            time.format(format_description!(
                "[day padding:none]. [month padding:none]. [hour]:[minute]"
            ))
            .ok()
        },
    },
    status: StatusWords {
        check_now: "Zkontrolovat nyní",
        refresh_status: "Obnovit stav",
        show_every_check: "Zobrazit všechny kontroly",
        hide_every_check: "Skrýt všechny kontroly",
        send_results_automatically: "Odesílat výsledky automaticky",
        last_result: "Poslední výsledek",
        last_scheduled_result: "Poslední naplánovaný výsledek",
        none_saved_yet: "Zatím nic uloženo",
        approval: "Schválení",
        scheduled_job: "Naplánovaná úloha",
        install_job_administrator: "Nainstalovat úlohu (jako správce)",
        what_is_checked: "Co se kontroluje",
        signed_by_you: "Podepsal jste",
        every_check: "Všechny kontroly",
        remove_copy: "Odebrat",
        runs: "spustí",
        job_runs_stays: |path: &str, stays: &str| {
            format!("Naplánovaná úloha spouští {path}. Zůstává {stays}.")
        },
        stays_until_switch: "dokud se nepřepne na SYSTEM",
        stays_while_job_runs: "dokud ji spouští naplánovaná úloha",
        all_users_machine_client: "strojový klient pro všechny uživatele",
        other_copy: |copy: &str, runs_only: &str| {
            format!(
                "Na tomto počítači je další nástroj příkazové řádky open-pact: {copy}. Naplánovaná úloha spouští jen {runs_only}. Odeberte druhou kopii, aby nemohla běžet sama."
            )
        },
        machine_copy: |path: &str| {
            format!("Strojový klient pro všechny uživatele, spravovaný správcem: {path}")
        },
        output_of_removal: "Výstup odebrání",
        revoked_title: "IT toto zařízení odebralo",
        revoked_body: "Pokud je to omyl, zeptejte se IT.",
        rejected_title: "Firma poslední kontrolu nepřijala",
        rejected_no_reason: |sent: &str| {
            format!("Odesláno {sent}. Firma neuvedla důvod. Informujte IT.")
        },
        rejected_fix: |sent: &str| {
            format!("Odesláno {sent}. Opravte tyto položky a potom stiskněte Zkontrolovat nyní.")
        },
        changed_title: "Firma změnila, co se kontroluje",
        changed_body: "Pro další odesílání výsledků zkontrolujte a podepište nový seznam.",
        new_item: "nové",
        was_item: |old: &str| format!("bylo {old}"),
        removed_item: "odebráno",
        widened_note: "Podpisem se automatické odesílání vypne, dokud ho znovu nezapnete, protože se plán rozšířil.",
        later: "Později",
        review_and_sign: "Zkontrolovat a podepsat",
        accepted_result: "přijato",
        denied_result: "odmítnuto",
        warnings_result: "s upozorněním",
    },
    issue: IssueWords {
        last_denied: |at: &str| format!("Firma přístup na {at} odmítla."),
        last_accepted: |at: &str| format!("Firma poslední kontrolu na {at} přijala."),
        last_other: |at: &str, other: &str| format!("Poslední výsledek {at}, {other}."),
        no_result_yet: "Na tomto zařízení zatím není uložen žádný výsledek.",
        all_good: "Vše v pořádku",
        action_needed: "Je třeba zásah",
        not_on_vpn: "Nejste ve firemní VPN",
        fix_one: "Opravte 1 věc",
        fix_many: |count: i64| format!("Opravte {count} {}", plural(count, "věc", "věci", "věcí")),
        fix_below: "Opravte položky níže a potom stiskněte Zkontrolovat nyní.",
        connect_vpn: "Připojte firemní VPN, aby se další kontrola dostala k firmě.",
        tell_it_now: "Ihned informujte IT",
        keep_checkpoint: "Ponechte poslední kontrolní bod a informujte IT.",
        not_checked_yet: "Zatím nekontrolováno",
        press_check_now: "Stiskněte Zkontrolovat nyní a zjistěte, v jakém stavu toto zařízení je.",
        access_ends: |left: &str, when: &str| {
            format!("Přístup skončí {left} ({when}), pokud se nenapraví")
        },
        access_ended: |when: &str| format!("Přístup skončil {when}"),
        refused_by_gateway: |when: &str| format!("Brána odmítla požadavek {when}"),
        could_not_be_read: |name: &str| format!("{name} se nepodařilo přečíst"),
        finding: |name: &str, value: &str, required: &str| {
            format!("{name} je {value}, musí být {required}")
        },
        at_least: |sentence: &str, limit: &str| format!("{sentence}, potřeba alespoň {limit}"),
        at_most: |sentence: &str, limit: &str| format!("{sentence}, povoleno nejvýše {limit}"),
        five_minutes_or_less: "5 minut nebo méně",
        install_job: "Nainstalovat úlohu",
        turn_off_job: "Vypnout úlohu",
        retry: "Zkusit znovu",
        review_changes: "Zkontrolovat změny",
        job_check: "Kontrola úlohy",
        machine_client: "Strojový klient",
        control_names: &[
            ("os_auto_updates", "Automatické aktualizace"),
            (
                "antimalware_realtime",
                "Ochrana před malwarem v reálném čase",
            ),
            ("antimalware_active_threats", "Aktivní hrozby"),
            ("disk_encryption", "Šifrování disku"),
            ("firewall", "Brána firewall"),
            ("sip_enabled", "Ochrana integrity systému"),
            ("gatekeeper", "Ochrana Gatekeeper"),
            ("screen_lock", "Zámek obrazovky"),
            ("os_supported", "Podpora operačního systému"),
            ("os_patch_age_days", "Stáří systémových aktualizací"),
            ("password_set", "Heslo"),
            ("password_min_length", "Délka hesla"),
            ("auto_login", "Automatické přihlášení"),
            ("secure_boot", "Bezpečné spouštění (Secure Boot)"),
            ("antimalware_active", "Ochrana proti malwaru"),
            ("preboot_auth", "Přihlášení před spuštěním systému"),
            ("antimalware_signature_age_days", "Stáří podpisů malwaru"),
            ("antimalware_full_scan_age_days", "Stáří kontroly malwaru"),
            ("web_protection", "Ochrana webu"),
            ("log_oldest_record_days", "Historie záznamů v protokolu"),
            ("process_audit", "Auditování procesů"),
            ("remote_wipe", "Vzdálené vymazání"),
            ("powershell_logging", "Protokolování PowerShellu"),
            ("log_cleared", "Vymazaný protokol událostí"),
        ],
        measures: &[
            ("password_min_length", "Pravidla hesla povolují délku {}"),
            (
                "os_patch_age_days",
                "Stáří systémových aktualizací ve dnech: {}",
            ),
            (
                "antimalware_signature_age_days",
                "Stáří podpisů ochrany ve dnech: {}",
            ),
            (
                "antimalware_full_scan_age_days",
                "Poslední kontrola malwaru je stará ve dnech: {}",
            ),
            (
                "log_oldest_record_days",
                "Protokol událostí sahá zpět ve dnech: {}",
            ),
        ],
        approved: "Schváleno",
        approved_last_known: "Schváleno · naposledy známo, teď nepotvrzeno",
        waiting_for_it: "Čeká na schválení od IT",
        removed_by_it: "Odebralo IT",
        not_enrolled: "Nepřipojeno",
        job_not_installed: "Nenainstalováno",
        job_installed_not_checked: "Nainstalováno · zatím nekontrolováno",
        job_unknown: "Neznámé",
        job_needs_update: "Potřebuje aktualizaci",
        job_needs_installation: "Potřebuje instalaci",
        job_installed: "Nainstalováno",
        job_leftover: "Zbytková úloha",
        same_list: "Stejný seznam jako u firmy",
        list_differs: "Seznam firmy se liší",
    },
    check: CheckWords {
        grace_ended: "Lhůta skončila",
        grace_ends: |left: &str, when: &str| format!("Lhůta končí {left} ({when})"),
        in_days: |days: i64| format!("za {days} {}", plural(days, "den", "dny", "dní")),
        in_one_day: "za 1 den",
        in_day_and_hours: |hours: i64| format!("za 1 den {hours} h"),
        in_hours: |hours: i64| format!("za {hours} h"),
        in_minutes: |minutes: i64| format!("za {minutes} min"),
        app_version: "Verze aplikace",
        app_version_detail: "Firma nedokáže přečíst verzi, kterou tato aplikace odeslala",
        not_reported_on: |os: &str| format!("Nenahlášeno, vyžadováno na {os}"),
        new_rule_waits: "Nové pravidlo čeká na vás. Zkontrolujte změny a podepište je",
        unreadable_value: "Nepodařilo se přečíst",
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
        names: &[
            ("Disk encryption", "Šifrování disku"),
            ("Firewall", "Brána firewall"),
            ("System Integrity Protection", "Ochrana integrity systému"),
            ("Gatekeeper", "Ochrana Gatekeeper"),
            ("Screen lock", "Zámek obrazovky"),
            ("OS updates", "Aktualizace OS"),
            ("Supported OS", "Podporovaný OS"),
            ("Automatic OS updates", "Automatické aktualizace OS"),
            ("Antimalware active", "Ochrana proti malwaru zapnutá"),
            (
                "Antimalware real-time",
                "Ochrana proti malwaru v reálném čase",
            ),
            ("Antimalware signatures", "Podpisy ochrany proti malwaru"),
            ("Malware scan age", "Stáří kontroly malwaru"),
            ("Active threats", "Aktivní hrozby"),
            ("Pre-boot login", "Přihlášení před spuštěním"),
            ("Password policy", "Pravidla hesla"),
            ("Password set", "Nastavené heslo"),
            ("Automatic login", "Automatické přihlášení"),
            ("Secure boot", "Bezpečné spouštění"),
            ("Work account", "Pracovní účet"),
            ("Uptime", "Doba provozu"),
            ("Web protection", "Ochrana webu"),
            ("Oldest log record", "Nejstarší záznam protokolu"),
            ("Log cleared", "Protokol vymazán"),
            ("Process audit", "Auditování procesů"),
            ("Remote wipe", "Vzdálené vymazání"),
            ("PowerShell logging", "Protokolování PowerShellu"),
        ],
        values: &[
            ("Locks within 5 min", "Zamkne se do 5 min"),
            ("Locks within 15 min", "Zamkne se do 15 min"),
            (
                "Locks after more than 15 min",
                "Zamkne se až po více než 15 min",
            ),
            ("≤ 5 min", "do 5 min"),
            ("≤ 15 min", "do 15 min"),
            ("> 15 min", "nad 15 min"),
            ("Never locks", "Nikdy se nezamyká"),
            ("User secret", "Tajemství uživatele"),
            ("Hardware only", "Pouze hardware"),
            ("Administrator", "Správce"),
            ("Standard user", "Standardní uživatel"),
            ("Never cleared", "Nikdy nevymazán"),
            ("On", "Zapnuto"),
            ("Off", "Vypnuto"),
            ("Yes", "Ano"),
            ("No", "Ne"),
            ("Full", "Úplná"),
            ("Partial", "Částečná"),
            ("None", "Žádná"),
            ("Unknown", "Neznámé"),
            ("Not applicable", "Neuplatní se"),
            ("n/a", "nelze"),
        ],
    },
    screen: ScreenWords {
        install_title: "Nastavte open-pact na tomto počítači",
        install_intro: "Aplikace umístí malý nástroj příkazové řádky, který k ní patří, na pevné místo. Kontrola tak funguje i po přesunutí nebo aktualizaci aplikace a zůstává aktuální. Naplánovaná kontrola, která běží jako vy, spouští tuto kopii a žádnou jinou.",
        bundled_tool: "Přibalený nástroj příkazové řádky",
        command_line_tool: "Nástroj příkazové řádky",
        version: "Verze",
        system_job_here: "Tento počítač spouští naplánovanou kontrolu jako SYSTEM se strojovým klientem pro všechny uživatele: %ProgramFiles%\\open-pact-client\\open-pact-client.exe. Tato kopie ji nespouští.",
        system_job_elsewhere: "Naplánovaná kontrola běžící jako SYSTEM místo toho používá strojového klienta pro všechny uživatele: %ProgramFiles%\\open-pact-client\\open-pact-client.exe, nainstalovaného správcem, IT nebo balíčkem MSI.",
        also_terminal: "Použít také v Terminálu",
        path_note: "Přidá složku do PATH. Můžete to přeskočit. Po instalaci otevřete nový Terminál.",
        install_continue: "Nainstalovat a pokračovat",
        install_runs: "zkopíruje přibalený nástroj a potom spustí",
        join_title: "Připojte se k firmě",
        invitation_label: "Pozvánka",
        continue_button: "Pokračovat",
        and_more: |count: usize| format!("a dalších {count}"),
        show_all: "Zobrazit vše",
        asks_to_check: |name: &str| format!("{name} žádá o kontrolu tohoto zařízení"),
        company_key: "Klíč firmy",
        key_matches: "odpovídá vaší pozvánce",
        key_differs: "neodpovídá vaší pozvánce",
        sent_to_company: |list: &str| format!("Firmě se odesílá: {list}."),
        cancel: "Zrušit",
        sign_and_join: "Podepsat a připojit",
        needs_admin_title: "Jsou potřeba práva správce",
        needs_admin_body: |tail: &str| {
            format!(
                "Připojení počítače s Windows potřebuje práva správce, aby se klíč zařízení uložil do TPM a naplánovaná úloha běžela jako SYSTEM. Nic se neodeslalo. Restartujte aplikaci jako správce s účtem, pod kterým se denně přihlašujete: připojení zapíše účet, který aplikaci spouští. Pokud Windows žádá heslo jiného člověka, obraťte se na IT. {tail}"
            )
        },
        paste_again: "Potom vložte pozvánku znovu.",
        restart_as_admin: "Restartovat jako správce",
        joining_title: "Připojování k firmě",
        closing_safe: "Zavření okna je bezpečné. Pro kontrolu uloženého stavu ho znovu otevřete.",
        device_code: |code: &str| format!("Kód zařízení {code}. Pošlete ho IT."),
        system_wait: "Automatické odesílání čeká na úlohu SYSTEM. Nainstalujte strojového klienta, nebo odeberte druhou úlohu, jak píše upozornění na této obrazovce. Potom stiskněte Nainstalovat úlohu.",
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
