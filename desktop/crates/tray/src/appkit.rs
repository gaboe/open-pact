//! The AppKit layer: the status item, its menu, the timer and the wake observer. Everything here
//! runs on the main thread. The rules that need no AppKit are in `open_pact_tray::run`.
#![allow(unsafe_code, reason = "AppKit FFI")]

use std::cell::RefCell;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

use block2::RcBlock;
use dispatch2::DispatchQueue;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, Bool, ProtocolObject};
use objc2::{
    AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel,
};
use objc2_app_kit::{
    NSAppearance, NSAppearanceNameAqua, NSAppearanceNameDarkAqua, NSApplication,
    NSApplicationActivationPolicy, NSImage, NSMenu, NSMenuDelegate, NSMenuItem, NSStatusBar,
    NSStatusItem, NSWorkspace, NSWorkspaceDidWakeNotification, NSWorkspaceOpenConfiguration,
};
use objc2_foundation::{
    NSArray, NSData, NSDate, NSNotification, NSObject, NSObjectProtocol, NSRect, NSSize, NSString,
    NSTimeZone, NSTimer, NSURL,
};
use open_pact_client::Session;
use open_pact_client::background::{self, State};
use open_pact_tray::model::{self, Check, Icon};
use open_pact_tray::run::{self, Args, FileId, Leave, Start};
use runner::lang::{self, MenuBar};
use time::{OffsetDateTime, UtcOffset};

/// How often the item reads the state again.
const REFRESH_SECS: f64 = 30.0;
/// The width that makes the status item as wide as its icon (`NSVariableStatusItemLength`).
const VARIABLE_LENGTH: f64 = -1.0;
/// The icon size in points; the PNG has twice the pixels.
const ICON_POINTS: f64 = 18.0;

/// The PNG of an icon for a light menu bar and for a dark one.
fn png(icon: Icon) -> (&'static [u8], &'static [u8]) {
    macro_rules! pair {
        ($name:literal) => {
            (
                include_bytes!(concat!(env!("OUT_DIR"), "/", $name, "-36.png")).as_slice(),
                include_bytes!(concat!(env!("OUT_DIR"), "/", $name, "-dark-36.png")).as_slice(),
            )
        };
    }
    match icon {
        Icon::Ok => pair!("menubar-ok"),
        Icon::Off => pair!("menubar-off"),
        Icon::Stale => pair!("menubar-stale"),
        Icon::Blocked => pair!("menubar-blocked"),
    }
}

fn icon_name(icon: Icon) -> &'static str {
    match icon {
        Icon::Ok => "ok",
        Icon::Off => "off",
        Icon::Stale => "stale",
        Icon::Blocked => "blocked",
    }
}

fn image_from(bytes: &[u8]) -> Option<Retained<NSImage>> {
    NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(bytes))
}

/// An image that draws the light or the dark PNG, by the appearance it is drawn in. The status
/// button draws it in the appearance of the menu bar, which can be dark while the system is light.
fn icon_image(icon: Icon) -> Option<Retained<NSImage>> {
    let (light, dark) = png(icon);
    let (light, dark) = (image_from(light)?, image_from(dark)?);
    let handler = RcBlock::new(move |rect: NSRect| -> Bool {
        let appearance = NSAppearance::currentDrawingAppearance();
        // SAFETY: the two names are constants of AppKit.
        let (aqua, dark_aqua) = unsafe { (NSAppearanceNameAqua, NSAppearanceNameDarkAqua) };
        let names = NSArray::from_slice(&[aqua, dark_aqua]);
        let is_dark = appearance
            .bestMatchFromAppearancesWithNames(&names)
            .is_some_and(|name| *name == *dark_aqua);
        (if is_dark { &dark } else { &light }).drawInRect(rect);
        Bool::YES
    });
    Some(NSImage::imageWithSize_flipped_drawingHandler(
        NSSize::new(ICON_POINTS, ICON_POINTS),
        false,
        &handler,
    ))
}

/// The menu and its items, in the order the owner sees them.
struct Items {
    menu: Retained<NSMenu>,
    state: Retained<NSMenuItem>,
    last_check: Retained<NSMenuItem>,
    check_now: Retained<NSMenuItem>,
    open_app: Retained<NSMenuItem>,
    hide: Retained<NSMenuItem>,
}

impl Items {
    fn new(mtm: MainThreadMarker) -> Self {
        let menu = NSMenu::new(mtm);
        menu.setAutoenablesItems(false);
        let item = |action: Option<objc2::runtime::Sel>| {
            // SAFETY: a title, an action selector that the target answers, and an empty key.
            unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    mtm.alloc(),
                    &NSString::new(),
                    action,
                    &NSString::new(),
                )
            }
        };
        let state = item(None);
        let last_check = item(None);
        let check_now = item(Some(sel!(checkNow:)));
        let open_app = item(Some(sel!(openApp:)));
        let hide = item(Some(sel!(hide:)));
        state.setEnabled(false);
        last_check.setEnabled(false);
        menu.addItem(&state);
        menu.addItem(&last_check);
        menu.addItem(&NSMenuItem::separatorItem(mtm));
        menu.addItem(&check_now);
        menu.addItem(&open_app);
        menu.addItem(&NSMenuItem::separatorItem(mtm));
        menu.addItem(&hide);
        Self {
            menu,
            state,
            last_check,
            check_now,
            open_app,
            hide,
        }
    }

    /// Writes `menu` into the items. `hide_text` replaces the title of Hide, for an error.
    fn show(&self, menu: &model::Menu, hide_text: Option<&str>) {
        let title = |item: &NSMenuItem, text: &str| item.setTitle(&NSString::from_str(text));
        title(&self.state, menu.state);
        title(&self.last_check, &menu.last_check);
        title(&self.check_now, menu.check_now);
        self.check_now.setEnabled(menu.check_enabled);
        title(&self.open_app, menu.open_app);
        title(&self.hide, hide_text.unwrap_or(menu.hide));
        self.hide.setEnabled(menu.hide_enabled);
    }
}

/// The offset of the system zone at `seconds`. It asks Foundation, because `time` refuses the
/// local offset once a process has several threads, and a tray runs across a summer time change.
fn zone_offset(seconds: i64) -> UtcOffset {
    NSTimeZone::resetSystemTimeZone();
    let date = NSDate::dateWithTimeIntervalSince1970(seconds as f64);
    let offset = NSTimeZone::systemTimeZone().secondsFromGMTForDate(&date);
    i32::try_from(offset)
        .ok()
        .and_then(|offset| UtcOffset::from_whole_seconds(offset).ok())
        .unwrap_or(UtcOffset::UTC)
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn settings_path() -> Option<PathBuf> {
    lang::settings_path()
}

/// What the item keeps between two refreshes.
struct Live {
    /// The state it showed last, for `with_wake_grace`.
    shown: State,
    woke_at: Option<i64>,
    check: Check,
    /// The reason that Hide failed, shown in its place until it works.
    hide_error: Option<String>,
}

struct Ivars {
    home: PathBuf,
    client: PathBuf,
    exe: PathBuf,
    exe_at_start: FileId,
    items: Items,
    icons: Vec<(Icon, Retained<NSImage>)>,
    item: RefCell<Option<Retained<NSStatusItem>>>,
    live: RefCell<Live>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "OpenPactTray"]
    #[ivars = Ivars]
    struct Tray;

    impl Tray {
        #[unsafe(method(tick:))]
        fn tick(&self, _timer: Option<&AnyObject>) {
            self.refresh();
        }

        #[unsafe(method(didWake:))]
        fn did_wake(&self, _note: &NSNotification) {
            self.ivars().live.borrow_mut().woke_at = Some(now());
            self.refresh();
        }

        #[unsafe(method(checkNow:))]
        fn check_now(&self, _sender: Option<&AnyObject>) {
            self.start_check();
        }

        #[unsafe(method(openApp:))]
        fn open_app(&self, _sender: Option<&AnyObject>) {
            self.open();
        }

        #[unsafe(method(hide:))]
        fn hide(&self, _sender: Option<&AnyObject>) {
            self.hide_icon();
        }
    }

    unsafe impl NSObjectProtocol for Tray {}

    unsafe impl NSMenuDelegate for Tray {
        #[unsafe(method(menuWillOpen:))]
        fn menu_will_open(&self, _menu: &NSMenu) {
            self.refresh();
        }
    }
);

thread_local! {
    /// The item, for the closure that a finished check queues on the main thread.
    static TRAY: RefCell<Option<Retained<Tray>>> = const { RefCell::new(None) };
}

impl Tray {
    fn new(
        mtm: MainThreadMarker,
        args: &Args,
        client: PathBuf,
        exe: PathBuf,
        exe_at_start: FileId,
    ) -> Retained<Self> {
        let icons = [Icon::Ok, Icon::Off, Icon::Stale, Icon::Blocked]
            .into_iter()
            .filter_map(|icon| icon_image(icon).map(|image| (icon, image)))
            .collect();
        let this = mtm.alloc::<Self>().set_ivars(Ivars {
            home: args.home.clone(),
            client,
            exe_at_start,
            exe,
            items: Items::new(mtm),
            icons,
            item: RefCell::new(None),
            live: RefCell::new(Live {
                shown: State::NotSetUp,
                woke_at: None,
                check: Check::Idle,
                hide_error: None,
            }),
        });
        // SAFETY: `init` of NSObject on a freshly allocated object with its ivars set.
        let this: Retained<Self> = unsafe { msg_send![super(this), init] };
        let items = &this.ivars().items;
        for item in [&items.check_now, &items.open_app, &items.hide] {
            // SAFETY: the target is the item, which the thread-local keeps alive.
            unsafe { item.setTarget(Some(&this)) };
        }
        items
            .menu
            .setDelegate(Some(ProtocolObject::from_ref(&*this)));
        this
    }

    /// Makes the status item, the timer and the wake observer.
    fn install(&self, mtm: MainThreadMarker) {
        let item = NSStatusBar::systemStatusBar().statusItemWithLength(VARIABLE_LENGTH);
        item.setMenu(Some(&self.ivars().items.menu));
        *self.ivars().item.borrow_mut() = Some(item);
        // SAFETY: the selectors are methods of this class; the timer lives in the run loop.
        unsafe {
            let timer = NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(
                REFRESH_SECS,
                self,
                sel!(tick:),
                None,
                true,
            );
            timer.setTolerance(REFRESH_SECS / 6.0);
            NSWorkspace::sharedWorkspace()
                .notificationCenter()
                .addObserver_selector_name_object(
                    self,
                    sel!(didWake:),
                    Some(NSWorkspaceDidWakeNotification),
                    None,
                );
        }
        let _ = mtm;
        self.refresh();
    }

    /// Leaves when the home or the program is gone or changed, but not while a check runs: the
    /// end of the check refreshes again. Otherwise reads the state again and shows it.
    fn refresh(&self) {
        let iv = self.ivars();
        let running = iv.live.borrow().check == Check::Running;
        let leave = run::leave(
            iv.home.is_dir(),
            iv.exe_at_start,
            run::file_id(&iv.exe),
            running,
        );
        match leave {
            Some(Leave::HomeGone) => {
                // The agent file goes first and the bootout ends this process, so nothing starts it
                // again. An error leaves the agent for the next start to remove.
                let _ = self.session().and_then(|session| remove_tray(&session));
                std::process::exit(0);
            }
            Some(Leave::ProgramChanged) => std::process::exit(0),
            None => {}
        }
        let at = now();
        let reading = background::background(&iv.home, at);
        let mut live = iv.live.borrow_mut();
        let state = background::with_wake_grace(reading.state, live.shown, live.woke_at, at);
        live.shown = state;
        let words = lang::start_language(settings_path().as_deref()).0.words();
        let offset = zone_offset(reading.last_check.unwrap_or(at));
        let menu = model::menu(words, state, reading.last_check, offset, live.check);
        iv.items.show(&menu, live.hide_error.as_deref());
        self.set_icon(model::look(state));
    }

    fn set_icon(&self, icon: Icon) {
        let iv = self.ivars();
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        let image = iv.icons.iter().find(|(known, _)| *known == icon);
        if let (Some(item), Some((_, image))) = (iv.item.borrow().as_ref(), image)
            && let Some(button) = item.button(mtm)
        {
            button.setImage(Some(image));
        }
    }

    fn session(&self) -> anyhow::Result<Session> {
        let iv = self.ivars();
        Session::open(Some(iv.home.clone()), iv.client.clone())
    }

    /// Runs `<client> --home <home> check` on a thread. Its exit code is not read: the state that
    /// the next refresh reads says what happened, and an exit code cannot tell a failed run from a
    /// blocked device. The tray makes no network call of its own; this is the owner's click.
    fn start_check(&self) {
        let iv = self.ivars();
        {
            let mut live = iv.live.borrow_mut();
            if live.check == Check::Running {
                return;
            }
            live.check = Check::Running;
        }
        self.refresh();
        let (client, home) = (iv.client.clone(), iv.home.clone());
        std::thread::spawn(move || {
            let _ = Command::new(client)
                .arg("--home")
                .arg(home)
                .arg("check")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            DispatchQueue::main().exec_async(|| {
                TRAY.with_borrow(|tray| {
                    if let Some(tray) = tray {
                        tray.ivars().live.borrow_mut().check = Check::Idle;
                        tray.refresh();
                    }
                });
            });
        });
    }

    /// Opens the app that holds this program. LaunchServices brings a running app to the front.
    fn open(&self) {
        let iv = self.ivars();
        let Some(app) = run::app_bundle(&iv.exe).and_then(|app| app.to_str()) else {
            return;
        };
        let url = NSURL::fileURLWithPath(&NSString::from_str(app));
        NSWorkspace::sharedWorkspace().openApplicationAtURL_configuration_completionHandler(
            &url,
            &NSWorkspaceOpenConfiguration::configuration(),
            None,
        );
    }

    /// Saves the choice, then removes the agent. A failed save stops here and shows its reason,
    /// so the agent stays while the choice is not saved.
    fn hide_icon(&self) {
        let words = lang::start_language(settings_path().as_deref()).0.words();
        let failed = if let Some(failure) =
            lang::save_menu_bar(settings_path().as_deref(), MenuBar::Hidden)
        {
            Some(failure.text(words))
        } else {
            self.session()
                .and_then(|session| remove_tray(&session))
                .err()
                .map(|error| error.to_string())
        };
        match failed {
            Some(reason) => {
                self.ivars().live.borrow_mut().hide_error = Some(reason);
                self.refresh();
            }
            // The bootout normally ended this process already.
            None => std::process::exit(0),
        }
    }
}

/// `Session::remove_tray` on a runtime of its own: the item has none. The removal waits for a
/// running check, so the hide never ends it.
fn remove_tray(session: &Session) -> anyhow::Result<bool> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?
        .block_on(session.remove_tray())
}

/// The application object, as an accessory: no Dock icon and no menu bar of its own.
fn application(mtm: MainThreadMarker) -> Retained<NSApplication> {
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    app
}

/// The entry point of the item. A start that shows nothing leaves before AppKit starts.
pub fn main(args: Args) -> ExitCode {
    let Some(mtm) = MainThreadMarker::new() else {
        eprintln!("open-pact-tray: not on the main thread");
        return ExitCode::from(1);
    };
    if args.dump_menu {
        return dump_menu(mtm, &args, &application(mtm));
    }
    let Some(client) = args.client.clone() else {
        return ExitCode::from(2);
    };
    let session = match Session::open(Some(args.home.clone()), client.clone()) {
        Ok(session) => session,
        Err(error) => {
            eprintln!("open-pact-tray: {error:#}");
            return ExitCode::from(1);
        }
    };
    let label = match session.tray_label() {
        Ok(label) => label,
        Err(error) => {
            eprintln!("open-pact-tray: {error:#}");
            return ExitCode::from(1);
        }
    };
    let service = std::env::var("XPC_SERVICE_NAME").ok();
    match run::start(
        service.as_deref(),
        &label,
        lang::start_menu_bar(settings_path().as_deref()),
    ) {
        Start::NotLaunchd => {
            eprintln!(
                "open-pact-tray runs only when launchd starts it (XPC_SERVICE_NAME={label}): open the app and use its menu bar switch"
            );
            ExitCode::from(2)
        }
        Start::Hidden => match remove_tray(&session) {
            Ok(_) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("open-pact-tray: {error:#}");
                ExitCode::from(1)
            }
        },
        Start::Run => {
            let Ok(exe) = std::env::current_exe() else {
                eprintln!("open-pact-tray: cannot find its own program");
                return ExitCode::from(1);
            };
            // A program that is gone at the start is a program that changed: leave, and launchd
            // does not start it again.
            let Some(exe_at_start) = run::file_id(&exe) else {
                eprintln!("open-pact-tray: its program is gone");
                return ExitCode::SUCCESS;
            };
            let app = application(mtm);
            let tray = Tray::new(mtm, &args, client, exe, exe_at_start);
            tray.install(mtm);
            TRAY.set(Some(tray));
            app.run();
            ExitCode::SUCCESS
        }
    }
}

/// Builds the real menu for the state of the home (or the one that `--state` names), reads each
/// item back and prints it as JSON. It makes no status item, so nothing shows on a screen.
fn dump_menu(mtm: MainThreadMarker, args: &Args, app: &NSApplication) -> ExitCode {
    let at = now();
    let reading = background::background(&args.home, at);
    let state = args.state.unwrap_or(reading.state);
    let words = lang::start_language(settings_path().as_deref()).0.words();
    let menu = model::menu(
        words,
        state,
        reading.last_check,
        zone_offset(reading.last_check.unwrap_or(at)),
        Check::Idle,
    );
    let items = Items::new(mtm);
    items.show(&menu, None);
    let rows: Vec<_> = items
        .menu
        .itemArray()
        .iter()
        .map(|item| {
            serde_json::json!({
                "title": item.title().to_string(),
                "enabled": item.isEnabled(),
                "separator": item.isSeparatorItem(),
                "action": item.action().map(|action| action.name().to_string_lossy().into_owned()),
            })
        })
        .collect();
    let policy = match app.activationPolicy() {
        NSApplicationActivationPolicy::Regular => "regular",
        NSApplicationActivationPolicy::Accessory => "accessory",
        _ => "prohibited",
    };
    let dump = serde_json::json!({
        "activation_policy": policy,
        "state": state,
        "icon": icon_name(model::look(state)),
        "items": rows,
    });
    println!("{dump}");
    ExitCode::SUCCESS
}
