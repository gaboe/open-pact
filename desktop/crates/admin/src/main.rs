#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]
#![cfg_attr(windows, windows_subsystem = "windows")]
#![deny(
    clippy::fn_params_excessive_bools,
    clippy::cast_possible_truncation,
    clippy::let_underscore_must_use
)]

mod devices;
mod form;
mod history;
mod look;
mod overview;
mod panel;
mod results;
mod words;

use crate::devices::TabStop;
use form::FormState;
use gpui::{prelude::*, *};
use gpui_component::{
    Disableable, Sizable,
    button::{Button, ButtonVariants},
    input::{EditorState, Input, InputEvent, InputState},
    resizable::{ResizableState, h_resizable, resizable_panel},
    select::{Select, SelectEvent, SelectState},
};
use gpui_kit_assets::IconName;
use results::ResultsView;
use runner::desktop::{CopyNote, StripCopy, copy_text};
use runner::{
    Runner,
    admin::{
        self, Admin, Device, Gateway, History, Invitation, Restore, Settings, WriteError, Written,
    },
    desktop::*,
    manifest, shell_line, shell_quote,
    text::*,
    update::UpdateState,
};
#[cfg(all(feature = "snapshot", target_os = "macos"))]
use std::path::PathBuf;
use std::time::Duration;

/// The title of the window, which a second process finds the first window by.
const ADMIN_TITLE: &str = "open-pact admin";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    Setup,
    Overview,
    Manifest,
    Devices,
    Results,
}

/// One enrolment of a device. A device that moved to a new manifest has several rows with one
/// code, so the pair names the row, not the device.
#[derive(Clone, PartialEq, Eq)]
struct DeviceKey {
    pseudonym: String,
    manifest_hash: String,
}

impl DeviceKey {
    fn of(device: &Device) -> Self {
        DeviceKey {
            pseudonym: device.pseudonym.clone(),
            manifest_hash: device.manifest_hash.clone(),
        }
    }
}

#[derive(Clone)]
enum Dialog {
    Apply,
    Restore(Restore, String),
    Revoke(Device),
    Approve(Device),
}

/// What the side panel of the Devices screen shows.
#[derive(Clone)]
enum Panel {
    /// The enrolment that was clicked. The overview is read for it each time the panel is drawn.
    Device(DeviceKey),
    Invitation(Option<Invitation>),
}

/// The control that gets the keyboard focus at the next draw.
enum FocusRequest {
    /// The panel that just opened: its first control.
    Panel,
    /// The note of a new invitation.
    InvitationNote,
    /// The control that opened the panel, by its name.
    Back(SharedString),
}

enum Operation {
    Setup(Settings),
    Refresh,
    Apply(String, String, String),
    Sync,
    PreviewRestore(Restore),
    Restore(Restore, String),
    Device(&'static str, String),
    Invite(String, String),
}

/// Whether a command runs in the window. A step does not start beside one.
#[derive(PartialEq, Eq)]
enum Activity {
    Busy,
    Idle,
}

/// Whether the draft is the manifest in force on the gateway.
#[derive(PartialEq, Eq)]
enum Draft {
    Active,
    Other,
}

/// Whether the manifest in force on the gateway changed since the last refresh.
#[derive(PartialEq, Eq)]
enum ActiveManifest {
    Changed,
    Unchanged,
}

/// What a refresh does with the draft and the inputs of the form.
#[derive(Debug, PartialEq, Eq)]
enum RefreshStep {
    /// Take the refreshed manifest as the draft and make the inputs again.
    Rebuild,
    /// Keep the draft and the inputs.
    Keep,
    /// Keep the draft and the inputs, and say that the gateway changed. The field holds unread text.
    Warn(String),
}

/// Unread input is never rebuilt away. The draft follows the gateway only when it is the active
/// manifest and no input holds unread text.
fn refresh_step(
    unread: Option<String>,
    draft: Draft,
    active_manifest: ActiveManifest,
) -> RefreshStep {
    match unread {
        Some(field) if active_manifest == ActiveManifest::Changed => RefreshStep::Warn(field),
        Some(_) => RefreshStep::Keep,
        None if draft == Draft::Active => RefreshStep::Rebuild,
        None => RefreshStep::Keep,
    }
}

struct Overview {
    gateway: Gateway,
    devices: Vec<Device>,
    deployment: serde_json::Value,
    /// How many results the Results screen lists for its default filter, when the gateway told.
    result_rows: Option<usize>,
}

enum Outcome {
    Setup(Settings, String, Overview, History),
    Refresh(Overview, String),
    Applied(Written, String, Option<History>, Option<String>),
    Synced(History),
    RestorePreview(Restore, String, String),
    WriteFailed(WriteError, Option<String>, Option<Gateway>),
    Device(Vec<Device>),
    Invitation(Invitation),
}

/// What kubectl answered for a list on the setup screen.
#[derive(Clone)]
enum Listing {
    Loading,
    /// Nothing to ask yet, for example no cluster is chosen.
    Idle,
    Listed(Vec<String>),
    Failed(String),
}

impl Listing {
    fn items(&self) -> Option<&Vec<String>> {
        match self {
            Self::Listed(list) if !list.is_empty() => Some(list),
            _ => None,
        }
    }
}

/// True when a step may not start: one runs, or an update of the app runs (its script and a step
/// of the window would race for the same files).
fn step_blocked(busy: Activity, update: &UpdateState) -> bool {
    busy == Activity::Busy || update.running()
}

/// The error line after a failed update was noted: the line that is shown stays, and the cause of
/// the failure goes beside it, so a notice that is shown does not hide why the update failed.
fn with_failure(shown: Option<String>, cause: String) -> String {
    match shown {
        None => cause,
        Some(shown) if shown.contains(&cause) => shown,
        Some(shown) => format!("{shown}\n{cause}"),
    }
}

/// Save may run only when the cluster and the namespace on screen are final. While kubectl lists,
/// the hidden text field would be saved.
fn can_save(contexts: &Listing, namespaces: &Listing, busy: Activity) -> bool {
    busy == Activity::Idle
        && !matches!(contexts, Listing::Loading)
        && !matches!(namespaces, Listing::Loading)
}

type Choice = Entity<SelectState<Vec<SharedString>>>;

struct AppView {
    admin: Admin,
    screen: Screen,
    dialog: Option<Dialog>,
    /// The side panel of the Devices screen.
    panel: Option<Panel>,
    /// The screen and the control that opened the panel. The app goes back to them when it closes.
    panel_back: Option<(Screen, SharedString)>,
    focus_request: Option<FocusRequest>,
    /// A fixed time (RFC 3339) that the times to fix count from. Only a snapshot sets it.
    clock: Option<String>,
    /// Time that a test adds to the clock, so that a deadline passes without a wait. The render and
    /// the deadline timer both read the time through `now`, so they never disagree.
    skew: time::Duration,
    /// The focus handles of the rows and the buttons that the panel gives the focus back to.
    handles: std::cell::RefCell<std::collections::HashMap<SharedString, FocusHandle>>,
    /// The names of the handles that the last frame drew. A handle of a row that is gone stays in
    /// `handles`, so only a drawn one may get the focus back.
    drawn: std::cell::RefCell<std::collections::HashSet<SharedString>>,
    /// The first row of the list that the last frame drew, for the focus when the row that opened
    /// the panel is gone.
    first_row: std::cell::RefCell<Option<SharedString>>,
    /// The one timer that draws the screens again when the next deadline passes, and that deadline.
    deadline_wake: Option<(time::OffsetDateTime, Task<()>)>,
    /// The timer fired and has not been replaced yet.
    deadline_due: bool,
    /// How often a deadline timer fired.
    deadline_wakes: usize,
    cluster: Choice,
    cluster_text: Entity<InputState>,
    namespace: Choice,
    namespace_text: Entity<InputState>,
    kubectl_input: Entity<InputState>,
    contexts: Listing,
    namespaces: Listing,
    /// Counts kubectl list requests, so a late answer for an old cluster is dropped.
    generation: u64,
    kubectl_loaded: String,
    setup_subscriptions: Vec<Subscription>,
    draft: String,
    editor: Entity<EditorState>,
    fv: FormState,
    editor_subscription: Option<Subscription>,
    active: String,
    history: Option<History>,
    form: bool,
    show_history: bool,
    overview: Option<Overview>,
    error: Option<String>,
    /// Why the last theme save failed. A save that works clears it, and the connection error is
    /// not touched by it.
    theme_error: Option<String>,
    /// The order of the background saves of the theme.
    theme_saves: runner::file_lock::Latest,
    /// The scroll of the sidebar. The theme choice scrolls into it when it gets the keyboard focus.
    sidebar_scroll: ScrollHandle,
    sidebar_zones: runner::desktop::FocusZones,
    status: Option<String>,
    busy: bool,
    terminal: bool,
    /// What the Copy button of the Terminal strip says after a click.
    copy_note: CopyNote,
    /// The width the user dragged the left menu to. It lives here, so page switches keep it.
    layout: Entity<ResizableState>,
    device_filter: String,
    change_note: Entity<InputState>,
    invitation_note: Entity<InputState>,
    ttl: String,
    update: UpdateState,
    results: ResultsView,
    /// Light, Dark or System, as the user chose it.
    theme: ThemeChoice,
    /// The appearance drop-down at the foot of the menu.
    theme_choice: Entity<runner::choice::Choice<ThemeChoice>>,
}

impl AppView {
    fn new(settings: Settings, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let cluster = cx.new(|cx| SelectState::new(Vec::<SharedString>::new(), None, window, cx));
        let namespace = cx.new(|cx| SelectState::new(Vec::<SharedString>::new(), None, window, cx));
        let cluster_text = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Cluster name")
                .default_value(settings.context.clone())
        });
        let namespace_text = cx.new(|cx| {
            InputState::new(window, cx).default_value(if settings.namespace.trim().is_empty() {
                "open-pact".to_owned()
            } else {
                settings.namespace.clone()
            })
        });
        let kubectl_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Empty searches PATH")
                .default_value(settings.kubectl.clone())
        });
        let setup_subscriptions = vec![
            cx.subscribe_in(
                &cluster,
                window,
                |this, _, event: &SelectEvent<Vec<SharedString>>, window, cx| {
                    let SelectEvent::Confirm(Some(context)) = event else {
                        return;
                    };
                    this.load_namespaces(context.to_string(), window, cx);
                },
            ),
            cx.subscribe_in(
                &kubectl_input,
                window,
                |this, input, event: &InputEvent, window, cx| {
                    if matches!(event, InputEvent::Blur | InputEvent::PressEnter { .. })
                        && input.read(cx).value().as_ref() != this.kubectl_loaded
                    {
                        this.load_contexts(window, cx);
                    }
                },
            ),
        ];
        let kubectl_loaded = settings.kubectl.clone();
        let editor = cx.new(|cx| EditorState::new(window, cx).language("toml"));
        let editor_subscription = cx.subscribe_in(
            &editor,
            window,
            |this, state, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) {
                    let value = state.read(cx).value().to_string();
                    if value != this.draft {
                        let before = std::mem::replace(&mut this.draft, value);
                        runner::manifest::sends_after_edit(
                            &before,
                            &this.draft,
                            &mut this.fv.sends_kept,
                            &mut this.fv.sends_seen,
                        );
                        this.show_draft(window, cx);
                        cx.notify();
                    }
                }
            },
        );
        let fv = FormState::new(window, cx);
        let results = ResultsView::new(window, cx);
        Self {
            admin: Admin::new(Runner::default(), settings.clone()),
            screen: Screen::Setup,
            dialog: None,
            panel: None,
            panel_back: None,
            drawn: Default::default(),
            first_row: Default::default(),
            deadline_wake: None,
            deadline_due: false,
            deadline_wakes: 0,
            focus_request: None,
            clock: None,
            skew: time::Duration::ZERO,
            handles: Default::default(),
            cluster,
            cluster_text,
            namespace,
            namespace_text,
            kubectl_input,
            contexts: Listing::Idle,
            namespaces: Listing::Idle,
            generation: 0,
            kubectl_loaded,
            setup_subscriptions,
            draft: String::new(),
            editor,
            fv,
            editor_subscription: Some(editor_subscription),
            active: String::new(),
            history: None,
            form: true,
            show_history: false,
            overview: None,
            error: None,
            theme_error: None,
            theme_saves: Default::default(),
            theme_choice: {
                let entity = cx.entity().downgrade();
                cx.new(|_| {
                    runner::choice::Choice::new(ThemeChoice::ALL.to_vec(), move |choice, _, cx| {
                        entity
                            .update(cx, |view, cx| view.set_theme(choice, cx))
                            .ok();
                    })
                    .stacked()
                })
            },
            sidebar_scroll: ScrollHandle::new(),
            sidebar_zones: Default::default(),
            status: None,
            busy: false,
            terminal: false,
            copy_note: CopyNote::default(),
            layout: cx.new(|_| ResizableState::default()),
            device_filter: "approved".into(),
            change_note: cx
                .new(|cx| InputState::new(window, cx).default_value("Update open-pact manifest")),
            invitation_note: cx.new(|cx| InputState::new(window, cx).placeholder("Note for you")),
            ttl: "72h".into(),
            update: UpdateState::None,
            results,
            theme: settings.theme,
        }
    }

    /// Shows and saves the theme. The file keeps its other settings. A save that fails keeps the
    /// theme for this run, and its own error line says why. A save that works clears only that line:
    /// a connection error stays until the next operation replaces it.
    fn set_theme(&mut self, choice: ThemeChoice, cx: &mut Context<Self>) {
        self.theme = choice;
        set_theme(choice, cx);
        // The save waits for the settings lock on the background, so the click returns at once.
        let saves = self.theme_saves.clone();
        let number = saves.next();
        cx.spawn(async move |this, cx| {
            let saved = cx
                .background_executor()
                .spawn(async move { saves.run(number, || Settings::save_theme(choice)) })
                .await;
            // A save that a newer choice replaced says nothing: the newer one reports. A result that
            // arrives after a newer choice was made says nothing either.
            let Some(saved) = saved else { return };
            this.update(cx, |view, cx| {
                if !view.theme_saves.is_latest(number) {
                    return;
                }
                view.theme_saved(saved);
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    fn theme_saved(&mut self, saved: Result<(), String>) {
        self.theme_error = saved
            .err()
            .map(|error| (words::ADMIN.theme.save_failed)(&error));
    }

    /// The kubectl program from the field, as saved settings would use it.
    fn kubectl_program(&self, cx: &App) -> std::path::PathBuf {
        Settings {
            kubectl: self.kubectl_input.read(cx).value().to_string(),
            ..Settings::default()
        }
        .kubectl_program()
    }

    /// Asks kubectl for the clusters, then for the namespaces of the one that is selected.
    fn load_contexts(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.generation += 1;
        let generation = self.generation;
        self.contexts = Listing::Loading;
        self.namespaces = Listing::Idle;
        self.kubectl_loaded = self.kubectl_input.read(cx).value().to_string();
        let runner = self.admin.runner.clone();
        let kubectl = self.kubectl_program(cx);
        let saved = self.admin.settings.context.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    let contexts = admin::list_contexts(&runner, &kubectl)?;
                    let current = if contexts.is_empty() {
                        None
                    } else {
                        admin::current_context(&runner, &kubectl)
                    };
                    Ok::<_, String>((contexts, current))
                })
                .await;
            // The entity may be gone (its window closed); then there is nothing to update.
            this.update_in(cx, |this, window, cx| {
                if this.generation != generation {
                    return;
                }
                match result {
                    Ok((contexts, current)) if !contexts.is_empty() => {
                        let picked = admin::pick_context(&saved, &contexts, current.as_deref());
                        this.show_contexts(contexts, picked.clone(), window, cx);
                        if let Some(context) = picked {
                            this.load_namespaces(context, window, cx);
                        }
                    }
                    Ok(_) => this.contexts = Listing::Listed(Vec::new()),
                    Err(error) => this.contexts = Listing::Failed(error),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    /// Asks kubectl for the namespaces of one cluster. The text field stays when kubectl cannot list.
    fn load_namespaces(&mut self, context: String, window: &mut Window, cx: &mut Context<Self>) {
        self.generation += 1;
        let generation = self.generation;
        self.namespaces = Listing::Loading;
        let runner = self.admin.runner.clone();
        let kubectl = self.kubectl_program(cx);
        let saved = self.admin.settings.namespace.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { admin::list_namespaces(&runner, &kubectl, &context) })
                .await;
            // The entity may be gone (its window closed); then there is nothing to update.
            this.update_in(cx, |this, window, cx| {
                if this.generation != generation {
                    return;
                }
                match result {
                    Ok(list) => this.show_namespaces(list, &saved, window, cx),
                    Err(error) => this.namespaces = Listing::Failed(error),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    fn show_contexts(
        &mut self,
        contexts: Vec<String>,
        picked: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let items: Vec<SharedString> = contexts.iter().cloned().map(Into::into).collect();
        self.cluster.update(cx, |state, cx| {
            state.set_items(items, window, cx);
            match picked {
                Some(name) => state.set_selected_value(&SharedString::from(name), window, cx),
                None => state.set_selected_index(None, window, cx),
            }
        });
        self.contexts = Listing::Listed(contexts);
    }

    fn show_namespaces(
        &mut self,
        namespaces: Vec<String>,
        saved: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let picked = admin::pick_namespace(saved, &namespaces);
        let items: Vec<SharedString> = namespaces.iter().cloned().map(Into::into).collect();
        self.namespace.update(cx, |state, cx| {
            state.set_items(items, window, cx);
            match picked {
                Some(name) => state.set_selected_value(&SharedString::from(name), window, cx),
                None => state.set_selected_index(None, window, cx),
            }
        });
        self.namespaces = Listing::Listed(namespaces);
    }

    /// The settings the user chose: the dropdown values, or the text fields when kubectl gave no list.
    fn chosen(&self, cx: &App) -> Settings {
        let text = |input: &Entity<InputState>| input.read(cx).value().trim().to_owned();
        let selected = |choice: &Choice| {
            choice
                .read(cx)
                .selected_value()
                .map(ToString::to_string)
                .unwrap_or_default()
        };
        Settings {
            context: if self.contexts.items().is_some() {
                selected(&self.cluster)
            } else {
                text(&self.cluster_text)
            },
            namespace: if self.namespaces.items().is_some() {
                selected(&self.namespace)
            } else {
                text(&self.namespace_text)
            },
            kubectl: text(&self.kubectl_input),
            theme: self.theme,
        }
    }

    /// A saved connection answered: the app now talks to that gateway. Whatever the side panel
    /// showed, an invitation of the old gateway included, belongs to the old one and closes.
    fn setup_done(
        &mut self,
        settings: Settings,
        active: String,
        overview: Overview,
        history: History,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.admin.use_settings(settings);
        self.active = active.clone();
        self.replace_draft(active);
        self.overview = Some(overview);
        self.drop_panel();
        self.forget_results_gateway(window, cx);
        let skipped = history.warnings.len();
        self.history = Some(history);
        self.show_draft(window, cx);
        self.build_form(window, cx);
        self.screen = Screen::Overview;
        self.status = (skipped > 0)
            .then(|| format!("Skipped {skipped} backup file(s). See Manifest, then History."));
    }

    /// Whether a command runs. A step and the save button ask this.
    fn activity(&self) -> Activity {
        if self.busy {
            Activity::Busy
        } else {
            Activity::Idle
        }
    }

    fn run(&mut self, operation: Operation, window: &mut Window, cx: &mut Context<Self>) {
        if step_blocked(self.activity(), &self.update) {
            return;
        }
        self.busy = true;
        self.error = None;
        self.status = Some("Working...".into());
        let mut admin = self.admin.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx.background_executor().spawn(async move {
                fn overview(admin: &Admin) -> Result<Overview, String> {
                    Ok(Overview { gateway: admin.gateway()?, devices: admin.devices()?, deployment: admin.deployment()?, result_rows: admin.result_rows(runner::results::now()) })
                }
                fn applied(admin: &Admin, written: Written) -> Result<Outcome, WriteError> {
                    // The gateway confirmed this write, so a failure from here on is not an unconfirmed write.
                    let active = admin.manifest(None).map_err(|error| WriteError::AfterWrite(format!("The manifest was saved, but reloading it failed ({error}). Refresh before you continue.")))?;
                    if admin::hash(&active) != written.hash { return Err(WriteError::AfterWrite("The manifest was saved, then another manifest became active. Reload and review the current manifest.".into())); }
                    // The write is confirmed. A failed history sync must not turn it into an unconfirmed write.
                    let (history, sync_problem) = match admin.sync() {
                        Ok(history) => (Some(history), None),
                        Err(error) => (None, Some(format!("The manifest was saved, but the history sync failed: {error}"))),
                    };
                    let notice = match (&written.overwritten, sync_problem) {
                        (Some(previous), problem) => Some([Some(format!("Another admin's manifest {previous} was active when you applied and is now replaced. It stays in the server history. Check History.")), problem].into_iter().flatten().collect::<Vec<_>>().join(" ")),
                        (None, problem) => problem,
                    };
                    Ok(Outcome::Applied(written, active, history, notice))
                }
                fn written(admin: &Admin, result: Result<Written, WriteError>) -> Result<Outcome, String> {
                    match result.and_then(|written| applied(admin, written)) {
                        Ok(outcome) => Ok(outcome),
                        Err(error) => Ok(Outcome::WriteFailed(error, admin.manifest(None).ok(), admin.gateway().ok())),
                    }
                }
                match operation {
                    Operation::Setup(settings) => {
                        if settings.context.trim().is_empty() || settings.namespace.trim().is_empty() {
                            return Err("Choose a cluster and a namespace.".into());
                        }
                        admin.use_settings(settings.clone());
                        let active = admin.manifest(None)?;
                        manifest::Form::parse(&active)?;
                        let overview = overview(&admin)?;
                        let history = admin.sync()?;
                        settings.save()?;
                        Ok(Outcome::Setup(settings, active, overview, history))
                    }
                    Operation::Refresh => Ok(Outcome::Refresh(overview(&admin)?, admin.manifest(None)?)),
                    Operation::Sync => admin.sync().map(Outcome::Synced),
                    Operation::PreviewRestore(restore) => {
                        let text = admin.restore_text(&restore)?;
                        let active = admin.manifest(None)?;
                        Ok(Outcome::RestorePreview(restore, text, active))
                    }
                    Operation::Apply(text, note, reviewed) => {
                        written(&admin, admin.apply(&text, &note, &reviewed, Duration::from_secs(60)))
                    }
                    Operation::Restore(restore, reviewed) => {
                        written(&admin, admin.restore(&restore, &reviewed, Duration::from_secs(60)))
                    }
                    Operation::Device(action, device) => { admin.device_action(action, &device)?; admin.devices().map(Outcome::Device) }
                    Operation::Invite(ttl, note) => admin.invite(&ttl, &note).map(Outcome::Invitation),
                }
            }).await;
            // The entity may be gone (its window closed); then there is nothing to update.
            this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(Outcome::Setup(settings, active, overview, history)) => {
                        this.setup_done(settings, active, overview, history, window, cx);
                    }
                    Ok(Outcome::Refresh(overview, active)) => {
                        match refresh_step(
                            this.unread_field(),
                            if this.draft == this.active { Draft::Active } else { Draft::Other },
                            if this.active != active { ActiveManifest::Changed } else { ActiveManifest::Unchanged },
                        ) {
                            RefreshStep::Rebuild => {
                                let edit = (this.active == active).then(|| this.fv.description_edit.take()).flatten();
                                this.replace_draft(active.clone());
                                this.fv.description_edit = edit;
                                this.show_draft(window, cx);
                                this.build_form(window, cx);
                            }
                            RefreshStep::Keep => {}
                            RefreshStep::Warn(field) => {
                                this.error = Some(format!("The manifest on the gateway changed. Fix {field} or discard your edits, then refresh again."));
                            }
                        }
                        this.active = active; this.overview = Some(overview); this.close_gone_panel(cx); this.status = Some("Gateway and active manifest refreshed.".into());
                    }
                    Ok(Outcome::WriteFailed(error, stored, gateway)) => {
                        this.dialog = None;
                        this.error = Some(error.to_string());
                        this.status = Some(match stored {
                            Some(stored) => { let hash = admin::hash(&stored); this.active = stored; format!("Reloaded stored manifest {hash}. Your draft is retained. Review it before retrying.") }
                            None => "Could not reload the stored manifest. Refresh before retrying.".into(),
                        });
                        if let (Some(overview), Some(gateway)) = (&mut this.overview, gateway) { overview.gateway = gateway; }
                    }
                    Ok(Outcome::Synced(history)) => { this.history = Some(history); this.status = Some("Manifest history synced.".into()); }
                    Ok(Outcome::RestorePreview(restore, text, active)) => {
                        this.active = active; this.dialog = Some(Dialog::Restore(restore, text)); this.status = None;
                    }
                    Ok(Outcome::Applied(written, active, history, notice)) => {
                        let hash = written.hash;
                        this.active = active.clone(); this.replace_draft(active); this.dialog = None;
                        if history.is_some() { this.history = history; }
                        this.error = notice;
                        this.show_draft(window, cx);
                        this.build_form(window, cx);
                        if let Some(overview) = &mut this.overview { overview.gateway.manifest_hash = hash.clone(); }
                        this.status = Some("Saved. The gateway loads it within 10 seconds.".into());
                    }
                    Ok(Outcome::Device(devices)) => {
                        this.dialog = None;
                        if let Some(overview) = &mut this.overview { overview.devices = devices; }
                        this.status = Some("Device list refreshed.".into());
                    }
                    Ok(Outcome::Invitation(invitation)) => this.show_invitation(invitation),
                    Err(error) => { this.error = Some(error); this.status = None; }
                }
                cx.notify();
            })
            .ok();
        }).detach();
        cx.notify();
    }

    fn setup_screen(&self, cx: &Context<Self>) -> Div {
        let muted = |text: String| note(text).text_size(px(12.));
        let cluster = match &self.contexts {
            Listing::Listed(list) if !list.is_empty() => Select::new(&self.cluster)
                .placeholder("Choose a cluster")
                .into_any_element(),
            Listing::Loading => muted("Reading kubectl contexts...".into()).into_any_element(),
            _ => Input::new(&self.cluster_text).into_any_element(),
        };
        let cluster_line = match &self.contexts {
            Listing::Listed(list) if list.is_empty() => {
                Some("No kubectl contexts found. Log in to your cluster first.".to_owned())
            }
            Listing::Failed(error) => Some(admin::short_error(error)),
            _ => None,
        };
        let namespace = match &self.namespaces {
            Listing::Listed(list) if !list.is_empty() => Select::new(&self.namespace)
                .placeholder("Choose a namespace")
                .into_any_element(),
            Listing::Loading => muted("Reading namespaces...".into()).into_any_element(),
            _ => Input::new(&self.namespace_text).into_any_element(),
        };
        let namespace_line = match &self.namespaces {
            Listing::Failed(error) => Some(admin::short_error(error)),
            _ => None,
        };
        let open_label = if cfg!(target_os = "macos") {
            "Open in Finder"
        } else if cfg!(windows) {
            "Open in Explorer"
        } else {
            "Open folder"
        };
        let mut view = column().max_w(px(640.)).gap(px(14.)).child(title("Where is your gateway?"))
            .child(div().text_color(rgb(pal().ink_2)).child("The admin app uses your kubectl access. It saves a local backup before each manifest change and syncs the server history."))
            .child(column().gap_1p5().child(label("Cluster")).child(cluster).when_some(cluster_line, |field, line| field.child(muted(line))))
            .child(column().gap_1p5().child(label("Namespace")).child(namespace).when_some(namespace_line, |field, line| field.child(muted(line))))
            .child(column().gap_1p5().child(label("kubectl path (optional)")).child(Input::new(&self.kubectl_input)));
        if self.overview.is_some() {
            let folder = self.admin.backup_dir();
            view = view.child(
                column()
                    .gap_1p5()
                    .child(label("Local backup folder"))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .font_family(mono())
                                    .text_size(px(12.))
                                    .text_color(rgb(pal().ink_2))
                                    .child(folder.display().to_string()),
                            )
                            .child(
                                Button::new("open-backup-folder")
                                    .label(open_label)
                                    .small()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Err(error) =
                                            runner::open_folder(&this.admin.backup_dir())
                                        {
                                            this.error = Some(error);
                                        }
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(muted(
                        "The app keeps backups here, one folder for each cluster and namespace."
                            .into(),
                    )),
            );
        }
        view.child(actions()
                .child(Button::new("reload-kube").label("Reload from kubectl").ghost().small().disabled(self.busy).on_click(cx.listener(|this, _, window, cx| this.load_contexts(window, cx))))
                .child(Button::new("save").label("Save and open").primary().disabled(!can_save(&self.contexts, &self.namespaces, self.activity())).on_click(cx.listener(|this, _, window, cx| {
                    let settings = this.chosen(cx);
                    this.run(Operation::Setup(settings), window, cx);
                }))))
            .child(column().gap_1()
                .child(runs("lists clusters with", "kubectl config get-contexts -o name"))
                .child(runs("and namespaces with", "kubectl get namespaces -o name --context <cluster>"))
                .child(runs("saving runs", "kubectl exec deploy/open-pact-gateway -- open-pact-gateway status --json"))
                .child(runs("and", "kubectl exec deploy/open-pact-gateway -- open-pact-gateway manifest history --json")))
    }

    fn dialog(&self, dialog: Dialog, cx: &Context<Self>) -> Div {
        let heading = |text: &'static str| {
            div()
                .text_size(px(19.))
                .font_weight(FontWeight::SEMIBOLD)
                .child(text)
        };
        let close = Button::new("cancel")
            .label("Close")
            .disabled(self.busy)
            .on_click(cx.listener(|this, _, _, cx| {
                this.dialog = None;
                cx.notify();
            }));
        let mut view = column().gap(px(14.));
        match dialog {
            Dialog::Apply => {
                view = view.child(heading("Apply these manifest changes?"))
                    .child(diff_view(&manifest::diff(&self.active, &self.draft)))
                    .child(note("Devices must sign the new manifest. Until they do, their results are refused."))
                    .child(column().gap_1p5().child(label("Change note")).child(Input::new(&self.change_note)))
                    .child(note(format!("Saves the active TOML in {} first.", self.admin.backup_dir().display())))
                    .child(runs("runs", shell_line(&["kubectl", "exec", "-i", "deploy/open-pact-gateway", "--", "open-pact-gateway", "manifest", "set", &format!("--note={}", self.change_note.read(cx).value()), "--json"])))
                    .child(actions().child(close.label("Cancel")).child(Button::new("apply").label("Apply manifest").primary().disabled(!self.review_open()).on_click(cx.listener(|this, _, window, cx| {
                        if this.review_open() {
                            this.run(Operation::Apply(this.draft.clone(), this.change_note.read(cx).value().to_string(), admin::hash(&this.active)), window, cx);
                        }
                    }))));
            }
            Dialog::Restore(restore, text) => {
                let selected = restore.clone();
                view = view.child(heading("Restore this manifest?"))
                    .child(diff_view(&manifest::diff(&self.active, &text)))
                    .child(note("Devices must sign the restored manifest before sending results. The current active manifest is backed up first."))
                    .child(match &restore {
                        Restore::Server(version) => runs("runs", format!("kubectl exec deploy/open-pact-gateway -- open-pact-gateway manifest activate {} --json", version.version)),
                        Restore::Local(backup) => runs("restores", backup.path.display().to_string()),
                    })
                    .when(matches!(restore, Restore::Local(_)), |view| view.child(note(format!("Activates its server version if present; otherwise pipes this file to manifest set {} --json.", shell_quote(&format!("--note={}", admin::restore_note(&restore)))))))
                    .child(actions().child(close.label("Cancel")).child(Button::new("restore-confirm").label("Restore").primary().disabled(self.busy).on_click(cx.listener(move |this, _, window, cx| {
                        this.run(Operation::Restore(selected.clone(), admin::hash(&this.active)), window, cx);
                    }))));
            }
            Dialog::Revoke(device) | Dialog::Approve(device) => {
                let revoke = device.state == "approved";
                let action = if revoke { "revoke" } else { "approve" };
                let target = if revoke {
                    device.pseudonym.clone()
                } else {
                    device.code.clone()
                };
                let command = format!(
                    "kubectl {}",
                    shell_line(&self.admin.gateway_args(&["devices", action, &target]))
                );
                let confirm = Button::new("device-action")
                    .label(if revoke { "Revoke" } else { "Approve" })
                    .disabled(self.busy)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.run(Operation::Device(action, target.clone()), window, cx);
                    }));
                view = view
                    .child(heading(if revoke {
                        "Remove this device?"
                    } else {
                        "Approve this device?"
                    }))
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(device.note))
                    .child(if revoke {
                        "This is final. The device cannot be approved again."
                    } else {
                        "The device will be allowed to send results."
                    })
                    .child(runs("runs", command))
                    .child(actions().child(close.label("Cancel")).child(if revoke {
                        confirm.danger()
                    } else {
                        confirm.primary()
                    }));
            }
        }
        div()
            .w(px(520.))
            .rounded(px(12.))
            .border_1()
            .border_color(rgb(pal().rule))
            .bg(rgb(pal().surface))
            .shadow_lg()
            .child(
                div()
                    .id("dialog-scroll")
                    .max_h(px(650.))
                    .overflow_y_scroll()
                    .p(px(24.))
                    .child(view),
            )
    }
}

/// Whether a device is inactive: approved, and inactive under its manifest's threshold.
fn is_inactive(device: &Device) -> bool {
    device.state == "approved" && device.standing.as_deref() == Some("inactive")
}

/// The standing of a device as the detail names it. The four values are those of `claims list`.
fn standing_label(standing: Option<&str>) -> &'static str {
    standing
        .and_then(runner::fleet::Standing::parse)
        .map_or("–", |standing| {
            runner::fleet::label(&words::ADMIN, standing)
        })
}

/// Whether a device belongs to the tab `tab`: a state, or `inactive`.
/// The enrolment with this key in the overview, if it is still listed.
fn listed_device<'a>(devices: &'a [Device], key: &DeviceKey) -> Option<&'a Device> {
    devices.iter().find(|device| DeviceKey::of(device) == *key)
}

/// The state of a device as the detail dialog names it. Only an approved device can be inactive.
fn device_state_label(device: &Device) -> String {
    let state = match device.state.as_str() {
        "pending" => "Waiting",
        "approved" => "Approved",
        _ => "Revoked",
    };
    if device.state == "approved" && device.standing.as_deref() == Some("inactive") {
        format!("{state} · Inactive")
    } else {
        state.to_owned()
    }
}

fn in_tab(device: &Device, tab: &str) -> bool {
    if tab == "inactive" {
        is_inactive(device)
    } else {
        device.state == tab
    }
}

/// The rows of the device detail in the order the dialog shows them: a label and the lines of its
/// value. The panel draws these rows under the card of each failing control. "Reasons" is a row
/// only when the device has something to show.
fn device_detail_rows(device: &runner::admin::Device) -> Vec<(&'static str, Vec<String>)> {
    let reasons: Vec<String> = device
        .last_reasons
        .as_ref()
        .and_then(|value| value.as_array())
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    item.as_str()
                        .map_or_else(|| item.to_string(), str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();
    let time = |stamp: Option<&str>, missing: &str| {
        stamp.map_or_else(
            || missing.to_owned(),
            |text| readable_local(&runner::words::EN, text),
        )
    };
    let mut rows = vec![
        ("State", vec![device_state_label(device)]),
        (
            "Enrolled",
            vec![readable_local(&runner::words::EN, &device.enrolled_at)],
        ),
        (
            "Last report",
            vec![time(device.last_claim_at.as_deref(), "Never")],
        ),
        (
            "Result",
            vec![result_text(device.last_result.as_ref()).to_string()],
        ),
        (
            "Standing",
            vec![standing_label(device.standing.as_deref()).to_owned()],
        ),
    ];
    if !reasons.is_empty() {
        rows.push(("Reasons", reasons));
    }
    rows.push((
        "Access until",
        vec![time(device.access_until.as_deref(), "–")],
    ));
    rows
}

fn diff_view(diff: &str) -> Stateful<Div> {
    div()
        .id("diff")
        .max_h(px(260.))
        .overflow_y_scroll()
        .py(px(10.))
        .rounded(px(10.))
        .border_1()
        .border_color(rgb(pal().rule))
        .bg(rgb(pal().panel))
        .font_family(mono())
        .text_size(px(12.5))
        .children(diff.lines().map(|line| {
            let (background, color) = if line.starts_with('+') && !line.starts_with("+++") {
                (pal().good_row, pal().ink)
            } else if line.starts_with('-') && !line.starts_with("---") {
                (pal().bad_row, pal().ink)
            } else if line.starts_with("@@") || line.starts_with("+++") || line.starts_with("---") {
                (pal().panel, pal().muted)
            } else {
                (pal().panel, pal().ink_2)
            };
            div()
                .px(px(12.))
                .bg(rgb(background))
                .text_color(rgb(color))
                .child(if line.is_empty() {
                    " ".to_owned()
                } else {
                    line.to_owned()
                })
        }))
}

impl AppView {
    /// The cluster and namespace this app reads, with the refresh button. The dot turns green once
    /// the cluster answered.
    fn connection(&self, cx: &Context<Self>) -> Div {
        let settings = &self.admin.settings;
        let tone = if self.overview.is_some() {
            Tone::Good
        } else {
            Tone::Idle
        };
        let (_, dot, _) = tone_colors(tone);
        let line = |text: String, color: u32, size: f32| {
            div()
                .min_w_0()
                .overflow_hidden()
                .text_ellipsis()
                .whitespace_nowrap()
                .text_size(px(size))
                .text_color(rgb(color))
                .child(text)
        };
        div()
            .flex()
            .items_start()
            .gap(px(8.))
            .pl(px(6.))
            .pt(px(12.))
            .border_t_1()
            .border_color(rgb(pal().rule))
            .child(
                div()
                    .flex_none()
                    .mt(px(5.))
                    .size(px(7.))
                    .rounded_full()
                    .bg(rgb(dot)),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .gap(px(1.))
                    .child(
                        line(settings.context.clone(), pal().ink, 12.5)
                            .font_weight(FontWeight::MEDIUM),
                    )
                    .child(line(settings.namespace.clone(), pal().muted, 12.)),
            )
            // The sidebar scrolls to the button too, so Tab never leaves it below the edge.
            .child(runner::desktop::in_view(
                &self.sidebar_zones,
                &self.sidebar_scroll,
                "reconnect",
                Button::new("refresh")
                    .icon(gpui_kit_assets::IconName::RefreshCw)
                    .ghost()
                    .xsmall()
                    .tooltip(format!(
                        "Refresh from {} / {}",
                        settings.context, settings.namespace
                    ))
                    .disabled(self.busy || self.overview.is_none())
                    .on_click(
                        cx.listener(|this, _, window, cx| this.run(Operation::Refresh, window, cx)),
                    ),
                cx,
            ))
    }
}

impl AppView {
    /// Gives the keyboard focus to what the last change asked for. The panel that just opened
    /// takes the focus as a container, and the next frame moves it to the first control inside.
    fn give_focus(&mut self, request: FocusRequest, window: &mut Window, cx: &mut Context<Self>) {
        match request {
            FocusRequest::Panel => {
                let panel = self.handle("panel", TabStop::Skip, cx);
                window.focus(&panel, cx);
                window.on_next_frame(|window, cx| window.focus_next(cx));
            }
            FocusRequest::InvitationNote => {
                let note = self.invitation_note.read(cx).focus_handle(cx);
                window.focus(&note, cx);
            }
            FocusRequest::Back(name) => {
                // The control that opened the panel, when the frame drew it; else the first row of
                // the list that is on screen.
                let name = if self.drawn.borrow().contains(&name) {
                    Some(name)
                } else {
                    self.first_row.borrow().clone()
                };
                let handle = name.and_then(|name| {
                    let handle = self.handles.borrow().get(&name).cloned();
                    handle.map(|handle| (name, handle))
                });
                if let Some((name, handle)) = handle {
                    window.focus(&handle, cx);
                    // A button sits inside its wrapper: the next control is the button itself.
                    if name == "invite" || name == "copy-invitation" {
                        window.on_next_frame(|window, cx| window.focus_next(cx));
                    }
                }
            }
        }
    }
}

impl AppView {
    /// The time that the times to fix count from: the fixed clock of a snapshot, else now, plus the
    /// skew of a test.
    fn now(&self) -> time::OffsetDateTime {
        runner::fleet::clock(self.clock.as_deref()) + self.skew
    }

    /// Draws the screens again when the next deadline of a failing control passes, so that a time
    /// to fix that ends reads as over without a click. One timer is set, for that deadline or for a
    /// quarter of an hour, whichever is sooner, because a sleeping computer stops the timer. A fixed
    /// clock, which only a snapshot sets, has no next deadline.
    fn wake_at_next_deadline(&mut self, cx: &mut Context<Self>) {
        if self.clock.is_some() {
            return;
        }
        let now = self.now();
        let next = self
            .overview
            .as_ref()
            .and_then(|overview| runner::fleet::next_deadline(&overview.devices, now));
        let due = std::mem::take(&mut self.deadline_due);
        if !due && self.deadline_wake.as_ref().map(|(at, _)| *at) == next {
            return;
        }
        self.deadline_wake = next.map(|at| {
            let wait = Duration::try_from(at - now)
                .unwrap_or_default()
                .min(Duration::from_secs(15 * 60))
                + Duration::from_millis(500);
            let task = cx.spawn(async move |this, cx| {
                cx.background_executor().timer(wait).await;
                // The entity may be gone (its window closed); then there is nothing to update.
                this.update(cx, |this, cx| {
                    this.deadline_due = true;
                    this.deadline_wakes += 1;
                    cx.notify();
                })
                .ok();
            });
            (at, task)
        });
    }
}

impl Render for AppView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let _ = (
            &self.editor_subscription,
            &self.setup_subscriptions,
            &self.results.subscriptions,
        );
        self.drawn.borrow_mut().clear();
        *self.first_row.borrow_mut() = None;
        self.wake_at_next_deadline(cx);
        let content = match self.screen {
            Screen::Setup => self.setup_screen(cx),
            Screen::Overview => self.overview_screen(cx),
            Screen::Manifest if self.show_history => self.manifest_history(cx),
            Screen::Manifest => self.manifest_editor(cx),
            Screen::Devices => self.devices_screen(cx),
            Screen::Results => self.results_screen(cx),
        };
        let wide = self.screen == Screen::Results
            || (self.screen == Screen::Manifest && !self.show_history)
            || (self.screen == Screen::Devices && self.panel.is_some());
        // The title bar call of Windows cannot show its failure without a console.
        if let Some(failure) = runner::desktop::take_frame_failure() {
            self.admin.runner.note("Title bar colour", &failure);
        }
        let sidebar = div()
            .id("admin-sidebar")
            // A short window scrolls the menu, so the theme choice never covers the terminal.
            .overflow_y_scroll()
            .track_scroll(&self.sidebar_scroll)
            .flex()
            .flex_col()
            .size_full()
            .gap_0p5()
            .px(px(10.))
            .py_4()
            .bg(rgb(pal().side))
            .border_r_1()
            .border_color(rgb(pal().rule))
            .children(
                [
                    (Screen::Overview, "Overview", IconName::LayoutDashboard),
                    (Screen::Manifest, "Manifest", IconName::FileText),
                    (Screen::Devices, "Devices", IconName::HardDrive),
                    (Screen::Results, "Results", IconName::CircleCheck),
                    (Screen::Setup, "Settings", IconName::Settings),
                ]
                .into_iter()
                .enumerate()
                .map(|(i, (screen, name, icon))| {
                    nav_item_with_icon(("nav", i), Some(icon), name, self.screen == screen)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            if this.busy || (screen != Screen::Setup && this.overview.is_none()) {
                                return;
                            }
                            if screen == Screen::Results {
                                this.open_results(window, cx);
                                return;
                            }
                            this.screen = screen;
                            cx.notify();
                        }))
                }),
            )
            .child(div().flex_1())
            // Fixed in the menu, which never scrolls, so the keyboard always reaches it in view.
            .child(
                column()
                    .gap_1p5()
                    .px(px(6.))
                    .pb_3()
                    .child({
                        let (theme, w) = (self.theme, &words::ADMIN);
                        self.theme_choice.update(cx, |choice, cx| {
                            choice.show(
                                w.theme.label,
                                vec![
                                    w.theme.light.into(),
                                    w.theme.dark.into(),
                                    w.theme.system.into(),
                                ],
                                runner::desktop::theme_icons(),
                                theme,
                                cx,
                            )
                        });
                        runner::desktop::in_view(
                            &self.sidebar_zones,
                            &self.sidebar_scroll,
                            "theme-choice",
                            self.theme_choice.clone(),
                            cx,
                        )
                    })
                    // The save error shows on every screen, under the choice it is about.
                    .children(self.theme_error.clone().map(|error| {
                        div()
                            .id("theme-save-error")
                            .text_size(px(12.))
                            .text_color(rgb(pal().bad))
                            .child(error)
                    })),
            )
            .child(self.connection(cx));
        let mut main = if wide {
            div()
                .id("admin-main")
                .flex()
                .flex_1()
                .h_full()
                .min_w_0()
                .bg(rgb(pal().card_page))
                .child(content)
        } else {
            column()
                .id("admin-main")
                .flex_1()
                .h_full()
                .min_w_0()
                .bg(rgb(pal().card_page))
                .overflow_y_scroll()
                .gap(px(18.))
                .px(px(28.))
                .py(px(24.))
                .child(content)
        };
        if !wide {
            if let Some(status) = &self.status {
                main = main.child(note(status.clone()));
            }
            if let Some(error) = &self.error {
                main = main.child(banner(error.clone(), pal().bad, pal().bad_wash));
            }
        }
        let mut root = div()
            .relative()
            .size_full()
            // Escape closes an open dialog first. With none, it closes the side panel of the
            // Devices screen, wherever the focus is in the window.
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                if event.keystroke.key != "escape" || this.busy {
                    return;
                }
                if this.dialog.is_some() {
                    this.dialog = None;
                } else if this.screen == Screen::Devices && this.panel.is_some() {
                    this.close_panel(cx);
                } else {
                    return;
                }
                cx.notify();
                cx.stop_propagation();
            }))
            .flex()
            .flex_col()
            .pt(px(runner::desktop::TOP_INSET))
            .bg(rgb(pal().side))
            .text_color(rgb(pal().ink))
            .text_size(px(15.))
            .children(update_banner(
                &words::ADMIN,
                &self.update,
                self.busy,
                cx.listener(|this, _, _, cx| {
                    // The update does not start beside a step that loads or saves (verify10 A-P3-1).
                    if this.busy {
                        return;
                    }
                    let runner = this.admin.runner.clone();
                    start_update(&mut this.update, cx, runner, &words::ADMIN, |view| {
                        &mut view.update
                    });
                }),
                None,
                None,
            ))
            .child(
                div().flex().flex_1().min_h_0().child(
                    h_resizable("admin-layout")
                        .with_state(&self.layout)
                        .child(
                            resizable_panel()
                                .size(SIDEBAR_WIDTH)
                                .size_range(SIDEBAR_MIN..sidebar_max(window))
                                .fixed()
                                .child(sidebar),
                        )
                        .child(resizable_panel().child(main)),
                ),
            )
            .child(terminal_drawer(
                &words::ADMIN,
                self.terminal,
                &self.admin.runner,
                StripCopy {
                    note: self.copy_note.outcome(),
                    on_copy: Box::new({
                        let view = cx.weak_entity();
                        move |text, _, cx| {
                            // The entity may be gone (its window closed); then there is nothing to update.
                            view.update(cx, |this, cx| {
                                copy_text(this, cx, text, |view| &mut view.copy_note)
                            })
                            .ok();
                        }
                    }),
                },
                cx.listener(|this, _, _, cx| {
                    this.terminal = !this.terminal;
                    cx.notify();
                }),
            ));
        if let Some(request) = self.focus_request.take() {
            self.give_focus(request, window, cx);
        }
        if let Some(dialog) = self.dialog.clone() {
            root = root.child(
                div()
                    .absolute()
                    .inset_0()
                    // The overlay starts below the top strip, so the strip keeps its colour and its drag.
                    .top(px(runner::desktop::TOP_INSET))
                    // Nothing under the overlay may get a mouse event while a dialog is open.
                    .occlude()
                    .bg(rgba(pal().scrim))
                    .flex()
                    .justify_center()
                    .items_start()
                    .pt_10()
                    .child(self.dialog(dialog, cx)),
            );
        }
        root
    }
}

fn main() {
    // One window per session: a second process brings the first window to the front and ends, before
    // it reads any outcome file or opens a window of its own.
    runner::single_window::claim_or_exit(runner::update::App::Admin, ADMIN_TITLE);
    runner::zone::read_start_offset();
    #[cfg(all(feature = "snapshot", target_os = "macos"))]
    if let Some(output) = std::env::var_os("OPEN_PACT_SHOTS") {
        snapshots(PathBuf::from(output));
        return;
    }
    runner::tool_path();
    let settings = Settings::load();
    launch(
        ADMIN_TITLE,
        1360.,
        860.,
        None,
        Start {
            lang: runner::lang::Lang::En,
            theme: settings
                .as_ref()
                .map_or(ThemeChoice::System, |saved| saved.theme),
        },
        |_| {},
        move |window, cx| {
            cx.new(|cx| {
                let mut app = AppView::new(settings.clone().unwrap_or_default(), window, cx);
                // What an update that ran before the app closed said, as the client app reads it
                // from its own file.
                app.update = runner::update::pending_state();
                app.load_contexts(window, cx);
                let runner = app.admin.runner.clone();
                watch_updates(cx, runner.clone(), |view: &mut AppView| &mut view.update);
                runner::desktop::watch_outcome(
                    cx,
                    |view: &mut AppView| &mut view.update,
                    |_: &AppView| false,
                    |view: &mut AppView, failure: UpdateState| {
                        if let Some(text) = failure.text(&words::ADMIN) {
                            view.error = Some(with_failure(view.error.take(), text));
                        }
                    },
                    // The admin window starts no computer-wide install, so it never waits for one.
                    |_: &mut AppView, _: &mut Context<AppView>| {},
                );
                handle_check_for_updates(
                    cx,
                    runner,
                    |_: &AppView| &words::ADMIN,
                    |view: &mut AppView| &mut view.update,
                );
                match settings {
                    Ok(settings) if !settings.context.is_empty() => {
                        app.run(Operation::Setup(settings), window, cx)
                    }
                    Err(error) => app.error = Some(error),
                    _ => (),
                }
                app
            })
        },
    );
}

#[cfg(all(feature = "snapshot", target_os = "macos"))]
fn snapshots(output: PathBuf) {
    for (name, screen, form, dialog) in [
        ("admin-setup", Screen::Setup, true, None),
        ("admin-h-settings", Screen::Setup, true, None),
        ("admin-i-setup-fallback", Screen::Setup, true, None),
        ("admin-j-setup-no-contexts", Screen::Setup, true, None),
        ("admin-k-update", Screen::Overview, true, None),
        ("admin-l-devices", Screen::Devices, true, None),
        ("admin-l2-devices-entra", Screen::Devices, true, None),
        ("admin-y-devices-inactive", Screen::Devices, true, None),
        ("admin-z-device-detail", Screen::Devices, true, None),
        ("admin-z2-device-failing", Screen::Devices, true, None),
        ("admin-z3-fleet-panel", Screen::Devices, true, None),
        ("admin-z4-narrow-panel", Screen::Devices, true, None),
        ("admin-z5-focused-row", Screen::Devices, true, None),
        ("admin-t-results", Screen::Results, true, None),
        ("admin-u-result-detail", Screen::Results, true, None),
        ("admin-v-results-empty", Screen::Results, true, None),
        ("admin-a-overview", Screen::Overview, true, None),
        ("admin-terminal-copy", Screen::Overview, true, None),
        ("admin-b-form", Screen::Manifest, true, None),
        ("admin-w-sending-both", Screen::Manifest, true, None),
        ("admin-x-description-edit", Screen::Manifest, true, None),
        ("admin-c-toml", Screen::Manifest, false, None),
        ("admin-m-number-check", Screen::Manifest, true, None),
        ("admin-n-add-check", Screen::Manifest, true, None),
        ("admin-o-field-errors", Screen::Manifest, true, None),
        ("admin-p-add-check-all", Screen::Manifest, true, None),
        ("admin-q-add-check-scrolled", Screen::Manifest, true, None),
        ("admin-s-check-line", Screen::Manifest, false, None),
        ("admin-d-apply", Screen::Manifest, true, Some(Dialog::Apply)),
        ("admin-e-invitation", Screen::Devices, true, None),
        ("admin-f-history", Screen::Manifest, true, None),
        (
            "admin-g-restore",
            Screen::Manifest,
            true,
            Some(Dialog::Restore(
                Restore::Server(
                    serde_json::from_str::<Vec<admin::Version>>(include_str!(
                        "../../../tests/fixtures/history.json"
                    ))
                    .unwrap()
                    .remove(0),
                ),
                include_str!("../../../tests/fixtures/manifest-v2.toml").into(),
            )),
        ),
    ] {
        let (width, height) = if screen == Screen::Results {
            (1440., 880.)
        } else if name == "admin-z4-narrow-panel" {
            (1000., 760.)
        } else if matches!(
            name,
            "admin-a-overview"
                | "admin-l-devices"
                | "admin-l2-devices-entra"
                | "admin-e-invitation"
                | "admin-z-device-detail"
                | "admin-z2-device-failing"
                | "admin-z3-fleet-panel"
                | "admin-z5-focused-row"
                | "admin-p-add-check-all"
                | "admin-q-add-check-scrolled"
        ) {
            (1360., 860.)
        } else if screen == Screen::Manifest {
            (
                1440.,
                if matches!(
                    name,
                    "admin-b-form"
                        | "admin-x-description-edit"
                        | "admin-w-sending-both"
                        | "admin-m-number-check"
                        | "admin-n-add-check"
                        | "admin-o-field-errors"
                ) {
                    1700.
                } else {
                    880.
                },
            )
        } else {
            (1040., 800.)
        };
        for theme in [ThemeChoice::Light, ThemeChoice::Dark] {
            // The Czech variants only change words, so one dark shot of each screen is enough.
            if theme == ThemeChoice::Dark && name.ends_with("-cs") {
                continue;
            }
            let shot = if theme == ThemeChoice::Dark {
                format!("{name}-dark")
            } else {
                name.to_owned()
            };
            let dialog = dialog.clone();
            snapshot(&output, &shot, width, height, theme, |window, cx| {
                cx.new(|cx| {
            let mut app = AppView::new(Settings { context: "test-cluster".into(), namespace: "open-pact".into(), ..Settings::default() }, window, cx);
            app.admin.backup_root = "/fictional/backups".into();
            app.theme = theme;
            app.screen = screen; app.form = form; app.dialog = dialog;
            app.clock = Some("2026-11-16T12:00:00Z".into());
            let fleet_scene = matches!(name, "admin-a-overview" | "admin-l-devices" | "admin-l2-devices-entra" | "admin-e-invitation" | "admin-z3-fleet-panel" | "admin-z4-narrow-panel" | "admin-z5-focused-row");
            let scene_devices: Vec<Device> = serde_json::from_str(if fleet_scene { include_str!("../../../tests/fixtures/fleet.json") } else { include_str!("../../../tests/fixtures/devices.json") }).unwrap();
            app.panel = match name {
                "admin-z-device-detail" | "admin-z2-device-failing" => Some(Panel::Device(DeviceKey::of(&scene_devices[3]))),
                "admin-z3-fleet-panel" | "admin-z4-narrow-panel" => Some(Panel::Device(DeviceKey::of(&scene_devices[1]))),
                "admin-e-invitation" => Some(Panel::Invitation(Some(serde_json::from_str(include_str!("../../../tests/fixtures/invitation.json")).unwrap()))),
                _ => None,
            };
            app.show_history = name == "admin-f-history";
            if name == "admin-k-update" { app.update = UpdateState::Available("0.1.1".into()); }
            if name == "admin-terminal-copy" { app.terminal = true; app.admin.runner.note("Check the gateway", "The gateway did not answer."); }
                app.active = include_str!("../../../tests/fixtures/manifest.toml").into();
                app.draft = app.active.clone();
            if matches!(name, "admin-d-apply" | "admin-b-form" | "admin-x-description-edit" | "admin-w-sending-both" | "admin-m-number-check" | "admin-n-add-check" | "admin-o-field-errors" | "admin-p-add-check-all" | "admin-q-add-check-scrolled" | "admin-r-old-cli" | "admin-s-check-line") { app.draft = include_str!("../../../tests/fixtures/manifest-v2.toml").into(); }
            if name == "admin-w-sending-both" {
                app.draft = format!("{}
[schedule.always]
interval = \"24h\"
", app.draft.trim_end());
            }
            if name == "admin-o-field-errors" {
                app.draft = app.draft
                    .replace("windows = { max = 30 }, linux = { max = 30 } }\ngrace = \"1d\"\n\n[[control]]\nid = \"os_supported\"", "windows = { max = 3651 }, linux = { max = 30 } }\ngrace = \"1d\"\n\n[[control]]\nid = \"os_supported\"");
            }
            if matches!(name, "admin-p-add-check-all" | "admin-q-add-check-scrolled") {
                let text = &app.draft;
                let (head, tail) = (text.find("[[control]]"), text.find("[log]"));
                if let (Some(head), Some(tail)) = (head, tail) {
                    app.draft = format!("{}{}", &text[..head], &text[tail..]);
                }
            }
            if !form && name != "admin-s-check-line" { app.draft = include_str!("../../../tests/fixtures/manifest-v2.toml").replace("issuer = \"Example Company, IT security\"", "issuer = \"Example Company, IT security"); }
            app.fv.selected = match name { "admin-m-number-check" | "admin-o-field-errors" => Some("os_patch_age_days".to_owned()), "admin-b-form" | "admin-n-add-check" | "admin-x-description-edit" => Some("screen_lock".to_owned()), _ => None };
            app.fv.add_open = matches!(name, "admin-n-add-check" | "admin-p-add-check-all" | "admin-q-add-check-scrolled");
            app.fv.manual_check = true;
            app.show_draft(window, cx);
            app.build_form(window, cx);
            app.fv.set_check(&app.draft, snapshot_check(name, &app.draft));
            app.mark_lines(cx);
            if name == "admin-x-description-edit" { app.open_description_edit(window, cx); }
            if name == "admin-o-field-errors" { app.type_valid_from("garbage", window, cx); }
            if matches!(name, "admin-p-add-check-all" | "admin-q-add-check-scrolled") { app.fv.scroll.set_offset(point(px(0.), px(-1000.))); }
            if name == "admin-q-add-check-scrolled" { app.fv.add_scroll.set_offset(point(px(0.), px(-5000.))); }
            app.overview = Some(Overview {
                gateway: {
                    let mut gateway: Gateway = serde_json::from_str(include_str!("../../../tests/fixtures/gateway.json")).unwrap();
                    if fleet_scene { gateway.devices = serde_json::json!({"pending": 1, "approved": 11, "revoked": 0}); }
                    if name == "admin-l2-devices-entra" { gateway.entra = runner::admin::EntraSignIn::On { join_url: "https://pact.example.com/join".into(), tenant_id: "00000000-0000-4000-8000-000000000001".into(), client_id: "00000000-0000-4000-8000-000000000002".into(), auto_approve: false, approves_devices: false }; }
                    gateway
                },
                devices: {
                    let mut devices = scene_devices;
                    if name == "admin-z2-device-failing" {
                        devices[3].failing = vec![
                            runner::admin::FailingControl { control: "os_patch_age_days".into(), first_failed_at: "2026-11-09T08:00:00Z".into(), deadline: Some("2026-11-23T08:00:00Z".into()) },
                            runner::admin::FailingControl { control: "screen_lock".into(), first_failed_at: "2026-11-13T16:30:00Z".into(), deadline: None },
                            runner::admin::FailingControl { control: "firewall".into(), first_failed_at: "2026-11-14T09:15:00Z".into(), deadline: None },
                        ];
                    }
                    devices
                },
                deployment: serde_json::json!({"status":{"conditions":[{"type":"Available","status":"True"}]}}),
                result_rows: None,
            });
            if name == "admin-y-devices-inactive" { app.device_filter = "inactive".into(); }
            if name == "admin-z5-focused-row" {
                // The first row of the list has the focus, as Tab leaves it: the ring shows.
                app.focus_request = Some(FocusRequest::Back(AppView::row_name(&DeviceKey::of(&app.overview.as_ref().unwrap().devices[0]))));
                window.on_next_frame(|window, cx| { window.dispatch_keystroke(gpui::Keystroke::parse("shift").unwrap(), cx); });
            }
            app.history = Some(History { versions: serde_json::from_str(include_str!("../../../tests/fixtures/history.json")).unwrap(), backups: vec![admin::Backup { path: "/fictional/backups/20261116T100000Z-v1-example.toml".into(), manifest_hash: admin::hash(&app.active) }], synced_at: "2026-11-16T12:30:00Z".into(), warnings: if name == "admin-f-history" { vec!["Skipped backup 20261116T101500.000Z-0123456789ab.toml: its content does not match the hash in its name. Move it out of the folder and sync again.".into()] } else { Vec::new() } });
            if screen == Screen::Results {
                use runner::results::{ClaimDetail, ClaimList, Filters, Period, ResultFilter};
                let now = open_pact_core::timestamp::parse_rfc3339("2026-11-16T12:00:00Z").unwrap();
                let mut list: ClaimList = serde_json::from_str(include_str!("../../../tests/fixtures/claims.json")).unwrap();
                let test_a = Some("7c09e1f4a2b8".to_owned());
                let filters = match name {
                    "admin-t-results" => Filters { period: Period::Month, ..Filters::default() },
                    "admin-u-result-detail" => Filters { device: test_a.clone(), ..Filters::default() },
                    _ => Filters { device: test_a.clone(), result: ResultFilter::Denied, period: Period::Day },
                };
                match name {
                    "admin-u-result-detail" => list.claims.retain(|claim| Some(claim.code()) == test_a),
                    "admin-v-results-empty" => { list.claims.clear(); list.unreadable = 0; }
                    _ => (),
                }
                app.results.state.command = Admin::claims_command(&filters, now);
                app.results.state.filters = filters;
                app.results.state.list = results::Fetch::Ready(list);
                if name == "admin-u-result-detail" {
                    app.results.state.selected = Some(4814);
                    let detail: ClaimDetail = serde_json::from_str(include_str!("../../../tests/fixtures/claim.json")).unwrap();
                    app.results.state.detail = results::Fetch::Ready(detail);
                }
                app.sync_result_devices(window, cx);
            }
            if matches!(name, "admin-setup" | "admin-h-settings" | "admin-i-setup-fallback" | "admin-j-setup-no-contexts") {
                let clusters: Vec<String> = ["test-cluster", "staging-cluster", "prod-cluster"].map(String::from).into();
                match name {
                    "admin-j-setup-no-contexts" => app.contexts = Listing::Listed(Vec::new()),
                    _ => {
                        let picked = admin::pick_context(if name == "admin-setup" { "" } else { "test-cluster" }, &clusters, Some("staging-cluster"));
                        app.show_contexts(clusters, picked, window, cx);
                        if name == "admin-i-setup-fallback" {
                            app.namespaces = Listing::Failed("Error from server (Forbidden): namespaces is forbidden: User \"fictional-user\" cannot list resource \"namespaces\" in API group \"\" at the cluster scope".into());
                        } else {
                            let namespaces: Vec<String> = ["default", "kube-system", "open-pact", "open-pact-staging"].map(String::from).into();
                            app.show_namespaces(namespaces, "open-pact", window, cx);
                        }
                    }
                }
                if name == "admin-setup" || name == "admin-i-setup-fallback" || name == "admin-j-setup-no-contexts" {
                    app.overview = None;
                }
            }
            app
        })
            });
        }
    }
}

/// What the checks would say about the draft of a snapshot scene.
#[cfg(all(feature = "snapshot", target_os = "macos"))]
fn snapshot_check(name: &str, draft: &str) -> Vec<runner::admin::CheckError> {
    use runner::admin::CheckError;
    match name {
        "admin-o-field-errors" => vec![CheckError {
            message:
                "os_patch_age_days: required.windows 3651 is above the output range 0 to 3650."
                    .into(),
            line: None,
            key: Some("controls.os_patch_age_days.required.windows".into()),
        }],
        "admin-s-check-line" => vec![CheckError {
            message: "invalid date, expected YYYY-MM-DD".into(),
            line: draft
                .lines()
                .position(|line| line.starts_with("valid_from"))
                .map(|index| index + 1),
            key: None,
        }],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::words;
    use super::{ActiveManifest, Activity, Draft};
    #[cfg(debug_assertions)]
    use super::{AppView, Overview, Panel, Screen};
    use super::{
        Device, DeviceKey, Listing, RefreshStep, can_save, device_state_label, in_tab,
        listed_device, refresh_step, standing_label, step_blocked, with_failure,
    };
    use crate::devices::TabStop;
    use gpui::{TestAppContext, TestDispatcher};
    use runner::Runner;
    #[cfg(debug_assertions)]
    use runner::admin::Settings;
    use std::borrow::Cow;
    use std::sync::{Arc, Mutex};

    /// A step of the window does not start beside a running update, and the update does not start
    /// beside a step (verify10 A-P3-1).
    #[test]
    fn a_step_and_an_update_never_run_beside_each_other() {
        use runner::update::UpdateState;
        assert!(!step_blocked(Activity::Idle, &UpdateState::None));
        assert!(!step_blocked(
            Activity::Idle,
            &UpdateState::Available("0.1.1".into())
        ));
        assert!(step_blocked(Activity::Busy, &UpdateState::None));
        assert!(step_blocked(
            Activity::Idle,
            &UpdateState::Running("0.1.1".into())
        ));
    }

    /// The cause of a failed update is not dropped when another error is shown (verify10 A-P3-8).
    #[test]
    fn a_failed_update_keeps_its_cause_beside_a_shown_error() {
        assert_eq!(with_failure(None, "cause".into()), "cause");
        assert_eq!(
            with_failure(Some("kubectl: forbidden".into()), "cause".into()),
            "kubectl: forbidden\ncause"
        );
        assert_eq!(
            with_failure(Some("x\ncause".into()), "cause".into()),
            "x\ncause",
            "the same cause is not added twice"
        );
    }

    /// The Terminal strip of the admin app alone, with one command in its log.
    struct CopyProbe {
        runner: Runner,
        note: runner::desktop::CopyNote,
    }

    impl gpui::Render for CopyProbe {
        fn render(
            &mut self,
            _: &mut gpui::Window,
            cx: &mut gpui::Context<Self>,
        ) -> impl gpui::IntoElement {
            let view = cx.weak_entity();
            runner::desktop::terminal_drawer(
                &words::ADMIN,
                true,
                &self.runner,
                runner::desktop::StripCopy {
                    note: self.note.outcome(),
                    on_copy: Box::new(move |text, _, cx| {
                        // The entity may be gone (its window closed); then there is nothing to update.
                        view.update(cx, |this, cx| {
                            runner::desktop::copy_text(this, cx, text, |view| &mut view.note)
                        })
                        .ok();
                    }),
                },
                |_, _, _| {},
            )
        }
    }

    fn copy_probe(
        cx: &mut TestAppContext,
    ) -> (gpui::Entity<CopyProbe>, &mut gpui::VisualTestContext) {
        let runner = Runner::default();
        runner.note("Check the gateway", "The gateway did not answer.");
        cx.add_window_view(|_, _| CopyProbe {
            runner,
            note: Default::default(),
        })
    }

    /// Lines of text that the platform laid out, kept so that a test can read what was drawn.
    struct DrawnText {
        lines: Mutex<Vec<String>>,
        inner: gpui::NoopTextSystem,
    }

    impl Default for DrawnText {
        fn default() -> Self {
            Self {
                lines: Mutex::new(Vec::new()),
                inner: gpui::NoopTextSystem::new(),
            }
        }
    }

    impl gpui::PlatformTextSystem for DrawnText {
        fn add_fonts(&self, fonts: Vec<Cow<'static, [u8]>>) -> gpui::Result<()> {
            self.inner.add_fonts(fonts)
        }

        fn all_font_names(&self) -> Vec<String> {
            self.inner.all_font_names()
        }

        fn font_id(&self, descriptor: &gpui::Font) -> gpui::Result<gpui::FontId> {
            self.inner.font_id(descriptor)
        }

        fn font_metrics(&self, font_id: gpui::FontId) -> gpui::FontMetrics {
            self.inner.font_metrics(font_id)
        }

        fn typographic_bounds(
            &self,
            font_id: gpui::FontId,
            glyph_id: gpui::GlyphId,
        ) -> gpui::Result<gpui::Bounds<f32>> {
            self.inner.typographic_bounds(font_id, glyph_id)
        }

        fn advance(
            &self,
            font_id: gpui::FontId,
            glyph_id: gpui::GlyphId,
        ) -> gpui::Result<gpui::Size<f32>> {
            self.inner.advance(font_id, glyph_id)
        }

        fn glyph_for_char(&self, font_id: gpui::FontId, ch: char) -> Option<gpui::GlyphId> {
            self.inner.glyph_for_char(font_id, ch)
        }

        fn glyph_raster_bounds(
            &self,
            params: &gpui::RenderGlyphParams,
        ) -> gpui::Result<gpui::Bounds<gpui::DevicePixels>> {
            self.inner.glyph_raster_bounds(params)
        }

        fn rasterize_glyph(
            &self,
            params: &gpui::RenderGlyphParams,
            raster_bounds: gpui::Bounds<gpui::DevicePixels>,
        ) -> gpui::Result<(gpui::Size<gpui::DevicePixels>, Vec<u8>)> {
            self.inner.rasterize_glyph(params, raster_bounds)
        }

        fn layout_line(
            &self,
            text: &str,
            font_size: gpui::Pixels,
            runs: &[gpui::FontRun],
        ) -> gpui::LineLayout {
            self.lines
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(text.to_owned());
            self.inner.layout_line(text, font_size, runs)
        }

        fn recommended_rendering_mode(
            &self,
            font_id: gpui::FontId,
            font_size: gpui::Pixels,
        ) -> gpui::TextRenderingMode {
            self.inner.recommended_rendering_mode(font_id, font_size)
        }
    }

    /// The Terminal strip alone, open or closed, with no command in its log.
    struct StripProbe {
        runner: Runner,
        open: bool,
    }

    impl gpui::Render for StripProbe {
        fn render(
            &mut self,
            _: &mut gpui::Window,
            _: &mut gpui::Context<Self>,
        ) -> impl gpui::IntoElement {
            runner::desktop::terminal_drawer(
                &words::ADMIN,
                self.open,
                &self.runner,
                runner::desktop::StripCopy {
                    note: None,
                    on_copy: Box::new(|_, _, _| {}),
                },
                |_, _, _| {},
            )
        }
    }

    #[test]
    fn the_strip_draws_the_running_version_open_and_closed() {
        let expected = format!("open-pact {}", env!("CARGO_PKG_VERSION"));
        for open in [false, true] {
            let text = Arc::new(DrawnText::default());
            let mut cx =
                TestAppContext::build_with_text_system(TestDispatcher::new(0), None, text.clone());
            let (_, cx) = cx.add_window_view(|_, _| StripProbe {
                runner: Runner::default(),
                open,
            });
            cx.run_until_parked();
            cx.update(|window, cx| window.draw(cx).clear(cx));
            let lines = text.lines.lock().unwrap_or_else(|e| e.into_inner()).clone();
            assert!(
                lines.contains(&expected),
                "open={open}: the strip drew {lines:?}, not {expected:?}"
            );
        }
    }

    #[gpui::test]
    fn the_copy_button_is_reached_with_tab_and_pressed_with_enter(cx: &mut TestAppContext) {
        use runner::desktop::CopyOutcome;
        let (probe, cx) = copy_probe(cx);
        cx.run_until_parked();
        cx.update(|window, cx| window.draw(cx).clear(cx));
        // The Copy button is the only tab stop of the strip.
        cx.update(|window, cx| window.focus_next(cx));
        cx.simulate_keystrokes("enter");
        cx.simulate_event(gpui::KeyUpEvent {
            keystroke: gpui::Keystroke::parse("enter").unwrap(),
        });
        // The clipboard is read back after a short wait.
        cx.executor()
            .advance_clock(std::time::Duration::from_millis(200));
        cx.run_until_parked();
        assert_eq!(
            probe.read_with(cx, |view, _| view.note.outcome()),
            Some(CopyOutcome::Copied)
        );
        let copied = cx.read_from_clipboard().and_then(|item| item.text());
        assert_eq!(
            copied.as_deref(),
            Some("$ 'Check the gateway'\nThe gateway did not answer.\nExit 1")
        );
    }

    #[gpui::test]
    fn only_the_timer_of_the_last_copy_clears_the_copied_note(cx: &mut TestAppContext) {
        use runner::desktop::{CopyOutcome, copy_text};
        use std::time::Duration;
        let (probe, cx) = copy_probe(cx);
        let copy = |text: &str, cx: &mut gpui::VisualTestContext| {
            probe.update(cx, |view, cx| {
                copy_text(view, cx, text.to_owned(), |view| &mut view.note)
            });
        };
        let outcome =
            |cx: &mut gpui::VisualTestContext| probe.read_with(cx, |v, _| v.note.outcome());
        copy("first", cx);
        cx.executor().advance_clock(Duration::from_millis(200));
        cx.run_until_parked();
        assert_eq!(outcome(cx), Some(CopyOutcome::Copied));
        assert_eq!(
            cx.read_from_clipboard().and_then(|item| item.text()),
            Some("first".to_owned())
        );
        // The timer of the first copy ends at 2.2 s, and the second copy starts at 2.0 s.
        cx.executor().advance_clock(Duration::from_millis(1800));
        cx.run_until_parked();
        copy("second", cx);
        // The timer of the first copy ends here, after the second copy was verified at 2.2 s.
        cx.executor().advance_clock(Duration::from_millis(400));
        cx.run_until_parked();
        assert_eq!(
            outcome(cx),
            Some(CopyOutcome::Copied),
            "the first timer must not clear it"
        );
        cx.executor().advance_clock(Duration::from_millis(2000));
        cx.run_until_parked();
        assert_eq!(outcome(cx), None, "the timer of the second copy clears it");
        assert_eq!(
            cx.read_from_clipboard().and_then(|item| item.text()),
            Some("second".to_owned())
        );
    }

    #[test]
    fn a_refresh_keeps_unread_input_and_says_when_the_gateway_changed() {
        let field = Some("Valid from".to_owned());
        assert_eq!(
            refresh_step(field.clone(), Draft::Active, ActiveManifest::Unchanged),
            RefreshStep::Keep
        );
        assert_eq!(
            refresh_step(field.clone(), Draft::Other, ActiveManifest::Unchanged),
            RefreshStep::Keep
        );
        assert_eq!(
            refresh_step(field.clone(), Draft::Active, ActiveManifest::Changed),
            RefreshStep::Warn("Valid from".to_owned())
        );
        assert_eq!(
            refresh_step(field, Draft::Other, ActiveManifest::Changed),
            RefreshStep::Warn("Valid from".to_owned())
        );
    }

    #[test]
    fn a_refresh_without_unread_input_takes_the_gateway_only_into_an_active_draft() {
        assert_eq!(
            refresh_step(None, Draft::Active, ActiveManifest::Changed),
            RefreshStep::Rebuild
        );
        assert_eq!(
            refresh_step(None, Draft::Active, ActiveManifest::Unchanged),
            RefreshStep::Rebuild
        );
        assert_eq!(
            refresh_step(None, Draft::Other, ActiveManifest::Changed),
            RefreshStep::Keep
        );
    }

    #[test]
    fn save_waits_while_kubectl_lists_namespaces() {
        let listed = Listing::Listed(vec!["open-pact".to_owned()]);
        assert!(!can_save(&listed, &Listing::Loading, Activity::Idle));
        assert!(!can_save(&listed, &listed, Activity::Busy));
        assert!(can_save(&listed, &listed, Activity::Idle));
        assert!(can_save(
            &listed,
            &Listing::Failed("forbidden".to_owned()),
            Activity::Idle
        ));
        assert!(can_save(&Listing::Idle, &Listing::Idle, Activity::Idle));
    }

    #[test]
    fn save_waits_while_kubectl_lists_clusters() {
        let listed = Listing::Listed(vec!["open-pact".to_owned()]);
        assert!(!can_save(&Listing::Loading, &Listing::Idle, Activity::Idle));
        assert!(!can_save(&Listing::Loading, &listed, Activity::Idle));
        assert!(can_save(
            &Listing::Failed("no kubectl".to_owned()),
            &Listing::Idle,
            Activity::Idle
        ));
        assert!(can_save(
            &Listing::Listed(Vec::new()),
            &Listing::Idle,
            Activity::Idle
        ));
    }

    fn device_fixture() -> Vec<Device> {
        serde_json::from_str(include_str!("../../../tests/fixtures/devices.json")).unwrap()
    }

    #[test]
    fn only_an_approved_device_can_be_inactive() {
        let mut device = device_fixture().remove(0);
        device.state = "pending".into();
        device.standing = Some("inactive".into());
        assert_eq!(device_state_label(&device), "Waiting");
        assert!(!in_tab(&device, "inactive"));
        device.state = "approved".into();
        assert_eq!(device_state_label(&device), "Approved · Inactive");
        assert!(in_tab(&device, "inactive"));
        device.standing = Some("compliant".into());
        assert_eq!(device_state_label(&device), "Approved");
        assert!(!in_tab(&device, "inactive"));
        device.state = "revoked".into();
        device.standing = Some("inactive".into());
        assert_eq!(device_state_label(&device), "Revoked");
        assert!(!in_tab(&device, "inactive"));
    }

    #[test]
    fn the_detail_rows_leave_the_failing_controls_to_their_cards() {
        let mut device = device_fixture().remove(0);
        device.failing = vec![runner::admin::FailingControl {
            control: "firewall".into(),
            first_failed_at: "2026-11-30T09:15:00Z".into(),
            deadline: None,
        }];
        let labels: Vec<&str> = super::device_detail_rows(&device)
            .into_iter()
            .map(|(label, _)| label)
            .collect();
        assert!(!labels.contains(&"Failing controls"), "{labels:?}");
        assert!(labels.contains(&"Last report"), "{labels:?}");
    }

    /// The fleet of the design: twelve devices, one of them waiting.
    #[cfg(debug_assertions)]
    fn fleet_devices() -> Vec<Device> {
        serde_json::from_str(include_str!("../../../tests/fixtures/fleet.json")).unwrap()
    }

    /// A window with the Devices screen of `devices`, a fixed clock and no panel.
    #[cfg(debug_assertions)]
    fn devices_window(
        cx: &mut TestAppContext,
        devices: Vec<Device>,
        panel: Option<Panel>,
    ) -> (gpui::Entity<AppView>, &mut gpui::VisualTestContext) {
        devices_window_with(cx, devices, panel, Settings::default())
    }

    /// `devices_window` with other settings, for a test that would run kubectl.
    #[cfg(debug_assertions)]
    fn devices_window_with(
        cx: &mut TestAppContext,
        devices: Vec<Device>,
        panel: Option<Panel>,
        settings: Settings,
    ) -> (gpui::Entity<AppView>, &mut gpui::VisualTestContext) {
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(settings, window, cx);
            app.screen = Screen::Devices;
            app.clock = Some("2026-11-16T12:00:00Z".into());
            app.overview = Some(Overview {
                gateway: serde_json::from_str(include_str!("../../../tests/fixtures/gateway.json"))
                    .unwrap(),
                devices,
                deployment: serde_json::json!({}),
                result_rows: None,
            });
            app.panel = panel;
            app
        });
        cx.simulate_resize(gpui::size(gpui::px(1360.), gpui::px(860.)));
        draw_frames(cx);
        (view, cx)
    }

    /// Draws three frames, and runs what a frame asks for in the next one.
    #[cfg(debug_assertions)]
    fn draw_frames(cx: &mut gpui::VisualTestContext) {
        for _ in 0..4 {
            cx.run_until_parked();
            cx.update(|window, cx| {
                window.draw(cx).clear(cx);
            });
            cx.update(|window, cx| window.simulate_next_frame(cx));
        }
        cx.run_until_parked();
    }

    /// Opens the panel of `device` in a headless window and says whether it draws `name`. GPUI
    /// records the `debug_selector` bounds only when `debug_assertions` are on, so the tests that
    /// read them do not exist in a release build.
    #[cfg(debug_assertions)]
    fn panel_draws(cx: &mut TestAppContext, device: Device, name: &'static str) -> bool {
        let key = DeviceKey::of(&device);
        let (_, cx) = devices_window(cx, vec![device], Some(Panel::Device(key)));
        cx.debug_bounds(name).is_some()
    }

    #[cfg(debug_assertions)]
    #[gpui::test]
    fn the_device_panel_draws_a_card_for_each_failing_control_and_only_for_those(
        cx: &mut TestAppContext,
    ) {
        cx.update(runner::desktop::init);
        let mut device = device_fixture().remove(3);
        device.failing.clear();
        assert!(
            panel_draws(cx, device.clone(), "detail-row Last report"),
            "the panel itself is drawn"
        );
        assert!(
            !panel_draws(cx, device.clone(), "failing-card firewall"),
            "no card when no control fails"
        );
        device.failing = vec![runner::admin::FailingControl {
            control: "firewall".into(),
            first_failed_at: "2026-11-30T09:15:00Z".into(),
            deadline: None,
        }];
        assert!(
            panel_draws(cx, device, "failing-card firewall"),
            "a card is drawn when a control fails"
        );
    }

    #[cfg(debug_assertions)]
    #[gpui::test]
    fn the_overview_counts_each_standing_of_the_fleet(cx: &mut TestAppContext) {
        cx.update(runner::desktop::init);
        let (view, cx) = devices_window(cx, fleet_devices(), None);
        view.update(cx, |view, _| view.screen = Screen::Overview);
        draw_frames(cx);
        for name in [
            "standing-count Compliant",
            "standing-count InGrace",
            "standing-count NonCompliant",
            "standing-count Inactive",
        ] {
            assert!(cx.debug_bounds(name).is_some(), "the legend draws {name}");
        }
    }

    /// The screen draws with the panel and without it, in the light and in the dark palette.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn the_devices_screen_draws_with_and_without_the_panel_in_both_themes(cx: &mut TestAppContext) {
        cx.update(runner::desktop::init);
        for palette in [&runner::theme::LIGHT, &runner::theme::DARK] {
            runner::theme::activate(palette);
            let devices = fleet_devices();
            let key = DeviceKey::of(&devices[1]);
            let (_, cx) = devices_window(cx, devices.clone(), None);
            assert!(
                cx.debug_bounds("detail-row Last report").is_none(),
                "no panel"
            );
            let (_, cx) = devices_window(cx, devices, Some(Panel::Device(key)));
            assert!(
                cx.debug_bounds("detail-row Last report").is_some(),
                "the panel"
            );
            assert!(cx.debug_bounds("failing-card os_patch_age_days").is_some());
            assert!(
                cx.debug_bounds("failing-card password_min_length")
                    .is_some()
            );
        }
        runner::theme::activate(&runner::theme::LIGHT);
    }

    /// The panel opens by Enter on a row and closes by Escape, and the focus goes to the panel
    /// when it opens and back to the row when it closes.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn the_device_panel_opens_and_closes_by_keyboard_and_the_focus_follows(
        cx: &mut TestAppContext,
    ) {
        use gpui::{KeyUpEvent, Keystroke, PlatformInput};
        cx.update(runner::desktop::init);
        let devices = fleet_devices();
        // The list puts the non-compliant device first.
        let first = DeviceKey::of(&devices[0]);
        let (view, cx) = devices_window(cx, devices, None);
        let row = view.read_with(cx, |view, cx| {
            view.handle(AppView::row_name(&first), TabStop::Stop, cx)
        });
        cx.update(|window, cx| window.focus(&row, cx));
        draw_frames(cx);
        let press = |cx: &mut gpui::VisualTestContext, key: &'static str| {
            cx.update(|window, cx| {
                window.dispatch_keystroke(Keystroke::parse(key).unwrap(), cx);
                window.dispatch_event(
                    PlatformInput::KeyUp(KeyUpEvent {
                        keystroke: Keystroke::parse(key).unwrap(),
                    }),
                    cx,
                );
            });
            draw_frames(cx);
        };
        press(cx, "enter");
        assert!(
            view.read_with(
                cx,
                |view, _| matches!(&view.panel, Some(Panel::Device(key)) if *key == first)
            ),
            "Enter on the row opens its panel"
        );
        let panel = view.read_with(cx, |view, cx| view.handle("panel", TabStop::Skip, cx));
        assert!(
            cx.update(|window, cx| panel.contains_focused(window, cx)),
            "the focus is in the panel"
        );
        press(cx, "escape");
        assert!(
            view.read_with(cx, |view, _| view.panel.is_none()),
            "Escape closes the panel"
        );
        assert!(
            cx.update(|window, _| row.is_focused(window)),
            "the focus is back on the row"
        );
    }

    /// A theme save that works never clears the connection error. A save that fails shows its own.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn a_theme_save_keeps_the_connection_error_and_a_failed_save_replaces_it(
        cx: &mut TestAppContext,
    ) {
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(Settings::default(), window, cx);
            app.error = Some("kubectl: forbidden".into());
            app
        });
        view.update(cx, |view, _| view.theme_saved(Ok(())));
        assert_eq!(
            view.read_with(cx, |view, _| view.error.clone()),
            Some("kubectl: forbidden".into())
        );
        view.update(cx, |view, _| view.theme_saved(Err("disk full".into())));
        let shown = view
            .read_with(cx, |view, _| view.theme_error.clone())
            .unwrap();
        assert!(shown.contains("disk full"), "{shown}");
        assert_eq!(
            view.read_with(cx, |view, _| view.error.clone()),
            Some("kubectl: forbidden".into()),
            "the connection error stays beside it"
        );
        view.update(cx, |view, _| view.theme_saved(Ok(())));
        assert_eq!(view.read_with(cx, |view, _| view.theme_error.clone()), None);
        assert_eq!(
            view.read_with(cx, |view, _| view.error.clone()),
            Some("kubectl: forbidden".into())
        );
    }

    /// Tab moves the focus to the theme choice of the sidebar. In a window that is too short for the
    /// whole sidebar the choice must lie in the view of the sidebar, so the sidebar scrolls to it.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn tab_scrolls_the_sidebar_to_every_control_in_a_short_window(cx: &mut TestAppContext) {
        cx.update(runner::desktop::init);
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(Settings::default(), window, cx);
            // The reconnect button takes focus only while a cluster answered.
            app.overview = Some(Overview {
                gateway: serde_json::from_str(include_str!("../../../tests/fixtures/gateway.json"))
                    .unwrap(),
                devices: Vec::new(),
                deployment: serde_json::json!({}),
                result_rows: None,
            });
            app
        });
        cx.simulate_resize(gpui::size(gpui::px(900.), gpui::px(200.)));
        let draw = |cx: &mut gpui::VisualTestContext| {
            for _ in 0..3 {
                cx.update(|window, cx| {
                    window.draw(cx).clear(cx);
                });
            }
        };
        cx.update(|window, _| window.activate_window());
        cx.run_until_parked();
        draw(cx);
        let max = view.read_with(cx, |view, _| view.sidebar_scroll.max_offset().y);
        assert!(max > gpui::px(0.), "the test needs a sidebar that scrolls");
        let mut seen = Vec::new();
        for _ in 0..12 {
            cx.update(|window, cx| window.focus_next(cx));
            cx.run_until_parked();
            for _ in 0..4 {
                if cx.update(|window, cx| window.simulate_next_frame(cx)) == 0 {
                    break;
                }
                cx.run_until_parked();
            }
            for name in ["theme-choice", "reconnect"] {
                let (handle, at, sidebar) = view.read_with(cx, |view, _| {
                    let zones = view.sidebar_zones.borrow();
                    let zone = &zones[name];
                    (
                        zone.handle.clone(),
                        zone.bounds.get(),
                        view.sidebar_scroll.bounds(),
                    )
                });
                if cx.update(|window, cx| handle.contains_focused(window, cx)) {
                    seen.push((
                        name,
                        at.top() >= sidebar.top() && at.bottom() <= sidebar.bottom(),
                    ));
                }
            }
        }
        for name in ["theme-choice", "reconnect"] {
            assert!(
                seen.iter().any(|(seen, _)| *seen == name),
                "Tab reaches {name}"
            );
        }
        assert!(
            seen.iter().all(|(_, inside)| *inside),
            "every control lies in the view of the sidebar"
        );
    }

    #[test]
    fn the_detail_names_the_four_standings() {
        assert_eq!(standing_label(Some("compliant")), "Compliant");
        assert_eq!(standing_label(Some("in_grace")), "In grace");
        assert_eq!(standing_label(Some("non_compliant")), "Non-compliant");
        assert_eq!(standing_label(Some("inactive")), "Inactive");
        assert_eq!(standing_label(None), "–");
    }

    #[test]
    fn a_device_is_found_by_its_key_only_while_it_is_listed() {
        let devices = device_fixture();
        let key = DeviceKey::of(&devices[3]);
        assert_eq!(
            listed_device(&devices, &key).map(|device| device.code.as_str()),
            Some(devices[3].code.as_str())
        );
        assert!(listed_device(&devices[..3], &key).is_none());
    }

    #[test]
    fn two_enrolments_of_one_pseudonym_show_the_clicked_one() {
        let newer = device_fixture().remove(3);
        assert_eq!(device_state_label(&newer), "Approved · Inactive");
        let mut older = newer.clone();
        older.state = "pending".into();
        older.standing = Some("inactive".into());
        older.manifest_hash = "sha256:00000000".into();
        let devices = vec![older.clone(), newer.clone()];
        let shown = listed_device(&devices, &DeviceKey::of(&newer)).unwrap();
        assert_eq!(shown.manifest_hash, newer.manifest_hash);
        assert_eq!(device_state_label(shown), "Approved · Inactive");
        assert_eq!(shown.state, "approved", "the detail offers Revoke");
        let shown = listed_device(&devices, &DeviceKey::of(&older)).unwrap();
        assert_eq!(device_state_label(shown), "Waiting");
        assert!(listed_device(&devices[1..], &DeviceKey::of(&older)).is_none());
    }

    /// Presses `key` and lets go of it, then draws the frames that the press asked for.
    #[cfg(debug_assertions)]
    fn press_key(cx: &mut gpui::VisualTestContext, key: &'static str) {
        use gpui::{KeyUpEvent, Keystroke, PlatformInput};
        cx.update(|window, cx| {
            window.dispatch_keystroke(Keystroke::parse(key).unwrap(), cx);
            window.dispatch_event(
                PlatformInput::KeyUp(KeyUpEvent {
                    keystroke: Keystroke::parse(key).unwrap(),
                }),
                cx,
            );
        });
        draw_frames(cx);
    }

    /// The device of the fleet in `state`, the first one that has such.
    #[cfg(debug_assertions)]
    fn fleet_device_in(state: &str) -> Device {
        fleet_devices()
            .into_iter()
            .find(|device| device.state == state)
            .unwrap()
    }

    /// An open confirmation takes Escape first, and the panel stays. A second Escape closes the
    /// panel. With the focus in the list and not in the panel, Escape closes the panel too.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn escape_closes_a_dialog_first_and_then_the_panel_from_anywhere_in_the_devices_view(
        cx: &mut TestAppContext,
    ) {
        cx.update(runner::desktop::init);
        let devices = fleet_devices();
        let approved = fleet_device_in("approved");
        let key = DeviceKey::of(&approved);
        let (view, cx) = devices_window(cx, devices, None);
        let row = AppView::row_name(&key);
        let handle = view.read_with(cx, |view, cx| view.handle(row.clone(), TabStop::Stop, cx));
        cx.update(|window, cx| window.focus(&handle, cx));
        draw_frames(cx);
        press_key(cx, "enter");
        assert!(
            view.read_with(cx, |view, _| view.panel.is_some()),
            "the panel opens"
        );
        view.update(cx, |view, cx| {
            view.dialog = Some(super::Dialog::Revoke(approved.clone()));
            cx.notify();
        });
        draw_frames(cx);
        press_key(cx, "escape");
        assert!(
            view.read_with(cx, |view, _| view.dialog.is_none()),
            "the dialog closes"
        );
        assert!(
            view.read_with(cx, |view, _| view.panel.is_some()),
            "the panel is still open under the dialog that closed"
        );
        press_key(cx, "escape");
        assert!(
            view.read_with(cx, |view, _| view.panel.is_none()),
            "the second Escape closes it"
        );

        // The panel is open and the focus is in the list.
        view.update(cx, |view, cx| {
            view.panel = Some(Panel::Device(key.clone()));
            view.panel_back = None;
            cx.notify();
        });
        draw_frames(cx);
        cx.update(|window, cx| window.focus(&handle, cx));
        draw_frames(cx);
        assert!(
            cx.update(|window, cx| !view
                .read(cx)
                .handle("panel", TabStop::Skip, cx)
                .contains_focused(window, cx)),
            "the focus is outside the panel"
        );
        press_key(cx, "escape");
        assert!(
            view.read_with(cx, |view, _| view.panel.is_none()),
            "Escape in the list closes the panel"
        );
    }

    /// The name of the focus handle of the overview row of a failing device.
    #[cfg(debug_assertions)]
    fn overview_row_name(device: &Device) -> gpui::SharedString {
        format!("overview-{}", AppView::row_name(&DeviceKey::of(device))).into()
    }

    /// A panel opened from a row of the overview goes back to the overview and to that row.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn a_panel_opened_from_the_overview_returns_to_the_overview_row(cx: &mut TestAppContext) {
        cx.update(runner::desktop::init);
        let devices = fleet_devices();
        let second = overview_row_name(runner::fleet::failing_devices(&devices)[1]);
        let (view, cx) = devices_window(cx, devices, None);
        view.update(cx, |view, _| view.screen = Screen::Overview);
        draw_frames(cx);
        let row = view.read_with(cx, |view, cx| {
            view.handle(second.clone(), TabStop::Stop, cx)
        });
        cx.update(|window, cx| window.focus(&row, cx));
        draw_frames(cx);
        press_key(cx, "enter");
        assert!(view.read_with(cx, |view, _| view.screen == Screen::Devices
            && view.panel.is_some()));
        press_key(cx, "escape");
        assert!(view.read_with(cx, |view, _| view.screen == Screen::Overview
            && view.panel.is_none()));
        assert!(
            cx.update(|window, _| row.is_focused(window)),
            "the focus is back on the row of the overview"
        );
    }

    /// The panel remembers the device that opened it and not the place of its row: a refresh that
    /// moves the device to the first row still gives the focus back to the row of that device.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn the_focus_returns_to_the_device_after_a_refresh_reorders_the_overview(
        cx: &mut TestAppContext,
    ) {
        cx.update(runner::desktop::init);
        let devices = fleet_devices();
        let (first, second) = {
            let failing = runner::fleet::failing_devices(&devices);
            (failing[0].clone(), failing[1].clone())
        };
        let (view, cx) = devices_window(cx, devices, None);
        view.update(cx, |view, _| view.screen = Screen::Overview);
        draw_frames(cx);
        let row = view.read_with(cx, |view, cx| {
            view.handle(overview_row_name(&second), TabStop::Stop, cx)
        });
        cx.update(|window, cx| window.focus(&row, cx));
        draw_frames(cx);
        press_key(cx, "enter");
        assert!(
            view.read_with(cx, |view, _| matches!(
                &view.panel,
                Some(Panel::Device(key)) if *key == DeviceKey::of(&second)
            )),
            "the panel of the second row is open"
        );
        // A refresh: the first device now passes every control, so the second one moves up.
        view.update(cx, |view, cx| {
            let overview = view.overview.as_mut().unwrap();
            for device in &mut overview.devices {
                if DeviceKey::of(device) == DeviceKey::of(&first) {
                    device.failing.clear();
                }
            }
            cx.notify();
        });
        draw_frames(cx);
        let now_first = view.read_with(cx, |view, _| {
            let overview = view.overview.as_ref().unwrap();
            DeviceKey::of(runner::fleet::failing_devices(&overview.devices)[0])
        });
        assert!(
            now_first == DeviceKey::of(&second),
            "the device moved to row one"
        );
        press_key(cx, "escape");
        assert!(view.read_with(cx, |view, _| view.panel.is_none()));
        assert!(
            cx.update(|window, _| row.is_focused(window)),
            "the focus is on the row of the same device, now the first row"
        );
    }

    /// When the row that opened the panel is not in the list any more, the focus goes to the first
    /// row of the list that is there.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn a_panel_whose_row_left_the_list_gives_the_focus_to_the_first_row(cx: &mut TestAppContext) {
        cx.update(runner::desktop::init);
        let approved = fleet_device_in("approved");
        let waiting = fleet_device_in("pending");
        let (view, cx) = devices_window(cx, fleet_devices(), None);
        view.update(cx, |view, _| view.device_filter = "approved".into());
        draw_frames(cx);
        let row = view.read_with(cx, |view, cx| {
            view.handle(
                AppView::row_name(&DeviceKey::of(&approved)),
                TabStop::Stop,
                cx,
            )
        });
        cx.update(|window, cx| window.focus(&row, cx));
        draw_frames(cx);
        press_key(cx, "enter");
        assert!(view.read_with(cx, |view, _| view.panel.is_some()));
        // The operator switches the list to the waiting devices; the row of the panel is gone.
        view.update(cx, |view, cx| {
            view.device_filter = "pending".into();
            cx.notify();
        });
        draw_frames(cx);
        press_key(cx, "escape");
        let first = view.read_with(cx, |view, cx| {
            view.handle(
                AppView::row_name(&DeviceKey::of(&waiting)),
                TabStop::Stop,
                cx,
            )
        });
        assert!(view.read_with(cx, |view, _| view.panel.is_none()));
        assert!(
            cx.update(|window, _| first.is_focused(window)),
            "the first row of the waiting list has the focus"
        );
        assert!(!cx.update(|window, _| row.is_focused(window)));
    }

    /// The Create button is replaced by the invitation, so the focus goes to its Copy button.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn the_focus_moves_to_copy_invitation_when_the_invitation_appears(cx: &mut TestAppContext) {
        cx.update(runner::desktop::init);
        let (view, cx) = devices_window(cx, fleet_devices(), Some(Panel::Invitation(None)));
        view.update(cx, |view, cx| {
            view.show_invitation(
                serde_json::from_str(include_str!("../../../tests/fixtures/invitation.json"))
                    .unwrap(),
            );
            cx.notify();
        });
        draw_frames(cx);
        let copy = view.read_with(cx, |view, cx| {
            view.handle("copy-invitation", TabStop::Skip, cx)
        });
        assert!(
            cx.update(|window, cx| copy.contains_focused(window, cx) && !copy.is_focused(window)),
            "the focus is on the Copy invitation button itself, not on its wrapper"
        );
    }

    /// A new gateway closes the panel, an invitation of the old gateway included.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn saving_a_new_gateway_closes_the_invitation_of_the_old_one(cx: &mut TestAppContext) {
        cx.update(runner::desktop::init);
        let invitation =
            serde_json::from_str(include_str!("../../../tests/fixtures/invitation.json")).unwrap();
        let (view, cx) = devices_window(
            cx,
            fleet_devices(),
            Some(Panel::Invitation(Some(invitation))),
        );
        view.update_in(cx, |view, window, cx| {
            view.panel_back = Some((Screen::Devices, "invite".into()));
            let overview = Overview {
                gateway: serde_json::from_str(include_str!("../../../tests/fixtures/gateway.json"))
                    .unwrap(),
                devices: fleet_devices(),
                deployment: serde_json::json!({}),
                result_rows: None,
            };
            let history = super::History {
                versions: Vec::new(),
                backups: Vec::new(),
                synced_at: "2026-11-16T12:30:00Z".into(),
                warnings: Vec::new(),
            };
            view.setup_done(
                Settings {
                    context: "other-cluster".into(),
                    namespace: "open-pact".into(),
                    ..Settings::default()
                },
                include_str!("../../../tests/fixtures/manifest.toml").into(),
                overview,
                history,
                window,
                cx,
            );
        });
        draw_frames(cx);
        view.read_with(cx, |view, _| {
            assert!(view.panel.is_none(), "no panel after the gateway changed");
            assert!(view.panel_back.is_none());
            assert!(view.screen == Screen::Overview);
        });
        view.update(cx, |view, _| view.screen = Screen::Devices);
        draw_frames(cx);
        assert!(
            cx.debug_bounds("detail-row Last report").is_none(),
            "Devices shows no panel"
        );
    }

    /// The columns of the device table fit the width of its card: at 1000 px with the panel open
    /// nothing overlaps, and the time to fix sits under the name.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn the_device_table_does_not_overlap_in_a_narrow_window_with_the_panel_open(
        cx: &mut TestAppContext,
    ) {
        cx.update(runner::desktop::init);
        let devices = fleet_devices();
        let key = DeviceKey::of(&devices[1]);
        for (width, expected) in [
            (1000., super::devices::Columns::Stacked),
            (1360., super::devices::Columns::Compact),
        ] {
            let (view, cx) = devices_window(cx, devices.clone(), Some(Panel::Device(key.clone())));
            cx.simulate_resize(gpui::size(gpui::px(width), gpui::px(760.)));
            draw_frames(cx);
            assert_eq!(
                view.read_with(cx, |view, cx| view.columns(cx)),
                expected,
                "{width}"
            );
            let table = cx.debug_bounds("device-table").expect("the table is drawn");
            let mut rows = 0;
            for index in 0..devices.len() {
                let name = |kind: &str| -> &'static str {
                    Box::leak(format!("{kind} {index}").into_boxed_str())
                };
                let (Some(info), Some(action)) = (
                    cx.debug_bounds(name("device-info")),
                    cx.debug_bounds(name("device-action")),
                ) else {
                    continue;
                };
                rows += 1;
                if let Some(next) = cx.debug_bounds(Box::leak(
                    format!("device-info {}", index + 1).into_boxed_str(),
                )) {
                    assert!(
                        info.bottom() <= next.top(),
                        "{width}: row {index} overlaps the next row"
                    );
                }
                assert!(
                    info.left() >= table.left(),
                    "{width}: row {index} starts inside the card"
                );
                assert!(
                    info.right() <= action.left(),
                    "{width}: row {index} text meets its button"
                );
                assert!(
                    action.right() <= table.right(),
                    "{width}: row {index} button inside the card"
                );
                if let Some(fix) = cx.debug_bounds(name("fix-cell")) {
                    assert!(
                        fix.left() >= info.left(),
                        "{width}: fix starts inside row {index}"
                    );
                    assert!(
                        fix.right() <= info.right(),
                        "{width}: fix ends inside row {index}: {fix:?} {info:?}"
                    );
                }
            }
            assert!(rows > 0, "the rows are drawn");
        }
    }

    /// A wide sidebar leaves the list too little room beside the panel: the panel then takes the
    /// content area and the list is hidden, and closing the panel draws the list and the focus
    /// returns to the row. With the default sidebar the list stays beside the panel.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn a_panel_that_leaves_the_list_too_little_room_takes_the_content_area(
        cx: &mut TestAppContext,
    ) {
        cx.update(runner::desktop::init);
        let devices = fleet_devices();
        let first = DeviceKey::of(&devices[0]);
        for (sidebar, list_shown) in [(200., true), (400., false)] {
            let (view, cx) = devices_window(cx, devices.clone(), None);
            cx.simulate_resize(gpui::size(gpui::px(1000.), gpui::px(760.)));
            draw_frames(cx);
            view.update_in(cx, |view, window, cx| {
                view.layout.update(cx, |state, cx| {
                    state.resize_panel(0, gpui::px(sidebar), window, cx)
                });
            });
            draw_frames(cx);
            let row = view.read_with(cx, |view, cx| {
                view.handle(AppView::row_name(&first), TabStop::Stop, cx)
            });
            cx.update(|window, cx| window.focus(&row, cx));
            draw_frames(cx);
            press_key(cx, "enter");
            assert!(view.read_with(cx, |view, _| view.panel.is_some()));
            let main = view.read_with(cx, |view, cx| view.layout.read(cx).sizes()[1]);
            assert_eq!(
                view.read_with(cx, |view, cx| view.list_shown(cx)),
                list_shown,
                "sidebar {sidebar}, main {main:?}"
            );
            assert_eq!(
                cx.debug_bounds("device-table").is_some(),
                list_shown,
                "sidebar {sidebar}: the list is drawn only when it fits"
            );
            let panel = cx
                .debug_bounds("detail-row Last report")
                .expect("the panel");
            assert!(
                panel.right() <= gpui::px(1000.),
                "sidebar {sidebar}: the panel is inside the window"
            );
            press_key(cx, "escape");
            assert!(view.read_with(cx, |view, _| view.panel.is_none()));
            assert!(
                cx.debug_bounds("device-table").is_some(),
                "sidebar {sidebar}: the list is back after the panel closed"
            );
            assert!(
                cx.update(|window, _| row.is_focused(window)),
                "sidebar {sidebar}: the focus is back on the row"
            );
        }
    }

    /// "Show all" of the latest results clears a device filter that Results kept, and its count is
    /// the count of results.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn show_all_of_the_latest_results_clears_the_device_filter(cx: &mut TestAppContext) {
        cx.update(runner::desktop::init);
        let devices = fleet_devices();
        let code = devices[0].code.clone();
        let (view, cx) = devices_window_with(
            cx,
            devices,
            None,
            Settings {
                // A program that does not exist, so the reload that the click starts runs nothing.
                kubectl: "/nonexistent/open-pact-test-kubectl".into(),
                ..Settings::default()
            },
        );
        view.update(cx, |view, _| {
            view.screen = Screen::Overview;
            view.results.state.filters.device = Some(code);
        });
        draw_frames(cx);
        let bounds = cx
            .debug_bounds("latest-show-all")
            .expect("there is a link to all results");
        cx.simulate_click(bounds.center(), gpui::Modifiers::none());
        draw_frames(cx);
        view.read_with(cx, |view, _| {
            assert!(view.screen == Screen::Results);
            assert!(
                view.results.state.filters.is_default(),
                "no device filter is left: {:?}",
                view.results.state.filters
            );
        });
    }

    /// A refresh that removes the device the panel shows closes the panel like Escape: back to the
    /// screen that opened it, with the focus on its first remaining row.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn a_refresh_that_removes_the_open_device_returns_to_the_overview(cx: &mut TestAppContext) {
        cx.update(runner::desktop::init);
        let devices = fleet_devices();
        let (opened, first_left) = {
            let failing = runner::fleet::failing_devices(&devices);
            (failing[1].clone(), failing[0].clone())
        };
        let (view, cx) = devices_window(cx, devices, None);
        view.update(cx, |view, _| view.screen = Screen::Overview);
        draw_frames(cx);
        let row = view.read_with(cx, |view, cx| {
            view.handle(overview_row_name(&opened), TabStop::Stop, cx)
        });
        cx.update(|window, cx| window.focus(&row, cx));
        draw_frames(cx);
        press_key(cx, "enter");
        assert!(view.read_with(cx, |view, _| view.panel.is_some()));
        assert!(view.read_with(cx, |view, _| view.screen == Screen::Devices));
        // The refresh: the registration of the open device is gone.
        view.update(cx, |view, cx| {
            let key = DeviceKey::of(&opened);
            view.overview
                .as_mut()
                .unwrap()
                .devices
                .retain(|device| DeviceKey::of(device) != key);
            view.close_gone_panel(cx);
        });
        draw_frames(cx);
        view.read_with(cx, |view, _| {
            assert!(view.panel.is_none());
            assert!(view.panel_back.is_none());
            assert!(view.screen == Screen::Overview, "back on the Overview");
        });
        let first = view.read_with(cx, |view, cx| {
            view.handle(overview_row_name(&first_left), TabStop::Stop, cx)
        });
        assert!(
            cx.update(|window, _| first.is_focused(window)),
            "the focus is on the first remaining row"
        );
    }

    /// A refresh that removes the open device while the Manifest is on screen closes the panel and
    /// keeps the Manifest and the focus in the Checks search.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn a_refresh_that_removes_the_open_device_keeps_the_manifest_and_its_focus(
        cx: &mut TestAppContext,
    ) {
        cx.update(runner::desktop::init);
        let devices = fleet_devices();
        let opened = runner::fleet::failing_devices(&devices)[1].clone();
        let (view, cx) = devices_window(cx, devices, None);
        view.update(cx, |view, _| view.screen = Screen::Overview);
        draw_frames(cx);
        let row = view.read_with(cx, |view, cx| {
            view.handle(overview_row_name(&opened), TabStop::Stop, cx)
        });
        cx.update(|window, cx| window.focus(&row, cx));
        draw_frames(cx);
        press_key(cx, "enter");
        assert!(view.read_with(cx, |view, _| view.panel.is_some()));
        // The user goes to the Manifest and puts the focus in the Checks search.
        view.update(cx, |view, _| view.screen = Screen::Manifest);
        draw_frames(cx);
        let search = view.read_with(cx, |view, cx| view.fv.search_focus(cx));
        cx.update(|window, cx| window.focus(&search, cx));
        draw_frames(cx);
        // The refresh: the registration of the open device is gone.
        view.update(cx, |view, cx| {
            let key = DeviceKey::of(&opened);
            view.overview
                .as_mut()
                .unwrap()
                .devices
                .retain(|device| DeviceKey::of(device) != key);
            view.close_gone_panel(cx);
        });
        draw_frames(cx);
        view.read_with(cx, |view, _| {
            assert!(view.panel.is_none());
            assert!(view.screen == Screen::Manifest, "still on the Manifest");
        });
        assert!(
            cx.update(|window, _| search.is_focused(window)),
            "the focus stays in the Checks search"
        );
    }

    /// The same from the Devices list, and a list that is empty afterwards takes no focus.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn a_refresh_that_removes_the_open_device_returns_to_the_devices_list(cx: &mut TestAppContext) {
        cx.update(runner::desktop::init);
        let (view, cx) = devices_window(cx, fleet_devices(), None);
        let first_before = view.read_with(cx, |view, _| view.first_row.borrow().clone().unwrap());
        let opened = view.read_with(cx, |view, _| {
            let overview = view.overview.as_ref().unwrap();
            overview
                .devices
                .iter()
                .find(|device| AppView::row_name(&DeviceKey::of(device)) == first_before)
                .unwrap()
                .clone()
        });
        view.update_in(cx, |view, window, cx| {
            view.open_device_panel(DeviceKey::of(&opened), None, window, cx)
        });
        draw_frames(cx);
        view.update(cx, |view, cx| {
            let key = DeviceKey::of(&opened);
            view.overview
                .as_mut()
                .unwrap()
                .devices
                .retain(|device| DeviceKey::of(device) != key);
            view.close_gone_panel(cx);
        });
        draw_frames(cx);
        let first_now = view.read_with(cx, |view, _| view.first_row.borrow().clone().unwrap());
        assert!(first_now != first_before, "another row is first now");
        let first = view.read_with(cx, |view, cx| view.handle(first_now, TabStop::Stop, cx));
        view.read_with(cx, |view, _| {
            assert!(view.panel.is_none());
            assert!(view.screen == Screen::Devices);
        });
        assert!(
            cx.update(|window, _| first.is_focused(window)),
            "the focus is on the first remaining row"
        );
        // Nothing is left: the panel closes and no row takes the focus.
        view.update_in(cx, |view, window, cx| {
            let key = DeviceKey::of(&opened);
            view.open_device_panel(key, None, window, cx);
            view.overview.as_mut().unwrap().devices.clear();
            view.close_gone_panel(cx);
        });
        draw_frames(cx);
        view.read_with(cx, |view, _| assert!(view.panel.is_none()));
    }

    /// The "Results" button of the latest-results card opens the screen without a filter too.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn the_results_button_of_the_latest_results_clears_the_filters(cx: &mut TestAppContext) {
        cx.update(runner::desktop::init);
        let devices = fleet_devices();
        let code = devices[0].code.clone();
        let (view, cx) = devices_window_with(
            cx,
            devices,
            None,
            Settings {
                kubectl: "/nonexistent/open-pact-test-kubectl".into(),
                ..Settings::default()
            },
        );
        view.update(cx, |view, _| {
            view.screen = Screen::Overview;
            view.results.state.filters.device = Some(code);
        });
        draw_frames(cx);
        let bounds = cx
            .debug_bounds("latest-results-button")
            .expect("the card has a Results button");
        cx.simulate_click(bounds.center(), gpui::Modifiers::none());
        draw_frames(cx);
        view.read_with(cx, |view, _| {
            assert!(view.screen == Screen::Results);
            assert!(view.results.state.filters.is_default());
        });
    }

    /// A newest result that was refused keeps its reason, and the card links to all results when it
    /// lists only some of them.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn the_latest_results_keep_the_reason_of_a_refusal_and_link_to_all(cx: &mut TestAppContext) {
        cx.update(runner::desktop::init);
        let mut devices = fleet_devices();
        let denied = devices
            .iter()
            .position(|device| device.last_result.as_ref().is_some_and(|r| r == "denied"))
            .expect("the fleet has a refused result");
        devices[denied].last_claim_at = Some("2026-11-16T11:59:00Z".into());
        let count = devices.len() + 1;
        let (view, cx) = devices_window(cx, devices, None);
        // The gateway counts one more result than there are devices, so the link shows that count.
        view.update(cx, |view, _| {
            view.screen = Screen::Overview;
            view.overview.as_mut().unwrap().result_rows = Some(count);
        });
        draw_frames(cx);
        view.read_with(cx, |view, _| {
            let overview = view.overview.as_ref().unwrap();
            let latest = runner::admin::latest_results(&overview.devices);
            assert_eq!(
                runner::admin::results_shown(overview.result_rows, &latest),
                count,
                "the link counts the rows of the gateway"
            );
        });
        assert!(
            cx.debug_bounds("latest-reason 0").is_some(),
            "the refusal shows why"
        );
        assert!(
            cx.debug_bounds("latest-reason 1").is_none(),
            "an accepted result has no reason"
        );
        assert!(
            cx.debug_bounds("latest-show-all").is_some(),
            "there is a link to all results"
        );
    }

    /// One timer wakes the screens when the next deadline passes.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn the_screens_draw_again_when_the_next_deadline_passes(cx: &mut TestAppContext) {
        use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};
        cx.update(runner::desktop::init);
        // One approved device that is in its time to fix, with a deadline in two minutes.
        let mut device = fleet_devices()
            .into_iter()
            .find(|device| {
                device.state == "approved"
                    && runner::fleet::standing_of(device) == Some(runner::fleet::Standing::InGrace)
                    && !device.failing.is_empty()
            })
            .expect("the fleet has a device in its time to fix");
        let soon = (OffsetDateTime::now_utc() + Duration::seconds(120))
            .format(&Rfc3339)
            .unwrap();
        for failing in &mut device.failing {
            failing.deadline = Some(soon.clone());
        }
        let devices = vec![device];
        let executor = cx.executor();
        let (view, cx) = cx.add_window_view(|window, cx| {
            let mut app = AppView::new(Settings::default(), window, cx);
            app.screen = Screen::Devices;
            app.overview = Some(Overview {
                gateway: serde_json::from_str(include_str!("../../../tests/fixtures/gateway.json"))
                    .unwrap(),
                devices,
                deployment: serde_json::json!({}),
                result_rows: None,
            });
            app
        });
        draw_frames(cx);
        assert!(
            view.read_with(cx, |view, _| view.deadline_wake.is_some()),
            "a timer is set"
        );
        assert_eq!(view.read_with(cx, |view, _| view.deadline_wakes), 0);
        assert!(
            cx.debug_bounds("time-over").is_none(),
            "the time to fix is not over yet"
        );
        // The render and the timer read one clock: a test moves it past the deadline.
        view.update(cx, |view, _| view.skew = Duration::seconds(121));
        executor.advance_clock(std::time::Duration::from_secs(121));
        draw_frames(cx);
        assert!(
            cx.debug_bounds("time-over").is_some(),
            "the row says that the time to fix is over, without a click"
        );
        assert_eq!(
            view.read_with(cx, |view, _| view.deadline_wakes),
            1,
            "the timer fired once"
        );
    }

    /// The danger button takes the failure colour of the palette, which reads at AA on its wash.
    #[cfg(debug_assertions)]
    #[gpui::test]
    fn the_danger_buttons_take_the_failure_colour_of_the_palette(cx: &mut TestAppContext) {
        use gpui_component::ActiveTheme;
        cx.update(runner::desktop::init);
        let danger = cx.update(|cx| cx.theme().danger);
        assert_eq!(
            danger,
            gpui::Hsla::from(gpui::rgb(runner::theme::LIGHT.bad))
        );
        assert!(
            runner::theme::contrast(runner::theme::LIGHT.bad, runner::theme::LIGHT.bad_wash) >= 4.5
        );
        assert!(
            runner::theme::contrast(runner::theme::LIGHT.bad, runner::theme::LIGHT.surface) >= 4.5
        );
    }

    /// Tab shows the focus on a control: the same screen, drawn with and without the focus, differs
    /// by a ring in the accent colour. A device row, a segmented option and a result row of the
    /// overview each get it.
    #[cfg(all(feature = "snapshot", target_os = "macos"))]
    #[test]
    fn a_focused_control_shows_a_ring_in_the_accent_colour() {
        use gpui::AppContext;
        let shot = |screen: Screen, focus: Option<gpui::SharedString>| {
            runner::desktop::snapshot_pixels(
                1360.,
                860.,
                runner::desktop::ThemeChoice::Light,
                |window, cx| {
                    cx.new(|cx| {
                        let mut app = AppView::new(Settings::default(), window, cx);
                        app.screen = screen;
                        app.clock = Some("2026-11-16T12:00:00Z".into());
                        if let Some(name) = focus {
                            app.focus_request = Some(super::FocusRequest::Back(name));
                            window.on_next_frame(|window, cx| {
                                window.dispatch_keystroke(
                                    gpui::Keystroke::parse("shift").unwrap(),
                                    cx,
                                );
                            });
                        }
                        app.overview = Some(Overview {
                            gateway: serde_json::from_str(include_str!(
                                "../../../tests/fixtures/gateway.json"
                            ))
                            .unwrap(),
                            devices: fleet_devices(),
                            deployment: serde_json::json!({}),
                            result_rows: None,
                        });
                        app
                    })
                },
            )
        };
        let [_, r, g, b] = runner::theme::LIGHT.blue.to_be_bytes();
        let accent = [r, g, b, 255];
        let first = AppView::row_name(&DeviceKey::of(&fleet_devices()[0]));
        for (what, screen, name) in [
            ("a device row", Screen::Devices, first),
            ("a segmented option", Screen::Devices, "filter-2".into()),
            ("a result row", Screen::Overview, "latest-0".into()),
        ] {
            let (plain, ring) = (shot(screen, None), shot(screen, Some(name)));
            assert_eq!((plain.width, plain.height), (ring.width, ring.height));
            let (mut changed, mut accented) = (0, 0);
            for y in 0..plain.height {
                for x in 0..plain.width {
                    if plain.pixel(x, y) != ring.pixel(x, y) {
                        changed += 1;
                        accented += usize::from(ring.pixel(x, y) == accent);
                    }
                }
            }
            assert!(changed > 0, "{what}: the focused control looks different");
            assert!(
                accented > 100,
                "{what}: the ring is drawn in the accent colour: {accented} of {changed} pixels"
            );
        }
    }
}
