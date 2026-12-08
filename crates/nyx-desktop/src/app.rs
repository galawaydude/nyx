use crate::client::{Client, Code, PairOffer, Status, SyncInfo, SyncResult};
use crate::tray::{NyxTray, TrayEvent};
use iced::futures::SinkExt;
use iced::{Subscription, Task, window};
use ksni::TrayMethods;
use nyx_cli::proto::{ItemDetail, ItemSummary, MemberSummary, PendingApprovalSummary, VaultSummary};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub static SHOW_LISTENER: OnceLock<std::sync::Mutex<Option<std::os::unix::net::UnixListener>>> = OnceLock::new();

pub const MASK: &str = "••••••••";

#[derive(Clone)]
pub struct TrayHandle(pub ksni::Handle<NyxTray>);

impl std::fmt::Debug for TrayHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TrayHandle")
    }
}

#[derive(Clone)]
pub struct Secret(pub Arc<Zeroizing<String>>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

#[derive(Clone)]
pub struct Revealed(pub Arc<ItemDetail>);

impl std::fmt::Debug for Revealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Revealed(..)")
    }
}

impl Secret {
    fn new(s: String) -> Self {
        Self(Arc::new(Zeroizing::new(s)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Items,
    Devices,
    Sync,
    Browsers,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Login,
    Note,
}

#[derive(Debug, Default)]
pub struct SetupForm {
    pub device: String,
    pub pass: Zeroizing<String>,
    pub pass2: Zeroizing<String>,
    pub link: String,
    pub busy: bool,
    pub error: Option<String>,
}

#[derive(Debug)]
pub struct Recovery {
    pub words: Zeroizing<String>,
    pub saved_to: Option<PathBuf>,
    pub confirmed: bool,
    pub error: Option<String>,
}

#[derive(Debug, Default)]
pub struct Unlock {
    pub pass: Zeroizing<String>,
    pub busy: bool,
    pub error: Option<String>,
}

#[derive(Debug)]
pub struct Editor {
    pub id: Option<String>,
    pub kind: Kind,
    pub title: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub url: String,
    pub otp: Zeroizing<String>,
    pub notes: String,
    pub show_password: bool,
    pub busy: bool,
    pub error: Option<String>,
}

impl Editor {
    fn new(kind: Kind) -> Self {
        Self {
            id: None,
            kind,
            title: String::new(),
            username: String::new(),
            password: Zeroizing::new(String::new()),
            url: String::new(),
            otp: Zeroizing::new(String::new()),
            notes: String::new(),
            show_password: false,
            busy: false,
            error: None,
        }
    }
}

#[derive(Debug, Default)]
pub enum Pairing {
    #[default]
    Idle,
    Starting,
    Waiting(PairOffer, Instant),
    Done(String),
    Failed(String),
}

#[derive(Debug, Default)]
pub struct Vault {
    pub vaults: Vec<VaultSummary>,
    pub current: Option<String>,
    pub items: Vec<ItemSummary>,
    pub loaded: bool,
    pub search: String,
    pub selected: Option<String>,
    pub detail: Option<ItemDetail>,
    pub revealed: BTreeMap<String, Secret>,
    pub code: Option<Code>,
    pub editor: Option<Editor>,
    pub confirm_delete: bool,
    pub page: Option<Page>,
    pub members: Vec<MemberSummary>,
    pub pairing: Pairing,
    pub sync: Option<SyncInfo>,
    pub syncing: bool,
    pub browser_busy: Option<&'static str>,
    pub approvals: Vec<PendingApprovalSummary>,
    pub autostart: bool,
}

impl Vault {
    pub fn page(&self) -> Page {
        self.page.unwrap_or(Page::Items)
    }

    pub fn filtered(&self) -> Vec<&ItemSummary> {
        let q = self.search.trim().to_lowercase();
        self.items
            .iter()
            .filter(|i| {
                q.is_empty()
                    || i.title.to_lowercase().contains(&q)
                    || i.kind.to_lowercase().contains(&q)
                    || i.tags.iter().any(|t| t.to_lowercase().contains(&q))
            })
            .collect()
    }
}

#[derive(Debug)]
pub enum Screen {
    Loading,
    Unreachable(String),
    Welcome,
    Create(SetupForm),
    Join(SetupForm),
    Recovery(Recovery),
    Locked(Unlock),
    Main(Box<Vault>),
}

pub struct App {
    pub client: Client,
    pub screen: Screen,
    pub device: Option<String>,
    pub window: Option<window::Id>,
    pub tray: Option<TrayHandle>,
    pub tray_failed: bool,
    pub toast: Option<(String, Instant)>,
    pub after_join: bool,
}

#[derive(Debug, Clone)]
pub enum Message {
    WindowOpened(window::Id),
    CloseRequested(window::Id),
    ShowRequested,
    TrayReady(TrayHandle),
    TrayFailed,
    Tray(TrayEvent),
    Tick,
    CodeTick,
    StatusLoaded(Result<Status, String>),
    Retry,
    Noop,

    StartCreate,
    StartJoin,
    BackToWelcome,
    SetupDevice(String),
    SetupPass(String),
    SetupPass2(String),
    SetupLink(String),
    SubmitCreate,
    Created(Result<Secret, String>),
    SubmitJoin,
    JoinInitialized(Result<(), String>),
    Joined(Result<String, String>),
    SaveRecovery,
    RecoverySaved(Result<PathBuf, String>),
    RecoveryConfirmed(bool),
    FinishRecovery,

    UnlockPass(String),
    SubmitUnlock,
    Unlocked(Result<(), String>),
    Lock,
    Locked(Result<(), String>),

    VaultsLoaded(Result<Vec<VaultSummary>, String>),
    PickVault(String),
    ItemsLoaded(Result<Vec<ItemSummary>, String>),
    Search(String),
    Select(String),
    DetailLoaded(Result<ItemDetail, String>),
    Reveal(String),
    Revealed(String, Result<Secret, String>),
    Hide(String),
    Copy(String),
    Copied(Result<String, String>),
    CodeLoaded(Result<Code, String>),
    ToggleFavorite,
    Favorited(Result<(), String>),
    Delete,
    Deleted(Result<(), String>),

    NewItem(Kind),
    EditItem,
    EditLoaded(Result<Revealed, String>),
    EditorTitle(String),
    EditorUsername(String),
    EditorPassword(String),
    EditorUrl(String),
    EditorOtp(String),
    EditorNotes(String),
    EditorTogglePassword,
    EditorGenerate,
    EditorSave,
    EditorSaved(Result<String, String>),
    EditorCancel,

    Go(Page),
    MembersLoaded(Result<Vec<MemberSummary>, String>),
    PairStart,
    PairOffered(Result<PairOffer, String>),
    PairFinished(Result<String, String>),
    PairCancel,
    CopyText(String),
    SyncLoaded(Result<SyncInfo, String>),
    SyncNow,
    Synced(Result<SyncResult, String>),
    ToggleAutoSync(bool),
    AutoSyncSet(Result<(), String>),
    ConnectBrowser(&'static str),
    BrowserConnected(&'static str, Result<(), String>),
    ApprovalsLoaded(Result<Vec<PendingApprovalSummary>, String>),
    Decide(String, bool),
    Decided(Result<(), String>),
    SetAutostart(bool),
}

fn e<T>(r: anyhow::Result<T>) -> Result<T, String> {
    r.map_err(|err| err.to_string())
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "my-computer".into())
}

pub fn window_settings() -> window::Settings {
    window::Settings {
        size: iced::Size::new(1080.0, 700.0),
        min_size: Some(iced::Size::new(760.0, 520.0)),
        exit_on_close_request: false,
        platform_specific: window::settings::PlatformSpecific {
            application_id: "nyx-desktop".into(),
            ..Default::default()
        },
        ..window::Settings::default()
    }
}

impl App {
    pub fn boot(data_dir: PathBuf, start_hidden: bool) -> (Self, Task<Message>) {
        let client = Client::new(data_dir);
        let app = Self {
            client,
            screen: Screen::Loading,
            device: None,
            window: None,
            tray: None,
            tray_failed: false,
            toast: None,
            after_join: false,
        };
        let status = app.load_status();
        if start_hidden {
            return (app, status);
        }
        let (_, open) = window::open(window_settings());
        (app, Task::batch([open.map(Message::WindowOpened), status]))
    }

    pub fn title(&self, _: window::Id) -> String {
        "Nyx".into()
    }

    fn load_status(&self) -> Task<Message> {
        let c = self.client.clone();
        Task::perform(async move { e(c.status().await) }, Message::StatusLoaded)
    }

    fn vault_mut(&mut self) -> Option<&mut Vault> {
        match &mut self.screen {
            Screen::Main(v) => Some(v),
            _ => None,
        }
    }

    fn vault(&self) -> Option<&Vault> {
        match &self.screen {
            Screen::Main(v) => Some(v),
            _ => None,
        }
    }

    fn current_vault(&self) -> Option<String> {
        self.vault().and_then(|v| v.current.clone())
    }

    fn say(&mut self, text: impl Into<String>) {
        self.toast = Some((text.into(), Instant::now()));
    }

    fn open_window(&mut self) -> Task<Message> {
        match self.window {
            Some(id) => window::gain_focus(id),
            None => {
                let (_, open) = window::open(window_settings());
                open.map(Message::WindowOpened)
            }
        }
    }

    fn push_tray(&self) -> Task<Message> {
        let Some(TrayHandle(handle)) = self.tray.clone() else {
            return Task::none();
        };
        let unlocked = matches!(self.screen, Screen::Main(_));
        let device = self.device.clone().unwrap_or_default();
        Task::perform(
            async move {
                handle
                    .update(move |t| {
                        t.unlocked = unlocked;
                        t.device = device;
                    })
                    .await;
            },
            |_| Message::Noop,
        )
    }

    fn enter_main(&mut self) -> Task<Message> {
        self.screen = Screen::Main(Box::new(Vault {
            autostart: autostart_enabled(),
            ..Vault::default()
        }));
        let c = self.client.clone();
        Task::batch([
            Task::perform(async move { e(c.vaults().await) }, Message::VaultsLoaded),
            self.load_items(),
            self.load_approvals(),
            self.push_tray(),
        ])
    }

    fn load_items(&self) -> Task<Message> {
        let c = self.client.clone();
        let vault = self.current_vault();
        Task::perform(async move { e(c.items(vault).await) }, Message::ItemsLoaded)
    }

    fn load_detail(&self, id: String) -> Task<Message> {
        let c = self.client.clone();
        let vault = self.current_vault();
        Task::perform(async move { e(c.item(vault, id, false).await) }, Message::DetailLoaded)
    }

    fn load_code(&self) -> Task<Message> {
        let Some(v) = self.vault() else {
            return Task::none();
        };
        let Some(d) = &v.detail else {
            return Task::none();
        };
        if !d.fields.contains_key("otp") && !d.fields.contains_key("totp") {
            return Task::none();
        }
        let c = self.client.clone();
        let vault = v.current.clone();
        let id = d.summary.id.clone();
        Task::perform(async move { e(c.code(vault, id).await) }, Message::CodeLoaded)
    }

    fn load_approvals(&self) -> Task<Message> {
        let c = self.client.clone();
        Task::perform(async move { e(c.approvals().await) }, Message::ApprovalsLoaded)
    }

    fn load_page(&self, page: Page) -> Task<Message> {
        let c = self.client.clone();
        let vault = self.current_vault();
        match page {
            Page::Devices => Task::perform(async move { e(c.members(vault).await) }, Message::MembersLoaded),
            Page::Sync => Task::perform(async move { e(c.sync_info().await) }, Message::SyncLoaded),
            Page::Items => self.load_items(),
            Page::Browsers | Page::Settings => Task::none(),
        }
    }

    fn went_locked(&mut self) -> Task<Message> {
        self.screen = Screen::Locked(Unlock::default());
        self.push_tray()
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Noop => Task::none(),
            Message::WindowOpened(id) => {
                self.window = Some(id);
                window::gain_focus(id)
            }
            Message::CloseRequested(id) => {
                self.window = None;
                if self.tray.is_none() {
                    return iced::exit();
                }
                window::close(id)
            }
            Message::ShowRequested => self.open_window(),
            Message::TrayReady(handle) => {
                self.tray = Some(handle);
                self.push_tray()
            }
            Message::TrayFailed => {
                self.tray_failed = true;
                if self.window.is_none() { self.open_window() } else { Task::none() }
            }
            Message::Tray(ev) => match ev {
                TrayEvent::Open | TrayEvent::Unlock => self.open_window(),
                TrayEvent::Lock => self.update(Message::Lock),
                TrayEvent::Quit => iced::exit(),
            },
            Message::Tick => {
                if let Some((_, at)) = &self.toast
                    && at.elapsed() > Duration::from_secs(4)
                {
                    self.toast = None;
                }
                match &self.screen {
                    Screen::Main(_) | Screen::Locked(_) | Screen::Loading => {}
                    _ => return Task::none(),
                }
                let mut tasks = vec![self.load_status()];
                if let Screen::Main(v) = &self.screen {
                    tasks.push(self.load_approvals());
                    if v.page() == Page::Items && v.editor.is_none() {
                        tasks.push(self.load_items());
                    }
                }
                Task::batch(tasks)
            }
            Message::CodeTick => self.load_code(),
            Message::Retry => {
                self.screen = Screen::Loading;
                self.load_status()
            }
            Message::StatusLoaded(Err(err)) => {
                if matches!(self.screen, Screen::Loading) {
                    self.screen = Screen::Unreachable(err);
                }
                Task::none()
            }
            Message::StatusLoaded(Ok(st)) => {
                if st.device_name.is_some() {
                    self.device = st.device_name.clone();
                }
                match (&self.screen, st.initialized, st.unlocked) {
                    (Screen::Loading | Screen::Unreachable(_), false, _) => {
                        self.screen = Screen::Welcome;
                        self.push_tray()
                    }
                    (Screen::Loading | Screen::Unreachable(_) | Screen::Locked(_), true, true) => self.enter_main(),
                    (Screen::Loading | Screen::Unreachable(_), true, false) => self.went_locked(),
                    (Screen::Main(_), _, false) => {
                        self.say("Nyx locked itself.");
                        self.went_locked()
                    }
                    _ => self.push_tray(),
                }
            }

            Message::StartCreate => {
                self.screen = Screen::Create(SetupForm {
                    device: hostname(),
                    ..SetupForm::default()
                });
                Task::none()
            }
            Message::StartJoin => {
                self.screen = Screen::Join(SetupForm {
                    device: hostname(),
                    ..SetupForm::default()
                });
                Task::none()
            }
            Message::BackToWelcome => {
                self.screen = Screen::Welcome;
                Task::none()
            }
            Message::SetupDevice(s) => {
                if let Screen::Create(f) | Screen::Join(f) = &mut self.screen {
                    f.device = s;
                }
                Task::none()
            }
            Message::SetupPass(s) => {
                if let Screen::Create(f) | Screen::Join(f) = &mut self.screen {
                    f.pass = Zeroizing::new(s);
                }
                Task::none()
            }
            Message::SetupPass2(s) => {
                if let Screen::Create(f) | Screen::Join(f) = &mut self.screen {
                    f.pass2 = Zeroizing::new(s);
                }
                Task::none()
            }
            Message::SetupLink(s) => {
                if let Screen::Join(f) = &mut self.screen {
                    f.link = s;
                }
                Task::none()
            }
            Message::SubmitCreate | Message::SubmitJoin => {
                let joining = matches!(message, Message::SubmitJoin);
                let data_dir = self.client.data_dir.clone();
                let (Screen::Create(f) | Screen::Join(f)) = &mut self.screen else {
                    return Task::none();
                };
                if f.busy {
                    return Task::none();
                }
                if let Some(problem) = setup_problem(f, joining) {
                    f.error = Some(problem);
                    return Task::none();
                }
                if joining && let Err(err) = crate::client::decode_pair_link(&f.link) {
                    f.error = Some(err.to_string());
                    return Task::none();
                }
                f.busy = true;
                f.error = None;
                let device = f.device.trim().to_string();
                let pass = f.pass.clone();
                if joining {
                    Task::perform(
                        async move {
                            tokio::task::spawn_blocking(move || {
                                nyx_cli::setup::init_device(&data_dir, &device, None, pass.as_bytes(), Default::default())
                                    .map(|_| ())
                            })
                            .await
                            .map_err(|err| err.to_string())
                            .and_then(e)
                        },
                        Message::JoinInitialized,
                    )
                } else {
                    Task::perform(
                        async move {
                            tokio::task::spawn_blocking(move || {
                                nyx_cli::setup::init_device(
                                    &data_dir,
                                    &device,
                                    Some("personal"),
                                    pass.as_bytes(),
                                    Default::default(),
                                )
                                .and_then(|done| {
                                    done.vault
                                        .map(|v| Secret::new(v.mnemonic.to_string()))
                                        .ok_or_else(|| anyhow::anyhow!("the vault was not created"))
                                })
                            })
                            .await
                            .map_err(|err| err.to_string())
                            .and_then(e)
                        },
                        Message::Created,
                    )
                }
            }
            Message::Created(result) => {
                let pass = match &self.screen {
                    Screen::Create(f) => f.pass.clone(),
                    _ => return Task::none(),
                };
                match result {
                    Ok(words) => {
                        self.screen = Screen::Recovery(Recovery {
                            words: Zeroizing::new(words.0.to_string()),
                            saved_to: None,
                            confirmed: false,
                            error: None,
                        });
                        let c = self.client.clone();
                        Task::perform(async move { e(c.unlock(pass).await) }, |_| Message::Noop)
                    }
                    Err(err) => {
                        if let Screen::Create(f) = &mut self.screen {
                            f.busy = false;
                            f.error = Some(err);
                        }
                        Task::none()
                    }
                }
            }
            Message::JoinInitialized(result) => {
                let Screen::Join(f) = &mut self.screen else {
                    return Task::none();
                };
                if let Err(err) = result {
                    f.busy = false;
                    f.error = Some(err);
                    return Task::none();
                }
                let c = self.client.clone();
                let pass = f.pass.clone();
                let link = f.link.clone();
                Task::perform(
                    async move {
                        c.unlock(pass).await.map_err(|err| err.to_string())?;
                        e(c.pair_join(link).await)
                    },
                    Message::Joined,
                )
            }
            Message::Joined(Ok(name)) => {
                self.say(format!("This computer joined “{name}”."));
                self.enter_main()
            }
            Message::Joined(Err(err)) => {
                self.say(format!("Pairing failed: {err}"));
                self.screen = Screen::Locked(Unlock {
                    error: Some(format!(
                        "Nyx is set up on this computer, but pairing failed: {err}. Unlock, then use Devices to try again."
                    )),
                    ..Unlock::default()
                });
                self.after_join = true;
                self.push_tray()
            }
            Message::SaveRecovery => {
                let Screen::Recovery(r) = &self.screen else {
                    return Task::none();
                };
                let words = r.words.clone();
                Task::perform(async move { e(save_recovery_kit(words)) }, Message::RecoverySaved)
            }
            Message::RecoverySaved(result) => {
                if let Screen::Recovery(r) = &mut self.screen {
                    match result {
                        Ok(path) => {
                            r.saved_to = Some(path);
                            r.error = None;
                        }
                        Err(err) => r.error = Some(err),
                    }
                }
                Task::none()
            }
            Message::RecoveryConfirmed(v) => {
                if let Screen::Recovery(r) = &mut self.screen {
                    r.confirmed = v;
                }
                Task::none()
            }
            Message::FinishRecovery => {
                self.screen = Screen::Loading;
                self.load_status()
            }

            Message::UnlockPass(s) => {
                if let Screen::Locked(u) = &mut self.screen {
                    u.pass = Zeroizing::new(s);
                }
                Task::none()
            }
            Message::SubmitUnlock => {
                let Screen::Locked(u) = &mut self.screen else {
                    return Task::none();
                };
                if u.busy || u.pass.is_empty() {
                    return Task::none();
                }
                u.busy = true;
                u.error = None;
                let c = self.client.clone();
                let pass = u.pass.clone();
                Task::perform(async move { e(c.unlock(pass).await) }, Message::Unlocked)
            }
            Message::Unlocked(Ok(())) => {
                let joined_late = std::mem::take(&mut self.after_join);
                let t = self.enter_main();
                if joined_late && let Some(v) = self.vault_mut() {
                    v.page = Some(Page::Devices);
                }
                t
            }
            Message::Unlocked(Err(err)) => {
                if let Screen::Locked(u) = &mut self.screen {
                    u.busy = false;
                    u.pass = Zeroizing::new(String::new());
                    u.error = Some(err);
                }
                Task::none()
            }
            Message::Lock => {
                let c = self.client.clone();
                Task::perform(async move { e(c.lock().await) }, Message::Locked)
            }
            Message::Locked(Ok(())) => self.went_locked(),
            Message::Locked(Err(err)) => {
                self.say(err);
                Task::none()
            }

            Message::VaultsLoaded(Ok(vaults)) => {
                if let Some(v) = self.vault_mut() {
                    if v.current.is_none() {
                        v.current = vaults.iter().find(|x| x.is_default).map(|x| x.name.clone());
                    }
                    v.vaults = vaults;
                }
                Task::none()
            }
            Message::PickVault(name) => {
                if let Some(v) = self.vault_mut() {
                    v.current = Some(name);
                    v.selected = None;
                    v.detail = None;
                    v.editor = None;
                    v.loaded = false;
                }
                self.load_items()
            }
            Message::ItemsLoaded(Ok(items)) => {
                if let Some(v) = self.vault_mut() {
                    v.items = items;
                    v.loaded = true;
                    if let Some(sel) = &v.selected
                        && !v.items.iter().any(|i| &i.id == sel)
                    {
                        v.selected = None;
                        v.detail = None;
                    }
                }
                Task::none()
            }
            Message::Search(s) => {
                if let Some(v) = self.vault_mut() {
                    v.search = s;
                }
                Task::none()
            }
            Message::Select(id) => {
                if let Some(v) = self.vault_mut() {
                    v.selected = Some(id.clone());
                    v.editor = None;
                    v.revealed.clear();
                    v.code = None;
                    v.confirm_delete = false;
                }
                self.load_detail(id)
            }
            Message::DetailLoaded(Ok(detail)) => {
                if let Some(v) = self.vault_mut() {
                    if v.selected.as_deref() != Some(detail.summary.id.as_str()) {
                        return Task::none();
                    }
                    v.detail = Some(detail);
                }
                self.load_code()
            }
            Message::Reveal(field) => {
                let (Some(v), c) = (self.vault(), self.client.clone()) else {
                    return Task::none();
                };
                let Some(d) = &v.detail else {
                    return Task::none();
                };
                let vault = v.current.clone();
                let id = d.summary.id.clone();
                let f = field.clone();
                Task::perform(
                    async move {
                        let detail = c.item(vault, id, true).await.map_err(|err| err.to_string())?;
                        detail
                            .fields
                            .get(&f)
                            .map(|s| Secret::new(s.clone()))
                            .ok_or_else(|| "that field is gone".to_string())
                    },
                    move |r| Message::Revealed(field.clone(), r),
                )
            }
            Message::Revealed(field, Ok(secret)) => {
                if let Some(v) = self.vault_mut() {
                    v.revealed.insert(field, secret);
                }
                Task::none()
            }
            Message::Hide(field) => {
                if let Some(v) = self.vault_mut() {
                    v.revealed.remove(&field);
                }
                Task::none()
            }
            Message::Copy(field) => {
                let Some(v) = self.vault() else {
                    return Task::none();
                };
                let Some(d) = &v.detail else {
                    return Task::none();
                };
                let c = self.client.clone();
                let vault = v.current.clone();
                let id = d.summary.id.clone();
                Task::perform(async move { e(c.copy_field(vault, id, field).await) }, Message::Copied)
            }
            Message::Copied(Ok(field)) => {
                let label = field_label(&field);
                if is_secret_name(&field) {
                    self.say(format!("{label} copied. It clears in {} seconds.", crate::client::COPY_CLEAR_SECS));
                } else {
                    self.say(format!("{label} copied."));
                }
                Task::none()
            }
            Message::CodeLoaded(Ok(code)) => {
                if let Some(v) = self.vault_mut() {
                    v.code = Some(code);
                }
                Task::none()
            }
            Message::ToggleFavorite => {
                let Some(v) = self.vault() else {
                    return Task::none();
                };
                let Some(d) = &v.detail else {
                    return Task::none();
                };
                let c = self.client.clone();
                let vault = v.current.clone();
                let id = d.summary.id.clone();
                let fav = !d.summary.favorite;
                Task::perform(async move { e(c.set_favorite(vault, id, fav).await) }, Message::Favorited)
            }
            Message::Favorited(Ok(())) => {
                let id = self.vault().and_then(|v| v.selected.clone());
                Task::batch([self.load_items(), id.map(|i| self.load_detail(i)).unwrap_or_else(Task::none)])
            }
            Message::Delete => {
                let Some(v) = self.vault_mut() else {
                    return Task::none();
                };
                if !v.confirm_delete {
                    v.confirm_delete = true;
                    return Task::none();
                }
                let Some(id) = v.selected.clone() else {
                    return Task::none();
                };
                let vault = v.current.clone();
                let c = self.client.clone();
                Task::perform(async move { e(c.delete_item(vault, id).await) }, Message::Deleted)
            }
            Message::Deleted(Ok(())) => {
                if let Some(v) = self.vault_mut() {
                    v.selected = None;
                    v.detail = None;
                    v.confirm_delete = false;
                }
                self.say("Moved to the trash.");
                self.load_items()
            }

            Message::NewItem(kind) => {
                if let Some(v) = self.vault_mut() {
                    v.page = Some(Page::Items);
                    v.selected = None;
                    v.detail = None;
                    v.editor = Some(Editor::new(kind));
                }
                Task::none()
            }
            Message::EditItem => {
                let Some(v) = self.vault() else {
                    return Task::none();
                };
                let Some(d) = &v.detail else {
                    return Task::none();
                };
                let c = self.client.clone();
                let vault = v.current.clone();
                let id = d.summary.id.clone();
                Task::perform(
                    async move { e(c.item(vault, id, true).await).map(|d| Revealed(Arc::new(d))) },
                    Message::EditLoaded,
                )
            }
            Message::EditLoaded(Ok(Revealed(d))) => {
                if let Some(v) = self.vault_mut() {
                    v.editor = Some(editor_from(&d));
                }
                Task::none()
            }
            Message::EditorTitle(s) => self.edit(|ed| ed.title = s),
            Message::EditorUsername(s) => self.edit(|ed| ed.username = s),
            Message::EditorPassword(s) => self.edit(|ed| ed.password = Zeroizing::new(s)),
            Message::EditorUrl(s) => self.edit(|ed| ed.url = s),
            Message::EditorOtp(s) => self.edit(|ed| ed.otp = Zeroizing::new(s)),
            Message::EditorNotes(s) => self.edit(|ed| ed.notes = s),
            Message::EditorTogglePassword => self.edit(|ed| ed.show_password = !ed.show_password),
            Message::EditorGenerate => self.edit(|ed| {
                ed.password = Zeroizing::new(nyx_core::health::generate_password(20, true).to_string());
                ed.show_password = true;
            }),
            Message::EditorCancel => {
                if let Some(v) = self.vault_mut() {
                    v.editor = None;
                }
                Task::none()
            }
            Message::EditorSave => {
                let c = self.client.clone();
                let Some(v) = self.vault_mut() else {
                    return Task::none();
                };
                let vault = v.current.clone();
                let Some(ed) = v.editor.as_mut() else {
                    return Task::none();
                };
                if ed.busy {
                    return Task::none();
                }
                let title = ed.title.trim().to_string();
                if title.is_empty() {
                    ed.error = Some("Give it a name.".into());
                    return Task::none();
                }
                let mut fields = BTreeMap::new();
                let mut put = |k: &str, val: &str| {
                    if !val.trim().is_empty() {
                        fields.insert(k.to_string(), val.to_string());
                    }
                };
                match ed.kind {
                    Kind::Login => {
                        put("username", ed.username.trim());
                        put("password", &ed.password);
                        put("url", ed.url.trim());
                        put("otp", ed.otp.trim());
                        put("notes", &ed.notes);
                    }
                    Kind::Note => put("notes", &ed.notes),
                }
                ed.busy = true;
                ed.error = None;
                let kind = match ed.kind {
                    Kind::Login => "login",
                    Kind::Note => "note",
                }
                .to_string();
                match ed.id.clone() {
                    Some(id) => Task::perform(
                        async move {
                            c.edit_item(vault, id.clone(), Some(title), fields).await.map_err(|err| err.to_string())?;
                            Ok(id)
                        },
                        Message::EditorSaved,
                    ),
                    None => Task::perform(async move { e(c.add_item(vault, kind, title, fields).await) }, Message::EditorSaved),
                }
            }
            Message::EditorSaved(Ok(id)) => {
                if let Some(v) = self.vault_mut() {
                    v.editor = None;
                    v.selected = Some(id.clone());
                    v.revealed.clear();
                }
                self.say("Saved.");
                Task::batch([self.load_items(), self.load_detail(id)])
            }
            Message::EditorSaved(Err(err)) => self.edit(|ed| {
                ed.busy = false;
                ed.error = Some(err);
            }),

            Message::Go(page) => {
                if let Some(v) = self.vault_mut() {
                    v.page = Some(page);
                    v.editor = None;
                }
                self.load_page(page)
            }
            Message::MembersLoaded(Ok(m)) => {
                if let Some(v) = self.vault_mut() {
                    v.members = m;
                }
                Task::none()
            }
            Message::PairStart => {
                if let Some(v) = self.vault_mut() {
                    v.pairing = Pairing::Starting;
                }
                let c = self.client.clone();
                let vault = self.current_vault();
                Task::perform(async move { e(c.pair_start(vault).await) }, Message::PairOffered)
            }
            Message::PairOffered(Ok(offer)) => {
                if let Some(v) = self.vault_mut() {
                    v.pairing = Pairing::Waiting(offer, Instant::now());
                }
                let c = self.client.clone();
                Task::perform(async move { e(c.pair_wait().await) }, Message::PairFinished)
            }
            Message::PairOffered(Err(err)) => {
                if let Some(v) = self.vault_mut() {
                    v.pairing = Pairing::Failed(err);
                }
                Task::none()
            }
            Message::PairFinished(result) => {
                if let Some(v) = self.vault_mut() {
                    if matches!(v.pairing, Pairing::Idle) {
                        return Task::none();
                    }
                    v.pairing = match result {
                        Ok(name) => Pairing::Done(name),
                        Err(err) => Pairing::Failed(err),
                    };
                }
                self.load_page(Page::Devices)
            }
            Message::PairCancel => {
                if let Some(v) = self.vault_mut() {
                    v.pairing = Pairing::Idle;
                }
                let c = self.client.clone();
                Task::perform(async move { e(c.pair_cancel().await) }, |_| Message::Noop)
            }
            Message::CopyText(t) => {
                self.say("Copied.");
                iced::clipboard::write(t)
            }
            Message::SyncLoaded(Ok(info)) => {
                if let Some(v) = self.vault_mut() {
                    v.sync = Some(info);
                }
                Task::none()
            }
            Message::SyncNow => {
                if let Some(v) = self.vault_mut() {
                    v.syncing = true;
                }
                let c = self.client.clone();
                let vault = self.current_vault();
                Task::perform(async move { e(c.sync_now(vault).await) }, Message::Synced)
            }
            Message::Synced(result) => {
                if let Some(v) = self.vault_mut() {
                    v.syncing = false;
                }
                match result {
                    Ok(r) if r.pulled + r.pushed == 0 => self.say("Everything is up to date."),
                    Ok(r) => self.say(format!("Synced: {} received, {} sent.", r.pulled, r.pushed)),
                    Err(err) => self.say(format!("Sync failed: {err}")),
                }
                Task::batch([self.load_items(), self.load_page(Page::Sync)])
            }
            Message::ToggleAutoSync(on) => {
                let c = self.client.clone();
                Task::perform(async move { e(c.set_auto_sync(on).await) }, Message::AutoSyncSet)
            }
            Message::AutoSyncSet(r) => {
                if let Err(err) = r {
                    self.say(err);
                }
                self.load_page(Page::Sync)
            }
            Message::ConnectBrowser(target) => {
                if let Some(v) = self.vault_mut() {
                    v.browser_busy = Some(target);
                }
                let c = self.client.clone();
                Task::perform(async move { e(c.connect_browser(target).await) }, move |r| {
                    Message::BrowserConnected(target, r)
                })
            }
            Message::BrowserConnected(target, r) => {
                if let Some(v) = self.vault_mut() {
                    v.browser_busy = None;
                }
                match r {
                    Ok(()) => self.say(format!("{} can now talk to Nyx. Restart the browser if it was open.", browser_name(target))),
                    Err(err) => self.say(err),
                }
                Task::none()
            }
            Message::ApprovalsLoaded(Ok(list)) => {
                let had = self.vault().map(|v| v.approvals.len()).unwrap_or(0);
                let now = list.len();
                if let Some(v) = self.vault_mut() {
                    v.approvals = list;
                }
                if now > had { self.open_window() } else { Task::none() }
            }
            Message::Decide(id, allow) => {
                if let Some(v) = self.vault_mut() {
                    v.approvals.retain(|a| a.id != id);
                }
                let c = self.client.clone();
                Task::perform(async move { e(c.decide(id, allow).await) }, Message::Decided)
            }
            Message::SetAutostart(on) => {
                match set_autostart(on) {
                    Ok(()) => {
                        if let Some(v) = self.vault_mut() {
                            v.autostart = on;
                        }
                    }
                    Err(err) => self.say(format!("Couldn't change that: {err}")),
                }
                Task::none()
            }
            Message::Decided(r) => {
                if let Err(err) = r {
                    self.say(err);
                }
                self.load_approvals()
            }

            Message::VaultsLoaded(Err(err))
            | Message::ItemsLoaded(Err(err))
            | Message::DetailLoaded(Err(err))
            | Message::EditLoaded(Err(err))
            | Message::Revealed(_, Err(err))
            | Message::Copied(Err(err))
            | Message::Favorited(Err(err))
            | Message::Deleted(Err(err))
            | Message::MembersLoaded(Err(err))
            | Message::SyncLoaded(Err(err)) => {
                if err == "Nyx is locked." {
                    return self.went_locked();
                }
                self.say(err);
                Task::none()
            }
            Message::CodeLoaded(Err(_)) | Message::ApprovalsLoaded(Err(_)) => Task::none(),
        }
    }

    fn edit(&mut self, f: impl FnOnce(&mut Editor)) -> Task<Message> {
        if let Some(ed) = self.vault_mut().and_then(|v| v.editor.as_mut()) {
            f(ed);
        }
        Task::none()
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            window::close_requests().map(Message::CloseRequested),
            iced::time::every(Duration::from_secs(2)).map(|_| Message::Tick),
            Subscription::run(tray_stream),
            Subscription::run(show_stream),
        ];
        if self.vault().is_some_and(|v| v.code.is_some()) {
            subs.push(iced::time::every(Duration::from_secs(1)).map(|_| Message::CodeTick));
        }
        Subscription::batch(subs)
    }
}

fn autostart_file() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("autostart").join("nyx-desktop.desktop"))
}

pub fn autostart_enabled() -> bool {
    autostart_file().is_some_and(|p| p.is_file())
}

fn set_autostart(on: bool) -> anyhow::Result<()> {
    let path = autostart_file().ok_or_else(|| anyhow::anyhow!("no home folder"))?;
    if !on {
        return match std::fs::remove_file(&path) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err.into()),
            _ => Ok(()),
        };
    }
    let exe = std::env::current_exe()?;
    let exe = exe.to_string_lossy();
    if exe.contains(['"', '\\', '\n', '%', '`', '$']) {
        anyhow::bail!("the Nyx program is in a folder with unusual characters");
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(
        &path,
        format!(
            "[Desktop Entry]\nType=Application\nName=Nyx\nComment=Keep Nyx in the tray\nExec=\"{exe}\" --hidden\nIcon=nyx\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
        ),
    )?;
    Ok(())
}

fn setup_problem(f: &SetupForm, joining: bool) -> Option<String> {
    if f.device.trim().is_empty() {
        return Some("Give this computer a name.".into());
    }
    if f.pass.chars().count() < nyx_cli::setup::MIN_PASSPHRASE_CHARS {
        return Some(format!(
            "Use a passphrase of at least {} characters. A few random words work well.",
            nyx_cli::setup::MIN_PASSPHRASE_CHARS
        ));
    }
    if *f.pass != *f.pass2 {
        return Some("The two passphrases don't match.".into());
    }
    if joining && f.link.trim().is_empty() {
        return Some("Paste the pairing code from your other computer.".into());
    }
    None
}

fn save_recovery_kit(words: Zeroizing<String>) -> anyhow::Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let home = std::env::var("HOME").map(PathBuf::from)?;
    let dir = ["Documents", ""].iter().map(|d| home.join(d)).find(|p| p.is_dir()).unwrap_or(home);
    let mut path = dir.join("Nyx Recovery Kit.txt");
    let mut n = 2;
    while path.exists() {
        path = dir.join(format!("Nyx Recovery Kit ({n}).txt"));
        n += 1;
    }
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
    let body = Zeroizing::new(format!(
        "NYX RECOVERY KIT\n\nThese 24 words can recover your vault if you lose every device.\nAnyone who has them can open your vault. Print this, store it somewhere safe, then delete this file.\n\n{}\n",
        numbered_words(&words)
    ));
    file.write_all(body.as_bytes())?;
    Ok(path)
}

pub fn numbered_words(words: &str) -> String {
    words
        .split_whitespace()
        .enumerate()
        .map(|(i, w)| format!("{:>2}. {w}", i + 1))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn browser_name(target: &str) -> &'static str {
    match target {
        "firefox" => "Firefox",
        "chrome" => "Chrome",
        "chromium" => "Chromium",
        "brave" => "Brave",
        _ => "The browser",
    }
}

pub fn is_secret_name(field: &str) -> bool {
    matches!(field, "password" | "otp" | "totp" | "pin" | "cvv" | "secret" | "private-key" | "credential" | "token")
}

pub fn field_label(field: &str) -> String {
    match field {
        "username" => "Username".into(),
        "password" => "Password".into(),
        "url" => "Website".into(),
        "otp" | "totp" => "One-time code".into(),
        "notes" => "Notes".into(),
        other => {
            let spaced = other.replace(['_', '-'], " ");
            let mut c = spaced.chars();
            c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
        }
    }
}

fn editor_from(d: &ItemDetail) -> Editor {
    let get = |k: &str| d.fields.get(k).cloned().unwrap_or_default();
    let kind = if d.summary.kind == "note" { Kind::Note } else { Kind::Login };
    Editor {
        id: Some(d.summary.id.clone()),
        kind,
        title: d.summary.title.clone(),
        username: get("username"),
        password: Zeroizing::new(get("password")),
        url: get("url"),
        otp: Zeroizing::new(d.fields.get("otp").or_else(|| d.fields.get("totp")).cloned().unwrap_or_default()),
        notes: get("notes"),
        ..Editor::new(kind)
    }
}

fn tray_stream() -> impl iced::futures::Stream<Item = Message> {
    iced::stream::channel(16, async |mut out: iced::futures::channel::mpsc::Sender<Message>| {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let tray = NyxTray {
            tx,
            unlocked: false,
            device: String::new(),
        };
        match tray.spawn().await {
            Ok(handle) => {
                drop(out.send(Message::TrayReady(TrayHandle(handle))).await);
                while let Some(ev) = rx.recv().await {
                    drop(out.send(Message::Tray(ev)).await);
                }
            }
            Err(_) => {
                drop(out.send(Message::TrayFailed).await);
            }
        }
        std::future::pending::<()>().await;
    })
}

fn show_stream() -> impl iced::futures::Stream<Item = Message> {
    iced::stream::channel(4, async |mut out: iced::futures::channel::mpsc::Sender<Message>| {
        let std_listener = SHOW_LISTENER.get().and_then(|m| m.lock().ok()?.take());
        if let Some(l) = std_listener
            && l.set_nonblocking(true).is_ok()
            && let Ok(listener) = tokio::net::UnixListener::from_std(l)
        {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
                drop(out.send(Message::ShowRequested).await);
            }
        }
        std::future::pending::<()>().await;
    })
}
