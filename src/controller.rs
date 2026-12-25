//! The window's brain. It lives on the UI thread: it reads the adapters, picks the network,
//! loads its history, starts and stops scans, and on a 200 ms timer (only while a scan runs)
//! copies the scan into the window's models. Everything that touches the network or the disk
//! runs on a worker; its answer comes back as a `Msg` (newest wins). The .slint files lay out
//! what it hands them; every number, word and colour choice is made here or in `view`.

mod calc;

use crate::check::{Dot, Fetched, Local, Release, Rows};
use crate::history::{self, Loaded, NetFile};
use crate::net::{self, Adapter, Mac, Neighbour, Targets};
use crate::portable::Mode;
use crate::prefs::{Change, Store, write_atomic};
use crate::scan::{self, Clock, Net, Session};
use crate::view::{self, Device, LocalTime, SortKey, State as DevState, Where};
use crate::{AppWindow, CalcCol, CheckDot, CheckRow, ChipItem, DetailInfo, DeviceRow, PairRow, PortRow, Prefs, SummaryInfo, Theme, ToastItem, ToastKind};
use slint::platform::Key;
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};
use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What Windows records of any program it runs: said in the Portable chip's tip.
const PORTABLE_TRACE: &str = "Nothing goes to this PC's profile or registry, but Windows still records that a program ran (Prefetch, recent-programs lists) and the folder Save CSV last used.";

/// What a portable copy that writes nothing keeps in memory, and for how long: said in that tip.
const READ_ONLY_KEEPS: &str = "settings are kept until VibeScan closes, scans and labels only while their network is selected.";

/// How often the window looks at a running scan.
pub const POLL_MS: u64 = 200;
/// Auto-rescan: this long after a scan ends, the next one starts.
pub const AUTO_MS: u64 = 300_000;
/// The width the services column gives its chips (px), and what a chip costs.
const CHIPS_PX: usize = 220;

/// A path to save to (the system's dialog), from a suggested file name (`Services::save_as`).
pub type SaveAs = Box<dyn Fn(&str) -> Option<PathBuf>>;
/// A page in the browser, or why not (`Services::open`).
pub type OpenFn = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

/// What the controller needs from the outside world; the tests hand it fakes.
pub struct Services {
    pub net: Arc<dyn Net>,
    /// Tests: no threads anywhere (workers run inline, scans run when stepped).
    pub manual: bool,
    /// Tests (manual only): while set, workers' jobs wait for `App::release` (a worker that has
    /// not answered yet, in a chosen order).
    pub hold: Rc<std::cell::Cell<bool>>,
    /// %LOCALAPPDATA%\com.tedkj.vibescan (the networks' histories go below it).
    pub local_data: PathBuf,
    pub copy: Box<dyn Fn(&str) -> bool>,
    /// A path to save the CSV to (the system's dialog), from a suggested file name.
    pub save_as: SaveAs,
    pub reveal: Box<dyn Fn(&Path)>,
    /// A device's page in the browser (a shell call: run on a worker).
    pub open: OpenFn,
    /// Unix seconds now.
    pub now: Box<dyn Fn() -> u64>,
    pub tz: Box<dyn Fn(u64) -> LocalTime>,
    /// Milliseconds, for measuring scans.
    pub clock: Clock,
    /// The user's list separator and decimal symbol, asked at each CSV export.
    pub csv_format: Box<dyn Fn() -> crate::csvformat::CsvFormat>,
    /// A web page in the browser (About's link).
    pub open_url: Box<dyn Fn(&str)>,
    /// The install check's offline half, on its worker: this copy's files, their signatures and
    /// hashes (`trust::inspect_from`; true: installed, so the uninstaller too).
    pub inspect: Fetcher<bool, Local>,
    /// The install check's online half, on its worker: the release list at a path on the site,
    /// waited for at most `release.wait`. Only `main` hands in the real one (the exe's
    /// `site::fetch_release_list`, in no test build); the tests hand in fakes.
    pub fetch: Fetcher<str, Fetched>,
    /// What the check holds the list to: the app, its version, the list's key, the code signer.
    pub release: Release,
    /// Installed, or portable (settings and histories beside the exe; read-only: in memory).
    pub mode: Mode,
}

/// A blocking call the check's worker makes.
pub type Fetcher<A, R> = Arc<dyn Fn(&A) -> R + Send + Sync>;

impl Services {
    /// The real services. `fetch` is the release-list fetcher: `main` hands in the exe's
    /// `site::fetch_release_list`, and is the only place that names it.
    pub fn system(mode: Mode, local_data: PathBuf, fetch: Fetcher<str, Fetched>) -> Services {
        // The exe's identity as this process started from it, taken now, before an install
        // could replace it, and handed to every check.
        let started = crate::trust::exe_identity();
        Services {
            net: Arc::new(scan::SystemNet),
            manual: false,
            hold: Rc::default(),
            local_data,
            copy: Box::new(|t| crate::host::copy_text(t).is_ok()),
            save_as: Box::new(crate::host::save_dialog),
            reveal: Box::new(|p| {
                let _ = crate::host::reveal(p, true);
            }),
            open: Arc::new(crate::host::open_device),
            now: Box::new(crate::host::now_unix),
            tz: Box::new(crate::host::local_time),
            clock: scan::wall_clock(),
            csv_format: Box::new(crate::host::csv_format),
            // The shell can take a moment: never on the window's thread.
            open_url: Box::new(|u| {
                let u = u.to_string();
                std::thread::spawn(move || {
                    let _ = crate::host::open_url(&u);
                });
            }),
            inspect: Arc::new(move |installed: &bool| crate::trust::inspect_from(started, &crate::trust::own_exe(), *installed)),
            fetch,
            release: Release::this(),
            mode,
        }
    }
}

/// How often the window looks whether a running check has its answer.
const CHECK_POLL_MS: u64 = 50;

/// `fetch` on a thread of its own, waited for at most `deadline` (FETCH_DEADLINE):
/// past it the answer is `TimedOut`, whatever the site or a proxy is doing, and the thread is
/// left to end by itself (the real fetcher's read loop stops at the same deadline, and WinHTTP's
/// own timeouts bound each step); its late answer goes nowhere.
fn fetch_within(fetch: Fetcher<str, Fetched>, path: String, deadline: Duration) -> Fetched {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let _ = tx.send(fetch(&path));
    });
    match rx.recv_timeout(deadline) {
        Ok(f) => f,
        Err(RecvTimeoutError::Timeout) => Fetched::TimedOut,
        Err(RecvTimeoutError::Disconnected) => Fetched::Failed("the fetch stopped before it answered".into()),
    }
}

/// One change to the prefs, applied by the prefs thread onto the newest saved ones.
type PrefsChange = Change<Prefs>;

/// After a change, when the window looks whether the prefs thread met a garbled file.
const PREFS_TELL_MS: u64 = 500;

/// How long the window waits at exit for its prefs writer, and then for the last write.
const PREFS_FINISH: Duration = Duration::from_secs(2);

/// The thread that saves prefs changes, in order: `save_prefs` queues each change on the store
/// (`Store::queue`: no disk) and wakes this thread once per change. It takes every wake already
/// waiting and writes ONCE for the burst (`Store::flush`: every queued change put onto the file
/// as read right before the write, another instance's changes included, in order, so the last
/// value of each setting wins; onto this window's own when the file is garbled or missing;
/// nothing while the file cannot be read). Reading prefs.json is the disk too: never on the
/// window's thread (a profile on a dead share froze it). Once the store is stopped
/// (`finish_prefs_of` gave up) it writes nothing more and ends.
fn prefs_writer(store: Store<Prefs>, pending: Arc<AtomicUsize>) -> Sender<()> {
    let (tx, rx) = channel::<()>();
    std::thread::spawn(move || {
        while rx.recv().is_ok() {
            let mut woken = 1;
            while rx.try_recv().is_ok() {
                woken += 1;
            }
            store.flush();
            pending.fetch_sub(woken, Ordering::SeqCst);
            if store.stopped() {
                break;
            }
        }
    });
    tx
}

/// At exit (and in tests): let the prefs writer take every change waiting (at most `limit`), then
/// write what is unwritten onto the file as it is now, on a thread of its own, waited for at most
/// `limit` too: a prefs file on a share that stopped answering never holds the window's thread
/// for good. A file that still cannot be read gets nothing (the
/// change is lost, the other instance's prefs are not). When either wait gives up, the store is
/// stopped (`Store::stop`): after this returns, the only write that can still land is one already
/// inside `write_atomic` at that moment (whole or not at all; the folder made if missing, so a
/// caller that removes the folder waits for it first with `Store::settle`). Every later flush
/// writes nothing; the changes not written are lost, unsaid, as they would be when the process
/// ends.
fn finish_prefs_of(store: &Store<Prefs>, pending: &AtomicUsize, limit: Duration) {
    let start = Instant::now();
    while pending.load(Ordering::SeqCst) > 0 && start.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(2));
    }
    if pending.load(Ordering::SeqCst) > 0 {
        store.stop();
        return;
    }
    let s = store.clone();
    let (tx, rx) = channel::<()>();
    std::thread::spawn(move || {
        s.flush();
        let _ = tx.send(());
    });
    if rx.recv_timeout(limit).is_err() {
        store.stop();
    }
}

/// What a worker reports back.
enum Msg {
    Context(Result<Ctx, String>),
    NetReady { seq: u64, gw_mac: Option<Mac>, id: String, path: PathBuf, loaded: Loaded },
    /// `before`: with a scan the window filed under another network than it had thought, that
    /// network's own history as it was before the scan.
    Saved { id: String, result: Result<(NetFile, Option<PathBuf>), String>, before: Option<NetFile> },
    Woke(Result<String, String>),
    Opened(Result<(), String>),
    /// The CSV was written (or not), and what it left out, for the toast.
    CsvSaved(Result<PathBuf, String>, String),
    /// The calculator's answer to input number `seq`.
    Calc { seq: u64, out: Box<crate::subnet::Outcome> },
}

/// This computer's side of things, read once at the start.
#[derive(Clone, Debug, Default)]
struct Ctx {
    adapters: Vec<Adapter>,
    default: Option<usize>,
    local_name: String,
    neighbours: Vec<Neighbour>,
}

/// The network being looked at.
#[derive(Clone, Debug)]
struct Sel {
    targets: Targets,
    /// The picked adapter, or the one whose subnet holds the whole custom range.
    adapter: Option<Adapter>,
    custom: bool,
    /// The history's id and file, once the gateway's MAC is known.
    id: Option<String>,
    path: Option<PathBuf>,
    gw_mac: Option<Mac>,
}

impl Sel {
    fn name(&self) -> String {
        match (&self.adapter, self.custom) {
            (Some(a), false) => a.name.clone(),
            (Some(a), true) => format!("{} (range)", a.name),
            (None, _) => "Custom range".into(),
        }
    }
}

/// Where the context stands for the scan about to start: every scan reads it again first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Fresh {
    #[default]
    No,
    /// Read again for a scan; the scan starts when it is back.
    Reading,
    /// Just read again: the next scan starts on it.
    Yes,
}

#[derive(Default)]
struct St {
    prefs: Prefs,
    ctx: Option<Ctx>,
    ctx_error: Option<String>,
    fresh: Fresh,
    /// Index into the adapters; the adapters' count means "Custom range".
    pick: usize,
    custom: bool,
    /// The range typed; and the one the current selection was made from.
    custom_text: String,
    /// The field's text the current range selection was made from: Escape puts it back.
    custom_committed: String,
    custom_error: Option<String>,
    sel: Option<Sel>,
    sel_seq: u64,
    file: NetFile,
    /// Only edits in this selection can be carried to a newly identified history.
    /// Keep the original label and the latest edit for each device.
    provisional_labels: std::collections::HashMap<String, (String, String)>,
    /// The history as it was when the current scan started ("new" is relative to it).
    before: NetFile,
    session: Option<Session>,
    session_sel: u64,
    scan_unix: u64,
    scan_saved: bool,
    scan_auto: bool,
    auto: bool,
    /// Unix time of the next auto-rescan.
    auto_at: Option<u64>,
    /// Scan as soon as the network is ready (a click while its gateway was being looked up).
    scan_when_ready: bool,
    /// Whether this selection's "not local" warning was shown.
    warned: bool,
    selected: Option<String>,
    /// Every device listed, and those the table shows (only printers while that filter is on).
    devices: Rc<Vec<Device>>,
    shown: Rc<Vec<Device>>,
    /// The PRINTERS tile filter: not remembered.
    printers_only: bool,
    sort: Option<SortKey>,
    desc: bool,
    scroll_seq: i32,
    toast_seq: i32,
    toast_paths: HashMap<i32, PathBuf>,
    /// Each toast's timer generation (only the newest timer counts) and its full time in ms.
    toast_time: HashMap<i32, (u64, u64)>,
    /// The subnet calculator shows in place of the devices.
    calc_open: bool,
    /// Its fields as they are now, the input number of the newest, and the answer shown.
    calc: crate::subnet::Input,
    calc_seq: u64,
    calc_out: Option<Arc<crate::subnet::Outcome>>,
    /// About's install check: its number (an answer for another one does nothing), and while it
    /// runs, where its answer comes from.
    check_seq: u64,
    check_rx: Option<Receiver<(u64, Rows)>>,
}

impl St {
    /// A running scan is already copied for the table on every poll. Only take
    /// a snapshot for the history when this selection's scan has just finished.
    fn finished_for_history(&mut self) -> Option<scan::Scan> {
        let scan = self.session.as_ref()?.scan.lock().unwrap();
        if scan.running() || self.scan_saved {
            return None;
        }
        self.scan_saved = true;
        (self.session_sel == self.sel_seq).then(|| scan.clone())
    }

    /// The unfiltered table uses the same devices as the summary.
    fn set_devices(&mut self, devices: Vec<Device>) {
        self.devices = Rc::new(devices);
        self.shown = if self.printers_only { Rc::new(self.devices.iter().filter(|d| d.printer).cloned().collect()) } else { self.devices.clone() };
        if let Some(sel) = &self.selected
            && !self.shown.iter().any(|d| row_id(d) == *sel)
        {
            self.selected = None;
        }
    }
}

pub struct App {
    ui: Weak<AppWindow>,
    svc: Services,
    store: Store<Prefs>,
    st: RefCell<St>,
    prefs_tx: Sender<()>,
    /// Changes queued on the store whose wake the prefs thread has not handled yet (written, or
    /// found unwritable, by its flush).
    prefs_pending: Arc<AtomicUsize>,
    inbox: Arc<Mutex<Vec<Msg>>>,
    rows: Rc<VecModel<DeviceRow>>,
    networks: Rc<VecModel<SharedString>>,
    names: Rc<VecModel<PairRow>>,
    v6: Rc<VecModel<SharedString>>,
    ports: Rc<VecModel<PortRow>>,
    services: Rc<VecModel<PairRow>>,
    toasts: Rc<VecModel<ToastItem>>,
    calc_cols: Rc<VecModel<CalcCol>>,
    timer: Timer,
    /// The window is closing: workers' jobs run inline (a history write must not die with the
    /// process), and `close` waits for those already under way.
    closing: std::cell::Cell<bool>,
    in_flight: Arc<std::sync::atomic::AtomicUsize>,
    auto_timer: Timer,
    /// The chip models of the rows on screen by their text, reused while unchanged (a new model
    /// would make the row look changed on every poll).
    chip_cache: RefCell<HashMap<String, ModelRc<ChipItem>>>,
    me: RefCell<std::rc::Weak<App>>,
    held: RefCell<Vec<Box<dyn FnOnce() -> Msg + Send>>>,
    check_rows: Rc<VecModel<CheckRow>>,
    check_timer: Timer,
}

thread_local! {
    static APP: RefCell<std::rc::Weak<App>> = const { RefCell::new(std::rc::Weak::new()) };
}

fn s(t: impl AsRef<str>) -> SharedString {
    t.as_ref().into()
}

fn key_is(text: &str, k: Key) -> bool {
    let c: char = k.into();
    text.chars().eq(std::iter::once(c))
}

impl App {
    /// Wire the controller to a window made by `crate::window`.
    pub fn attach(ui: &AppWindow, store: Store<Prefs>, svc: Services) -> Rc<App> {
        let prefs = store.load().sanitized();
        let st = St {
            sort: SortKey::from_name(&prefs.sort),
            desc: prefs.sort_desc,
            custom_text: prefs.custom.clone(),
            calc: prefs.calc(),
            prefs,
            ..St::default()
        };
        let prefs_pending = Arc::new(AtomicUsize::new(0));
        let prefs_tx = prefs_writer(store.clone(), prefs_pending.clone());
        let app = Rc::new(App {
            ui: ui.as_weak(),
            svc,
            store,
            st: RefCell::new(st),
            prefs_tx,
            prefs_pending,
            inbox: Arc::new(Mutex::new(Vec::new())),
            rows: Rc::new(VecModel::default()),
            networks: Rc::new(VecModel::default()),
            names: Rc::new(VecModel::default()),
            v6: Rc::new(VecModel::default()),
            ports: Rc::new(VecModel::default()),
            services: Rc::new(VecModel::default()),
            toasts: Rc::new(VecModel::default()),
            calc_cols: Rc::new(VecModel::default()),
            timer: Timer::default(),
            closing: std::cell::Cell::new(false),
            in_flight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            auto_timer: Timer::default(),
            chip_cache: RefCell::new(HashMap::new()),
            me: RefCell::new(std::rc::Weak::new()),
            held: RefCell::new(Vec::new()),
            check_rows: Rc::new(VecModel::default()),
            check_timer: Timer::default(),
        });
        *app.me.borrow_mut() = Rc::downgrade(&app);
        APP.with(|a| *a.borrow_mut() = Rc::downgrade(&app));
        ui.set_rows(ModelRc::from(app.rows.clone()));
        ui.set_networks(ModelRc::from(app.networks.clone()));
        ui.set_detail_names(ModelRc::from(app.names.clone()));
        ui.set_detail_v6(ModelRc::from(app.v6.clone()));
        ui.set_detail_ports(ModelRc::from(app.ports.clone()));
        ui.set_detail_services(ModelRc::from(app.services.clone()));
        ui.set_toasts(ModelRc::from(app.toasts.clone()));
        ui.set_calc_cols(ModelRc::from(app.calc_cols.clone()));
        ui.set_custom_text(s(&app.st.borrow().custom_text));
        ui.set_check_rows(ModelRc::from(app.check_rows.clone()));
        app.show_rows(&Rows::idle());
        let bits = if cfg!(target_pointer_width = "64") { "64-bit" } else { "32-bit" };
        let how = if app.svc.mode.portable() { "portable" } else { "installed for you" };
        ui.set_about_line(s(format!("version {} · {bits} · {how}", crate::VERSION)));
        // The Portable chip, and where a portable copy keeps its settings and histories.
        ui.set_portable(app.svc.mode.portable());
        let data = app.svc.mode.dir().map(|d| crate::text::clean_max(&d.join(crate::portable::DATA).to_string_lossy(), 2048)).unwrap_or_default();
        ui.set_portable_tip(s(match &app.svc.mode {
            Mode::Portable { .. } => format!("Settings and network histories are kept in {data}. {PORTABLE_TRACE}"),
            // A link in the data folder can be written through, so the tip names the link as the
            // reason; a folder that really cannot be written is said as that.
            Mode::ReadOnly { dir } => match crate::portable::data_link(dir) {
                Some(link) => format!("{} is a link, so VibeScan writes nothing there: {READ_ONLY_KEEPS} {PORTABLE_TRACE}", crate::text::clean_max(&link.to_string_lossy(), 2048)),
                None => format!("{data} cannot be written: {READ_ONLY_KEEPS} {PORTABLE_TRACE}"),
            },
            Mode::Installed => String::new(),
        }));
        app.wire(ui);
        app.rebuild();
        // A read-only copy writes nothing, so it never promises to keep the file aside.
        if app.store.broken() && app.store.is_memory_only() {
            app.toast("prefs.json could not be read: the settings are back to their defaults until VibeScan closes, and the file is left as it is.", ToastKind::Error, None);
        } else if app.store.broken() {
            app.toast("prefs.json could not be read: the settings are back to their defaults, and the old file will be kept as prefs.json.broken.", ToastKind::Error, None);
        }
        if matches!(app.svc.mode, Mode::ReadOnly { .. }) {
            app.toast("Portable, read-only: settings and network histories will not be kept.", ToastKind::Info, None);
        }
        app.read_context();
        // Keys work from the start (the F5 key, the arrows): the table has the focus.
        ui.invoke_focus_table();
        app
    }

    fn wire(self: &Rc<Self>, ui: &AppWindow) {
        macro_rules! on {
            ($setter:ident, |$a:ident $(, $arg:ident)*| $body:expr) => {{
                let w = Rc::downgrade(self);
                ui.$setter(move |$($arg),*| {
                    let Some($a) = w.upgrade() else { return Default::default() };
                    $body
                });
            }};
        }
        on!(on_network_picked, |a, i| a.network_picked(i));
        on!(on_custom_edited, |a, t| a.custom_edited(&t));
        on!(on_custom_accepted, |a| a.scan(false));
        on!(on_custom_escaped, |a| a.custom_escaped());
        on!(on_scan_clicked, |a| a.scan_clicked());
        on!(on_auto_toggled, |a| a.auto_toggled());
        on!(on_copy_export, |a| a.copy_export(false));
        on!(on_save_csv, |a| a.save_csv());
        on!(on_row_clicked, |a, id| a.row_clicked(&id));
        on!(on_row_opened, |a, id| a.row_opened(&id));
        on!(on_sort, |a, k| a.sort_clicked(k));
        on!(on_open_url, |a, u| a.open_url(&u));
        on!(on_label_edited, |a, id, t| a.label_edited(&id, &t));
        on!(on_wake, |a, id| a.wake(&id));
        on!(on_key, |a, t, c, sh| a.key(&t, c, sh));
        on!(on_toggle_theme, |a| a.toggle_theme());
        on!(on_copy_text, |a, t| (a.svc.copy)(&t));
        on!(on_toast_dismissed, |a, id| a.drop_toast(id));
        on!(on_toast_action, |a, id| a.toast_action(id));
        on!(on_dialogs_closed, |a| a.dialogs_closed());
        on!(on_check_install, |a| a.check_install());
        on!(on_open_site, |a| (a.svc.open_url)(crate::check::SITE));
        on!(on_printers_filter, |a| a.printers_filter());
        on!(on_calc_toggled, |a| a.calc_toggled());
        on!(on_calc_mode_picked, |a, i| a.calc_mode_picked(i));
        on!(on_calc_edited, |a, f, t| a.calc_edited(f, &t));
        on!(on_calc_row_clicked, |a, i| a.calc_row_clicked(i));
    }

    fn ui(&self) -> Option<AppWindow> {
        self.ui.upgrade()
    }

    fn now(&self) -> u64 {
        (self.svc.now)()
    }

    /// One change to the prefs: at once in memory, and by the prefs thread onto the newest
    /// saved ones (another instance's changes stay). A file found garbled on the way is told
    /// shortly after.
    fn save_prefs(&self, change: impl Fn(&mut Prefs) + Send + Sync + 'static) {
        let f: PrefsChange = Arc::new(change);
        f(&mut self.st.borrow_mut().prefs);
        // Queued on the store (no disk here) before its wake; the prefs thread writes a burst once.
        self.store.queue(Arc::new(move |p: &mut Prefs| {
            *p = std::mem::take(p).sanitized();
            f(p);
        }));
        self.prefs_pending.fetch_add(1, Ordering::SeqCst);
        if self.prefs_tx.send(()).is_err() {
            self.prefs_pending.fetch_sub(1, Ordering::SeqCst);
        }
        let w = self.me.borrow().clone();
        Timer::single_shot(Duration::from_millis(PREFS_TELL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.tell_garbled();
            }
        });
    }

    /// prefs.json turned garbled while the window was open: said once, after it was kept aside
    /// and this window's prefs written in its place.
    fn tell_garbled(&self) {
        if self.store.take_garbled() {
            self.toast("prefs.json was damaged: it is kept as prefs.json.broken, and this window's settings are saved in its place.", ToastKind::Error, None);
        }
    }

    /// At exit (and in tests): the prefs writer's last changes onto the file, two seconds at most
    /// for each wait; when one gives up nothing more is written (`finish_prefs_of`).
    pub fn finish_prefs(&self) {
        finish_prefs_of(&self.store, &self.prefs_pending, PREFS_FINISH);
    }

    // ---------- workers ----------

    /// Run `work` off the UI thread; its message comes back to `handle` (tests: at once).
    fn bg(&self, work: impl FnOnce() -> Msg + Send + 'static) {
        if self.svc.manual && self.svc.hold.get() && !self.closing.get() {
            self.held.borrow_mut().push(Box::new(work));
            return;
        }
        if self.svc.manual || self.closing.get() {
            let m = work();
            self.handle(m);
            return;
        }
        let inbox = self.inbox.clone();
        let in_flight = self.in_flight.clone();
        in_flight.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _ = std::thread::Builder::new().name("worker".into()).stack_size(256 * 1024).spawn(move || {
            let m = work();
            inbox.lock().unwrap().push(m);
            in_flight.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            let _ = slint::invoke_from_event_loop(|| {
                APP.with(|a| {
                    if let Some(app) = a.borrow().upgrade() {
                        app.drain();
                    }
                })
            });
        });
    }

    /// Tests: the jobs held back so far.
    pub fn held(&self) -> usize {
        self.held.borrow().len()
    }

    /// Tests: let the held jobs answer, in the order they were started.
    pub fn release(&self) {
        let jobs = std::mem::take(&mut *self.held.borrow_mut());
        for j in jobs {
            let m = j();
            self.handle(m);
        }
    }

    /// Tests: let only the newest held job answer (the older ones stay held: an answer that
    /// overtakes an older one).
    pub fn release_newest(&self) {
        let job = self.held.borrow_mut().pop();
        if let Some(j) = job {
            let m = j();
            self.handle(m);
        }
    }

    fn drain(&self) {
        let msgs = std::mem::take(&mut *self.inbox.lock().unwrap());
        for m in msgs {
            self.handle(m);
        }
    }

    fn handle(&self, m: Msg) {
        match m {
            Msg::Context(r) => self.context_read(r),
            Msg::NetReady { seq, gw_mac, id, path, loaded } => self.net_ready(seq, gw_mac, id, path, loaded),
            Msg::Saved { id, result, before } => self.saved(&id, result, before),
            Msg::Woke(r) => match r {
                Ok(t) => self.toast(&t, ToastKind::Ok, None),
                Err(e) => self.toast(&e, ToastKind::Error, None),
            },
            Msg::Opened(r) => {
                if let Err(e) = r {
                    self.toast(&e, ToastKind::Error, None);
                }
            }
            Msg::CsvSaved(r, left_out) => match r {
                Ok(p) => {
                    let file = p.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
                    self.toast(&format!("Saved {file}{left_out}"), ToastKind::Ok, Some(p));
                }
                Err(e) => self.toast(&e, ToastKind::Error, None),
            },
            Msg::Calc { seq, out } => self.calc_answered(seq, *out),
        }
        self.rebuild();
    }

    // ---------- the network ----------

    fn read_context(&self) {
        let net = self.svc.net.clone();
        self.bg(move || {
            Msg::Context(net.adapters().map(|all| {
                let adapters = net::offerable(all);
                let default = net::default_adapter(&adapters, net.best_interface());
                Ctx { adapters, default, local_name: net.local_name(), neighbours: net.neighbours() }
            }))
        });
    }

    fn context_read(&self, r: Result<Ctx, String>) {
        let (reading, first) = {
            let st = self.st.borrow();
            (st.fresh == Fresh::Reading, st.ctx.is_none())
        };
        if reading {
            self.context_reread(r);
            return;
        }
        if !first {
            // A read for a scan that a new selection overtook: that selection's own scan reads
            // again.
            return;
        }
        match r {
            Ok(ctx) => {
                let mut list: Vec<SharedString> = ctx.adapters.iter().map(|a| s(a.label())).collect();
                list.push(s("Custom range"));
                self.networks.set_vec(list);
                let mut st = self.st.borrow_mut();
                if !st.custom {
                    match ctx.default {
                        Some(i) => st.pick = i,
                        None => st.custom = true,
                    }
                }
                if st.custom {
                    st.pick = ctx.adapters.len();
                }
                st.ctx = Some(ctx);
            }
            Err(e) => {
                let mut st = self.st.borrow_mut();
                st.ctx_error = Some(e.clone());
                st.ctx = Some(Ctx::default());
                st.custom = true;
                self.networks.set_vec(vec![s("Custom range")]);
                drop(st);
                self.toast(&e, ToastKind::Error, None);
            }
        }
        self.select();
    }

    /// The context read again for a scan. The same link (adapter, address, subnet, gateway, and
    /// no other gateway MAC in the cache): the scan starts on it, the selection as it is.
    /// Otherwise the network is selected again (the picked adapter where it is now, else the
    /// default), and the scan starts once its history is ready.
    fn context_reread(&self, r: Result<Ctx, String>) {
        let ctx = match r {
            Ok(ctx) => ctx,
            Err(e) => {
                {
                    let mut st = self.st.borrow_mut();
                    st.fresh = Fresh::No;
                    st.scan_when_ready = false;
                }
                // The last context stays; an auto-rescan tries again in five minutes.
                self.toast(&e, ToastKind::Error, None);
                self.schedule_auto();
                return;
            }
        };
        let mut list: Vec<SharedString> = ctx.adapters.iter().map(|a| s(a.label())).collect();
        list.push(s("Custom range"));
        self.networks.set_vec(list);
        let mut gone = None;
        let same = {
            let mut st = self.st.borrow_mut();
            st.ctx_error = None;
            st.fresh = Fresh::Yes;
            let old = st.sel.clone();
            let was = old.as_ref().and_then(|s| s.adapter.clone());
            let now = match (&old, st.custom) {
                (Some(sel), true) => range_adapter(&ctx.adapters, &sel.targets).cloned(),
                _ => was.as_ref().and_then(|a| ctx.adapters.iter().find(|b| same_link(a, b)).cloned()),
            };
            let same = match (&old, &was, &now) {
                // A range behind a router, still behind one.
                (Some(_), None, None) => true,
                (Some(sel), Some(a), Some(b)) => {
                    let gw_mac = b.gateway.and_then(|g| ctx.neighbours.iter().find(|n| n.ip == IpAddr::V4(g) && n.if_index == b.index).map(|n| n.mac));
                    same_link(a, b) && gw_mac.is_none_or(|m| sel.gw_mac == Some(m))
                }
                _ => false,
            };
            if st.custom {
                st.pick = ctx.adapters.len();
            } else if same {
                st.pick = now.as_ref().and_then(|b| ctx.adapters.iter().position(|x| x == b)).unwrap_or(st.pick);
            } else {
                // The picked adapter where it is now (another lease), else the default.
                let found = was.as_ref().and_then(|a| ctx.adapters.iter().position(|b| b.index == a.index && b.addr == a.addr).or_else(|| ctx.adapters.iter().position(|b| b.index == a.index && b.name == a.name)));
                if found.is_none()
                    && let Some(a) = &was
                {
                    gone = Some(format!("{} is not on {} any more.", a.name, a.net()));
                }
                st.pick = found.or(ctx.default).unwrap_or(0);
            }
            if same && let (Some(sel), Some(b)) = (st.sel.as_mut(), now) {
                sel.adapter = Some(b);
            }
            st.ctx = Some(ctx);
            same
        };
        if let Some(t) = gone {
            self.toast(&t, ToastKind::Info, None);
        }
        if same {
            if std::mem::take(&mut self.st.borrow_mut().scan_when_ready) {
                let auto = self.st.borrow().scan_auto;
                self.scan(auto);
            } else {
                self.st.borrow_mut().fresh = Fresh::No;
            }
            return;
        }
        // The scan follows when the history is ready (`net_ready`). An auto-rescan of a range
        // selects the range it scans, not what is half typed in the field meanwhile.
        let keep = {
            let st = self.st.borrow();
            if st.custom && st.scan_auto { st.sel.as_ref().map(|s| s.targets.text.clone()) } else { None }
        };
        match keep {
            Some(text) => {
                let typed = std::mem::replace(&mut self.st.borrow_mut().custom_text, text);
                self.reselect();
                self.st.borrow_mut().custom_text = typed;
            }
            None => self.reselect(),
        }
        let none = {
            let mut st = self.st.borrow_mut();
            if st.sel.is_none() {
                st.fresh = Fresh::No;
                st.scan_when_ready = false;
            }
            st.sel.is_none()
        };
        if none {
            // Nothing to scan now; an auto-rescan looks again in five minutes.
            self.schedule_auto();
        }
    }

    /// A new selection: a context read before it is not this network's.
    fn select(&self) {
        self.st.borrow_mut().fresh = Fresh::No;
        self.reselect();
    }

    /// The network the bar names now: work out what it covers and look up its history.
    fn reselect(&self) {
        self.stop_quietly();
        let (targets, adapter, seq, neighbours) = {
            let mut st = self.st.borrow_mut();
            let Some(ctx) = st.ctx.clone() else { return };
            st.sel_seq += 1;
            st.selected = None;
            st.file = NetFile::default();
            st.provisional_labels.clear();
            st.before = NetFile::default();
            st.warned = false;
            st.custom_error = None;
            let seq = st.sel_seq;
            let (targets, adapter) = if st.custom {
                if st.custom_text.trim().is_empty() {
                    st.custom_committed = st.custom_text.clone();
                    st.sel = None;
                    return;
                }
                match net::parse_targets(&st.custom_text) {
                    Ok(t) => {
                        st.custom_committed = st.custom_text.clone();
                        let a = range_adapter(&ctx.adapters, &t).cloned();
                        (t, a)
                    }
                    Err(e) => {
                        st.custom_error = Some(e);
                        st.sel = None;
                        return;
                    }
                }
            } else {
                let Some(a) = ctx.adapters.get(st.pick).cloned() else {
                    st.sel = None;
                    return;
                };
                (a.scan_targets(), Some(a))
            };
            let custom = st.custom;
            st.sel = Some(Sel { targets: targets.clone(), adapter: adapter.clone(), custom, id: None, path: None, gw_mac: None });
            (targets, adapter, seq, ctx.neighbours.clone())
        };
        let net = self.svc.net.clone();
        let local = self.svc.local_data.clone();
        let read_only = self.keeps_nothing();
        self.bg(move || {
            // The gateway's MAC tells this network from another on the same subnet: from the
            // neighbour cache, else one ARP request (`history::identify`, the rule the command
            // line shares).
            let arp = |g: Ipv4Addr, src: Ipv4Addr| match net.arp(g, src) {
                Ok(crate::arp::Arp::Answered(m)) => Some(m),
                _ => None,
            };
            let history::NetId { id, gw_mac } = history::identify(adapter.as_ref(), &neighbours, &targets, &arp);
            let path = history::path_for(&local, &id);
            // A read-only portable copy renames nothing: a damaged file stays as it is.
            let loaded = if read_only { history::load_only(&path) } else { history::load(&path) };
            Msg::NetReady { seq, gw_mac, id, path, loaded }
        });
    }

    fn net_ready(&self, seq: u64, gw_mac: Option<Mac>, id: String, path: PathBuf, loaded: Loaded) {
        let mut toast = None;
        let read_only = self.keeps_nothing();
        {
            let mut st = self.st.borrow_mut();
            if st.sel_seq != seq {
                return; // another network was picked meanwhile
            }
            let Some(sel) = st.sel.as_mut() else { return };
            sel.id = Some(id);
            sel.path = Some(path);
            sel.gw_mac = gw_mac;
            match loaded {
                Loaded::Fresh => st.file = NetFile::default(),
                Loaded::Read(f) => st.file = f,
                Loaded::Damaged { kept: Some(k) } => {
                    st.file = NetFile::default();
                    let name = k.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
                    toast = Some((format!("This network's history was damaged; it was kept aside as {name} and starts over."), ToastKind::Error));
                }
                // A read-only copy saves nothing, so it promises no later save.
                Loaded::Damaged { kept: None } if read_only => {
                    toast = Some(("This network's history is damaged; it is left as it is, and this read-only copy starts it over each time the network is selected.".into(), ToastKind::Error));
                }
                Loaded::Damaged { kept: None } => {
                    toast = Some(("This network's history is damaged and could not be set aside; it is left as it is, and VibeScan tries again at the next save.".into(), ToastKind::Error));
                }
                Loaded::Unreadable(e) if read_only => {
                    toast = Some((format!("This network's history cannot be read right now ({e}); this read-only copy starts it over each time the network is selected."), ToastKind::Error));
                }
                Loaded::Unreadable(e) => {
                    toast = Some((format!("This network's history cannot be read right now ({e}); VibeScan tries again at the next save."), ToastKind::Error));
                }
            }
            st.before = st.file.clone();
        }
        if let Some((t, k)) = toast {
            self.toast(&t, k, None);
        }
        if std::mem::take(&mut self.st.borrow_mut().scan_when_ready) {
            let auto = self.st.borrow().scan_auto;
            self.scan(auto);
        }
    }

    fn network_picked(&self, i: i32) {
        let n = {
            let st = self.st.borrow();
            st.ctx.as_ref().map_or(0, |c| c.adapters.len())
        };
        let i = (i.max(0) as usize).min(n);
        {
            let mut st = self.st.borrow_mut();
            let custom = i == n;
            if i == st.pick && custom == st.custom {
                return; // the Select reports a click on the chosen row too
            }
            st.pick = i;
            st.custom = custom;
        }
        self.select();
        self.rebuild();
    }

    /// Escape in the Range field: what was typed since the range was selected goes, the selected
    /// range comes back, and the key goes no further. With nothing to put back it goes on (it
    /// stops a scan, or lets the selection go).
    fn custom_escaped(&self) -> bool {
        let committed = {
            let mut st = self.st.borrow_mut();
            if st.custom_text == st.custom_committed {
                return false;
            }
            st.custom_text = st.custom_committed.clone();
            st.custom_error = None;
            st.custom_text.clone()
        };
        if let Some(ui) = self.ui() {
            ui.set_custom_text(s(&committed));
        }
        self.rebuild();
        true
    }

    fn custom_edited(&self, t: &str) {
        {
            let mut st = self.st.borrow_mut();
            st.custom_text = t.to_string();
            st.custom_error = None;
        }
        self.rebuild();
    }

    /// Start a scan of the network on the bar (a custom range typed since is selected first).
    pub fn scan(&self, auto: bool) {
        // A scan that ended on its workers before the poll timer saw it is recorded first: the
        // session below replaces it, and its history write and news would be lost.
        self.finish_scan();
        // The auto-rescan scans the network selected, whatever is being typed in the field.
        let resel = !auto && {
            let st = self.st.borrow();
            st.custom && st.sel.as_ref().is_none_or(|s| s.targets != net::parse_targets(&st.custom_text).unwrap_or(s.targets.clone()) || st.custom_error.is_some())
        };
        let invalid = !auto && {
            let st = self.st.borrow();
            st.custom && net::parse_targets(&st.custom_text).is_err()
        };
        if invalid {
            let e = net::parse_targets(&self.st.borrow().custom_text).unwrap_err();
            self.st.borrow_mut().custom_error = Some(e.clone());
            if let Some(ui) = self.ui() {
                ui.set_custom_invalid(true);
            }
            self.toast(&e, ToastKind::Error, None);
            self.rebuild();
            return;
        }
        if resel {
            self.select();
        }
        let ready = {
            let mut st = self.st.borrow_mut();
            if st.session.as_ref().is_some_and(|s| s.scan.lock().unwrap().running()) {
                return;
            }
            // The first read is still out: the scan follows the network it selects.
            if st.ctx.is_none() {
                st.scan_when_ready = true;
                st.scan_auto = auto;
                return;
            }
            // No range typed: nothing to scan. No adapter picked (none was up): read again, one
            // may be up now.
            if st.sel.is_none() && st.custom {
                return;
            }
            // The adapters, the neighbour cache and the gateway are read again for every scan:
            // the laptop may have slept and woken on another lease or network since. The scan
            // starts when they are back (`context_reread`).
            match st.fresh {
                Fresh::Yes => st.fresh = Fresh::No,
                Fresh::Reading | Fresh::No => {
                    let read = st.fresh == Fresh::No;
                    st.fresh = Fresh::Reading;
                    st.scan_when_ready = true;
                    st.scan_auto = auto;
                    drop(st);
                    if read {
                        self.read_context();
                    }
                    self.rebuild();
                    return;
                }
            }
            match &st.sel {
                None => return,
                Some(sel) if sel.id.is_none() => {
                    st.scan_when_ready = true;
                    st.scan_auto = auto;
                    false
                }
                Some(_) => true,
            }
        };
        if !ready {
            self.rebuild();
            return;
        }
        let (plan, warn, custom_text) = {
            let st = self.st.borrow();
            let sel = st.sel.as_ref().unwrap();
            let adapters = st.ctx.as_ref().map(|c| c.adapters.clone()).unwrap_or_default();
            let plan = scan::plan(sel.targets.clone(), &adapters);
            let warn = !plan.local && !st.warned;
            (plan, warn, (st.custom && !auto).then(|| st.custom_text.trim().to_string()))
        };
        if warn {
            self.st.borrow_mut().warned = true;
            self.toast("Scan only networks you're allowed to.", ToastKind::Info, None);
        }
        if let Some(t) = custom_text {
            self.save_prefs(move |p| p.custom = t.clone());
        }
        let session = if self.svc.manual { Session::manual(self.svc.net.clone(), plan, self.svc.clock.clone()) } else { Session::start(self.svc.net.clone(), plan, self.svc.clock.clone()) };
        {
            let now = self.now();
            let mut st = self.st.borrow_mut();
            st.before = st.file.clone();
            st.session_sel = st.sel_seq;
            st.session = Some(session);
            st.scan_unix = now;
            st.scan_saved = false;
            st.scan_auto = auto;
            st.auto_at = None;
        }
        self.auto_timer.stop();
        self.run_timer();
        self.rebuild();
    }

    /// `VibeScan.exe <range>`: scan it as soon as the adapters are read.
    pub fn command_line(&self, text: &str) {
        {
            let mut st = self.st.borrow_mut();
            st.custom = true;
            st.custom_text = text.trim().to_string();
            st.scan_when_ready = true;
            st.scan_auto = false;
        }
        if let Some(ui) = self.ui() {
            ui.set_custom_text(s(text.trim()));
        }
        let ready = {
            let mut st = self.st.borrow_mut();
            match st.ctx.as_ref().map(|c| c.adapters.len()) {
                Some(n) => {
                    st.pick = n;
                    true
                }
                None => false,
            }
        };
        if ready {
            self.select();
            if self.st.borrow().sel.is_none() {
                // Not a range: say why, as Scan would.
                self.st.borrow_mut().scan_when_ready = false;
                self.scan(false);
            }
        }
        self.rebuild();
    }

    pub fn running(&self) -> bool {
        self.st.borrow().session.as_ref().is_some_and(|s| s.scan.lock().unwrap().running())
    }

    fn scan_clicked(&self) {
        if self.running() {
            self.stop();
        } else {
            // A scan asked for from the calculator is a scan to watch: the devices come back.
            self.calc_close();
            self.scan(false);
        }
    }

    /// The window closed: stop a running scan and record it, here and now; give writes already
    /// under way (a label, the last scan) up to three seconds to land.
    pub fn close(&self) {
        self.calc_remember();
        self.closing.set(true);
        self.auto_timer.stop();
        self.stop();
        let t0 = std::time::Instant::now();
        while self.in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0 && t0.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(10));
        }
        // History changes that could not be written yet (the lock busy, the file unreadable).
        history::flush_at_exit();
    }

    /// Stop the scan; what it found stays on screen and goes into the history.
    pub fn stop(&self) {
        self.stop_quietly();
        self.poll();
    }

    fn stop_quietly(&self) {
        let st = self.st.borrow();
        if let Some(s) = &st.session {
            s.stop();
        }
        drop(st);
        self.finish_scan();
    }

    /// Tests: run up to `n` jobs of a manual scan (then let the timer pick them up).
    pub fn step(&self, n: usize) -> usize {
        self.st.borrow().session.as_ref().map_or(0, |s| s.step(n))
    }

    /// Tests: run a manual scan to its end.
    pub fn finish(&self) {
        if let Some(s) = &self.st.borrow().session {
            s.finish();
        }
    }

    fn run_timer(&self) {
        if self.timer.running() {
            return;
        }
        let w = self.me.borrow().clone();
        self.timer.start(TimerMode::Repeated, Duration::from_millis(POLL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.poll();
            }
        });
    }

    /// The timer's work: a finished scan goes into the history; the window is redrawn.
    pub fn poll(&self) {
        self.drain();
        self.finish_scan();
        self.rebuild();
        if !self.running() {
            self.timer.stop();
        }
    }

    /// Once a scan has ended: record it (once), say what is new after an auto-rescan, and
    /// schedule the next one.
    fn finish_scan(&self) {
        let (seen, complete, path, id, auto_scan, news, carry, other_router, rekeyed) = {
            let mut st = self.st.borrow_mut();
            let Some(scan) = st.finished_for_history() else { return };
            let seen = scan::seen_of(&scan);
            // A scan that ran into errors records what it saw but, like a stopped one, does not
            // count as a scan of the network (its silence may be the error's, not the devices'),
            // and neither does one of only a part of it.
            let complete = !scan.stopped && scan.errors.is_empty() && st.sel.as_ref().is_some_and(|s| history::whole_network(s.adapter.as_ref(), &s.targets));
            let now = st.scan_unix.max(1);
            let devs = self.build_devices(&st, Some(&scan));
            let mut news: Vec<Device> = devs.into_iter().filter(|d| d.is_new).collect();
            // One device at two addresses is one new device (at its first address in the table).
            let mut keys = std::collections::HashSet::new();
            news.retain(|d| keys.insert(d.key.clone()));
            let mut carry = std::collections::HashMap::new();
            let mut other_router = None;
            let mut rekeyed = false;
            // The gateway's MAC as the scan heard it names the network: a gateway that did not
            // answer when the network was picked, or another router than the one the neighbour
            // cache still listed (a stale entry), gives the scan its own network's history.
            let local = self.svc.local_data.clone();
            let heard = |g: Ipv4Addr| scan.hosts.get(&net::ip_u32(g)).filter(|h| h.arp).and_then(|h| h.mac);
            if let Some(sel) = st.sel.as_mut()
                && let Some(a) = &sel.adapter
                && let Some(g) = a.gateway
                && let Some(n) = history::rekey(Some(a), sel.gw_mac.as_ref(), &heard)
            {
                sel.path = Some(history::path_for(&local, &n.id));
                sel.id = Some(n.id);
                let provisional = sel.gw_mac.is_none();
                sel.gw_mac = n.gw_mac;
                if provisional {
                    // Labels typed meanwhile went to the provisional history: they come along.
                    carry = std::mem::take(&mut st.provisional_labels);
                } else {
                    // Another network's labels stay with it.
                    other_router = Some(g);
                }
                // What is new was judged against another history than this network's: nothing is
                // new until its own has been read (`saved`).
                st.before = NetFile::default();
                news.clear();
                rekeyed = true;
            }
            let sel = st.sel.clone();
            // In memory at once (the file follows on a worker).
            history::record(&mut st.file, &seen, now, complete);
            (seen, complete, sel.as_ref().and_then(|s| s.path.clone()), sel.and_then(|s| s.id), st.scan_auto, news, carry, other_router, rekeyed)
        };
        let name = self.st.borrow().sel.as_ref().map(network_name).unwrap_or_default();
        if auto_scan && !news.is_empty() {
            self.toast_news(&news);
        }
        if let Some(g) = other_router {
            self.toast(&format!("Another router answers at {g}: this scan is filed as its own network."), ToastKind::Info, None);
        }
        // A portable copy that cannot write keeps the history in memory only (already recorded above).
        if let (Some(path), Some(id)) = (path, id)
            && !self.keeps_nothing()
        {
            let now = self.st.borrow().scan_unix.max(1);
            self.bg(move || {
                let before = Arc::new(std::sync::Mutex::new(None));
                let was = before.clone();
                // Kept until it is in the file (the lock busy, the file unreadable): written
                // with the next change or at close.
                let result = history::update_kept(&path, Arc::new(move |f: &mut NetFile| {
                    if rekeyed {
                        *was.lock().unwrap() = Some(f.clone());
                    }
                    f.name = name.clone();
                    // An edit can replace or clear the label that was shown, never a
                    // different one already in this network's history.
                    for (key, (original, label)) in &carry {
                        let current = f.devices.get(key).map_or("", |k| k.label.as_str());
                        if current == original.as_str() || (current.is_empty() && !label.is_empty()) {
                            history::set_label(f, key, label, now);
                        }
                    }
                    history::record(f, &seen, now, complete)
                }));
                let before = before.lock().unwrap().take();
                Msg::Saved { id, result, before }
            });
        }
        self.schedule_auto();
    }

    /// A portable copy whose folder cannot be written: histories stay in memory, never written.
    fn keeps_nothing(&self) -> bool {
        matches!(self.svc.mode, Mode::ReadOnly { .. })
    }

    fn saved(&self, id: &str, result: Result<(NetFile, Option<PathBuf>), String>, before: Option<NetFile>) {
        let current = self.st.borrow().sel.as_ref().and_then(|s| s.id.clone()).as_deref() == Some(id);
        match result {
            Ok((f, kept)) => {
                if current {
                    let mut st = self.st.borrow_mut();
                    st.file = f;
                    // Unless another scan has begun meanwhile: it has a `before` of its own.
                    if let Some(b) = before.filter(|_| st.scan_saved) {
                        st.before = b;
                    }
                }
                if let Some(k) = kept {
                    let name = k.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
                    self.toast(&format!("This network's history was damaged; it was kept aside as {name} and starts over."), ToastKind::Error, None);
                }
            }
            // Said every time; the next write tries again (`update` reads the file anew and
            // never writes over one it cannot read). A lock that is not VibeScan's is said once,
            // again only after a write went through (the family check; the change stays queued).
            Err(e) => {
                if history::tell(&e) {
                    self.toast(&e, ToastKind::Error, None);
                }
            }
        }
    }

    fn toast_news(&self, news: &[Device]) {
        let net = self.st.borrow().sel.as_ref().map(|s| s.name()).unwrap_or_default();
        let one = |d: &Device| {
            let mut t = d.ip.to_string();
            let maker = d.maker.short();
            if !d.name.is_empty() {
                t.push_str(&format!(" {}", d.name));
            } else if !maker.is_empty() {
                t.push_str(&format!(" ({maker})"));
            }
            t
        };
        let text = if news.len() == 1 {
            format!("New on {net}: {}", one(&news[0]))
        } else {
            let list: Vec<String> = news.iter().take(3).map(one).collect();
            let more = if news.len() > 3 { format!(" and {} more", news.len() - 3) } else { String::new() };
            format!("{} new devices on {net}: {}{more}", news.len(), list.join(", "))
        };
        self.toast(&text, ToastKind::Info, None);
    }

    // ---------- auto-rescan ----------

    fn auto_toggled(&self) {
        let on = !self.st.borrow().auto;
        self.st.borrow_mut().auto = on;
        if !on {
            self.auto_timer.stop();
            self.st.borrow_mut().auto_at = None;
            self.rebuild();
            return;
        }
        // On: scan now unless this network was scanned in the last five minutes (the next one
        // follows five minutes after each scan).
        let (running, recent) = {
            let st = self.st.borrow();
            let recent = st.session.is_some() && st.session_sel == st.sel_seq && self.now().saturating_sub(st.scan_unix) < AUTO_MS / 1000;
            (st.session.as_ref().is_some_and(|s| s.scan.lock().unwrap().running()), recent)
        };
        if running {
            self.rebuild();
        } else if recent {
            self.schedule_auto();
            self.rebuild();
        } else {
            self.scan(false);
        }
    }

    fn schedule_auto(&self) {
        if !self.st.borrow().auto {
            return;
        }
        let at = self.now() + AUTO_MS / 1000;
        self.st.borrow_mut().auto_at = Some(at);
        let w = self.me.borrow().clone();
        self.auto_timer.start(TimerMode::SingleShot, Duration::from_millis(AUTO_MS), move || {
            if let Some(a) = w.upgrade()
                && a.st.borrow().auto
                && !a.running()
            {
                a.scan(true);
            }
        });
    }

    // ---------- the table, the detail, the keys ----------

    fn row_clicked(&self, id: &str) {
        {
            let mut st = self.st.borrow_mut();
            st.selected = if st.selected.as_deref() == Some(id) { None } else { Some(id.to_string()) };
        }
        self.rebuild();
    }

    /// A double-click: the row ends selected (its second click toggled it off again).
    fn row_opened(&self, id: &str) {
        self.st.borrow_mut().selected = Some(id.to_string());
        self.rebuild();
    }

    fn sort_clicked(&self, k: i32) {
        let key = SortKey::from_index(k);
        let (sort, desc) = {
            let mut st = self.st.borrow_mut();
            let current = st.sort.unwrap_or(SortKey::Address);
            if current == key {
                st.desc = !st.desc;
            } else {
                st.sort = Some(key);
                st.desc = false;
            }
            st.sort = Some(key);
            (key, st.desc)
        };
        self.save_prefs(move |p| {
            p.sort = sort.name().into();
            p.sort_desc = desc;
        });
        self.rebuild();
    }

    /// A device's page: ShellExecuteEx waits for the browser to take it, so it runs on a worker.
    fn open_url(&self, u: &str) {
        let (open, u) = (self.svc.open.clone(), u.to_string());
        self.bg(move || Msg::Opened(open(&u)));
    }

    fn device(&self, id: &str) -> Option<Device> {
        self.st.borrow().shown.iter().find(|d| row_id(d) == id).cloned()
    }

    /// The PRINTERS tile: only printers in the table, or every device again.
    fn printers_filter(&self) {
        {
            let mut st = self.st.borrow_mut();
            st.printers_only = !st.printers_only;
            st.scroll_seq += 1;
        }
        self.rebuild();
    }

    fn label_edited(&self, id: &str, text: &str) {
        // Among every device, not only those shown: the PRINTERS tile may just have taken it out
        // of the table, and that click is what saves the label.
        let d = self.st.borrow().devices.iter().find(|d| row_id(d) == id).cloned();
        let Some(d) = d else { return };
        let clean: String = crate::names::clean_label(text).chars().take(64).collect();
        if clean == d.label {
            return;
        }
        let (path, sid) = {
            let mut st = self.st.borrow_mut();
            let now = self.now();
            history::set_label(&mut st.file, &d.key, &clean, now);
            if st.sel.as_ref().is_some_and(|s| s.gw_mac.is_none()) {
                let edit = st.provisional_labels.entry(d.key.clone()).or_insert_with(|| (d.label.clone(), String::new()));
                edit.1.clone_from(&clean);
            }
            let sel = st.sel.clone();
            (sel.as_ref().and_then(|s| s.path.clone()), sel.and_then(|s| s.id))
        };
        if let (Some(path), Some(sid)) = (path, sid)
            && !self.keeps_nothing()
        {
            let (key, now) = (d.key.clone(), self.now());
            self.bg(move || Msg::Saved { id: sid, result: history::update_kept(&path, Arc::new(move |f: &mut NetFile| history::set_label(f, &key, &clean, now))), before: None });
        }
        self.rebuild();
    }

    fn wake(&self, id: &str) {
        let Some(d) = self.device(id) else { return };
        let Some(mac) = d.mac else { return };
        let adapter = {
            let st = self.st.borrow();
            st.ctx.as_ref().and_then(|c| net::on_link(&c.adapters, net::ip_u32(d.ip)).cloned())
        };
        let Some(a) = adapter else { return };
        let bcast = net::u32_ip(a.net().broadcast());
        let net = self.svc.net.clone();
        self.bg(move || Msg::Woke(net.wake(&mac, bcast, a.addr).map(|_| format!("Wake-up packet sent to {} ({bcast}).", net::mac_text(&mac)))));
    }

    fn key(&self, text: &str, ctrl: bool, _shift: bool) -> bool {
        if self.st.borrow().calc_open {
            // The calculator: Escape (no field took it) brings the devices back, F5 scans
            // (and shows them), Ctrl+C copies the answer.
            if key_is(text, Key::Escape) {
                self.calc_close();
                return true;
            }
            if key_is(text, Key::F5) {
                if !self.running() {
                    self.calc_close();
                    self.scan(false);
                }
                return true;
            }
            if ctrl && text.eq_ignore_ascii_case("c") {
                return self.calc_has_answer() && self.copy_export(true);
            }
            return false;
        }
        if key_is(text, Key::UpArrow) || key_is(text, Key::DownArrow) {
            let down = key_is(text, Key::DownArrow);
            {
                let mut st = self.st.borrow_mut();
                let n = st.shown.len();
                if n == 0 {
                    return false;
                }
                let at = st.selected.as_ref().and_then(|id| st.shown.iter().position(|d| row_id(d) == *id));
                let i = match at {
                    None if down => 0,
                    None => n - 1,
                    Some(i) if down => (i + 1).min(n - 1),
                    Some(i) => i.saturating_sub(1),
                };
                st.selected = Some(row_id(&st.shown[i]));
                st.scroll_seq += 1;
            }
            self.rebuild();
            return true;
        }
        if key_is(text, Key::Escape) {
            if self.running() {
                self.stop();
                return true;
            }
            if self.st.borrow().selected.is_some() {
                self.st.borrow_mut().selected = None;
                self.rebuild();
                return true;
            }
            return false;
        }
        if key_is(text, Key::F5) {
            if !self.running() {
                self.scan(false);
            }
            return true;
        }
        if ctrl && text.eq_ignore_ascii_case("c") {
            return !self.st.borrow().shown.is_empty() && self.copy_export(true);
        }
        false
    }

    fn toggle_theme(&self) {
        let Some(ui) = self.ui() else { return };
        let theme = ui.global::<Theme>();
        let dark = !theme.get_dark();
        theme.set_dark(dark);
        self.save_prefs(move |p| p.theme = Some(if dark { "dark" } else { "light" }.into()));
    }

    // ---------- About's install check ----------

    /// "Check this install": one at a time, on a worker (it reads the files and may go online);
    /// the window looks for the answer every CHECK_POLL_MS meanwhile and goes on. Closing About
    /// leaves it running: the answer lands in the rows, which About shows when it opens again.
    fn check_install(&self) {
        let Some(ui) = self.ui() else { return };
        let seq = {
            let mut st = self.st.borrow_mut();
            if st.check_rx.is_some() {
                return;
            }
            st.check_seq += 1;
            st.check_seq
        };
        let (tx, rx) = channel();
        self.st.borrow_mut().check_rx = Some(rx);
        ui.set_checking(true);
        let (inspect, fetch, release) = (self.svc.inspect.clone(), self.svc.fetch.clone(), self.svc.release.clone());
        // Installed: the uninstaller and the command line are checked too; portable: the exe alone.
        let installed = !self.svc.mode.portable();
        std::thread::spawn(move || {
            let local = inspect(&installed);
            // The exe updated or replaced under this one while it ran: nothing to compare.
            let rows = if local.replaced {
                crate::check::replaced_rows(&release, &local)
            } else {
                let fetched = fetch_within(fetch, crate::check::list_path(release.app), release.wait);
                crate::check::rows(&release, &local, fetched)
            };
            let _ = tx.send((seq, rows));
        });
        let w = self.me.borrow().clone();
        self.check_timer.start(TimerMode::Repeated, Duration::from_millis(CHECK_POLL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.poll_check();
            }
        });
    }

    /// The check's answer, once it is there: the rows, and the button back.
    fn poll_check(&self) {
        let got = {
            let st = self.st.borrow();
            let Some(rx) = st.check_rx.as_ref() else { return };
            match rx.try_recv() {
                Ok((seq, rows)) => Some((seq == st.check_seq).then_some(rows)),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Some(Rows::stopped())),
            }
        };
        let Some(rows) = got else { return };
        self.check_timer.stop();
        self.st.borrow_mut().check_rx = None;
        if let Some(rows) = rows {
            self.show_rows(&rows);
        }
        if let Some(ui) = self.ui() {
            ui.set_checking(false);
            ui.set_checked(true);
        }
    }

    fn show_rows(&self, rows: &Rows) {
        let dot = |d: Dot| match d {
            Dot::Idle => CheckDot::Idle,
            Dot::Ok => CheckDot::Ok,
            Dot::Warn => CheckDot::Warn,
            Dot::Danger => CheckDot::Danger,
        };
        let all: Vec<CheckRow> = rows.all().iter().map(|(name, r)| CheckRow { name: s(name), text: s(&r.text), dot: dot(r.dot) }).collect();
        self.check_rows.set_vec(all);
    }

    // ---------- exports ----------

    fn export_head(&self) -> view::ExportHead {
        let st = self.st.borrow();
        let tz = &self.svc.tz;
        let network = st.sel.as_ref().map(|s| format!("{} {}", s.name(), s.targets.text)).unwrap_or_default();
        // The scan of the network shown (a scan of another one this session is not its).
        let (when, summary) = match st.session.as_ref().filter(|_| st.session_sel == st.sel_seq) {
            Some(sess) => {
                let scan = sess.scan.lock().unwrap();
                let n = scan.plan.items.len();
                let took = view::duration(scan.elapsed_ms(sess.now_ms()));
                let devs = view::count(view::count_up(&st.devices), "device", "devices");
                // A scan still running or stopped says what it has not checked; one that ran
                // into errors says the first (as the status line).
                let checked = checked_text(&scan);
                let mut summary = if scan.running() {
                    format!("still scanning · {checked} · {devs} so far")
                } else if scan.stopped {
                    format!("stopped after {took} · {checked} · {devs}")
                } else {
                    format!("{} · {devs} · {took}{}", view::count(n, "address", "addresses"), unasked_text(&scan))
                };
                let note = scan::status_note(&scan);
                if !note.is_empty() {
                    summary.push_str(&format!(" · {note}"));
                }
                (view::when_full(st.scan_unix, tz), summary)
            }
            None => ("never".into(), format!("{} devices seen before", st.devices.len())),
        };
        let mut summary = summary;
        if st.printers_only {
            summary.push_str(&format!(" · printers only ({} shown)", st.shown.len()));
        }
        view::ExportHead { network, when, summary }
    }

    /// What is shown as text: the table (or the calculator's answer while it shows), or None
    /// when there is nothing.
    pub fn export(&self, csv: bool) -> Option<String> {
        if self.st.borrow().calc_open {
            return self.calc_export(csv);
        }
        let head = self.export_head();
        let st = self.st.borrow();
        if st.shown.is_empty() {
            return None;
        }
        let tz = &self.svc.tz;
        Some(if csv { view::export_csv(&st.shown, tz, &(self.svc.csv_format)()) } else { view::export_text(&head, &st.shown, self.now(), tz, crate::VERSION) })
    }

    fn copy_export(&self, say: bool) -> bool {
        let Some(text) = self.export(false) else { return false };
        let ok = (self.svc.copy)(&text);
        if !ok {
            self.toast("Could not copy: the clipboard is busy.", ToastKind::Error, None);
        } else if say {
            self.toast(if self.st.borrow().calc_open { "Copied the result as text." } else { "Copied the table as text." }, ToastKind::Ok, None);
        }
        ok
    }

    fn save_csv(&self) {
        let calc = self.st.borrow().calc_open;
        let name = {
            let st = self.st.borrow();
            let what = if calc { format!("subnets {}", st.calc.mode.name().to_lowercase()) } else { st.sel.as_ref().map(|s| s.targets.text.clone()).unwrap_or_default() };
            let what: String = what.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || (calc && c == ' ') { c } else { '-' }).collect();
            let t = (self.svc.tz)(self.now());
            format!("VibeScan {what} {:04}-{:02}-{:02} {:02}{:02}.csv", t.year, t.month, t.day, t.hour, t.minute)
        };
        let Some(path) = (self.svc.save_as)(&name) else { return };
        let Some(body) = self.export(true) else { return };
        let left_out = if calc { self.calc_partial() } else { String::new() };
        self.bg(move || Msg::CsvSaved(write_atomic(&path, body.as_bytes()).map(|_| path).map_err(|e| format!("Could not save the CSV: {e}")), left_out));
    }

    // ---------- toasts ----------

    /// A toast; `main` shows one for files dropped on the exe (launch.rs).
    pub fn toast(&self, text: &str, kind: ToastKind, reveal: Option<PathBuf>) {
        let id = {
            let mut st = self.st.borrow_mut();
            st.toast_seq += 1;
            let id = st.toast_seq;
            if let Some(p) = reveal.clone() {
                st.toast_paths.insert(id, p);
            }
            id
        };
        // At most three on screen: the oldest goes.
        while self.toasts.row_count() >= 3 {
            let old = self.toasts.row_data(0).map(|t| t.id).unwrap_or(0);
            self.drop_toast(old);
        }
        self.toasts.push(ToastItem { id, text: s(text), kind, action: if reveal.is_some() { s("Show") } else { s("") } });
        self.arm_toast(id, if kind == ToastKind::Error { 10_000 } else { 6_000 });
    }

    /// A toast's timer, `ms` from now. Only its newest timer counts, and while About is open it
    /// waits: the toast is in sight but out of reach there (`dialogs_closed` gives it its full
    /// time again).
    fn arm_toast(&self, id: i32, ms: u64) {
        let generation = {
            let mut st = self.st.borrow_mut();
            let t = st.toast_time.entry(id).or_insert((0, ms));
            t.0 += 1;
            t.0
        };
        let w = self.me.borrow().clone();
        Timer::single_shot(Duration::from_millis(ms), move || {
            let Some(a) = w.upgrade() else { return };
            let current = a.st.borrow().toast_time.get(&id).is_some_and(|t| t.0 == generation);
            if current && !a.ui().is_some_and(|ui| ui.get_about_open()) {
                a.drop_toast(id);
            }
        });
    }

    /// About closed: every toast gets its full time again.
    fn dialogs_closed(&self) {
        let all: Vec<(i32, u64)> = self.st.borrow().toast_time.iter().map(|(id, t)| (*id, t.1)).collect();
        for (id, ms) in all {
            self.arm_toast(id, ms);
        }
    }

    fn drop_toast(&self, id: i32) {
        if let Some(i) = self.toasts.iter().position(|t| t.id == id) {
            self.toasts.remove(i);
        }
        self.st.borrow_mut().toast_time.remove(&id);
        self.st.borrow_mut().toast_paths.remove(&id);
    }

    fn toast_action(&self, id: i32) {
        let p = self.st.borrow().toast_paths.get(&id).cloned();
        if let Some(p) = p {
            (self.svc.reveal)(&p);
        }
        self.drop_toast(id);
    }

    // ---------- drawing ----------

    fn where_(&self, st: &St) -> Where {
        let ctx = st.ctx.clone().unwrap_or_default();
        let sel = st.sel.as_ref();
        Where {
            targets: sel.map(|s| s.targets.clone()),
            own: ctx.adapters.iter().map(|a| a.addr).collect(),
            own_mac: sel.and_then(|s| s.adapter.as_ref()).and_then(|a| a.mac),
            gateway: sel.and_then(|s| s.adapter.as_ref()).and_then(|a| a.gateway),
            local_name: ctx.local_name,
        }
    }

    fn build_devices(&self, st: &St, scan: Option<&scan::Scan>) -> Vec<Device> {
        let w = self.where_(st);
        let mut d = view::devices(&w, scan, &st.file, &st.before, if scan.is_some() { st.scan_unix.max(1) } else { self.now() });
        view::sort(&mut d, st.sort.unwrap_or(SortKey::Address), st.desc);
        d
    }

    /// Everything on screen from the current state.
    pub fn rebuild(&self) {
        let Some(ui) = self.ui() else { return };
        let scan = {
            let st = self.st.borrow();
            st.session.as_ref().filter(|_| st.session_sel == st.sel_seq).map(|s| s.scan.lock().unwrap().clone())
        };
        let devices = {
            let st = self.st.borrow();
            if st.sel.is_some() { self.build_devices(&st, scan.as_ref()) } else { Vec::new() }
        };
        self.st.borrow_mut().set_devices(devices);
        let st = self.st.borrow();
        let now = self.now();
        let tz = &self.svc.tz;

        // ---- rows ----
        let mut keep: HashMap<String, ModelRc<ChipItem>> = HashMap::new();
        let mut rows = Vec::with_capacity(st.shown.len());
        let mut scroll_to = -1;
        for (i, d) in st.shown.iter().enumerate() {
            let id = row_id(d);
            let selected = st.selected.as_deref() == Some(id.as_str());
            if selected {
                scroll_to = i as i32;
            }
            let (chips, more) = self.chips_for(d, &mut keep);
            rows.push(DeviceRow {
                id: s(&id),
                state: match d.state {
                    DevState::Up => 0,
                    DevState::Gone => 1,
                    DevState::Known => 2,
                },
                addr: s(d.ip.to_string()),
                name: s(&d.name),
                looking: d.name.is_empty() && d.pending,
                new: d.is_new,
                pc: d.this_pc,
                gw: d.gateway,
                mac: s(view::mac_cell(d)),
                maker: s(d.maker.short()),
                chips,
                more: s(more),
                latency: s(view::latency(d.rtt_us)),
                first: s(view::when_short(d.first_seen, now, tz)),
                last: s(if d.state == DevState::Up { view::when_short(Some(now.min(d.last_seen.unwrap_or(now))), now, tz) } else { view::when_short(d.last_seen, now, tz) }),
                selected,
                a11y: s(a11y(d)),
            });
        }
        *self.chip_cache.borrow_mut() = keep;
        sync(&self.rows, rows);

        // ---- the bar ----
        let running = scan.as_ref().is_some_and(|x| x.running());
        let n_adapters = st.ctx.as_ref().map_or(0, |c| c.adapters.len());
        ui.set_pick(if st.ctx.is_some() { st.pick.min(n_adapters) as i32 } else { -1 });
        ui.set_custom(st.custom);
        ui.set_custom_invalid(st.custom_error.is_some());
        ui.set_running(running);
        ui.set_can_scan(st.ctx.is_some() && (st.sel.is_some() || (st.custom && !st.custom_text.trim().is_empty())));
        ui.set_auto(st.auto);
        ui.set_calc_open(st.calc_open);
        ui.set_has_devices(if st.calc_open { st.calc_out.as_ref().is_some_and(|o| o.answer.as_ref().is_some_and(|a| !a.is_empty())) } else { !st.shown.is_empty() });
        ui.set_sort_key(st.sort.unwrap_or(SortKey::Address).index());
        ui.set_sort_desc(st.desc);

        // ---- the strip ----
        ui.set_summary(self.summary(&st, scan.as_ref()));
        ui.set_progress(match &scan {
            Some(x) if x.running() => (x.probed as f32 / x.plan.items.len().max(1) as f32).min(1.0),
            _ => -2.0,
        });

        // ---- the detail ----
        self.detail(&ui, &st, now);

        // ---- the status line and the empty table ----
        let (status, warn) = self.status(&st, scan.as_ref());
        let status = if self.svc.mode.portable() && !status.is_empty() { format!("Portable · {status}") } else { status };
        ui.set_status_left(s(status));
        ui.set_status_warn(warn);
        ui.set_status_right(s(match st.auto_at {
            Some(at) if st.auto => format!("auto-rescan {}", view::when_short(Some(at), now, tz)),
            _ if st.auto => "auto-rescan on".into(),
            _ => String::new(),
        }));
        ui.set_table_note(s(self.table_note(&st, scan.as_ref())));
        ui.set_window_title(s(match &st.sel {
            _ if st.calc_open => "Subnet calculator · VibeScan".into(),
            Some(sel) => format!("{} · VibeScan", sel.targets.text),
            None => "VibeScan".into(),
        }));
        if scroll_to >= 0 && ui.get_scroll_seq() != st.scroll_seq {
            ui.set_scroll_to(scroll_to);
            ui.set_scroll_seq(st.scroll_seq);
        }
    }

    /// The chips that fit the services column (about 7 px a character, 12 px padding, 4 px
    /// apart), the rest as "+N"; the models reused while their texts are the same.
    fn chips_for(&self, d: &Device, keep: &mut HashMap<String, ModelRc<ChipItem>>) -> (ModelRc<ChipItem>, String) {
        let mut shown = Vec::new();
        let mut used = 0usize;
        for (i, c) in d.chips.iter().enumerate() {
            let w = c.text.chars().count() * 7 + 12 + if i > 0 { 4 } else { 0 };
            let left = d.chips.len() - i - 1;
            let reserve = if left > 0 { 28 } else { 0 };
            if used + w + reserve > CHIPS_PX {
                break;
            }
            used += w;
            shown.push(c.clone());
        }
        let more = if shown.len() < d.chips.len() { format!("+{}", d.chips.len() - shown.len()) } else { String::new() };
        let sig: String = shown.iter().map(|c| format!("{}\u{1}{}\u{2}", c.text, c.url.as_deref().unwrap_or(""))).collect();
        let model = self.chip_cache.borrow().get(&sig).cloned().or_else(|| keep.get(&sig).cloned()).unwrap_or_else(|| {
            ModelRc::new(VecModel::from(shown.iter().map(|c| ChipItem { text: s(&c.text), url: s(c.url.as_deref().unwrap_or("")) }).collect::<Vec<_>>()))
        });
        keep.insert(sig, model.clone());
        (model, more)
    }

    fn summary(&self, st: &St, scan: Option<&scan::Scan>) -> SummaryInfo {
        let mut x = SummaryInfo { network: s("—"), pc: s("—"), gw: s("—"), dns: s("—"), devices: s("—"), new: s("—"), printers: s("—"), ..SummaryInfo::default() };
        if st.custom && st.ctx.is_some() {
            x.network = s("Custom range");
        }
        let Some(sel) = &st.sel else { return x };
        x.network = s(sel.name());
        x.network_sub = s(&sel.targets.text);
        // A range behind a router is reached through the default adapter: its address, gateway
        // and DNS are still this PC's side of the scan.
        let ctx = st.ctx.as_ref();
        let route = sel.adapter.clone().or_else(|| ctx.and_then(|c| c.default.and_then(|i| c.adapters.get(i).cloned())));
        if let Some(a) = &sel.adapter {
            let mut tip = vec![a.desc.clone()];
            tip.push(format!("this PC's subnet {}", a.net()));
            if let Some(d) = a.dhcp {
                tip.push(format!("DHCP server {d}"));
            }
            x.network_tip = s(tip.into_iter().filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" · "));
        } else {
            x.network_tip = s("A range outside this PC's subnets: found by ping, without MACs from ARP (ARP stops at a router).");
        }
        if let Some(a) = &route {
            x.pc = s(a.addr.to_string());
            x.pc_sub = s(a.mac.map(|m| net::mac_text(&m)).unwrap_or_default());
            match a.gateway {
                Some(g) => {
                    x.gw = s(g.to_string());
                    let mac = if sel.adapter.is_some() { sel.gw_mac } else { ctx.and_then(|c| c.neighbours.iter().find(|n| n.ip == IpAddr::V4(g) && n.if_index == a.index).map(|n| n.mac)) };
                    x.gw_sub = s(mac.map(|m| crate::oui::lookup(&m).short()).unwrap_or_default());
                }
                None => x.gw = s("none"),
            }
            if let Some(first) = a.dns.first() {
                x.dns = s(first.to_string());
                if a.dns.len() > 1 {
                    x.dns_sub = s(format!("+{}", a.dns.len() - 1));
                }
            } else {
                x.dns = s("none");
            }
        }
        match scan {
            Some(sc) => {
                x.devices = s(view::count_up(&st.devices).to_string());
                x.devices_sub = s(if sc.running() { "so far" } else { "answering" });
                let gone = st.devices.iter().filter(|d| d.state == DevState::Gone).count();
                if !sc.running() && gone > 0 {
                    x.devices_sub = s(format!("{gone} gone"));
                }
                if st.before.scans > 0 {
                    let n = view::count_new(&st.devices);
                    x.new = s(n.to_string());
                    x.new_sub = s("since last scan");
                    x.new_on = n > 0;
                } else {
                    x.new = s("—");
                    x.new_sub = s("first scan");
                }
            }
            None => {
                let known = st.devices.len();
                if known > 0 {
                    x.devices = s(known.to_string());
                    x.devices_sub = s("seen before");
                }
            }
        }
        // PRINTERS: the printers listed (one device at two addresses once); its click filters.
        if !st.devices.is_empty() {
            let printers: std::collections::HashSet<&str> = st.devices.iter().filter(|d| d.printer).map(|d| d.key.as_str()).collect();
            x.printers = s(printers.len().to_string());
        }
        x.printers_on = st.printers_only;
        x
    }

    fn detail(&self, ui: &AppWindow, st: &St, now: u64) {
        let tz = &self.svc.tz;
        let Some(d) = st.selected.as_ref().and_then(|id| st.shown.iter().find(|d| row_id(d) == *id)) else {
            ui.set_detail(DetailInfo::default());
            self.names.set_vec(Vec::new());
            self.v6.set_vec(Vec::new());
            self.ports.set_vec(Vec::new());
            self.services.set_vec(Vec::new());
            return;
        };
        let on_link = st.ctx.as_ref().is_some_and(|c| net::on_link(&c.adapters, net::ip_u32(d.ip)).is_some());
        let state = match d.state {
            DevState::Up => match d.rtt_us {
                Some(_) => format!("answering now · {}", view::latency(d.rtt_us)),
                None if d.pending => "answering now".to_string(),
                None => "answering now · drops pings".to_string(),
            },
            DevState::Gone => format!("not answering · last seen {}", d.last_seen.map(|t| view::when_full(t, tz)).unwrap_or_default()),
            DevState::Known => format!("seen before · last {}", d.last_seen.map(|t| view::when_full(t, tz)).unwrap_or_default()),
        };
        let mac = match (d.mac, d.mac_from_netbios) {
            (Some(m), false) => net::mac_text(&m),
            (Some(m), true) => format!("{} (NetBIOS)", net::mac_text(&m)),
            (None, _) => "no MAC (behind a router)".into(),
        };
        let scans = match d.seen {
            0 => "this scan".to_string(),
            1 => "1 scan".to_string(),
            n => format!("{n} scans"),
        };
        let history = match d.first_seen {
            Some(t) => format!("first seen {} · in {scans}", view::when_full(t, tz)),
            None => String::new(),
        };
        let _ = now;
        ui.set_detail(DetailInfo {
            shown: true,
            id: s(row_id(d)),
            title: s(if d.name.is_empty() { d.ip.to_string() } else { d.name.clone() }),
            state: s(state),
            up: d.state == DevState::Up,
            new: d.is_new,
            pc: d.this_pc,
            gw: d.gateway,
            addr: s(d.ip.to_string()),
            mac: s(mac),
            maker: s(if d.mac.is_some() { d.maker.full() } else { String::new() }),
            label: s(&d.label),
            can_wake: d.mac.is_some() && on_link && !d.this_pc,
            history: s(history),
        });
        let mut names: Vec<PairRow> = d
            .names
            .iter()
            .map(|(src, v)| PairRow { key: s(*src), value: s(if *src == "NetBIOS" && !d.workgroup.is_empty() { format!("{v} · {}", d.workgroup) } else { v.clone() }) })
            .collect();
        if d.this_pc && !self.st_local_name(st).is_empty() {
            names.push(PairRow { key: s("this PC"), value: s(self.st_local_name(st)) });
        }
        // A printer: its model and where it came from, or why there is none (never an empty none).
        if d.printer {
            let v = if d.model.is_empty() { d.model_note.clone() } else { format!("{} · {}", d.model, d.model_source) };
            if !v.is_empty() {
                names.insert(0, PairRow { key: s("Model"), value: s(v) });
            }
        }
        if names.is_empty() && d.pending {
            names.push(PairRow { key: s(""), value: s("looking up…") });
        }
        self.names.set_vec(names);
        let v6: Vec<SharedString> = d.v6.iter().take(4).map(s).collect();
        ui.set_detail_v6_more(s(if d.v6.len() > 4 { format!("+{} more", d.v6.len() - 4) } else { String::new() }));
        self.v6.set_vec(v6);
        let ports: Vec<PortRow> = d
            .ports
            .iter()
            .take(7)
            .map(|&p| PortRow { port: s(p.to_string()), name: s(crate::ports::service_name(p)), url: s(crate::ports::web_url(d.ip, p).unwrap_or_default()) })
            .collect();
        ui.set_detail_ports_more(s(if d.ports.len() > 7 { format!("+{} more: {}", d.ports.len() - 7, d.ports[7..].iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" ")) } else { String::new() }));
        ui.set_detail_ports_note(s(match d.state {
            DevState::Up if d.pending && d.ports.is_empty() => "Checking…".to_string(),
            DevState::Up => format!("None of the {} checked", crate::ports::PORTS.len()),
            _ => "None when last seen".into(),
        }));
        self.ports.set_vec(ports);
        let svcs: Vec<PairRow> = d.services.iter().take(7).map(|v| PairRow { key: s(crate::ports::mdns_chip(v).unwrap_or("")), value: s(v) }).collect();
        ui.set_detail_services_more(s(if d.services.len() > 7 { format!("+{} more", d.services.len() - 7) } else { String::new() }));
        self.services.set_vec(svcs);
    }

    fn st_local_name(&self, st: &St) -> String {
        st.ctx.as_ref().map(|c| c.local_name.clone()).unwrap_or_default()
    }

    fn status(&self, st: &St, scan: Option<&scan::Scan>) -> (String, bool) {
        if let Some(e) = &st.custom_error {
            return (e.clone(), true);
        }
        if let Some(e) = &st.ctx_error {
            return (e.clone(), true);
        }
        let Some(ctx) = &st.ctx else { return ("Reading the network adapters…".into(), false) };
        let Some(sel) = &st.sel else {
            if ctx.adapters.is_empty() && !st.custom {
                return ("No network adapter is up. Connect to a network, or type a range.".into(), false);
            }
            return (if st.custom { "Type a network (192.168.1.0/24) or a range (10.0.0.1-10.0.0.200), then Scan.".into() } else { String::new() }, false);
        };
        let what = &sel.targets.text;
        let warn_local = !sel.targets.all_local();
        let Some(sc) = scan else {
            if sel.id.is_none() {
                return (format!("Getting {} ready…", sel.name()), false);
            }
            let n = sel.targets.count();
            let mut t = format!("Ready · {} {what} · {}", sel.name(), view::count(n, "address", "addresses"));
            if let Some(last) = st.file.last_scan {
                t.push_str(&format!(" · last scanned {}", view::when_full(last, &self.svc.tz)));
            }
            if warn_local {
                t.push_str(" · Scan only networks you're allowed to.");
            }
            return (t, warn_local);
        };
        let n = sc.plan.items.len();
        let devs = view::count_up(&st.devices);
        let took = view::duration(sc.elapsed_ms(st.session.as_ref().map_or(0, |s| s.now_ms())));
        let mut t = if sc.running() {
            if sc.probed < n {
                format!("Scanning {what} · {} · {} so far", checked_text(sc), view::count(devs, "device", "devices"))
            } else {
                format!("Scanning {what} · {}{} · {} · asking for names and ports…", view::count(n, "address", "addresses"), unasked_text(sc), view::count(devs, "device", "devices"))
            }
        } else if sc.stopped {
            format!("Stopped {what} after {took} · {} · {}", checked_text(sc), view::count(devs, "device", "devices"))
        } else {
            format!("Scanned {what} · {}{} · {} · {took}", view::count(n, "address", "addresses"), unasked_text(sc), view::count(devs, "device", "devices"))
        };
        let mut warn = false;
        let note = scan::status_note(sc);
        if !note.is_empty() {
            t.push_str(&format!(" · {note}"));
            warn = true;
        }
        if warn_local {
            t.push_str(" · Scan only networks you're allowed to.");
            warn = true;
        }
        (t, warn)
    }

    fn table_note(&self, st: &St, scan: Option<&scan::Scan>) -> String {
        let Some(ctx) = &st.ctx else { return "Reading the network adapters…".into() };
        let Some(sel) = &st.sel else {
            if ctx.adapters.is_empty() && !st.custom {
                return "No network adapter is up.".into();
            }
            return String::new();
        };
        if st.printers_only && st.shown.is_empty() && !st.devices.is_empty() {
            return format!("No printers among the {} devices listed. PRINTERS shows them all again.", st.devices.len());
        }
        match scan {
            None if sel.id.is_none() => String::new(),
            None => format!("Press Scan to see what is on {}.", sel.targets.text),
            Some(sc) if sc.running() => "Looking…".into(),
            Some(sc) if sc.stopped => "Stopped before anything answered.".into(),
            Some(_) => format!("Nothing answered on {}.", sel.targets.text),
        }
    }
}

/// What a history file says it is, for a person reading it: "Wi-Fi 192.168.1.0/24, gateway
/// 04:92:26:00:53:50", "range 10.9.0.0/29".
/// "40 of 254 addresses checked": only the addresses that were asked, and how many
/// could not be (an ARP error), which are not checked.
fn checked_text(scan: &scan::Scan) -> String {
    let n = scan.plan.items.len();
    format!("{} of {} checked{}", net::thousands(scan.checked.len() as u64), view::count(n, "address", "addresses"), unasked_text(scan))
}

/// " · 10 could not be asked" when some addresses' requests failed; else nothing.
fn unasked_text(scan: &scan::Scan) -> String {
    match scan.probed.saturating_sub(scan.checked.len()) {
        0 => String::new(),
        k => format!(" · {} could not be asked", net::thousands(k as u64)),
    }
}

fn network_name(sel: &Sel) -> String {
    history::network_name(sel.adapter.as_ref(), sel.gw_mac.as_ref(), &sel.targets)
}

/// The same adapter on the same link: what decides which network a scan is of.
fn same_link(a: &Adapter, b: &Adapter) -> bool {
    (a.index, a.addr, a.prefix, a.gateway) == (b.index, b.addr, b.prefix, b.gateway)
}

/// The adapter whose subnet holds the whole range (its history is that network's): the rule the
/// command line shares (`history::range_adapter`).
fn range_adapter<'a>(adapters: &'a [Adapter], t: &Targets) -> Option<&'a Adapter> {
    history::range_adapter(adapters, t)
}

/// A row's identity: the device and the address (a device answering at two addresses has two
/// rows).
pub fn row_id(d: &Device) -> String {
    format!("{}|{}", d.key, d.ip)
}

/// What a screen reader says about a row (its label is the address).
fn a11y(d: &Device) -> String {
    let mut v = Vec::new();
    if !d.name.is_empty() {
        v.push(d.name.clone());
    }
    v.push(view::state_words(d.state).to_string());
    v.extend(view::badges(d).iter().map(|b| b.to_string()));
    if let Some(m) = d.mac {
        v.push(format!("MAC {}", net::mac_text(&m)));
    }
    let maker = d.maker.short();
    if !maker.is_empty() {
        v.push(maker);
    }
    if d.printer {
        v.push(if d.model.is_empty() { "printer".into() } else { format!("printer {}", d.model) });
    }
    if !d.chips.is_empty() {
        v.push(format!("services {}", d.chips.iter().map(|c| c.text.as_str()).collect::<Vec<_>>().join(" ")));
    }
    if d.rtt_us.is_some() {
        v.push(format!("latency {}", view::latency(d.rtt_us)));
    }
    v.join(", ")
}

/// Bring a model in line with `rows`, touching only the rows that changed.
fn sync<T: Clone + PartialEq + 'static>(model: &VecModel<T>, rows: Vec<T>) {
    let n = rows.len();
    for (i, r) in rows.into_iter().enumerate() {
        if i < model.row_count() {
            if model.row_data(i).as_ref() != Some(&r) {
                model.set_row_data(i, r);
            }
        } else {
            model.push(r);
        }
    }
    while model.row_count() > n {
        model.remove(model.row_count() - 1);
    }
}

/// The ip a row id names (tests).
pub fn row_ip(id: &str) -> Option<Ipv4Addr> {
    id.rsplit('|').next()?.parse().ok()
}
