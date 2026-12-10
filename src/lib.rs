//! VibeScan: What is on your network: every device with its name and maker, and a heads-up when a new one turns up. A VibeWare app: Rust and Slint on the
//! software renderer, one small exe, no runtime beside it.
//!
//! The engine (`net`, `arp`, `icmp`, `names`, `oui`, `ports`, `scan`) finds and asks; `history`
//! remembers; `view` says what it means and how it reads; `controller` ties it to the window,
//! which only lays out and draws.

pub mod arp;
pub mod check;
pub mod cli;
// The command line's shared plumbing is the vibeware-cli library, the same for every
// VibeWare app; the module names are the ones these files had here.
pub use vibeware_cli::{cli_core, cli_guard, cli_runs};
pub mod controller;
pub mod csvformat;
pub mod fake;
pub mod history;
pub mod host;
pub mod icmp;
pub mod launch;
pub mod names;
pub mod net;
pub mod oui;
pub mod portable;
pub mod ports;
pub mod prefs;
pub mod printer;
pub mod scan;
pub mod store_lock;
pub mod subnet;
pub mod text;
pub mod trust;
pub mod view;

use serde::{Deserialize, Serialize};
use slint::ComponentHandle;

slint::include_modules!();

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What the window remembers between runs (prefs.json in %APPDATA%\com.tedkj.vibescan, or in
/// VibeScan-data\config beside a portable exe).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// "dark" or "light" once the user has picked one; until then the system's choice.
    pub theme: Option<String>,
    /// The last custom range typed (offered again next time).
    pub custom: String,
    /// The table's sort: a column name of `view::SortKey` and the direction.
    pub sort: String,
    pub sort_desc: bool,
    /// The subnet calculator's mode (`subnet::Mode::name`) and fields, as last left.
    pub calc_mode: String,
    pub calc_prefix: String,
    pub calc_into: String,
    pub calc_list: String,
    pub calc_query: String,
}

/// The longest calculator field prefs.json keeps (a longer paste is not remembered).
pub const CALC_KEEP: usize = 65_536;

impl Prefs {
    pub fn dark(&self) -> bool {
        match self.theme.as_deref() {
            Some("dark") => true,
            Some("light") => false,
            _ => host::system_dark(),
        }
    }

    /// Only what the window offers survives a hand-edited file.
    pub fn sanitized(mut self) -> Prefs {
        if view::SortKey::from_name(&self.sort).is_none() {
            self.sort = String::new();
            self.sort_desc = false;
        }
        self.custom = self.custom.chars().filter(|c| !c.is_control()).take(200).collect();
        if !self.calc_mode.is_empty() {
            self.calc_mode = subnet::Mode::from_name(&self.calc_mode).name().into();
        }
        for f in [&mut self.calc_prefix, &mut self.calc_into, &mut self.calc_list, &mut self.calc_query] {
            *f = if f.chars().count() > CALC_KEEP { String::new() } else { f.chars().filter(|c| !c.is_control()).collect() };
        }
        self
    }

    /// The calculator as these prefs left it.
    pub fn calc(&self) -> subnet::Input {
        subnet::Input {
            mode: subnet::Mode::from_name(&self.calc_mode),
            prefix: self.calc_prefix.clone(),
            into: self.calc_into.clone(),
            list: self.calc_list.clone(),
            query: self.calc_query.clone(),
        }
    }
}

/// The window with its basics wired: theme, About, copying. The controller adds the rest (the
/// theme switch too: it saves on the prefs thread).
pub fn window(prefs: prefs::Store<Prefs>) -> Result<AppWindow, slint::PlatformError> {
    let ui = AppWindow::new()?;
    let p = prefs.load();
    ui.global::<Theme>().set_dark(p.dark());
    ui.set_version(VERSION.into());
    ui.on_copy_text(|t| host::copy_text(&t).is_ok());
    Ok(ui)
}
