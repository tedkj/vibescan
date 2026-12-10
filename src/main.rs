// VibeScan: one process, no browser engine, the software renderer.
#![windows_subsystem = "windows"]

use slint::ComponentHandle;

/// The real release-list fetcher (WinHTTP), the exe's alone: it is in no test build, not the
/// lib's, not the integration tests', not this exe's own unit tests', so no test can go online
/// (tests/pe.rs checks this line). `site`, not the template's `net`: the lib's
/// `net` is the local network (adapters, subnets, ranges).
#[cfg(not(test))]
mod site;

/// The window's Win32 handle, for `host::fit_to_work_area`.
fn hwnd_of(w: &slint::winit_030::winit::window::Window) -> Option<isize> {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    match w.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
        _ => None,
    }
}

fn main() -> Result<(), slint::PlatformError> {
    // DLL hardening, first of all: every DLL loaded from here on comes from
    // System32, never from the exe's own folder (a USB stick's, which anyone holding it can write,
    // or the per-user install folder, which the user's own programs can write). The static imports are covered by the link flag /DEPENDENTLOADFLAG:0x800
    // (build.rs).
    // SAFETY: a process-wide setting with a valid flag; nothing has been loaded by name yet.
    unsafe {
        use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    // No Windows "No Disk" box: a file call on an empty card reader or drive gets its error back
    // instead of a modal box. tests/pe.rs checks this block comes next.
    // SAFETY: a process-wide setting with a valid flag, the bits already set kept.
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SEM_FAILCRITICALERRORS, SetErrorMode};
        SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS);
    }
    // The command line: `VibeScan.exe [<cidr or range>]`. A second argument, an option (`--...`) or
    // a word that is not Unicode (no range is) ends the process before any window or file (exit
    // code 2). args_os: such a word must not panic (panic = abort ends the app). Files dropped on
    // the exe are never a range (launch.rs, told by their shape): only those open the window with
    // a toast, and one beside anything else is exit 2 too.
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let (target, left_alone) = match vibescan::launch::dropped(&args) {
        vibescan::launch::Dropped::No => match args.as_slice() {
            [] => (None, None),
            [a] => match a.to_str() {
                Some(t) if !t.starts_with("--") => (Some(t.to_string()), None),
                _ => std::process::exit(2),
            },
            _ => std::process::exit(2),
        },
        vibescan::launch::Dropped::Files(note) => (None, Some(note)),
        vibescan::launch::Dropped::Mixed => std::process::exit(2),
    };
    // Portable (a `portable` file beside the exe, or a removable disk) is decided before any
    // prefs are read, from the exe's final path.
    let exe = vibescan::portable::final_path(&std::env::current_exe().unwrap_or_default());
    #[allow(unused_mut)]
    let mut mode = vibescan::portable::detect(&exe);
    #[allow(unused_mut)]
    let mut paths = match &mode {
        vibescan::portable::Mode::Installed => vibescan::host::paths(),
        vibescan::portable::Mode::Portable { dir } | vibescan::portable::Mode::ReadOnly { dir } => vibescan::portable::paths(dir),
    };
    // Live checks and measurements only: the app's folders in a place of the developer's choosing,
    // so nothing touches the real profile. It wins over portable. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(home) = std::env::var_os("VIBESCAN_DEV_HOME").map(std::path::PathBuf::from) {
        paths = vibescan::host::Paths { config: home.join("config"), local_data: home.join("local") };
        mode = vibescan::portable::Mode::Installed;
    }
    // The probe hands back the value it was asked about, and `main` goes on with that one only: the
    // old binding is gone (`dev_probe`).
    #[cfg(feature = "dev-hooks")]
    let paths = dev_probe(paths);
    // A portable copy whose folder cannot be written reads its saved settings and histories and
    // keeps changes in memory: never the profile instead.
    let prefs = if matches!(mode, vibescan::portable::Mode::ReadOnly { .. }) {
        vibescan::prefs::Store::memory_only(paths.config.join("prefs.json"))
    } else {
        vibescan::prefs::Store::new(paths.config.join("prefs.json"))
    };
    let ui = vibescan::window(prefs.clone())?;
    // The one place that names the real release-list fetcher (tests/pe.rs checks it): every test
    // hands the controller a fake, so no test goes online. This exe's unit-test build has no
    // `site` and never runs `main`: it gets a stand-in that fetches nothing.
    #[cfg(not(test))]
    let fetch = std::sync::Arc::new(site::fetch_release_list);
    #[cfg(test)]
    let fetch = std::sync::Arc::new(|_: &str| vibescan::check::Fetched::Failed("a test build has no fetcher".into()));
    let app = vibescan::controller::App::attach(&ui, prefs.clone(), vibescan::controller::Services::system(mode, paths.local_data.clone(), fetch));
    // `VibeScan.exe <cidr or range>` scans it at once.
    if let Some(target) = target.filter(|a| !a.trim().is_empty()) {
        app.command_line(&target);
    }
    if let Some(note) = left_alone {
        app.toast(&note, vibescan::ToastKind::Info, None);
    }
    // The window opens at its preferred size; on a small or highly scaled screen that runs past
    // the taskbar, so the first window event once it is on screen fits it into the monitor's work
    // area, once.
    let fitted = std::cell::Cell::new(false);
    {
        use slint::winit_030::{EventResult, WinitWindowAccessor};
        use vibescan::host;
        ui.window().on_winit_window_event(move |window, _| {
            if !fitted.get() && window.with_winit_window(hwnd_of).flatten().and_then(host::fit_to_work_area).is_some() {
                fitted.set(true);
            }
            EventResult::Propagate
        });
    }
    let ran = ui.run();
    app.close(); // a scan still running is recorded before the process goes
    app.finish_prefs(); // a change from the last moments, still on its way to disk
    ran
}

/// Live checks only: with VIBESCAN_DEV_PROBE set, `main` writes the
/// app's data folders, one a line on stdout, and ends (exit 0) right after the dev home, before
/// any of them is used and before any window. Else it hands back the value it was given,
/// unchanged, and `main` goes on with it (`let paths = dev_probe(paths);`), so the folders the
/// probe names are the ones `main` uses. tests/pe.rs asks this before it starts the exe for real
/// (`run_exe`): every folder must be inside the scratch dev home it gave, so an override that is
/// gone, compiled out or too late fails there, by what the exe does.
#[cfg(feature = "dev-hooks")]
fn dev_probe(paths: vibescan::host::Paths) -> vibescan::host::Paths {
    use std::io::Write;
    if std::env::var_os("VIBESCAN_DEV_PROBE").is_some() {
        let mut out = std::io::stdout().lock();
        for f in [&paths.config, &paths.local_data] {
            let _ = writeln!(out, "{}", f.display());
        }
        let _ = out.flush();
        std::process::exit(0);
    }
    paths
}
