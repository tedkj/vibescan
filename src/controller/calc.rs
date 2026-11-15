//! The subnet calculator's side of the controller (SPEC 4.1): it opens in place of the devices,
//! keeps the fields, computes on a worker (each answer carries the seq of the input it is for;
//! an older one does nothing), hands the window the columns, the rows (made when the list asks
//! for them) and the note, copies a row, and exports the answer.

use super::{App, Msg, s};
use crate::subnet::{self, Answer, Mode, Outcome};
use crate::{CalcCol, CalcRow, ToastKind};
use slint::{Model, ModelRc, ModelTracker, SharedString, VecModel};
use std::sync::Arc;

/// The answer's rows as the window's list asks for them: a /48 split into /64s is 65,536 rows
/// that cost nothing until they scroll into view.
struct Rows(Arc<Answer>);

impl Model for Rows {
    type Data = CalcRow;

    fn row_count(&self) -> usize {
        self.0.len()
    }

    fn row_data(&self, i: usize) -> Option<CalcRow> {
        (i < self.0.len()).then(|| calc_row(&self.0, i))
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        // Never changed in place: a new answer is a new model.
        &()
    }
}

/// One row: its cells, and what a screen reader says (the main value, then the rest by name).
fn calc_row(a: &Answer, i: usize) -> CalcRow {
    let cells = a.row(i);
    let label = cells.get(a.main).cloned().unwrap_or_default();
    let desc: Vec<String> = a
        .cols
        .iter()
        .zip(&cells)
        .enumerate()
        .filter(|(j, (_, v))| *j != a.main && !v.is_empty())
        .map(|(_, (c, v))| if c.title == "FIELD" { v.clone() } else { format!("{} {v}", c.title.to_lowercase()) })
        .collect();
    CalcRow { cells: ModelRc::new(VecModel::from(cells.into_iter().map(SharedString::from).collect::<Vec<_>>())), label: s(label), desc: s(desc.join(", ")) }
}

impl App {
    /// The bar's button: the calculator in place of the devices, or the devices back.
    pub(super) fn calc_toggled(&self) {
        if self.st.borrow().calc_open {
            self.calc_close();
        } else {
            self.calc_open();
        }
    }

    pub(super) fn calc_open(&self) {
        let prefill = {
            let mut st = self.st.borrow_mut();
            st.calc_open = true;
            // "Which subnet am I in": an empty Prefix starts on this PC's address on the network
            // looked at (or the default adapter).
            if st.calc.prefix.trim().is_empty() {
                let a = st.sel.as_ref().and_then(|s| s.adapter.clone()).or_else(|| st.ctx.as_ref().and_then(|c| c.default.and_then(|i| c.adapters.get(i).cloned())));
                if let Some(a) = a {
                    st.calc.prefix = format!("{}/{}", a.addr, a.prefix);
                }
            }
            st.calc.clone()
        };
        if let Some(ui) = self.ui() {
            ui.set_calc_prefix(s(&prefill.prefix));
            ui.set_calc_into(s(&prefill.into));
            ui.set_calc_list(s(&prefill.list));
            ui.set_calc_query(s(&prefill.query));
            ui.set_calc_mode(prefill.mode.index());
        }
        self.calc_compute();
        self.rebuild();
    }

    /// Back to the devices; the fields are remembered.
    pub(super) fn calc_close(&self) {
        if !std::mem::take(&mut self.st.borrow_mut().calc_open) {
            return;
        }
        self.calc_remember();
        self.rebuild();
        if let Some(ui) = self.ui() {
            ui.invoke_focus_table();
        }
    }

    /// The fields into prefs.json, when they changed since they were last saved.
    pub(super) fn calc_remember(&self) {
        let c = self.st.borrow().calc.clone();
        if self.st.borrow().prefs.calc() == c {
            return;
        }
        let keep = |t: &str| if t.chars().count() > crate::CALC_KEEP { String::new() } else { t.to_string() };
        let (mode, prefix, into, list, query) = (c.mode.name().to_string(), keep(&c.prefix), keep(&c.into), keep(&c.list), keep(&c.query));
        self.save_prefs(move |p| {
            p.calc_mode = mode.clone();
            p.calc_prefix = prefix.clone();
            p.calc_into = into.clone();
            p.calc_list = list.clone();
            p.calc_query = query.clone();
        });
    }

    pub(super) fn calc_mode_picked(&self, i: i32) {
        let m = Mode::from_index(i);
        {
            let mut st = self.st.borrow_mut();
            if st.calc.mode == m {
                return;
            }
            st.calc.mode = m;
        }
        if let Some(ui) = self.ui() {
            ui.set_calc_mode(m.index());
        }
        self.calc_compute();
    }

    pub(super) fn calc_edited(&self, field: i32, text: &str) {
        {
            let mut st = self.st.borrow_mut();
            let f = match field {
                0 => &mut st.calc.prefix,
                1 => &mut st.calc.into,
                2 => &mut st.calc.list,
                _ => &mut st.calc.query,
            };
            if *f == text {
                return;
            }
            *f = text.to_string();
        }
        self.calc_compute();
    }

    /// Ask for the answer to the fields as they are now, on a worker (a pasted list of 20,000
    /// items is still milliseconds, but nothing input-driven runs on the window's thread).
    fn calc_compute(&self) {
        let (seq, input) = {
            let mut st = self.st.borrow_mut();
            st.calc_seq += 1;
            (st.calc_seq, st.calc.clone())
        };
        self.bg(move || Msg::Calc { seq, out: Box::new(subnet::compute(&input)) });
    }

    /// An answer came back: shown if it is for the newest input.
    pub(super) fn calc_answered(&self, seq: u64, out: Outcome) {
        let out = Arc::new(out);
        {
            let mut st = self.st.borrow_mut();
            if seq != st.calc_seq {
                return;
            }
            st.calc_out = Some(out.clone());
        }
        let Some(ui) = self.ui() else { return };
        ui.set_calc_note(s(out.notes.join("\n")));
        ui.set_calc_note_warn(out.bad != 0);
        ui.set_calc_bad_prefix(out.bad & subnet::PREFIX != 0);
        ui.set_calc_bad_into(out.bad & subnet::INTO != 0);
        ui.set_calc_bad_list(out.bad & subnet::LIST != 0);
        ui.set_calc_bad_query(out.bad & subnet::QUERY != 0);
        match &out.answer {
            Some(a) => {
                let cols: Vec<CalcCol> = a.cols.iter().map(|c| CalcCol { title: s(c.title), width: c.width as i32, right: c.right, stretch: c.stretch }).collect();
                self.calc_cols.set_vec(cols);
                ui.set_calc_rows(ModelRc::new(Rows(Arc::new(a.clone()))));
            }
            None => {
                self.calc_cols.set_vec(Vec::new());
                ui.set_calc_rows(ModelRc::default());
            }
        }
    }

    /// A click on a row: its main value to the clipboard.
    pub(super) fn calc_row_clicked(&self, i: i32) {
        let value = {
            let st = self.st.borrow();
            let Some(a) = st.calc_out.as_ref().and_then(|o| o.answer.as_ref()) else { return };
            if i < 0 || i as usize >= a.len() {
                return;
            }
            a.row(i as usize).get(a.main).cloned().unwrap_or_default()
        };
        if value.is_empty() {
            return;
        }
        if (self.svc.copy)(&value) {
            self.toast(&format!("Copied {value}"), ToastKind::Ok, None);
        } else {
            self.toast("Could not copy: the clipboard is busy.", ToastKind::Error, None);
        }
    }

    /// The answer shown, as text or CSV; None when there is none.
    pub(super) fn calc_export(&self, csv: bool) -> Option<String> {
        let st = self.st.borrow();
        let out = st.calc_out.as_ref()?;
        let a = out.answer.as_ref()?;
        Some(if csv {
            subnet::export_csv(a, &(self.svc.csv_format)())
        } else {
            let head = format!("{} · {}", subnet::describe(&st.calc), crate::view::when_full(self.now(), &self.svc.tz));
            subnet::export_text(&head, a, &out.notes, crate::VERSION)
        })
    }

    /// What a saved CSV left out, for its toast: " (the first 65,536 rows of 4,294,967,296)".
    pub(super) fn calc_partial(&self) -> String {
        let st = self.st.borrow();
        match st.calc_out.as_ref().and_then(|o| o.answer.as_ref()) {
            Some(a) if a.more.is_some() => format!(" (the first {} rows of {})", subnet::thousands(Some(a.len() as u128)), subnet::thousands(a.more.flatten())),
            _ => String::new(),
        }
    }

    /// There is an answer to export.
    pub(super) fn calc_has_answer(&self) -> bool {
        self.st.borrow().calc_out.as_ref().is_some_and(|o| o.answer.as_ref().is_some_and(|a| !a.is_empty()))
    }

    pub fn calc_shown(&self) -> bool {
        self.st.borrow().calc_open
    }

    /// Tests: the answer's rows as the window's list holds them.
    pub fn calc_rows(&self) -> Vec<Vec<String>> {
        let Some(ui) = self.ui() else { return Vec::new() };
        ui.get_calc_rows().iter().map(|r| r.cells.iter().map(|c| c.to_string()).collect()).collect()
    }
}
