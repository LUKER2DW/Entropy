//! A separate desktop invocation. Only a path to ciphertext crosses from the vault.
//! State and approval belong to this window and never to a file on a removable drive.
use super::{Controller, Runner, error, notice};
use crate::ui::{BackupRow, BackupWindow, DesktopPlatform, Secrets, ShownChar, Theme};
use raw_window_handle::HasWindowHandle;
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel};
use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use vault_backup::{
    Backup, Category, Engine, Error, Opened, Places, RestorePlan, Restored, Result, Saved, Source,
    Summary,
    installers::{self, Outcome, Package},
};
use vault_platform::{DeviceState, SecretBuffer, clipboard};
use zeroize::Zeroizing;

impl Controller {
    pub(super) fn open_backup(&self) {
        let (runner, path) = {
            let s = self.state.borrow();
            (s.runner, s.path.clone())
        };
        if runner == Runner::Inline || Engine::beside_app().is_none() {
            return;
        }
        self.lock();
        if std::env::current_exe()
            .and_then(|exe| {
                std::process::Command::new(exe)
                    .arg("--backup")
                    .arg(path)
                    .spawn()
            })
            .is_err()
        {
            self.notify(notice::LINK_FAILED, "");
        }
    }
}

fn code(e: Error) -> i32 {
    match e {
        Error::Io => error::BACKUP_IO,
        Error::Invalid => error::BACKUP_INVALID,
        Error::Changed => error::BACKUP_CHANGED,
        Error::Engine => error::BACKUP_ENGINE,
        Error::Incomplete => error::BACKUP_INCOMPLETE,
        Error::Weak => error::BACKUP_WEAK,
        Error::Corrupt => error::BACKUP_CORRUPT,
        Error::Empty => error::BACKUP_EMPTY,
        Error::Recursive => error::BACKUP_RECURSIVE,
        Error::Link => error::BACKUP_LINK,
        Error::Private => error::BACKUP_PRIVATE,
        Error::Cancelled => 0,
    }
}
fn path_text(p: &Path) -> SharedString {
    p.to_string_lossy().as_ref().into()
}
/// A size as Windows' Explorer writes it (1024 to the next unit).
fn size(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1 << 20 {
        format!("{:.1} KB", n as f64 / 1024.)
    } else if n < 1 << 30 {
        format!("{:.1} MB", n as f64 / 1048576.)
    } else {
        format!("{:.2} GB", n as f64 / 1073741824.)
    }
}
/// Where a place to back up is listed: under its heading (`backup.slint`, `group-of`), the
/// vault and apps first and what the person added last.
fn group(category: Category) -> u8 {
    match category {
        Category::Vault | Category::Apps => 0,
        Category::Desktop | Category::Documents | Category::Pictures | Category::Downloads => 1,
        Category::Ssh | Category::Git | Category::Editor | Category::Shell => 2,
        Category::Wallpaper
        | Category::Widgets
        | Category::Skins
        | Category::Appearance
        | Category::Layout => 3,
        Category::Custom | Category::Installers => 4,
    }
}
fn source_row(s: &Source) -> BackupRow {
    BackupRow {
        kind: s.category as i32,
        checked: matches!(
            s.category,
            Category::Apps | Category::Vault | Category::Custom
        ),
        // What the person added is named by its own name.
        name: if s.category == Category::Custom {
            s.path
                .file_name()
                .map(|n| n.to_string_lossy().as_ref().into())
                .unwrap_or_default()
        } else {
            SharedString::default()
        },
        detail: path_text(&s.path),
        ..Default::default()
    }
}
fn summary_row(s: &Summary) -> BackupRow {
    BackupRow {
        kind: s.category as i32,
        checked: true,
        name: s.name.as_str().into(),
        // The app list and the icon positions are files Rewind writes: their names say
        // nothing to the person. What the person added is named by its name already.
        detail: if matches!(
            s.category,
            Category::Apps | Category::Layout | Category::Custom
        ) {
            SharedString::default()
        } else {
            s.name.as_str().into()
        },
        size: size(s.bytes).as_str().into(),
        files: i32::try_from(s.files).unwrap_or(i32::MAX),
        ..Default::default()
    }
}
fn package_row(p: &Package) -> BackupRow {
    BackupRow {
        name: p
            .path()
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .as_ref()
            .into(),
        detail: format!("SHA-256 {}", p.sha256()).as_str().into(),
        size: size(p.bytes).as_str().into(),
        checked: true,
        ..Default::default()
    }
}

enum Step {
    Pick,
    Save(Backup),
    Recover(Opened),
    Install(Vec<Package>),
    Saved(Saved),
    Recovered(Restored),
    Report(Vec<Package>, Vec<Outcome>),
}
type Job = Box<dyn FnOnce(&dyn Fn(usize) -> bool) -> Result<Step> + Send>;

#[derive(Default)]
struct Input {
    value: SecretBuffer,
    caret: usize,
}
struct State {
    sources: Vec<Source>,
    rows: Vec<BackupRow>,
    location: PathBuf,
    target: PathBuf,
    step: Step,
    fields: [Input; 2],
    /// The fields whose eye is open: their text shows, only while it is.
    showing: [bool; 2],
    cancel: Arc<AtomicBool>,
    progress: Arc<AtomicUsize>,
    pending: Option<mpsc::Receiver<Result<Step>>>,
    last: Instant,
    /// Known parts of a backup go back to their places on this computer (a restore's choice).
    origins: bool,
    places: Places,
    /// The installers' folder a restore brought back, for the Install tool.
    restored_installers: Option<PathBuf>,
    /// What this window was opened with (a vault to offer), to open it again as administrator.
    opened_with: Option<PathBuf>,
    /// The engine this window runs: beside the app, or the one the portable Rewind carries.
    engine: Option<Engine>,
}

impl State {
    fn new(mut sources: Vec<Source>) -> Self {
        // Under their headings; the order found is kept within each.
        sources.sort_by_key(|s| group(s.category));
        Self {
            sources,
            rows: vec![],
            location: PathBuf::new(),
            target: PathBuf::new(),
            step: Step::Pick,
            fields: Default::default(),
            showing: [false; 2],
            cancel: Arc::default(),
            progress: Arc::default(),
            pending: None,
            last: Instant::now(),
            origins: true,
            places: Places::here(),
            restored_installers: None,
            engine: None,
            opened_with: None,
        }
    }
    fn update_fields(&self, w: &BackupWindow) {
        let s = w.global::<Secrets>();
        s.set_lengths(ModelRc::new(VecModel::from(
            self.fields
                .iter()
                .map(|f| f.value.char_count() as i32)
                .collect::<Vec<_>>(),
        )));
        s.set_carets(ModelRc::new(VecModel::from(
            self.fields
                .iter()
                .map(|f| f.caret as i32)
                .collect::<Vec<_>>(),
        )));
        s.set_showing(ModelRc::new(VecModel::from(self.showing.to_vec())));
        // A field's text reaches the window only while its eye is open.
        s.set_shown(ModelRc::new(VecModel::from(
            self.fields
                .iter()
                .zip(self.showing)
                .map(|(f, on)| {
                    if on {
                        SharedString::from(f.value.as_str())
                    } else {
                        SharedString::default()
                    }
                })
                .collect::<Vec<_>>(),
        )));
    }
    fn wipe(&mut self, w: &BackupWindow) {
        self.fields = Default::default();
        self.showing = [false; 2];
        self.update_fields(w);
    }
    fn select(&self, w: &BackupWindow) {
        let mut bytes = 0;
        let mut n = 0;
        for (i, row) in self.rows.iter().enumerate() {
            if row.checked {
                n += 1;
                bytes += match &self.step {
                    Step::Save(plan) => plan.groups()[i].bytes,
                    Step::Recover(archive) => archive.groups()[i].bytes,
                    Step::Install(batch) => batch[i].bytes,
                    _ => 0,
                };
            }
        }
        w.set_selected_count(n);
        w.set_amount(if bytes == 0 {
            SharedString::default()
        } else {
            size(bytes).as_str().into()
        });
        // A folder is asked for only for what has no place of its own to go back to.
        w.set_needs_folder(match &self.step {
            Step::Recover(_) => self
                .rows
                .iter()
                .any(|r| r.checked && (!self.origins || r.place.is_empty())),
            _ => true,
        });
    }
    fn render(&self, w: &BackupWindow) {
        w.set_location(path_text(&self.location));
        w.set_target(path_text(&self.target));
        w.set_rows(ModelRc::new(VecModel::from(self.rows.clone())));
        self.select(w);
    }
    fn reset(&mut self, w: &BackupWindow, mode: i32) {
        self.wipe(w);
        self.step = Step::Pick;
        self.location.clear();
        self.target.clear();
        w.set_mode(mode);
        w.set_confirming(false);
        w.set_step(0);
        w.set_applications(SharedString::default());
        w.set_error_code(0);
        w.set_error_detail(SharedString::default());
        w.set_failed(false);
        w.set_stopped(false);
        w.set_unread(0);
        w.set_unread_names(SharedString::default());
        w.set_written(0);
        w.set_kept(0);
        w.set_has_installers(false);
        self.restored_installers = None;
        self.rows = if mode == 0 {
            self.sources.iter().map(source_row).collect()
        } else {
            vec![]
        };
        self.render(w);
    }
    fn choose(&mut self, w: &BackupWindow, kind: i32) {
        let dialog = rfd::FileDialog::new();
        w.set_error_code(0);
        w.set_error_detail(SharedString::default());
        let choice = match kind {
            0 => dialog.pick_file(),
            2 => dialog.add_filter(".rewind", &["rewind"]).pick_file(),
            _ => dialog.pick_folder(),
        };
        let Some(path) = choice else { return };
        match kind {
            0 | 1 => {
                if let Some(i) = self.sources.iter().position(|s| s.path == path) {
                    self.rows[i].checked = true;
                } else {
                    let cat = if path
                        .extension()
                        .is_some_and(|s| s.eq_ignore_ascii_case("vault"))
                    {
                        Category::Vault
                    } else {
                        Category::Custom
                    };
                    let src = Source::file(cat, path);
                    self.rows.push(source_row(&src));
                    self.sources.push(src);
                }
            }
            2 | 3 => self.location = path,
            4 => {
                if let Err(e) = installers::prepare(&path) {
                    w.set_error_code(code(e));
                    return;
                }
                self.location = path;
            }
            5 => self.target = path,
            // A folder of installers, kept for the Install tool after a restore.
            6 => {
                if let Some(i) = self.sources.iter().position(|s| s.path == path) {
                    self.rows[i].checked = true;
                } else {
                    let src = Source::file(Category::Installers, path);
                    let mut row = source_row(&src);
                    row.checked = true;
                    self.rows.push(row);
                    self.sources.push(src);
                }
            }
            _ => return,
        }
        self.render(w);
    }

    fn proceed(&mut self, w: &BackupWindow) {
        let Some(engine) = self.engine.clone() else {
            w.set_error_code(error::BACKUP_ENGINE);
            return;
        };
        w.set_error_code(0);
        let selected: Vec<usize> = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| r.checked)
            .map(|(i, _)| i)
            .collect();
        if selected.is_empty() && !(w.get_step() == 0 && w.get_mode() != 0) {
            w.set_error_code(error::BACKUP_EMPTY);
            return;
        }
        let path = self.location.clone();
        let job: Job = match &self.step {
            Step::Pick if w.get_mode() == 0 => {
                let Some(mut target) = rfd::FileDialog::new()
                    .set_file_name("Backup.rewind")
                    .add_filter(".rewind", &["rewind"])
                    .save_file()
                else {
                    return;
                };
                if target.extension().is_none() {
                    target.set_extension("rewind");
                }
                let sources = selected.iter().map(|&i| self.sources[i].clone()).collect();
                Box::new(move |_| Backup::review(sources, target).map(Step::Save))
            }
            Step::Pick if w.get_mode() == 1 => {
                let pw = Zeroizing::new(self.fields[0].value.as_str().to_owned());
                Box::new(move |_| Opened::read(&engine, &path, pw).map(Step::Recover))
            }
            Step::Pick => Box::new(move |_| installers::scan(&path).map(Step::Install)),
            Step::Save(_) => {
                if !self.fields[0].value.matches(&self.fields[1].value) {
                    w.set_error_code(error::BACKUP_PASSWORD);
                    return;
                }
                let pw = Zeroizing::new(self.fields[0].value.as_str().to_owned());
                if !vault_core::sealed_export::password_holds(&pw) || pw.trim() != *pw {
                    w.set_error_code(error::BACKUP_WEAK);
                    return;
                }
                let Step::Save(plan) = std::mem::replace(&mut self.step, Step::Pick) else {
                    return;
                };
                Box::new(move |progress| plan.save(&engine, &pw, progress).map(Step::Saved))
            }
            Step::Recover(_) => {
                let plan = RestorePlan {
                    selected,
                    origins: self.origins,
                    places: self.places.clone(),
                    folder: (!self.target.as_os_str().is_empty()).then(|| self.target.clone()),
                };
                let Step::Recover(archive) = std::mem::replace(&mut self.step, Step::Pick) else {
                    return;
                };
                Box::new(move |progress| {
                    archive
                        .restore(&engine, &plan, progress)
                        .map(Step::Recovered)
                })
            }
            Step::Install(batch) => {
                let items: Vec<Package> = selected.iter().map(|&i| batch[i].clone()).collect();
                self.rows = items.iter().map(package_row).collect();
                w.set_rows(ModelRc::new(VecModel::from(self.rows.clone())));
                Box::new(move |progress| {
                    let results = installers::install(&items, progress);
                    Ok(Step::Report(items, results))
                })
            }
            _ => return,
        };
        self.wipe(w);
        self.cancel = Arc::default();
        self.progress = Arc::default();
        let (cancel, current) = (self.cancel.clone(), self.progress.clone());
        let (tx, rx) = mpsc::channel();
        self.pending = Some(rx);
        w.set_current(0);
        w.set_busy(true);
        w.set_stopping(false);
        std::thread::spawn(move || {
            let result = job(&|n| {
                current.store(n, Ordering::Relaxed);
                !cancel.load(Ordering::Relaxed)
            });
            let _ = tx.send(result);
        });
    }

    fn finish(&mut self, w: &BackupWindow, result: Result<Step>) {
        w.set_busy(false);
        w.set_current(0);
        self.pending = None;
        self.last = Instant::now();
        let result = match result {
            Err(e) => {
                let mode = w.get_mode();
                if w.get_step() != 0 {
                    self.reset(w, mode);
                }
                w.set_error_code(if mode == 2 && e == Error::Empty {
                    error::BACKUP_PACKAGES
                } else {
                    code(e)
                });
                // The engine's own words, when it said something.
                w.set_error_detail(vault_backup::take_detail().as_str().into());
                return;
            }
            Ok(next) => next,
        };
        if self.cancel.load(Ordering::Relaxed)
            && matches!(result, Step::Save(_) | Step::Install(_) | Step::Recover(_))
        {
            self.reset(w, w.get_mode());
            return;
        }
        w.set_step(1);
        self.rows = match &result {
            Step::Save(plan) => {
                self.target = plan.target().to_owned();
                w.set_applications(plan.applications().join(", ").as_str().into());
                plan.groups().iter().map(summary_row).collect()
            }
            Step::Recover(archive) => {
                w.set_applications(archive.applications().join(", ").as_str().into());
                // Where each part would go back to on this computer, when it has a place.
                (0..archive.groups().len())
                    .map(|i| {
                        let mut row = summary_row(&archive.groups()[i]);
                        row.place = archive
                            .origin(i, &self.places)
                            .map(|p| path_text(&p))
                            .unwrap_or_default();
                        row
                    })
                    .collect()
            }
            Step::Install(items) => items.iter().map(package_row).collect(),
            Step::Saved(saved) => {
                w.set_step(2);
                self.target = saved.path.clone();
                w.set_applications(SharedString::default());
                w.set_unread(i32::try_from(saved.unread).unwrap_or(i32::MAX));
                w.set_unread_names(saved.unread_names.join("\n").as_str().into());
                vec![]
            }
            Step::Recovered(done) => {
                w.set_step(2);
                self.target = done.folder.clone().unwrap_or_default();
                w.set_applications(SharedString::default());
                w.set_written(i32::try_from(done.written).unwrap_or(i32::MAX));
                w.set_kept(i32::try_from(done.kept).unwrap_or(i32::MAX));
                self.restored_installers = done.installers.clone();
                w.set_has_installers(done.installers.is_some());
                vec![]
            }
            Step::Report(batch, status) => {
                w.set_step(2);
                w.set_stopped(status.len() < batch.len());
                w.set_failed(
                    status
                        .iter()
                        .any(|x| matches!(x, Outcome::Failed | Outcome::Changed)),
                );
                batch
                    .iter()
                    .enumerate()
                    .map(|(i, p)| {
                        let mut row = package_row(p);
                        row.status = match status.get(i) {
                            Some(Outcome::Success) => 1,
                            Some(Outcome::Reboot) => 2,
                            Some(Outcome::Failed) => 3,
                            Some(Outcome::Changed) => 4,
                            None => 0,
                        };
                        row
                    })
                    .collect()
            }
            Step::Pick => vec![],
        };
        self.step = result;
        self.render(w);
    }
    fn poll(&mut self, w: &BackupWindow) {
        let Some(rx) = &self.pending else {
            if self.last.elapsed() > Duration::from_secs(300)
                && (w.get_step() == 1 || self.fields.iter().any(|f| !f.value.is_empty()))
            {
                self.reset(w, w.get_mode());
            }
            return;
        };
        w.set_current(self.progress.load(Ordering::Relaxed) as i32);
        match rx.try_recv() {
            Ok(result) => self.finish(w, result),
            Err(mpsc::TryRecvError::Disconnected) => self.finish(w, Err(Error::Io)),
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }
}

fn wire(w: &BackupWindow, state: Rc<RefCell<State>>) {
    let s = w.global::<Secrets>();
    state.borrow().update_fields(w);
    {
        let state = state.clone();
        let weak = w.as_weak();
        s.on_toggle_shown(move |field| {
            let Some(w) = weak.upgrade() else { return };
            let Ok(mut st) = state.try_borrow_mut() else {
                return;
            };
            if let Some(on) = usize::try_from(field)
                .ok()
                .and_then(|i| st.showing.get_mut(i))
            {
                *on = !*on;
                st.last = Instant::now();
                st.update_fields(&w);
            }
        });
    }
    // Each character of a password shown in clear, with what it is (its colour).
    s.on_split(|text| {
        let chars: Vec<ShownChar> = crate::view::shown_chars(&text)
            .map(|(ch, kind)| ShownChar {
                text: SharedString::from(ch.encode_utf8(&mut [0; 4]) as &str),
                kind,
            })
            .collect();
        ModelRc::new(VecModel::from(chars))
    });
    macro_rules! edit {
        ($method:ident,|$f:ident $(,$arg:ident)*| $body:block)=>{
            {
                let state=state.clone();
                let weak=w.as_weak();
                s.$method(move |field,$($arg),*|{
                    let Some(w)=weak.upgrade() else{return};
                    if w.get_busy()||w.get_confirming(){return}
                    let mut st=state.borrow_mut();
                    st.last=Instant::now();
                    let Some($f)=st.fields.get_mut(field as usize) else{return};
                    $body
                    st.update_fields(&w);
                });
            }
        }
    }
    edit!(on_insert, |f, text| {
        f.caret += f.value.insert_str(f.caret, &text);
    });
    edit!(on_backspace, |f| {
        if f.caret > 0 {
            f.caret -= 1;
            f.value.remove(f.caret, 1);
        }
    });
    edit!(on_delete, |f| {
        f.value.remove(f.caret, 1);
    });
    edit!(on_clear, |f| {
        *f = Input::default();
    });
    edit!(on_move_caret, |f, to| {
        f.caret = (to.max(0) as usize).min(f.value.char_count());
    });
    edit!(on_remove_range, |f, a, b| {
        let start = a.min(b).max(0) as usize;
        f.value.remove(start, a.abs_diff(b) as usize);
        f.caret = start.min(f.value.char_count());
    });
    edit!(on_paste, |f, replace| {
        if let Some(value) = clipboard::paste_text() {
            if replace {
                *f = Input::default()
            }
            f.caret += f
                .value
                .insert_str(f.caret, value.lines().next().unwrap_or_default());
        }
    });
    macro_rules! on {
        ($method:ident,|$st:ident,$win:ident $(,$arg:ident)*| $body:block)=>{
            {
                let state=state.clone();
                let weak=w.as_weak();
                w.$method(move |$($arg),*|{
                    let Some($win)=weak.upgrade() else{return};
                    if $win.get_busy()||$win.get_confirming(){return}
                    let Ok(mut $st)=state.try_borrow_mut() else{return};
                    $st.last=Instant::now();
                    $body
                });
            }
        }
    }
    on!(on_switch_mode, |st, win, mode| {
        st.reset(&win, mode);
    });
    on!(on_choose, |st, win, which| {
        st.choose(&win, which);
    });
    on!(on_toggle, |st, win, i, checked| {
        if let Some(row) = st.rows.get_mut(i as usize) {
            row.checked = checked;
            win.get_rows().set_row_data(i as usize, row.clone());
            st.select(&win);
        }
    });
    on!(on_proceed, |st, win| {
        st.proceed(&win);
    });
    on!(on_reveal_folder, |st, win| {
        let path = if win.get_mode() == 0 {
            st.target.parent()
        } else {
            Some(st.target.as_path())
        };
        if let Some(path) = path.filter(|p| p.is_dir())
            && vault_platform::files::open_with_default_app(path).is_err()
        {
            win.set_error_code(error::BACKUP_IO);
        }
    });
    on!(on_origins_changed, |st, win, on| {
        st.origins = on;
        win.set_origins(on);
        st.select(&win);
    });
    on!(on_install_restored, |st, win| {
        let folder = st.restored_installers.clone();
        st.reset(&win, 2);
        if let Some(folder) = folder {
            st.location = folder;
            st.render(&win);
        }
    });
    on!(on_elevate, |st, win| {
        // The same window again, as administrator; this one closes once it has started.
        #[cfg(windows)]
        {
            let mut args: Vec<&std::ffi::OsStr> = vec!["--backup".as_ref()];
            if let Some(path) = &st.opened_with {
                args.push(path.as_os_str());
            }
            match vault_platform::desktop_backup::relaunch_elevated(&args) {
                Ok(true) => {
                    let _ = slint::quit_event_loop();
                }
                Ok(false) => {}
                Err(e) => {
                    win.set_error_code(error::BACKUP_IO);
                    win.set_error_detail(e.to_string().as_str().into());
                }
            }
        }
        #[cfg(not(windows))]
        let _ = (st, win);
    });
    let weak = w.as_weak();
    w.on_stop(move || {
        state.borrow().cancel.store(true, Ordering::Relaxed);
        if let Some(w) = weak.upgrade() {
            w.set_stopping(true)
        }
    });
}

#[cfg(test)]
pub(crate) fn test_window() -> BackupWindow {
    let win = BackupWindow::new().unwrap();
    let state = Rc::new(RefCell::new(State::new(vec![
        Source::apps(),
        Source::file(Category::Desktop, "Desktop".into()),
    ])));
    state.borrow_mut().reset(&win, 0);
    wire(&win, state);
    win
}

/// `--backup`: the window of an installed or unzipped Entropy, with the engine beside the app.
pub fn run(vault: Option<PathBuf>) -> anyhow::Result<()> {
    start(vault, Engine::beside_app())
}

/// The portable Rewind (`vault-rewind`, one file): the engine it carries is written into this
/// user's app folder and checked there before each run (`Engine::unpacked`).
pub fn run_portable(file: Option<PathBuf>, carried: &[u8]) -> anyhow::Result<()> {
    let engine = vault_platform::paths::app_dir()
        .ok()
        .and_then(|dir| Engine::unpacked(carried, &dir.join("rewind")).ok());
    start(file, engine)
}

fn start(vault: Option<PathBuf>, engine: Option<Engine>) -> anyhow::Result<()> {
    let window = BackupWindow::new()?;
    let settings = DeviceState::load().map(|s| s.settings).unwrap_or_default();
    crate::i18n::apply(&settings.language);
    window.global::<Theme>().set_dark(settings.dark_theme);
    // The app's own background, as the person has it there.
    window
        .global::<Theme>()
        .set_backdrop(i32::from(settings.backdrop));
    window
        .global::<DesktopPlatform>()
        .set_linux(cfg!(target_os = "linux"));
    crate::backup_sketches(&window);
    // A `.rewind` file opened from Explorer goes to Restore; anything else is a vault.
    let opened_with = vault.clone();
    let (backup, vault) = match vault {
        Some(path)
            if path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("rewind")) =>
        {
            (Some(path), None)
        }
        other => (None, other),
    };
    let vault = vault
        .or_else(|| {
            DeviceState::load()
                .ok()?
                .recent_vaults()
                .into_iter()
                .find(|p| p.is_file())
        })
        .or_else(|| vault_platform::paths::default_vault_path().ok());
    let state = Rc::new(RefCell::new(State::new(vault_backup::discover(vault))));
    state.borrow_mut().opened_with = opened_with;
    state
        .borrow_mut()
        .reset(&window, if backup.is_some() { 1 } else { 0 });
    if let Some(path) = backup {
        state.borrow_mut().location = path;
        state.borrow().render(&window);
    }
    #[cfg(windows)]
    {
        let elevated = vault_platform::desktop_backup::is_elevated();
        window.set_elevated(elevated);
        window.set_can_elevate(!elevated);
    }
    if engine.is_none() {
        window.set_error_code(error::BACKUP_ENGINE)
    }
    state.borrow_mut().engine = engine;
    wire(&window, state.clone());
    let timer = Timer::default();
    let weak = window.as_weak();
    let polling_state = state.clone();
    timer.start(TimerMode::Repeated, Duration::from_millis(180), move || {
        if let Some(w) = weak.upgrade()
            && let Ok(mut s) = polling_state.try_borrow_mut()
        {
            s.poll(&w)
        }
    });
    let weak = window.as_weak();
    window.window().on_close_requested(move || {
        if let Some(w) = weak.upgrade()
            && w.get_busy()
        {
            w.invoke_stop();
            slint::CloseRequestResponse::KeepWindowShown
        } else {
            slint::CloseRequestResponse::HideWindow
        }
    });
    #[cfg(target_os = "linux")]
    {
        use slint::winit_030::{EventResult, WinitWindowAccessor};
        slint::set_xdg_app_id("vault-desktop")?;
        let platform = window.global::<DesktopPlatform>();
        platform.set_x11_guard(true);
        let weak = window.as_weak();
        platform.on_x11_conceal(move || {
            if let Some(window) = weak.upgrade()
                && let Ok(mut state) = state.try_borrow_mut()
            {
                state.showing.fill(false);
                state.update_fields(&window);
            }
        });
        let weak = window.as_weak();
        window.on_close_cover(move || {
            if let Some(window) = weak.upgrade() {
                window
                    .window()
                    .dispatch_event(slint::platform::WindowEvent::CloseRequested);
            }
        });
        let weak = window.as_weak();
        window.window().on_winit_window_event(move |native, event| {
            use slint::winit_030::winit::event::WindowEvent;
            if let Some(window) = weak.upgrade() {
                if matches!(event, WindowEvent::RedrawRequested) {
                    crate::screen_privacy::identify(
                        native,
                        window.global::<DesktopPlatform>(),
                        false,
                    );
                }
                if crate::screen_privacy::filter(window.global::<DesktopPlatform>(), event) {
                    return EventResult::PreventDefault;
                }
            }
            EventResult::Propagate
        });
    }
    window.show()?;
    if let Ok(handle) = window.window().window_handle().window_handle() {
        vault_platform::screen::exclude_from_capture(handle.as_raw());
    }
    slint::run_event_loop()?;
    Ok(())
}
