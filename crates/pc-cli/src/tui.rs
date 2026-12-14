use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use pc_core::{ComputerScope, SecurityProfile, ShutdownSignal, ToolCallRecord};

use crate::CliResult;
use crate::admin_ipc::{AdminClient, AdminJobEntry, AdminStatusResponse};

// Raw ANSI escape sequences (zero external TUI crates).
const ALT_SCREEN_ENTER: &str = "\x1b[?1049h";
const ALT_SCREEN_LEAVE: &str = "\x1b[?1049l";
const CURSOR_HIDE: &str = "\x1b[?25l";
const CURSOR_SHOW: &str = "\x1b[?25h";
const MOUSE_ENABLE: &str = "\x1b[?1000h\x1b[?1006h";
const MOUSE_DISABLE: &str = "\x1b[?1006l\x1b[?1000l";
const CLEAR_AND_HOME: &str = "\x1b[2J\x1b[H";

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const BLUE: &str = "\x1b[34m";
const MAGENTA: &str = "\x1b[35m";
const CYAN: &str = "\x1b[36m";
const WHITE: &str = "\x1b[97m";
const BG_RED: &str = "\x1b[41m";
const BG_YELLOW: &str = "\x1b[43m";
const BG_DARK: &str = "\x1b[48;5;236m";
const BLACK: &str = "\x1b[30m";

const REFRESH_INTERVAL: Duration = Duration::from_millis(350);
const MAX_EXPANDED_ARGS_LINES: usize = 6;
const MAX_EXPANDED_OUTPUT_LINES: usize = 12;

/// Single-key, navigation, and SGR mouse TUI control actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    TogglePauseWrites,
    ToggleComputerKillSwitch,
    ToggleTunnel,
    IssuePairingCode,
    RevokeAllSessions,
    Refresh,
    ToggleVerboseAll,
    ToggleExpandSelected,
    SelectPrev,
    SelectNext,
    NextConnectorTab,
    PrevConnectorTab,
    SelectConnectorTab(usize),
    ClickAt { col: usize, row: usize },
    ClearLogs,
    ToggleInfo,
    ToggleHelp,
    ToggleJobs,
    StartCommandMode,
    Quit,
}

impl KeyAction {
    /// Maps a single raw input byte to a TUI command.
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            b'p' | b'P' => Some(Self::TogglePauseWrites),
            b'k' | b'K' => Some(Self::ToggleComputerKillSwitch),
            b't' | b'T' => Some(Self::ToggleTunnel),
            b'c' | b'C' => Some(Self::IssuePairingCode),
            b'r' | b'R' => Some(Self::RevokeAllSessions),
            b'f' | b'F' => Some(Self::Refresh),
            b'v' | b'V' => Some(Self::ToggleVerboseAll),
            b'x' | b'X' => Some(Self::ClearLogs),
            b'i' | b'I' => Some(Self::ToggleInfo),
            b'j' | b'J' => Some(Self::ToggleJobs),
            b'?' => Some(Self::ToggleHelp),
            b'/' => Some(Self::StartCommandMode),
            b'\t' => Some(Self::NextConnectorTab),
            b'1'..=b'9' => Some(Self::SelectConnectorTab((byte - b'1') as usize)),
            b'\r' | b'\n' | b' ' => Some(Self::ToggleExpandSelected),
            b'q' | b'Q' | 0x03 => Some(Self::Quit), // q, Q, or Ctrl-C
            _ => None,
        }
    }
}

/// Parses a chunk of raw terminal stdin bytes into zero or more [`KeyAction`] events,
/// supporting ANSI arrow keys (`\x1b[A`, `\x1b[B`) and SGR mouse clicks/scroll (`\x1b[<btn;col;rowM`).
pub fn parse_input_events(bytes: &[u8]) -> Vec<KeyAction> {
    let mut actions = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            // CSI sequence
            if i + 2 < bytes.len() && bytes[i + 2] == b'<' {
                // SGR mouse sequence: ESC [ < btn ; col ; row M (press) or m (release)
                let start = i + 3;
                let mut end = start;
                while end < bytes.len() && bytes[end] != b'M' && bytes[end] != b'm' {
                    end += 1;
                }
                if end < bytes.len() {
                    let is_press = bytes[end] == b'M';
                    if is_press {
                        if let Ok(params) = std::str::from_utf8(&bytes[start..end]) {
                            let mut parts = params.split(';');
                            let btn = parts.next().and_then(|s| s.parse::<u16>().ok());
                            let col = parts.next().and_then(|s| s.parse::<usize>().ok());
                            let row = parts.next().and_then(|s| s.parse::<usize>().ok());
                            if let (Some(btn), Some(col), Some(row)) = (btn, col, row) {
                                match btn {
                                    0 => actions.push(KeyAction::ClickAt { col, row }),
                                    64 => actions.push(KeyAction::SelectPrev),
                                    65 => actions.push(KeyAction::SelectNext),
                                    _ => {}
                                }
                            }
                        }
                    }
                    i = end + 1;
                    continue;
                }
            } else if i + 2 < bytes.len() {
                match bytes[i + 2] {
                    b'A' => {
                        actions.push(KeyAction::SelectPrev);
                        i += 3;
                        continue;
                    }
                    b'B' => {
                        actions.push(KeyAction::SelectNext);
                        i += 3;
                        continue;
                    }
                    b'C' => {
                        actions.push(KeyAction::NextConnectorTab);
                        i += 3;
                        continue;
                    }
                    b'D' => {
                        actions.push(KeyAction::PrevConnectorTab);
                        i += 3;
                        continue;
                    }
                    _ => {
                        // Consume unknown short CSI sequence cleanly.
                        let mut end = i + 2;
                        while end < bytes.len() && !(0x40..=0x7e).contains(&bytes[end]) {
                            end += 1;
                        }
                        i = (end + 1).min(bytes.len());
                        continue;
                    }
                }
            }
        }

        if let Some(action) = KeyAction::from_byte(bytes[i]) {
            actions.push(action);
        }
        i += 1;
    }

    actions
}

/// Snapshot rendered by the pure ANSI dashboard renderer.
#[derive(Debug, Clone)]
pub struct DashboardView {
    pub admin_addr: String,
    pub status: Option<AdminStatusResponse>,
    pub last_message: Option<String>,
    pub last_error: Option<String>,
    pub pairing_banner: Option<String>,
    /// Recent tool calls (newest first) streamed from `/admin/logs`.
    pub logs: Vec<ToolCallRecord>,
    /// Lifetime count of MCP tool calls handled by the daemon.
    pub total_tool_calls: u64,
    /// Tracked background shell jobs streamed from `/admin/jobs`.
    pub jobs: Vec<AdminJobEntry>,
    /// Number of currently running background jobs.
    pub running_jobs: usize,
    /// When `true`, displays the dedicated live Background Jobs view (`[j]` / `/jobs`).
    pub show_jobs: bool,
    /// Currently selected job index when scrolling inside the Jobs view.
    pub selected_job_idx: usize,
    /// Currently selected log entry ID for keyboard expand/collapse.
    pub selected_log_id: Option<u64>,
    /// When `true`, all tool calls default to expanded verbose view.
    pub verbose_all: bool,
    /// Per-entry expand/collapse overrides relative to `verbose_all`.
    pub expanded_overrides: HashSet<u64>,
    /// When `true`, shows the collapsible endpoints & workspace details drawer (`[i]`).
    pub show_info: bool,
    /// When `true`, shows the Codex-style shortcuts overlay (`[?]`).
    pub show_help: bool,
    /// Active connector tab filter (`None` = All connectors, `Some(name)` = single connector).
    pub active_connector: Option<String>,
    /// When `true`, the bottom Codex-style slash-command textbox is focused.
    pub command_mode: bool,
    /// Current text inside the bottom slash-command textbox (e.g. `"/info"`).
    pub command_input: String,
    /// Detected terminal height in rows (used to keep header/footer pinned without scroll-off).
    pub term_rows: usize,
    /// Detected terminal width in columns (used to prevent horizontal truncation).
    pub term_cols: usize,
}

impl DashboardView {
    /// Returns the ordered list of connector tabs as `(Option<connector_name>, count)`.
    /// Index 0 is always `(None, total)` representing `"All"`, followed by each unique
    /// connector sorted alphabetically so tabs stay stable as live events arrive.
    #[must_use]
    pub fn connector_tabs(&self) -> Vec<(Option<String>, usize)> {
        let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
        for rec in &self.logs {
            let label = if rec.client_name.trim().is_empty() {
                "MCP".to_string()
            } else {
                rec.client_name.trim().to_string()
            };
            *counts.entry(label).or_insert(0) += 1;
        }
        let mut tabs = Vec::with_capacity(counts.len() + 1);
        tabs.push((None, self.logs.len()));
        for (name, count) in counts {
            tabs.push((Some(name), count));
        }
        tabs
    }

    /// Returns the logs filtered by `active_connector` (or all logs when `None`).
    #[must_use]
    pub fn filtered_logs(&self) -> Vec<&ToolCallRecord> {
        match self.active_connector.as_deref() {
            None => self.logs.iter().collect(),
            Some(target) => self
                .logs
                .iter()
                .filter(|r| r.client_name.trim() == target)
                .collect(),
        }
    }

    /// Switches to the next (`+1`) or previous (`-1`) connector tab.
    pub fn cycle_connector_tab(&mut self, delta: isize) {
        self.show_jobs = false;
        let tabs = self.connector_tabs();
        if tabs.len() <= 1 {
            self.active_connector = None;
            return;
        }
        let cur = tabs
            .iter()
            .position(|(name, _)| *name == self.active_connector)
            .unwrap_or(0);
        let len = tabs.len() as isize;
        let next = ((cur as isize + delta).rem_euclid(len)) as usize;
        self.active_connector = tabs[next].0.clone();
        self.reconcile_selection();
    }

    /// Selects a connector tab by 0-based index (`0` = All, `1` = first connector, ...).
    pub fn select_connector_tab_index(&mut self, idx: usize) {
        self.show_jobs = false;
        let tabs = self.connector_tabs();
        if let Some((name, _)) = tabs.get(idx) {
            self.active_connector = name.clone();
            self.reconcile_selection();
        }
    }

    /// Returns `true` if the given tool call record should render in expanded verbose mode.
    #[must_use]
    pub fn is_log_expanded(&self, id: u64) -> bool {
        self.verbose_all ^ self.expanded_overrides.contains(&id)
    }

    /// Toggles expand/collapse for a single tool call entry and selects it.
    pub fn toggle_log_expanded(&mut self, id: u64) {
        self.selected_log_id = Some(id);
        if !self.expanded_overrides.remove(&id) {
            self.expanded_overrides.insert(id);
        }
    }

    /// Toggles global verbose/compact mode for all tool calls, clearing individual overrides.
    pub fn toggle_verbose_all(&mut self) {
        self.verbose_all = !self.verbose_all;
        self.expanded_overrides.clear();
    }

    /// Moves keyboard/wheel selection up (toward newer entries) or down (toward older entries).
    pub fn move_selection(&mut self, delta: isize) {
        if self.show_jobs {
            if self.jobs.is_empty() {
                self.selected_job_idx = 0;
                return;
            }
            self.selected_job_idx = if delta < 0 {
                self.selected_job_idx.saturating_sub(delta.unsigned_abs())
            } else {
                (self.selected_job_idx + delta as usize).min(self.jobs.len() - 1)
            };
            return;
        }
        let visible = self.filtered_logs();
        if visible.is_empty() {
            self.selected_log_id = None;
            return;
        }
        let current_idx = self
            .selected_log_id
            .and_then(|id| visible.iter().position(|r| r.id == id))
            .unwrap_or(0);
        let next_idx = if delta < 0 {
            current_idx.saturating_sub(delta.unsigned_abs())
        } else {
            (current_idx + delta as usize).min(visible.len() - 1)
        };
        self.selected_log_id = Some(visible[next_idx].id);
    }

    /// Ensures `active_connector`, `selected_log_id`, and `selected_job_idx` stay valid after refreshing.
    pub fn reconcile_selection(&mut self) {
        if self.jobs.is_empty() {
            self.selected_job_idx = 0;
        } else if self.selected_job_idx >= self.jobs.len() {
            self.selected_job_idx = self.jobs.len() - 1;
        }
        if let Some(ref active) = self.active_connector {
            if !self.logs.iter().any(|r| r.client_name.trim() == active) {
                self.active_connector = None;
            }
        }
        let visible = self.filtered_logs();
        if visible.is_empty() {
            self.selected_log_id = None;
            return;
        }
        if let Some(sel) = self.selected_log_id {
            if visible.iter().any(|r| r.id == sel) {
                return;
            }
        }
        self.selected_log_id = Some(visible[0].id);
    }
}

/// Rendered frame paired with a 1-based terminal row -> tool-call ID click hitmap.
#[derive(Debug, Clone)]
pub struct RenderedFrame {
    pub content: String,
    /// Maps 1-based terminal screen row numbers to the `ToolCallRecord::id` rendered on that row.
    pub row_hitmap: Vec<(usize, u64)>,
    /// Maps `(row, col_start..=col_end)` on the connector tab bar to the 0-based tab index.
    pub tab_hitmap: Vec<(usize, usize, usize, usize)>,
    /// Optional `(row, col_start, col_end)` click region for the dedicated `Jobs` tab.
    pub jobs_tab_hit: Option<(usize, usize, usize)>,
    /// 1-based terminal row occupied by the bottom slash-command textbox (clickable to focus).
    pub command_bar_row: usize,
}

impl RenderedFrame {
    /// Looks up which tool call ID (if any) occupies the clicked 1-based terminal row.
    #[must_use]
    pub fn log_id_at_row(&self, row: usize) -> Option<u64> {
        self.row_hitmap
            .iter()
            .find(|(r, _)| *r == row)
            .map(|(_, id)| *id)
    }

    /// Looks up which connector tab index (if any) occupies the clicked 1-based `(col, row)`.
    #[must_use]
    pub fn tab_index_at(&self, col: usize, row: usize) -> Option<usize> {
        self.tab_hitmap
            .iter()
            .find(|&&(r, c0, c1, _)| r == row && col >= c0 && col <= c1)
            .map(|&(_, _, _, idx)| idx)
    }

    /// Returns `true` if the clicked 1-based `(col, row)` hits the dedicated `Jobs` tab.
    #[must_use]
    pub fn is_jobs_tab_at(&self, col: usize, row: usize) -> bool {
        self.jobs_tab_hit
            .is_some_and(|(r, c0, c1)| r == row && col >= c0 && col <= c1)
    }
}

/// RAII terminal guard: enters alternate screen, hides cursor, enables SGR mouse clicks,
/// switches TTY to non-canonical/no-echo mode via `stty` (zero `unsafe`), and restores on `Drop`.
#[derive(Debug)]
struct TerminalGuard {
    saved_stty: Option<String>,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        let saved_stty = save_stty_state();
        if saved_stty.is_some() {
            let _ = apply_stty_args(&["-echo", "-icanon", "min", "0", "time", "1"]);
        }

        let mut out = io::stdout().lock();
        out.write_all(ALT_SCREEN_ENTER.as_bytes())?;
        out.write_all(CURSOR_HIDE.as_bytes())?;
        out.write_all(MOUSE_ENABLE.as_bytes())?;
        out.flush()?;

        Ok(Self { saved_stty })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if let Some(ref state) = self.saved_stty {
            let _ = apply_stty_args(&[state.as_str()]);
        }
        let mut out = io::stdout().lock();
        let _ = out.write_all(MOUSE_DISABLE.as_bytes());
        let _ = out.write_all(CURSOR_SHOW.as_bytes());
        let _ = out.write_all(ALT_SCREEN_LEAVE.as_bytes());
        let _ = out.flush();
    }
}

fn save_stty_state() -> Option<String> {
    let output = Command::new("stty")
        .arg("-g")
        .stdin(Stdio::inherit())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let state = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if state.is_empty() { None } else { Some(state) }
}

fn apply_stty_args(args: &[&str]) -> bool {
    Command::new("stty")
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Queries the live terminal dimensions `(rows, cols)` via `stty size` (zero `unsafe`).
fn query_terminal_size() -> (usize, usize) {
    if let Ok(output) = Command::new("stty")
        .arg("size")
        .stdin(Stdio::inherit())
        .stderr(Stdio::null())
        .output()
    {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            let mut parts = text.split_whitespace();
            if let (Some(r), Some(c)) = (
                parts.next().and_then(|s| s.parse::<usize>().ok()),
                parts.next().and_then(|s| s.parse::<usize>().ok()),
            ) {
                if r >= 10 && c >= 40 {
                    return (r, c);
                }
            }
        }
    }
    (32, 110)
}

/// Parses a slash command typed into the bottom Codex-style command textbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlashCommand {
    Action(KeyAction),
    FilterConnector(Option<String>),
    CancelJob(String),
    Unknown(String),
}

/// Parses a slash command string (e.g. `"/info"`, `"/jobs"`, `"/cancel job_123"`, `"/filter gemini"`).
#[must_use]
pub fn parse_slash_command(raw: &str) -> Option<SlashCommand> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return None;
    }
    let body = trimmed.strip_prefix('/').unwrap_or(trimmed).trim();
    let mut parts = body.split_whitespace();
    let cmd = parts.next()?.to_ascii_lowercase();
    let arg = parts.next();

    Some(match cmd.as_str() {
        "info" | "i" | "status" => SlashCommand::Action(KeyAction::ToggleInfo),
        "help" | "h" | "?" => SlashCommand::Action(KeyAction::ToggleHelp),
        "jobs" | "j" | "bg" => SlashCommand::Action(KeyAction::ToggleJobs),
        "cancel" => match arg {
            Some(job_id) if !job_id.trim().is_empty() => {
                SlashCommand::CancelJob(job_id.trim().to_string())
            }
            _ => SlashCommand::Unknown("cancel (usage: /cancel <job_id>)".to_string()),
        },
        "pair" | "c" => SlashCommand::Action(KeyAction::IssuePairingCode),
        "pause" | "p" => SlashCommand::Action(KeyAction::TogglePauseWrites),
        "kill" | "k" => SlashCommand::Action(KeyAction::ToggleComputerKillSwitch),
        "tunnel" | "t" => SlashCommand::Action(KeyAction::ToggleTunnel),
        "revoke" | "r" => SlashCommand::Action(KeyAction::RevokeAllSessions),
        "verbose" | "v" => SlashCommand::Action(KeyAction::ToggleVerboseAll),
        "clear" | "x" => SlashCommand::Action(KeyAction::ClearLogs),
        "refresh" | "f" => SlashCommand::Action(KeyAction::Refresh),
        "quit" | "q" | "exit" => SlashCommand::Action(KeyAction::Quit),
        "filter" | "tab" | "connector" => match arg {
            None => SlashCommand::FilterConnector(None),
            Some(name) if name.eq_ignore_ascii_case("all") => SlashCommand::FilterConnector(None),
            Some(name) => SlashCommand::FilterConnector(Some(name.to_string())),
        },
        other => SlashCommand::Unknown(other.to_string()),
    })
}

/// Runs the standalone interactive zero-dependency ANSI dashboard against a running daemon.
pub fn run_tui(client: AdminClient) -> CliResult<()> {
    let shutdown = ShutdownSignal::new().map_err(|err| format!("failed to create shutdown signal: {err}"))?;
    let _ = shutdown.install_ctrlc_handler();
    run_tui_embedded(
        client,
        None,
        Some("Connected to local admin control plane".to_string()),
        Some(shutdown),
    )
}

/// Runs the interactive ANSI dashboard synchronously, optionally embedded inside `pc` / `pc up`
/// so quitting (`q` or `Ctrl+C`) gracefully shuts down the daemon and tunnel together.
pub fn run_tui_embedded(
    client: AdminClient,
    initial_pairing_banner: Option<String>,
    initial_message: Option<String>,
    shutdown: Option<ShutdownSignal>,
) -> CliResult<()> {
    let _guard = TerminalGuard::enter()
        .map_err(|err| format!("failed to initialize terminal TUI: {err}"))?;

    let (init_rows, init_cols) = query_terminal_size();
    let mut view = DashboardView {
        admin_addr: client.addr().to_string(),
        status: None,
        last_message: initial_message,
        last_error: None,
        pairing_banner: initial_pairing_banner,
        logs: Vec::new(),
        total_tool_calls: 0,
        jobs: Vec::new(),
        running_jobs: 0,
        show_jobs: false,
        selected_job_idx: 0,
        selected_log_id: None,
        verbose_all: false,
        expanded_overrides: HashSet::new(),
        show_info: false,
        show_help: false,
        active_connector: None,
        command_mode: false,
        command_input: String::new(),
        term_rows: init_rows,
        term_cols: init_cols,
    };

    refresh_all(&client, &mut view);
    let mut last_frame = paint(&view).map_err(|err| format!("failed to draw TUI frame: {err}"))?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let reader_stop = Arc::clone(&stop_flag);
    let (raw_tx, raw_rx) = mpsc::channel::<Vec<u8>>();

    let input_thread = std::thread::Builder::new()
        .name("pc-tui-input".to_string())
        .spawn(move || {
            let mut stdin = io::stdin().lock();
            let mut buf = [0u8; 64];
            while !reader_stop.load(Ordering::Relaxed) {
                match stdin.read(&mut buf) {
                    Ok(0) => continue,
                    Ok(n) => {
                        if raw_tx.send(buf[..n].to_vec()).is_err() {
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|err| format!("failed to spawn TUI input thread: {err}"))?;

    let mut last_refresh = Instant::now();

    'tui_loop: loop {
        if shutdown.as_ref().is_some_and(ShutdownSignal::is_triggered) {
            break;
        }

        let wait = REFRESH_INTERVAL.saturating_sub(last_refresh.elapsed());
        match raw_rx.recv_timeout(wait) {
            Ok(bytes) => {
                let mut actions: Vec<KeyAction> = Vec::new();
                if view.command_mode {
                    for &b in &bytes {
                        match b {
                            0x03 => {
                                actions.push(KeyAction::Quit);
                                break;
                            }
                            0x1b => {
                                view.command_mode = false;
                                view.command_input.clear();
                                break;
                            }
                            0x0d | 0x0a => {
                                let raw_cmd = std::mem::take(&mut view.command_input);
                                view.command_mode = false;
                                match parse_slash_command(&raw_cmd) {
                                    Some(SlashCommand::Action(act)) => actions.push(act),
                                    Some(SlashCommand::FilterConnector(None)) => {
                                        view.show_jobs = false;
                                        view.active_connector = None;
                                        view.reconcile_selection();
                                        view.last_error = None;
                                        view.last_message = Some("Filter: All connectors".to_string());
                                    }
                                    Some(SlashCommand::FilterConnector(Some(target))) => {
                                        let matched = view
                                            .connector_tabs()
                                            .into_iter()
                                            .filter_map(|(n, _)| n)
                                            .find(|n| n.eq_ignore_ascii_case(&target) || n.to_ascii_lowercase().contains(&target.to_ascii_lowercase()));
                                        if let Some(exact) = matched {
                                            view.show_jobs = false;
                                            view.active_connector = Some(exact.clone());
                                            view.reconcile_selection();
                                            view.last_error = None;
                                            view.last_message = Some(format!("Filter: {exact}"));
                                        } else {
                                            view.last_error = Some(format!("No connector matching '{target}'"));
                                        }
                                    }
                                    Some(SlashCommand::CancelJob(job_id)) => {
                                        match client.cancel_job(&job_id) {
                                            Ok(msg) => {
                                                view.last_error = None;
                                                view.last_message = Some(if msg.trim().is_empty() {
                                                    format!("Cancelled background job {job_id}")
                                                } else {
                                                    msg
                                                });
                                                refresh_all(&client, &mut view);
                                                last_refresh = Instant::now();
                                            }
                                            Err(err) => {
                                                view.last_error = Some(format!(
                                                    "Cancel job '{job_id}' failed: {err}"
                                                ));
                                            }
                                        }
                                    }
                                    Some(SlashCommand::Unknown(cmd)) => {
                                        view.last_error = Some(format!(
                                            "Unknown command '/{cmd}' (try /jobs, /cancel <id>, /info, /pair, /filter, /verbose, /clear, /help)"
                                        ));
                                    }
                                    None => {}
                                }
                                break;
                            }
                            0x7f | 0x08 => {
                                view.command_input.pop();
                                if view.command_input.is_empty() {
                                    view.command_mode = false;
                                }
                            }
                            0x20..=0x7e => {
                                if view.command_input.len() < 64 {
                                    view.command_input.push(b as char);
                                }
                            }
                            _ => {}
                        }
                    }
                } else {
                    actions = parse_input_events(&bytes);
                }

                for action in actions {
                match action {
                    KeyAction::StartCommandMode => {
                        view.command_mode = true;
                        view.command_input = "/".to_string();
                    }
                    KeyAction::Quit => break 'tui_loop,
                    KeyAction::Refresh => {
                        view.last_message = Some("Refreshed daemon status & tool logs".to_string());
                        refresh_all(&client, &mut view);
                        last_refresh = Instant::now();
                    }
                    KeyAction::ToggleInfo => {
                        view.show_info = !view.show_info;
                    }
                    KeyAction::ToggleHelp => {
                        view.show_help = !view.show_help;
                    }
                    KeyAction::ToggleJobs => {
                        view.show_jobs = !view.show_jobs;
                        if view.show_jobs {
                            refresh_all(&client, &mut view);
                            last_refresh = Instant::now();
                        }
                    }
                    KeyAction::ToggleVerboseAll => {
                        view.toggle_verbose_all();
                        view.last_message = Some(if view.verbose_all {
                            "Tool call log view: VERBOSE (expanded)".to_string()
                        } else {
                            "Tool call log view: COMPACT (click or Enter to expand)".to_string()
                        });
                    }
                    KeyAction::SelectPrev => {
                        view.move_selection(-1);
                    }
                    KeyAction::SelectNext => {
                        view.move_selection(1);
                    }
                    KeyAction::ToggleExpandSelected => {
                        if let Some(id) = view.selected_log_id {
                            view.toggle_log_expanded(id);
                        } else if let Some(first) = view.logs.first().map(|r| r.id) {
                            view.toggle_log_expanded(first);
                        }
                    }
                    KeyAction::NextConnectorTab => {
                        view.cycle_connector_tab(1);
                    }
                    KeyAction::PrevConnectorTab => {
                        view.cycle_connector_tab(-1);
                    }
                    KeyAction::SelectConnectorTab(idx) => {
                        view.select_connector_tab_index(idx);
                    }
                    KeyAction::ClickAt { col, row } => {
                        if row == last_frame.command_bar_row {
                            view.command_mode = true;
                            view.command_input = "/".to_string();
                        } else if last_frame.is_jobs_tab_at(col, row) {
                            view.show_jobs = true;
                            refresh_all(&client, &mut view);
                            last_refresh = Instant::now();
                        } else if let Some(tab_idx) = last_frame.tab_index_at(col, row) {
                            view.select_connector_tab_index(tab_idx);
                        } else if !view.show_jobs {
                            if let Some(id) = last_frame.log_id_at_row(row) {
                                view.toggle_log_expanded(id);
                            }
                        }
                    }
                    KeyAction::ClearLogs => match client.clear_logs() {
                        Ok(_) => {
                            view.logs.clear();
                            view.selected_log_id = None;
                            view.expanded_overrides.clear();
                            view.active_connector = None;
                            view.last_error = None;
                            view.last_message = Some("Cleared live tool call logs".to_string());
                        }
                        Err(err) => {
                            view.last_error = Some(format!("Clear logs failed: {err}"));
                        }
                    },
                    KeyAction::TogglePauseWrites => {
                        let next_paused = !view.status.as_ref().is_some_and(|s| s.writes_paused);
                        match client.set_switches(Some(next_paused), None) {
                            Ok(resp) => {
                                view.last_error = None;
                                view.last_message = Some(format!(
                                    "Writes {} (writes_paused={}, computer_paused={})",
                                    if resp.writes_paused { "PAUSED" } else { "RESUMED" },
                                    resp.writes_paused,
                                    resp.computer_paused
                                ));
                                refresh_all(&client, &mut view);
                                last_refresh = Instant::now();
                            }
                            Err(err) => {
                                view.last_error = Some(format!("Toggle writes failed: {err}"));
                            }
                        }
                    }
                    KeyAction::ToggleComputerKillSwitch => {
                        let next_paused = !view.status.as_ref().is_some_and(|s| s.computer_paused);
                        match client.set_switches(None, Some(next_paused)) {
                            Ok(resp) => {
                                view.last_error = None;
                                view.last_message = Some(format!(
                                    "Computer Kill-Switch {} (writes_paused={}, computer_paused={})",
                                    if resp.computer_paused { "ENGAGED" } else { "RELEASED" },
                                    resp.writes_paused,
                                    resp.computer_paused
                                ));
                                refresh_all(&client, &mut view);
                                last_refresh = Instant::now();
                            }
                            Err(err) => {
                                view.last_error =
                                    Some(format!("Toggle computer switch failed: {err}"));
                            }
                        }
                    }
                    KeyAction::ToggleTunnel => match client.toggle_tunnel() {
                        Ok(resp) => {
                            view.last_error = None;
                            view.last_message = Some(resp.message);
                            refresh_all(&client, &mut view);
                            last_refresh = Instant::now();
                        }
                        Err(err) => {
                            view.last_error = Some(format!("Toggle tunnel failed: {err}"));
                        }
                    },
                    KeyAction::IssuePairingCode => {
                        let profile = view
                            .status
                            .as_ref()
                            .map_or(SecurityProfile::ReadOnly, |s| s.profile);
                        let computer = view
                            .status
                            .as_ref()
                            .map_or(ComputerScope::Disabled, |s| s.computer_scope);
                        match client.pair(profile, computer) {
                            Ok(receipt) => {
                                view.last_error = None;
                                view.pairing_banner = Some(format_pairing_receipt(&receipt));
                                view.last_message = Some(format!(
                                    "Issued 2-minute pairing code (profile={profile:?}, computer={computer:?})"
                                ));
                            }
                            Err(err) => {
                                view.last_error = Some(format!("Pairing code failed: {err}"));
                            }
                        }
                    }
                    KeyAction::RevokeAllSessions => match client.revoke() {
                        Ok(resp) => {
                            view.last_error = None;
                            view.pairing_banner = None;
                            view.last_message = Some(format!(
                                "Revoked {} active OAuth session(s)",
                                resp.revoked_sessions
                            ));
                            refresh_all(&client, &mut view);
                            last_refresh = Instant::now();
                        }
                        Err(err) => {
                            view.last_error = Some(format!("Revoke failed: {err}"));
                        }
                    },
                }
                }
                let (r, c) = query_terminal_size();
                view.term_rows = r;
                view.term_cols = c;
                last_frame =
                    paint(&view).map_err(|err| format!("failed to draw TUI frame: {err}"))?;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if shutdown.as_ref().is_some_and(ShutdownSignal::is_triggered) {
                    break;
                }
                let (r, c) = query_terminal_size();
                view.term_rows = r;
                view.term_cols = c;
                refresh_all(&client, &mut view);
                last_refresh = Instant::now();
                last_frame =
                    paint(&view).map_err(|err| format!("failed to draw TUI frame: {err}"))?;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break;
            }
        }
    }

    if let Some(ref sig) = shutdown {
        sig.trigger();
    }
    stop_flag.store(true, Ordering::Relaxed);
    let _ = input_thread.join();
    Ok(())
}

fn refresh_all(client: &AdminClient, view: &mut DashboardView) {
    match client.status() {
        Ok(status) => {
            view.status = Some(status);
            view.last_error = None;
        }
        Err(err) => {
            view.status = None;
            view.last_error = Some(err);
        }
    }
    if let Ok(logs_resp) = client.logs() {
        view.total_tool_calls = logs_resp.total_calls;
        view.logs = logs_resp.logs;
    }
    if let Ok(jobs_resp) = client.jobs() {
        view.running_jobs = jobs_resp.running_count;
        view.jobs = jobs_resp.jobs;
    }
    view.reconcile_selection();
}

fn paint(view: &DashboardView) -> io::Result<RenderedFrame> {
    let frame = render_dashboard_with_hitmap(view);
    let mut out = io::stdout().lock();
    out.write_all(frame.content.as_bytes())?;
    out.flush()?;
    Ok(frame)
}

/// Formats a pairing receipt JSON payload into a concise banner string.
pub fn format_pairing_receipt(receipt: &serde_json::Value) -> String {
    if let Some(code) = receipt
        .get("code")
        .or_else(|| receipt.get("pairing_code"))
        .and_then(serde_json::Value::as_str)
    {
        let expires = receipt
            .get("expires_at")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("2 minutes");
        return format!("PAIRING CODE: {code}  (expires: {expires})");
    }
    format!("PAIRING RECEIPT: {receipt}")
}

pub fn format_tool_profile(enable_desktop: bool, enable_all_tools: bool) -> String {
    let mut parts = vec!["Core (16)"];
    if enable_desktop {
        parts.push("[+Desktop]");
    }
    if enable_all_tools {
        parts.push("[+All]");
    }
    parts.join(" ")
}

fn format_uptime(secs: u64) -> String {
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    let rem = secs % 60;
    if hours > 0 {
        format!("{hours}h {mins:02}m {rem:02}s")
    } else if mins > 0 {
        format!("{mins}m {rem:02}s")
    } else {
        format!("{rem}s")
    }
}

fn format_duration_us(us: u64) -> String {
    if us < 1_000 {
        format!("{us}µs")
    } else if us < 1_000_000 {
        format!("{:.1}ms", us as f64 / 1_000.0)
    } else {
        format!("{:.2}s", us as f64 / 1_000_000.0)
    }
}

fn format_bytes_human(bytes: usize) -> String {
    format_bytes_u64(bytes as u64)
}

fn format_bytes_u64(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn format_elapsed_ms(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1_000.0)
    } else {
        let secs = ms / 1_000;
        let mins = secs / 60;
        let rem = secs % 60;
        format!("{mins}m {rem:02}s")
    }
}

fn format_job_status_badge(status: &str, timed_out: bool) -> String {
    let lower = status.trim().to_ascii_lowercase();
    if lower == "running" {
        format!("{GREEN}●{RESET} {YELLOW}{BOLD}RUNNING{RESET}")
    } else if lower == "completed" || lower == "done" || lower == "ok" || lower == "succeeded" {
        format!("{DIM}{GREEN}DONE{RESET}")
    } else if timed_out || lower == "timed_out" || lower == "timeout" {
        format!("{RED}{BOLD}TIMEOUT{RESET}")
    } else if lower == "cancelled" || lower == "canceled" {
        format!("{RED}{BOLD}CANCELLED{RESET}")
    } else {
        format!("{RED}{BOLD}FAILED{RESET}")
    }
}

/// Wraps a string into chunks of at most `max_chars` characters without clipping.
fn wrap_str(s: &str, max_chars: usize) -> Vec<String> {
    let width = max_chars.max(16);
    if s.is_empty() {
        return vec![String::new()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut count = 0usize;
    for ch in s.chars() {
        if count >= width {
            lines.push(std::mem::take(&mut current));
            count = 0;
        }
        current.push(ch);
        count += 1;
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn clip_str(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}…")
    } else {
        collected
    }
}

fn push_line(out: &mut String, row: &mut usize, line: &str) {
    out.push_str(line);
    out.push('\n');
    *row += 1;
}

/// Pure, flicker-free ANSI frame renderer for the PC TUI dashboard.
#[allow(dead_code)]
pub fn render_dashboard(view: &DashboardView) -> String {
    render_dashboard_with_hitmap(view).content
}

/// Shortens a filesystem path by replacing `$HOME` with `~` (Codex header style).
fn shorten_home_path(path: &str) -> String {
    if let Ok(home) = std::env::var("HOME") {
        let home_clean = home.trim_end_matches('/');
        if !home_clean.is_empty() {
            if path == home_clean {
                return "~".to_string();
            }
            if let Some(rest) = path.strip_prefix(home_clean) {
                if rest.starts_with('/') {
                    return format!("~{rest}");
                }
            }
        }
    }
    path.to_string()
}

/// Renders the full Codex-style minimal ANSI dashboard AND returns a 1-based terminal row hitmap
/// for SGR mouse clicks.
fn connector_badge_color(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.contains("gemini") {
        CYAN
    } else if lower.contains("chatgpt") || lower.contains("openai") {
        GREEN
    } else if lower.contains("codex") {
        BLUE
    } else if lower.contains("claude") {
        YELLOW
    } else if lower.contains("oauth") {
        MAGENTA
    } else {
        WHITE
    }
}

/// Formats output preview cleanly: pretty-prints compact single-line JSON so verbose logs
/// are readable instead of truncated on one long line.
fn format_output_lines(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return vec!["(empty output)".to_string()];
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('[')) && !trimmed.contains('\n') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Ok(pretty) = serde_json::to_string_pretty(&val) {
                return pretty.lines().map(ToOwned::to_owned).collect();
            }
        }
    }
    raw.lines().map(ToOwned::to_owned).collect()
}

pub fn render_dashboard_with_hitmap(view: &DashboardView) -> RenderedFrame {
    let mut out = String::with_capacity(8192);
    let mut hitmap: Vec<(usize, u64)> = Vec::new();
    let mut tab_hitmap: Vec<(usize, usize, usize, usize)> = Vec::new();
    let mut row: usize = 1;

    let term_rows = view.term_rows.max(16);
    let term_cols = view.term_cols.max(76);
    let divider = "─".repeat(term_cols.saturating_sub(2).min(220));
    let detail_max_chars = term_cols.saturating_sub(16).clamp(52, 220);
    let summary_max_chars = term_cols.saturating_sub(54).clamp(24, 120);

    let _ = write!(out, "{CLEAR_AND_HOME}");

    // ── Pinned Codex-style minimal 2-line header ────────────────────────────
    let version = env!("CARGO_PKG_VERSION");
    match &view.status {
        Some(s) => {
            let endpoint_pill = match (&s.public_origin, s.tunnel_active) {
                (Some(origin), true) => format!("{CYAN}{origin}/mcp{RESET}"),
                (Some(origin), false) => format!("{DIM}{origin}/mcp (tunnel standby){RESET}"),
                (None, true) => format!("{YELLOW}starting tunnel...{RESET}"),
                (None, false) => format!("{DIM}local http://{}/mcp{RESET}", s.listen_mcp),
            };
            push_line(
                &mut out,
                &mut row,
                &format!(
                    "{CYAN}{BOLD}>_{RESET} {WHITE}{BOLD}pc{RESET} {DIM}(v{version}){RESET}   {GREEN}● ONLINE{RESET} {DIM}· {}{RESET}   {endpoint_pill}",
                    format_uptime(s.uptime_secs),
                ),
            );

            let ws_label = if let Some(first) = s.workspaces.first() {
                let short = shorten_home_path(&first.path);
                if s.workspaces.len() > 1 {
                    format!("{DIM}{short} (+{}){RESET}", s.workspaces.len() - 1)
                } else {
                    format!("{DIM}{short}{RESET}")
                }
            } else {
                format!("{DIM}(no workspace mounted){RESET}")
            };

            let profile_color = match s.profile {
                SecurityProfile::ReadOnly => GREEN,
                SecurityProfile::Standard => YELLOW,
                SecurityProfile::Elevated => RED,
            };
            let tool_profile = format_tool_profile(s.enable_desktop, s.enable_all_tools);
            let mut alerts = String::new();
            if s.writes_paused {
                let _ = write!(alerts, "  {BG_RED}{WHITE}{BOLD} WRITES PAUSED {RESET}");
            }
            if s.computer_paused {
                let _ = write!(alerts, "  {BG_RED}{WHITE}{BOLD} CPU KILLED {RESET}");
            }
            if view.running_jobs > 0 {
                let _ = write!(
                    alerts,
                    "  {BG_YELLOW}{BLACK}{BOLD} Jobs ({} running) {RESET}",
                    view.running_jobs
                );
            }
            push_line(
                &mut out,
                &mut row,
                &format!(
                    "   {ws_label}   {DIM}[{RESET}{profile_color}{:?}{RESET} {DIM}· {:?} · {tool_profile}]{RESET}{alerts}",
                    s.profile, s.computer_scope,
                ),
            );
        }
        None => {
            push_line(
                &mut out,
                &mut row,
                &format!(
                    "{CYAN}{BOLD}>_{RESET} {WHITE}{BOLD}pc{RESET} {DIM}(v{version}){RESET}   {RED}● OFFLINE{RESET}   {DIM}unreachable at {}{RESET}",
                    view.admin_addr,
                ),
            );
            push_line(
                &mut out,
                &mut row,
                &format!("   {DIM}Start daemon with `pc` and press [f] to refresh.{RESET}"),
            );
        }
    }

    // ── Optional [i] /info Drawer ───────────────────────────────────────────
    let tabs = view.connector_tabs();
    if view.show_info {
        push_line(&mut out, &mut row, &format!("{DIM}{divider}{RESET}"));
        if let Some(ref s) = view.status {
            if let Some(ref origin) = s.public_origin {
                push_line(
                    &mut out,
                    &mut row,
                    &format!("  {DIM}Public MCP:{RESET}  {CYAN}{origin}/mcp{RESET}   {DIM}RO: {origin}/mcp/ro{RESET}"),
                );
            }
            let tunnel_badge = if s.tunnel_active {
                format!("{GREEN}ACTIVE{RESET} {DIM}({}){RESET}", s.tunnel_status)
            } else {
                format!("{YELLOW}STANDBY{RESET} {DIM}({}){RESET}", s.tunnel_status)
            };
            push_line(&mut out, &mut row, &format!("  {DIM}Tunnel:{RESET}      {tunnel_badge}"));
            push_line(
                &mut out,
                &mut row,
                &format!("  {DIM}Local MCP:{RESET}   http://{}/mcp   {DIM}RO: http://{}/mcp/ro  Admin: http://{}{RESET}", s.listen_mcp, s.listen_mcp, s.listen_admin),
            );
            for ws in &s.workspaces {
                push_line(
                    &mut out,
                    &mut row,
                    &format!("  {DIM}Workspace:{RESET}   {WHITE}{}{RESET} -> {} {DIM}({:?}){RESET}", ws.alias, ws.path, ws.mode),
                );
            }
            if tabs.len() > 1 {
                let conn_summary = tabs
                    .iter()
                    .skip(1)
                    .filter_map(|(name, cnt)| name.as_ref().map(|n| format!("{n} ({cnt})")))
                    .collect::<Vec<_>>()
                    .join(" · ");
                push_line(
                    &mut out,
                    &mut row,
                    &format!("  {DIM}Connectors:{RESET}  {WHITE}{conn_summary}{RESET}"),
                );
            }
        }
    }

    // ── Optional [?] /help Overlay ──────────────────────────────────────────
    if view.show_help {
        push_line(&mut out, &mut row, &format!("{DIM}{divider}{RESET}"));
        push_line(
            &mut out,
            &mut row,
            &format!("  {BOLD}Commands:{RESET}   {CYAN}/jobs  /cancel <id>  /info  /pair  /filter <name|all>  /verbose  /clear  /pause  /kill  /tunnel  /revoke  /quit{RESET}"),
        );
        push_line(
            &mut out,
            &mut row,
            &format!("  {BOLD}Keys:{RESET}       {CYAN}[/]{RESET} command box   {CYAN}[j]{RESET} jobs tab   {CYAN}[Tab / ←→ / 1-9]{RESET} connector tab   {CYAN}[Click / Enter]{RESET} expand log   {CYAN}[↑/↓]{RESET} scroll"),
        );
    }

    // ── Pinned Per-Connector Switcher Tab Bar + Live Jobs Tab ───────────────
    push_line(&mut out, &mut row, &format!("{DIM}{divider}{RESET}"));

    let tab_row = row;
    let mut tab_line = String::from("  ");
    let mut col_cursor: usize = 3;
    for (idx, (name, count)) in tabs.iter().enumerate() {
        let is_active = !view.show_jobs && *name == view.active_connector;
        let label = name.as_deref().unwrap_or("All");
        let num_prefix = if idx < 9 {
            format!("{}:", idx + 1)
        } else {
            String::new()
        };
        let plain = format!(" {num_prefix}{label} ({count}) ");
        let plain_len = plain.chars().count();
        let col_start = col_cursor;
        let col_end = col_cursor + plain_len.saturating_sub(1);
        tab_hitmap.push((tab_row, col_start, col_end, idx));

        if is_active {
            let color = name.as_deref().map(connector_badge_color).unwrap_or(CYAN);
            let _ = write!(tab_line, "{BG_DARK}{color}{BOLD}{plain}{RESET} ");
        } else {
            let _ = write!(tab_line, "{DIM}{plain}{RESET} ");
        }
        col_cursor += plain_len + 1;
    }

    let jobs_plain = if view.running_jobs > 0 {
        format!(" j:Jobs ({} running) ", view.running_jobs)
    } else if !view.jobs.is_empty() {
        format!(" j:Jobs ({}) ", view.jobs.len())
    } else {
        " j:Jobs ".to_string()
    };
    let jobs_plain_len = jobs_plain.chars().count();
    let jobs_col_start = col_cursor;
    let jobs_col_end = col_cursor + jobs_plain_len.saturating_sub(1);
    let jobs_tab_hit = Some((tab_row, jobs_col_start, jobs_col_end));
    if view.show_jobs {
        let color = if view.running_jobs > 0 { YELLOW } else { GREEN };
        let _ = write!(tab_line, "{BG_DARK}{color}{BOLD}{jobs_plain}{RESET} ");
    } else if view.running_jobs > 0 {
        let _ = write!(tab_line, "{YELLOW}{BOLD}{jobs_plain}{RESET} ");
    } else {
        let _ = write!(tab_line, "{DIM}{jobs_plain}{RESET} ");
    }

    let mode_tag = if view.show_jobs {
        format!("  {DIM}/cancel <job_id>{RESET}")
    } else if view.verbose_all {
        format!("  {BG_YELLOW}{BLACK}{BOLD} VERBOSE {RESET}")
    } else {
        format!("  {DIM}compact{RESET}")
    };
    tab_line.push_str(&mode_tag);
    push_line(&mut out, &mut row, &tab_line);
    push_line(&mut out, &mut row, "");

    // ── Bounded Dynamic-Height Live Viewport (never scrolls header off!) ────
    let bottom_chrome_rows = 2
        + usize::from(view.pairing_banner.is_some())
        + usize::from(view.last_error.is_some() || view.last_message.is_some());
    let viewport_end_row = term_rows.saturating_sub(bottom_chrome_rows).max(row + 3);

    if view.show_jobs {
        if view.jobs.is_empty() {
            push_line(
                &mut out,
                &mut row,
                &format!("     {DIM}No background jobs tracked yet.{RESET}"),
            );
            push_line(
                &mut out,
                &mut row,
                &format!(
                    "     {DIM}Agent background commands (shell_run with background: true) will appear here automatically in real time.{RESET}"
                ),
            );
            push_line(
                &mut out,
                &mut row,
                &format!(
                    "     {DIM}Use /cancel <job_id> to stop a running job, or press [j] to return to live MCP tool logs.{RESET}"
                ),
            );
        } else {
            let start_idx = view.selected_job_idx.saturating_sub(1);
            for (offset, job) in view.jobs[start_idx..].iter().enumerate() {
                if row >= viewport_end_row {
                    break;
                }
                let abs_idx = start_idx + offset;
                let is_selected = abs_idx == view.selected_job_idx;
                let row_bg = if is_selected { BG_DARK } else { "" };
                let sel_bar = if is_selected {
                    format!("{CYAN}{BOLD}▎{RESET}")
                } else {
                    " ".to_string()
                };
                let badge = format_job_status_badge(&job.status, job.timed_out);
                let pid_label = match job.pid {
                    Some(pid) => format!("pid={pid}"),
                    None => "pid=-".to_string(),
                };
                let exit_label = match job.exit_code {
                    Some(code) => format!("  exit={code}"),
                    None => String::new(),
                };
                let elapsed = format_elapsed_ms(job.elapsed_ms);
                let out_sz = format_bytes_u64(job.stdout_bytes);
                let err_sz = format_bytes_u64(job.stderr_bytes);

                push_line(
                    &mut out,
                    &mut row,
                    &format!(
                        "{sel_bar}{row_bg} {badge}{row_bg}  {WHITE}{BOLD}{}{RESET}{row_bg}  {CYAN}{}{RESET}{row_bg}  {DIM}{pid_label}{exit_label}  {elapsed}  stdout={out_sz}  stderr={err_sz}{RESET}",
                        job.job_id,
                        job.workspace,
                    ),
                );

                // Full command_preview wrapped cleanly across lines without clipping.
                let cmd_text = if job.command_preview.trim().is_empty() {
                    job.program.as_str()
                } else {
                    job.command_preview.as_str()
                };
                for (c_idx, chunk) in wrap_str(cmd_text, detail_max_chars).iter().enumerate() {
                    if row >= viewport_end_row {
                        break;
                    }
                    let branch = if c_idx == 0 { "├─" } else { "│ " };
                    let prefix = if c_idx == 0 {
                        format!("{BLUE}cmd:{RESET}    ")
                    } else {
                        "        ".to_string()
                    };
                    push_line(
                        &mut out,
                        &mut row,
                        &format!("     {DIM}{branch}{RESET} {prefix}{WHITE}{chunk}{RESET}"),
                    );
                }

                // Live output_tail (last several lines indented cleanly like the log tree).
                let tail_trimmed = job.output_tail.trim_end();
                if tail_trimmed.is_empty() {
                    if row < viewport_end_row {
                        push_line(
                            &mut out,
                            &mut row,
                            &format!("     {DIM}└─ out:    (no output yet){RESET}"),
                        );
                    }
                } else {
                    let all_tail_lines: Vec<&str> = tail_trimmed.lines().collect();
                    let tail_slice = &all_tail_lines[all_tail_lines.len().saturating_sub(6)..];
                    let mut rendered_tail_line = 0usize;
                    for raw_line in tail_slice {
                        for chunk in wrap_str(raw_line, detail_max_chars) {
                            if row >= viewport_end_row {
                                break;
                            }
                            let branch = if rendered_tail_line == 0 { "└─" } else { "  " };
                            let prefix = if rendered_tail_line == 0 {
                                format!("{GREEN}out:{RESET}    ")
                            } else {
                                "        ".to_string()
                            };
                            push_line(
                                &mut out,
                                &mut row,
                                &format!("     {DIM}{branch}{RESET} {prefix}{chunk}{RESET}"),
                            );
                            rendered_tail_line += 1;
                        }
                    }
                }

                if row < viewport_end_row {
                    push_line(&mut out, &mut row, "");
                }
            }
        }
    } else {
    let visible_logs = view.filtered_logs();
    if visible_logs.is_empty() {
        push_line(
            &mut out,
            &mut row,
            &format!("     {DIM}Waiting for live agent tool calls, OAuth handshakes & MCP requests...{RESET}"),
        );
        push_line(
            &mut out,
            &mut row,
            &format!("     {DIM}Type /jobs, /info, /pair, /filter <connector>, /verbose or press [?] for shortcuts{RESET}"),
        );
    } else {
        let sel_idx = view
            .selected_log_id
            .and_then(|id| visible_logs.iter().position(|r| r.id == id))
            .unwrap_or(0);
        // Start slightly above selected row so selection is always visible inside the viewport.
        let context_above = if view.verbose_all { 1 } else { 4 };
        let start_idx = sel_idx.saturating_sub(context_above);

        for rec in &visible_logs[start_idx..] {
            if row >= viewport_end_row {
                break;
            }
            let is_selected = view.selected_log_id == Some(rec.id);
            let is_expanded = view.is_log_expanded(rec.id);
            let caret = if is_expanded { "▾" } else { "▸" };
            let status_icon = if rec.ok {
                format!("{GREEN}✓{RESET}")
            } else {
                format!("{RED}✗{RESET}")
            };
            let conn_name = if rec.client_name.trim().is_empty() {
                "MCP"
            } else {
                rec.client_name.trim()
            };
            let conn_color = connector_badge_color(conn_name);
            let dur = format_duration_us(rec.duration_us);
            let summary = clip_str(&rec.summary, summary_max_chars);
            let row_bg = if is_selected { BG_DARK } else { "" };
            let sel_bar = if is_selected {
                format!("{CYAN}{BOLD}▎{RESET}")
            } else {
                " ".to_string()
            };

            hitmap.push((row, rec.id));
            push_line(
                &mut out,
                &mut row,
                &format!(
                    "{sel_bar}{row_bg} {CYAN}{caret}{RESET}{row_bg} {DIM}{}{RESET}{row_bg} {status_icon}{row_bg} {conn_color}{:<8}{RESET}{row_bg} {WHITE}{BOLD}{:<17}{RESET}{row_bg} {DIM}{:<width$}{RESET}{row_bg} {DIM}{:>7}{RESET}",
                    rec.time_short,
                    clip_str(conn_name, 8),
                    clip_str(&rec.tool_name, 17),
                    summary,
                    dur,
                    width = summary_max_chars,
                ),
            );

            if is_expanded && row < viewport_end_row {
                hitmap.push((row, rec.id));
                push_line(
                    &mut out,
                    &mut row,
                    &format!(
                        "     {DIM}├─ #{id}  connector={client}  status={st}  size={sz}{RESET}",
                        id = rec.id,
                        client = conn_name,
                        st = rec.status_label,
                        sz = format_bytes_human(rec.output_bytes),
                    ),
                );

                let args_lines: Vec<&str> = rec.args_pretty.lines().collect();
                for (idx, line) in args_lines.iter().take(MAX_EXPANDED_ARGS_LINES).enumerate() {
                    if row >= viewport_end_row {
                        break;
                    }
                    let prefix = if idx == 0 {
                        format!("{BLUE}args:{RESET}   ")
                    } else {
                        "        ".to_string()
                    };
                    hitmap.push((row, rec.id));
                    push_line(
                        &mut out,
                        &mut row,
                        &format!("     {DIM}│{RESET} {prefix}{WHITE}{}{RESET}", clip_str(line, detail_max_chars)),
                    );
                }
                if args_lines.len() > MAX_EXPANDED_ARGS_LINES && row < viewport_end_row {
                    hitmap.push((row, rec.id));
                    push_line(
                        &mut out,
                        &mut row,
                        &format!(
                            "     {DIM}│         … (+{} more arg lines){RESET}",
                            args_lines.len() - MAX_EXPANDED_ARGS_LINES
                        ),
                    );
                }

                let out_lines = format_output_lines(&rec.output_preview);
                for (idx, line) in out_lines.iter().take(MAX_EXPANDED_OUTPUT_LINES).enumerate() {
                    if row >= viewport_end_row {
                        break;
                    }
                    let branch = if idx == 0 { "└─" } else { "  " };
                    let prefix = if idx == 0 {
                        format!("{GREEN}output:{RESET} ")
                    } else {
                        "        ".to_string()
                    };
                    hitmap.push((row, rec.id));
                    push_line(
                        &mut out,
                        &mut row,
                        &format!("     {DIM}{branch}{RESET} {prefix}{}{RESET}", clip_str(line, detail_max_chars)),
                    );
                }
                if out_lines.len() > MAX_EXPANDED_OUTPUT_LINES && row < viewport_end_row {
                    hitmap.push((row, rec.id));
                    push_line(
                        &mut out,
                        &mut row,
                        &format!(
                            "     {DIM}           … (+{} more output lines){RESET}",
                            out_lines.len() - MAX_EXPANDED_OUTPUT_LINES
                        ),
                    );
                }
            }
        }
    }
    }

    // Pad remaining viewport rows so the Codex command textbox stays pinned at the bottom!
    while row < viewport_end_row {
        push_line(&mut out, &mut row, "");
    }

    // ── Pinned Codex-Style Bottom Area (Pairing + Feedback + Command Box) ───
    if let Some(ref banner) = view.pairing_banner {
        push_line(
            &mut out,
            &mut row,
            &format!("  {BG_YELLOW}{BLACK}{BOLD} 2-MIN PAIR {RESET} {YELLOW}{BOLD}{banner}{RESET}"),
        );
    }

    if let Some(ref err) = view.last_error {
        push_line(&mut out, &mut row, &format!("  {RED}{BOLD}ERR:{RESET} {err}"));
    } else if let Some(ref msg) = view.last_message {
        push_line(&mut out, &mut row, &format!("  {GREEN}{BOLD}OK:{RESET}  {msg}"));
    }

    let command_bar_row = row;
    let prompt_bar_inner = if view.command_mode {
        format!(
            "{CYAN}{BOLD}>{RESET}{BG_DARK} {WHITE}{BOLD}{}{RESET}{BG_DARK}{WHITE}█{RESET}{BG_DARK}   {DIM}(Enter to run · Esc to cancel){RESET}",
            view.command_input
        )
    } else {
        format!(
            "{CYAN}{BOLD}>{RESET}{BG_DARK} {DIM}Type /info, /jobs, /cancel <id>, /pair, /filter <connector>, /verbose, /help...{RESET}"
        )
    };
    push_line(
        &mut out,
        &mut row,
        &format!("{BG_DARK}  {prompt_bar_inner}{BG_DARK}  {RESET}"),
    );

    push_line(
        &mut out,
        &mut row,
        &format!(
            "  {DIM}? shortcuts  [/] command  [j] jobs  [Tab/1-9] connector  [c] pair  [i] info  [v] verbose  [x] clear  [q] quit{RESET}"
        ),
    );

    RenderedFrame {
        content: out,
        row_hitmap: hitmap,
        tab_hitmap,
        jobs_tab_hit,
        command_bar_row,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_ipc::WorkspaceSummary;
    use pc_core::MountMode;

    fn sample_log(id: u64, client: &str, tool: &str, summary: &str) -> ToolCallRecord {
        ToolCallRecord {
            id,
            time_short: "13:05:12".to_string(),
            timestamp: "2026-12-14T13:05:12Z".to_string(),
            client_name: client.to_string(),
            tool_name: tool.to_string(),
            summary: summary.to_string(),
            args_pretty: format!("{{\n  \"command\": \"{summary}\"\n}}"),
            output_preview: "Display 0: 120.00 Hz\nSetPowerMode=2".to_string(),
            ok: true,
            status_label: "ok".to_string(),
            duration_us: 18_200,
            output_bytes: 1420,
        }
    }

    fn base_view() -> DashboardView {
        DashboardView {
            admin_addr: "127.0.0.1:8788".to_string(),
            status: None,
            last_message: None,
            last_error: None,
            pairing_banner: None,
            logs: Vec::new(),
            total_tool_calls: 0,
            jobs: Vec::new(),
            running_jobs: 0,
            show_jobs: false,
            selected_job_idx: 0,
            selected_log_id: None,
            verbose_all: false,
            expanded_overrides: HashSet::new(),
            show_info: false,
            show_help: false,
            active_connector: None,
            command_mode: false,
            command_input: String::new(),
            term_rows: 36,
            term_cols: 120,
        }
    }

    #[test]
    fn maps_single_key_bindings_and_slash_commands() {
        assert_eq!(KeyAction::from_byte(b'/'), Some(KeyAction::StartCommandMode));
        assert_eq!(KeyAction::from_byte(b'\t'), Some(KeyAction::NextConnectorTab));
        assert_eq!(KeyAction::from_byte(b'1'), Some(KeyAction::SelectConnectorTab(0)));
        assert_eq!(KeyAction::from_byte(b'i'), Some(KeyAction::ToggleInfo));
        assert_eq!(KeyAction::from_byte(b'?'), Some(KeyAction::ToggleHelp));
        assert_eq!(KeyAction::from_byte(b'q'), Some(KeyAction::Quit));

        assert_eq!(parse_slash_command("/info"), Some(SlashCommand::Action(KeyAction::ToggleInfo)));
        assert_eq!(parse_slash_command("/pair"), Some(SlashCommand::Action(KeyAction::IssuePairingCode)));
        assert_eq!(parse_slash_command("/filter gemini"), Some(SlashCommand::FilterConnector(Some("gemini".to_string()))));
        assert_eq!(parse_slash_command("/filter all"), Some(SlashCommand::FilterConnector(None)));
        assert_eq!(parse_slash_command("/quit"), Some(SlashCommand::Action(KeyAction::Quit)));
    }

    #[test]
    fn parses_ansi_arrows_and_sgr_mouse_clicks_and_scroll() {
        let events = parse_input_events(
            b"\x1b[A\x1b[B\x1b[C\x1b[D\x1b[<0;12;19M\x1b[<0;12;19m\x1b[<64;5;5M\x1b[<65;5;5Mv/?",
        );
        assert_eq!(
            events,
            vec![
                KeyAction::SelectPrev,
                KeyAction::SelectNext,
                KeyAction::NextConnectorTab,
                KeyAction::PrevConnectorTab,
                KeyAction::ClickAt { col: 12, row: 19 },
                KeyAction::SelectPrev,
                KeyAction::SelectNext,
                KeyAction::ToggleVerboseAll,
                KeyAction::StartCommandMode,
                KeyAction::ToggleHelp,
            ]
        );
    }

    #[test]
    fn switches_connector_tabs_and_filters_multi_connector_logs() {
        let mut view = base_view();
        view.logs = vec![
            sample_log(3, "ChatGPT", "fs_read", "Cargo.toml"),
            sample_log(2, "Gemini", "shell_run", "adb shell dumpsys SurfaceFlinger"),
            sample_log(1, "Gemini", "fs_search", "SetPowerMode"),
        ];
        view.total_tool_calls = 3;
        view.selected_log_id = Some(3);

        let all_frame = render_dashboard_with_hitmap(&view);
        assert!(all_frame.content.contains("1:All (3)"));
        assert!(all_frame.content.contains("2:ChatGPT (1)"));
        assert!(all_frame.content.contains("3:Gemini (2)"));
        assert!(all_frame.command_bar_row > 5);

        view.select_connector_tab_index(1);
        let chatgpt_frame = render_dashboard_with_hitmap(&view);
        assert!(chatgpt_frame.content.contains("Cargo.toml"));
        assert!(!chatgpt_frame.content.contains("SetPowerMode"));

        view.cycle_connector_tab(1);
        let gemini_frame = render_dashboard_with_hitmap(&view);
        assert!(gemini_frame.content.contains("SetPowerMode"));
        assert!(!gemini_frame.content.contains("Cargo.toml"));
    }

    #[test]
    fn pins_header_and_command_box_within_terminal_height_even_in_verbose_mode() {
        let mut view = base_view();
        view.term_rows = 26;
        view.term_cols = 140;
        view.verbose_all = true;
        view.command_mode = true;
        view.command_input = "/info".to_string();
        view.logs = (1..=20)
            .rev()
            .map(|id| sample_log(id, "Gemini", "fs_search", "very_long_search_query_that_should_not_be_chopped_at_68_chars"))
            .collect();
        view.total_tool_calls = 20;
        view.selected_log_id = Some(20);

        let frame = render_dashboard_with_hitmap(&view);
        assert!(frame.content.contains(">_"));
        assert!(frame.content.contains("1:All (20)"));
        assert!(frame.content.contains("/info"));
        // Rendered lines must fit cleanly within term_rows so header never scrolls off!
        let line_count = frame.content.lines().count();
        assert!(line_count <= view.term_rows + 1, "rendered {line_count} lines for {} rows", view.term_rows);
    }

    #[test]
    fn renders_codex_style_online_dashboard_and_info_drawer() {
        let mut view = base_view();
        view.status = Some(AdminStatusResponse {
            running: true,
            listen_mcp: "127.0.0.1:8787".to_string(),
            listen_admin: "127.0.0.1:8788".to_string(),
            public_origin: Some("https://box.tail1234.ts.net".to_string()),
            tunnel_active: true,
            tunnel_status: "Tailscale Funnel active".to_string(),
            profile: SecurityProfile::Standard,
            computer_scope: ComputerScope::Observe,
            writes_paused: true,
            computer_paused: false,
            workspaces: vec![WorkspaceSummary {
                alias: "repo".to_string(),
                path: "/srv/repo".to_string(),
                mode: MountMode::ReadWrite,
            }],
            uptime_secs: 125,
            enable_desktop: true,
            enable_all_tools: false,
        });
        view.pairing_banner = Some("PAIRING CODE: ABCD-1234 (expires: 2m)".to_string());

        let frame = render_dashboard(&view);
        assert!(frame.contains(">_"));
        assert!(frame.contains("ONLINE"));
        assert!(frame.contains("WRITES PAUSED"));
        assert!(frame.contains("ABCD-1234"));
        assert!(frame.contains("Type /info"));

        view.show_info = true;
        let with_info = render_dashboard(&view);
        assert!(with_info.contains("http://127.0.0.1:8787/mcp"));
        assert!(with_info.contains("ACTIVE"));
    }

    #[test]
    fn parses_jobs_and_cancel_slash_commands() {
        assert_eq!(KeyAction::from_byte(b'j'), Some(KeyAction::ToggleJobs));
        assert_eq!(KeyAction::from_byte(b'J'), Some(KeyAction::ToggleJobs));
        assert_eq!(
            parse_slash_command("/jobs"),
            Some(SlashCommand::Action(KeyAction::ToggleJobs))
        );
        assert_eq!(
            parse_slash_command("/cancel job_123"),
            Some(SlashCommand::CancelJob("job_123".to_string()))
        );
        assert!(matches!(
            parse_slash_command("/cancel"),
            Some(SlashCommand::Unknown(_))
        ));
    }

    #[test]
    fn renders_running_background_job_with_output_tail_and_empty_state() {
        let mut view = base_view();
        view.show_jobs = true;

        let empty_frame = render_dashboard_with_hitmap(&view);
        assert!(empty_frame.jobs_tab_hit.is_some());
        assert!(empty_frame.content.contains("shell_run"));
        assert!(empty_frame.content.contains("background: true"));

        view.running_jobs = 1;
        view.jobs = vec![AdminJobEntry {
            job_id: "job_123".to_string(),
            workspace: "home".to_string(),
            program: "bash".to_string(),
            command_preview: "cargo build --release --workspace".to_string(),
            pid: Some(4242),
            status: "running".to_string(),
            exit_code: None,
            timed_out: false,
            started_at: "2026-12-14T16:00:00Z".to_string(),
            elapsed_ms: 14_200,
            stdout_bytes: 2048,
            stderr_bytes: 128,
            output_tail: "Compiling pc-core v1.2.0\nCompiling pc-cli v1.2.0".to_string(),
        }];

        let frame = render_dashboard_with_hitmap(&view);
        assert!(frame.content.contains("Jobs (1 running)"));
        assert!(frame.content.contains("RUNNING"));
        assert!(frame.content.contains("job_123"));
        assert!(frame.content.contains("home"));
        assert!(frame.content.contains("pid=4242"));
        assert!(frame.content.contains("14.2s"));
        assert!(frame.content.contains("2.0 KiB"));
        assert!(frame.content.contains("128 B"));
        assert!(frame.content.contains("cargo build --release --workspace"));
        assert!(frame.content.contains("Compiling pc-core v1.2.0"));
        assert!(frame.content.contains("Compiling pc-cli v1.2.0"));
    }
}
