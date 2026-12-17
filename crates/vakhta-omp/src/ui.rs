use std::env;
use std::io::{self, Write as _};

use crate::terminal::{char_display_width, display_width, sanitize_terminal_text, terminal_size};

pub const OMP_VERSION_TAG: &str = "v0.1.0";

const TIPS: &[&str] = &[
    "Start your prompt with `!` to run it as bash — `!!` runs it without adding the output to context",
    "Run `/models` to inspect brokered vakhta LLM routes or `/model <name>` to switch models",
    "Run `/vakhta sessions` or `/vakhta runners` to query the vakhta control plane inline",
    "Press `Ctrl+D` on an empty prompt or run `/exit` to return to the shell",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Connecting,
    Connected,
    Offline(String),
}

#[derive(Debug, Clone)]
pub struct StatusBarState {
    pub model_label: String,
    pub cwd_label: String,
    pub context_percent: u8,
    pub context_window_label: String,
    pub connection: ConnectionState,
}

impl Default for StatusBarState {
    fn default() -> Self {
        Self {
            model_label: "default".to_string(),
            cwd_label: format_cwd(),
            context_percent: 1,
            context_window_label: "256K".to_string(),
            connection: ConnectionState::Connecting,
        }
    }
}

#[must_use]
pub fn format_cwd() -> String {
    let cwd = env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "~".to_string());
    let home = env::var("HOME").unwrap_or_default();
    let shortened = if !home.is_empty() && cwd == home {
        "~".to_string()
    } else if !home.is_empty() && cwd.starts_with(&format!("{home}/")) {
        format!("~{}", &cwd[home.len()..])
    } else {
        cwd
    };
    sanitize_terminal_text(&shortened)
}

#[must_use]
pub fn format_context_window(tokens: Option<u32>) -> String {
    let n = tokens.unwrap_or(256_000);
    if n >= 1_000_000 {
        format!("{}M", n / 1_000_000)
    } else if n >= 1_000 {
        format!("{}K", n / 1_000)
    } else {
        n.to_string()
    }
}

fn fg(r: u8, g: u8, b: u8) -> String {
    format!("\x1b[38;2;{r};{g};{b}m")
}

/// Renders the pixel-art gradient `π   omp` banner + version + centered Tip
/// matching the omp interactive ready screen.
#[must_use]
pub fn render_banner(cols: usize) -> String {
    // 6-row pixel-art π (left, gradient magenta->violet->cyan) + `omp` (right, crisp white).
    // Visual width of the logo block is ~28 cells; center it inside `cols`.
    const LOGO_VISUAL_WIDTH: usize = 28;
    let pad = cols.saturating_sub(LOGO_VISUAL_WIDTH) / 2;
    let indent = " ".repeat(pad);

    let r0 = format!(
        "{indent}{c1}████{c2}████{c3}████\x1b[0m",
        c1 = fg(244, 114, 182),
        c2 = fg(192, 132, 252),
        c3 = fg(129, 140, 248),
    );
    let r1 = format!(
        "{indent}  {c1}██\x1b[0m  {c2}██\x1b[0m      {w} ████  █████  ████ \x1b[0m",
        c1 = fg(196, 110, 246),
        c2 = fg(124, 128, 250),
        w = fg(241, 245, 249),
    );
    let r2 = format!(
        "{indent}  {c1}██\x1b[0m  {c2}██\x1b[0m      {w}██  ██ ██ █ ██ ██  ██\x1b[0m",
        c1 = fg(168, 102, 245),
        c2 = fg(108, 134, 248),
        w = fg(241, 245, 249),
    );
    let r3 = format!(
        "{indent}  {c1}██\x1b[0m  {c2}██\x1b[0m      {w}██  ██ ██ █ ██ ████ \x1b[0m",
        c1 = fg(145, 118, 242),
        c2 = fg(88, 154, 244),
        w = fg(241, 245, 249),
    );
    let r4 = format!(
        "{indent}  {c1}▓▓\x1b[0m  {c2}██\x1b[0m      {w} ████  ██   ██ ██   \x1b[0m",
        c1 = fg(128, 130, 232),
        c2 = fg(68, 178, 238),
        w = fg(241, 245, 249),
    );
    let r5 = format!(
        "{indent}      {c2}██\x1b[0m      {dim}{OMP_VERSION_TAG} · vakhta\x1b[0m",
        c2 = fg(56, 200, 232),
        dim = fg(148, 163, 184),
    );

    let tip = TIPS[0];
    let tip_plain = format!("Tip: {tip}");
    let tip_lines = wrap_centered_tip(&tip_plain, cols);

    format!("\r\n{r0}\r\n{r1}\r\n{r2}\r\n{r3}\r\n{r4}\r\n{r5}\r\n\r\n{tip_lines}\r\n")
}

fn wrap_centered_tip(tip_plain: &str, cols: usize) -> String {
    let max_width = cols.saturating_sub(4).clamp(32, 78);
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for word in tip_plain.split_whitespace() {
        let next_len = if current.is_empty() {
            word.len()
        } else {
            current.len() + 1 + word.len()
        };
        if !current.is_empty() && next_len > max_width {
            lines.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() {
        lines.push(current);
    }

    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        let pad = cols.saturating_sub(display_width(line)) / 2;
        out.push_str(&" ".repeat(pad));
        if idx == 0 && line.starts_with("Tip: ") {
            out.push_str(&format!(
                "\x1b[3m\x1b[38;2;234;179;8mTip:\x1b[0m \x1b[3m\x1b[38;2;148;163;184m{}\x1b[0m",
                &line[5..]
            ));
        } else {
            out.push_str(&format!("\x1b[3m\x1b[38;2;148;163;184m{line}\x1b[0m"));
        }
        if idx + 1 < lines.len() {
            out.push_str("\r\n");
        }
    }
    out
}

/// Renders the single-row status bar (`π > ● <model> > 📁 <cwd> ───<ctx%>─── <ctx_window>`).
#[must_use]
pub fn render_status_bar(state: &StatusBarState, cols: usize) -> String {
    let model = sanitize_terminal_text(&state.model_label);
    let cwd = sanitize_terminal_text(&state.cwd_label);
    let ctx_pct = format!("{}%", state.context_percent.min(100));
    let ctx_win = sanitize_terminal_text(&state.context_window_label);

    let dot_color = match state.connection {
        ConnectionState::Connected => "\x1b[38;2;56;189;248m",
        ConnectionState::Connecting => "\x1b[38;2;234;179;8m",
        ConnectionState::Offline(_) => "\x1b[38;2;245;158;11m",
    };

    let left_plain = format!(" π > ● {model} > 📁 {cwd} ");
    let right_plain = format!(" {ctx_win} ");

    let left_w = display_width(&left_plain);
    let pct_w = display_width(&ctx_pct);
    let right_w = display_width(&right_plain);

    let rule_color = "\x1b[38;2;71;85;105m";
    let accent_color = "\x1b[38;2;56;189;248m";

    let left_styled = format!(
        " \x1b[38;2;148;163;184mπ\x1b[0m \x1b[38;2;71;85;105m>\x1b[0m {dot_color}● {model}\x1b[0m \x1b[38;2;71;85;105m>\x1b[0m 📁 \x1b[38;2;203;213;225m{cwd}\x1b[0m "
    );

    let remaining = cols.saturating_sub(left_w + pct_w + right_w);
    if remaining >= 6 {
        let lead = 4.min(remaining / 3);
        let tail = remaining.saturating_sub(lead);
        format!(
            "{left_styled}{accent_color}{}{ctx_pct}{rule_color}{}{right_plain}\x1b[0m",
            "─".repeat(lead),
            "─".repeat(tail),
        )
    } else if cols > left_w + right_w {
        let gap = cols - left_w - right_w;
        format!(
            "{left_styled}{rule_color}{}{right_plain}\x1b[0m",
            "─".repeat(gap),
        )
    } else {
        left_styled
    }
}

/// Single-line UTF-8 draft editor with cursor movement, word deletion, and history.
#[derive(Debug, Default)]
pub struct DraftEditor {
    buf: String,
    /// Byte offset of the caret inside `buf` (always on a UTF-8 char boundary).
    cursor: usize,
    history: Vec<String>,
    history_idx: Option<usize>,
    stashed_draft: String,
}

impl DraftEditor {
    #[cfg(test)]
    #[must_use]
    pub fn text(&self) -> &str {
        &self.buf
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn insert_char(&mut self, ch: char) {
        self.history_idx = None;
        self.buf.insert(self.cursor, ch);
        self.cursor += ch.len_utf8();
    }

    pub fn insert_str(&mut self, text: &str) {
        self.history_idx = None;
        let normalized = text.replace("\r\n", " ").replace(['\r', '\n'], " ");
        let clean = sanitize_terminal_text(&normalized);
        self.buf.insert_str(self.cursor, &clean);
        self.cursor += clean.len();
    }

    pub fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        self.history_idx = None;
        if let Some((prev, _)) = self.buf[..self.cursor].char_indices().next_back() {
            self.buf.drain(prev..self.cursor);
            self.cursor = prev;
        }
    }

    pub fn delete(&mut self) {
        if self.cursor >= self.buf.len() {
            return;
        }
        self.history_idx = None;
        if let Some(ch) = self.buf[self.cursor..].chars().next() {
            self.buf.drain(self.cursor..self.cursor + ch.len_utf8());
        }
    }

    pub fn move_left(&mut self) {
        if let Some((prev, _)) = self.buf[..self.cursor].char_indices().next_back() {
            self.cursor = prev;
        }
    }

    pub fn move_right(&mut self) {
        if let Some(ch) = self.buf[self.cursor..].chars().next() {
            self.cursor += ch.len_utf8();
        }
    }

    pub fn move_home(&mut self) {
        self.cursor = 0;
    }

    pub fn move_end(&mut self) {
        self.cursor = self.buf.len();
    }

    pub fn clear_to_start(&mut self) {
        self.history_idx = None;
        self.buf.drain(..self.cursor);
        self.cursor = 0;
    }

    pub fn clear_to_end(&mut self) {
        self.history_idx = None;
        self.buf.truncate(self.cursor);
    }

    pub fn delete_prev_word(&mut self) {
        if self.cursor == 0 {
            return;
        }
        self.history_idx = None;
        let before = &self.buf[..self.cursor];
        let trimmed_end = before.trim_end().len();
        let word_start = before[..trimmed_end]
            .rfind(char::is_whitespace)
            .map(|idx| idx + before[idx..].chars().next().map_or(1, char::len_utf8))
            .unwrap_or(0);
        self.buf.drain(word_start..self.cursor);
        self.cursor = word_start;
    }

    pub fn clear(&mut self) {
        self.history_idx = None;
        self.buf.clear();
        self.cursor = 0;
    }

    pub fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let next_idx = match self.history_idx {
            None => {
                self.stashed_draft = self.buf.clone();
                self.history.len() - 1
            }
            Some(0) => 0,
            Some(i) => i - 1,
        };
        self.history_idx = Some(next_idx);
        self.buf = self.history[next_idx].clone();
        self.cursor = self.buf.len();
    }

    pub fn history_next(&mut self) {
        let Some(curr) = self.history_idx else {
            return;
        };
        if curr + 1 < self.history.len() {
            let next = curr + 1;
            self.history_idx = Some(next);
            self.buf = self.history[next].clone();
            self.cursor = self.buf.len();
        } else {
            self.history_idx = None;
            self.buf = std::mem::take(&mut self.stashed_draft);
            self.cursor = self.buf.len();
        }
    }

    pub fn submit(&mut self) -> String {
        let line = std::mem::take(&mut self.buf);
        self.cursor = 0;
        self.history_idx = None;
        self.stashed_draft.clear();
        let trimmed = line.trim();
        if !trimmed.is_empty() && self.history.last().map(String::as_str) != Some(trimmed) {
            self.history.push(trimmed.to_string());
        }
        line
    }

    /// Computes a single-row viewport slice of `buf` that fits within `max_cells`
    /// while keeping the cursor visible, returning `(visible_slice, cursor_col_offset)`.
    #[must_use]
    pub fn viewport(&self, max_cells: usize) -> (&str, usize) {
        let max_cells = max_cells.max(8);
        let prefix = &self.buf[..self.cursor];
        let cursor_cells = display_width(prefix);

        // Find start byte index so cursor stays inside `[0, max_cells - 1]`.
        let mut start_byte = 0;
        if cursor_cells >= max_cells {
            let drop_target = cursor_cells - (max_cells - 1);
            let mut dropped = 0;
            for (idx, ch) in prefix.char_indices() {
                if dropped >= drop_target {
                    start_byte = idx;
                    break;
                }
                dropped += char_display_width(ch);
                start_byte = idx + ch.len_utf8();
            }
        }

        let mut end_byte = start_byte;
        let mut used_cells = 0;
        for (rel_idx, ch) in self.buf[start_byte..].char_indices() {
            let w = char_display_width(ch);
            if used_cells + w > max_cells {
                break;
            }
            used_cells += w;
            end_byte = start_byte + rel_idx + ch.len_utf8();
        }

        let cursor_col = display_width(&self.buf[start_byte..self.cursor]);
        (&self.buf[start_byte..end_byte], cursor_col)
    }
}

/// Manages painting the ready screen, live status bar updates, and single-row composer.
pub struct TerminalUi {
    status_drawn: bool,
}

impl TerminalUi {
    #[must_use]
    pub fn new() -> Self {
        Self {
            status_drawn: false,
        }
    }

    pub fn paint_initial_screen(
        &mut self,
        status: &StatusBarState,
        editor: &DraftEditor,
    ) -> io::Result<()> {
        let (cols, _) = terminal_size();
        let mut out = io::stdout().lock();
        write!(out, "\x1b[2J\x1b[H")?;
        write!(out, "{}", render_banner(cols))?;
        write!(out, "{}\r\n", render_status_bar(status, cols))?;
        self.status_drawn = true;
        write_composer_line(&mut out, editor, cols)?;
        out.flush()
    }

    pub fn paint_prompt_block(
        &mut self,
        status: &StatusBarState,
        editor: &DraftEditor,
    ) -> io::Result<()> {
        let (cols, _) = terminal_size();
        let mut out = io::stdout().lock();
        write!(out, "\r\n{}\r\n", render_status_bar(status, cols))?;
        self.status_drawn = true;
        write_composer_line(&mut out, editor, cols)?;
        out.flush()
    }

    /// Re-renders the status bar row directly above the active composer without
    /// scrolling or disturbing the user's current draft.
    pub fn refresh_status_above_composer(
        &self,
        status: &StatusBarState,
        editor: &DraftEditor,
    ) -> io::Result<()> {
        if !self.status_drawn {
            return Ok(());
        }
        let (cols, _) = terminal_size();
        let mut out = io::stdout().lock();
        // Move up 1 line to the status bar, repaint it, move down 1 line, repaint composer.
        write!(
            out,
            "\x1b[1A\r\x1b[2K{}\r\n",
            render_status_bar(status, cols)
        )?;
        write_composer_line(&mut out, editor, cols)?;
        out.flush()
    }

    pub fn redraw_composer(&self, editor: &DraftEditor) -> io::Result<()> {
        let (cols, _) = terminal_size();
        let mut out = io::stdout().lock();
        write_composer_line(&mut out, editor, cols)?;
        out.flush()
    }
}

fn write_composer_line(
    out: &mut impl io::Write,
    editor: &DraftEditor,
    cols: usize,
) -> io::Result<()> {
    const PREFIX_CELLS: usize = 3; // "╰─ "
    let max_text_cells = cols.saturating_sub(PREFIX_CELLS + 1);
    let (visible, cursor_col) = editor.viewport(max_text_cells);

    write!(out, "\r\x1b[2K\x1b[38;2;56;189;248m╰─\x1b[0m ")?;
    if editor.is_empty() {
        let hint = "/help · !cmd · Ctrl-D exit";
        let hint_w = display_width(hint);
        if cols > PREFIX_CELLS + hint_w + 4 {
            let pad = cols - PREFIX_CELLS - hint_w - 1;
            write!(
                out,
                "{}\x1b[38;2;100;116;139m{hint}\x1b[0m",
                " ".repeat(pad)
            )?;
        }
        // Position cursor right after `╰─ `.
        write!(out, "\r\x1b[{}C", PREFIX_CELLS)?;
    } else {
        write!(out, "{visible}")?;
        let target_col = PREFIX_CELLS + cursor_col;
        write!(out, "\r\x1b[{}C", target_col)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_contains_omp_brand_and_tip() {
        let banner = render_banner(100);
        assert!(banner.contains(OMP_VERSION_TAG));
        assert!(banner.contains("Tip:"));
    }

    #[test]
    fn status_bar_contains_model_cwd_and_context() {
        let state = StatusBarState {
            model_label: "claude-opus-4-6".to_string(),
            cwd_label: "~".to_string(),
            context_percent: 4,
            context_window_label: "200K".to_string(),
            connection: ConnectionState::Connected,
        };
        let bar = render_status_bar(&state, 100);
        assert!(bar.contains("claude-opus-4-6"));
        assert!(bar.contains("4%"));
        assert!(bar.contains("200K"));
    }

    #[test]
    fn draft_editor_movement_editing_and_history() {
        let mut ed = DraftEditor::default();
        ed.insert_str("hello world");
        ed.move_left();
        ed.move_left();
        ed.delete_prev_word();
        assert_eq!(ed.text(), "hello ld");
        ed.move_home();
        ed.insert_char('!');
        assert_eq!(ed.text(), "!hello ld");
        let submitted = ed.submit();
        assert_eq!(submitted, "!hello ld");
        assert!(ed.is_empty());
        ed.history_prev();
        assert_eq!(ed.text(), "!hello ld");
        ed.history_next();
        assert!(ed.is_empty());
    }

    #[test]
    fn viewport_clamps_long_input_to_terminal_width() {
        let mut ed = DraftEditor::default();
        ed.insert_str(&"a".repeat(120));
        let (slice, col) = ed.viewport(40);
        assert!(display_width(slice) <= 40);
        assert!(col <= 40);
    }
}
