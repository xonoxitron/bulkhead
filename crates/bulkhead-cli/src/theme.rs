//! Amber-Crimson **Naval Containment** terminal UI palette for the `bulkhead` CLI.

use owo_colors::OwoColorize;

/// Render the top-level BULKHEAD Naval Containment masthead banner.
pub fn print_masthead(subtitle: &str) {
    let top = "╔══════════════════════════════════════════════════════════════════════════════╗";
    let bot = "╚══════════════════════════════════════════════════════════════════════════════╝";
    println!("{}", top.truecolor(255, 179, 0));
    println!(
        "{}  {}  {}  {}",
        "║".truecolor(255, 179, 0),
        "⚓ BULKHEAD".truecolor(255, 179, 0).bold(),
        format!("v{}", env!("CARGO_PKG_VERSION")).truecolor(148, 163, 184),
        "· WATERTIGHT COMPARTMENTS FOR MACHINE-SPEED EXECUTION"
            .truecolor(255, 61, 0)
            .bold()
    );
    println!(
        "{}  {}",
        "║".truecolor(255, 179, 0),
        subtitle.truecolor(226, 232, 240)
    );
    println!("{}", bot.truecolor(255, 179, 0));
}

/// Render a numbered amber-crimson section header.
pub fn print_section(tag: &str, title: &str) {
    println!();
    println!(
        "{} {} {}",
        format!("[{tag}]").truecolor(255, 61, 0).bold(),
        title.truecolor(255, 179, 0).bold(),
        "────────────────────────────────────────────────".truecolor(71, 85, 105)
    );
}

/// Print a formatted key-value metadata row.
pub fn print_kv(key: &str, value: &str) {
    println!(
        "  {:<26} {}",
        key.truecolor(148, 163, 184),
        value.truecolor(241, 245, 249)
    );
}

/// Print a key-value row with cyan/steel value accent (digests, IDs, paths).
pub fn print_kv_cyan(key: &str, value: &str) {
    println!(
        "  {:<26} {}",
        key.truecolor(148, 163, 184),
        value.truecolor(56, 189, 248)
    );
}

/// Print a key-value row with emerald PASS accent.
pub fn print_kv_ok(key: &str, value: &str) {
    println!(
        "  {:<26} {}",
        key.truecolor(148, 163, 184),
        value.truecolor(16, 185, 129).bold()
    );
}

/// Print a key-value row with crimson ALERT accent.
pub fn print_kv_alert(key: &str, value: &str) {
    println!(
        "  {:<26} {}",
        key.truecolor(148, 163, 184),
        value.truecolor(255, 61, 0).bold()
    );
}

/// Print a key-value row with amber WARN/highlight accent.
pub fn print_kv_amber(key: &str, value: &str) {
    println!(
        "  {:<26} {}",
        key.truecolor(148, 163, 184),
        value.truecolor(255, 179, 0).bold()
    );
}

/// Format an emerald green `[PASS]` / status badge.
#[must_use]
pub fn badge_ok(label: &str) -> String {
    format!("{}", format!("[{label}]").truecolor(16, 185, 129).bold())
}

/// Format a crimson `[ALERT]` / critical badge.
#[must_use]
pub fn badge_alert(label: &str) -> String {
    format!("{}", format!("[{label}]").truecolor(255, 61, 0).bold())
}

/// Format an amber `[WARN]` / highlight badge.
#[must_use]
pub fn badge_amber(label: &str) -> String {
    format!("{}", format!("[{label}]").truecolor(255, 179, 0).bold())
}

/// Render a crisp 20-cell ASCII/Unicode progress bar for a percentage in `0.0..=100.0`.
#[must_use]
pub fn render_pct_bar(pct: f64) -> String {
    let clamped = if pct.is_finite() {
        pct.clamp(0.0, 100.0)
    } else {
        0.0
    };
    let filled = ((clamped / 100.0) * 20.0).round() as usize;
    let empty = 20usize.saturating_sub(filled);
    let bar = format!("{}{}", "█".repeat(filled), "░".repeat(empty));
    if clamped >= 90.0 {
        format!("{}", bar.truecolor(16, 185, 129))
    } else if clamped >= 50.0 {
        format!("{}", bar.truecolor(255, 179, 0))
    } else {
        format!("{}", bar.truecolor(255, 61, 0))
    }
}

/// Shorten a long hex or prefixed digest for clean terminal alignment while keeping full info in `--json`.
#[must_use]
pub fn short_digest(s: &str) -> String {
    let char_count = s.chars().count();
    if char_count <= 28 {
        s.to_owned()
    } else {
        let prefix: String = s.chars().take(20).collect();
        let suffix: String = s.chars().skip(char_count - 8).collect();
        format!("{prefix}…{suffix}")
    }
}
