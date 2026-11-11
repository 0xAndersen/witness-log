//! Everything this binary prints, with nothing in it that draws.
//!
//! The CLI prints text taken from files it did not write: a counterparty's
//! dossier, a directory built from registry pull requests, a witness's
//! response, a serde error quoting one of them. Through 0.6.1 (the last release before this fix) that text
//! reached the terminal as it came, so a dossier whose `identity_pubkey`
//! was an escape sequence could erase `verify`'s verdict line and print
//! its own, and a right-to-left override could reorder what a person
//! reads (Trojan Source, CVE-2021-42574). The exit code was always right;
//! what a person saw need not be.
//!
//! `println!`, `print!`, `eprintln!` and `eprint!` are redefined at the top
//! of `main.rs` to go through [`out`] and [`err`], so no call site can
//! forget. Each character that [`draws`] is written as `\uXXXX`: readable
//! in text, and inside a JSON string the same escape JSON uses, so
//! `--json` output still parses to the same value. Bytes that must go out
//! exactly as made (`c2sp show --raw`, a signed note) use `std::print!`.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::io::Write as _;

/// Characters that change what a terminal shows rather than show
/// themselves: C0 controls other than newline and tab, DEL, C1 controls
/// (U+009B is a one-character CSI), the line and paragraph separators, and
/// the bidirectional marks, embeddings, overrides and isolates
/// ([`witness_log_core::echo::is_unsafe_in_one_line`], newline allowed).
pub fn draws(c: char) -> bool {
    c != '\n' && witness_log_core::echo::is_unsafe_in_one_line(c)
}

/// Whether a line, as GitHub Actions reads a job's log, is a workflow
/// command (`::error::`, `::add-mask::`, `::stop-commands::`): it starts
/// with `::` after any Unicode white space, as the runner trims it. This
/// binary never prints one, so a line that looks like one came from an
/// input.
fn is_workflow_command(line: &str) -> bool {
    line.trim_start().starts_with("::")
}

/// The runner's older command form, `##[command]`, which it finds anywhere
/// in a line.
const LEGACY_COMMAND: &str = "##[";

/// `s` with every character that [`draws`] written as `\uXXXX`, the first
/// `:` of any line that would be a workflow command written as `\u003a`,
/// and the second `#` of every `##[` written as `\u0023`.
pub fn clean(s: &str) -> Cow<'_, str> {
    if !s.chars().any(draws)
        && !s.split('\n').any(is_workflow_command)
        && !s.contains(LEGACY_COMMAND)
    {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 16);
    for (i, line) in s.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let mut neutralise = is_workflow_command(line);
        for c in line.chars() {
            if draws(c) {
                let _ = write!(out, "\\u{:04x}", c as u32);
            } else if c == ':' && neutralise {
                out.push_str("\\u003a");
                neutralise = false;
            } else {
                out.push(c);
            }
        }
    }
    if out.contains(LEGACY_COMMAND) {
        out = out.replace(LEGACY_COMMAND, "#\\u0023[");
    }
    Cow::Owned(out)
}

/// Write `s`, cleaned, to stdout. A closed pipe (`| head`) ends the output
/// quietly instead of panicking, as `std::println!` would.
pub fn out(s: &str) {
    let _ = std::io::stdout().lock().write_all(clean(s).as_bytes());
}

/// Write `s`, cleaned, to stderr.
pub fn err(s: &str) {
    let _ = std::io::stderr().lock().write_all(clean(s).as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_unchanged_and_not_copied() {
        let s = "✓ Independent operators: 2 cosigned (org a, org b)\n\tnext";
        assert!(matches!(clean(s), Cow::Borrowed(_)));
    }

    #[test]
    fn controls_and_bidi_are_escaped() {
        assert_eq!(
            clean("\u{1b}[2K\rok\u{7}\u{9b}\u{202e}x\u{2066}\u{7f}"),
            "\\u001b[2K\\u000dok\\u0007\\u009b\\u202ex\\u2066\\u007f"
        );
    }

    #[test]
    fn a_line_that_would_be_a_workflow_command_is_not_one() {
        let s = "ok\n::error::forged\n  ::add-mask::x\nfine :: here\n";
        assert_eq!(
            clean(s),
            "ok\n\\u003a:error::forged\n  \\u003a:add-mask::x\nfine :: here\n"
        );
        assert_eq!(clean("\u{2028}\u{2029}"), "\\u2028\\u2029");
        // After any Unicode white space, as the runner trims it.
        assert_eq!(
            clean("\u{a0}\u{3000}::error::x"),
            "\u{a0}\u{3000}\\u003a:error::x"
        );
        // The older form counts anywhere in a line.
        assert_eq!(
            clean("got \"##[error]forged\" and ##[set-output name=x;]y"),
            "got \"#\\u0023[error]forged\" and #\\u0023[set-output name=x;]y"
        );
    }

    #[test]
    fn json_output_still_parses_to_the_same_value() {
        let v = serde_json::json!({ "org": "a\u{202e}b\u{7f}c\u{85}" });
        let printed = clean(&serde_json::to_string(&v).unwrap()).into_owned();
        assert!(!printed.chars().any(draws));
        let back: serde_json::Value = serde_json::from_str(&printed).unwrap();
        assert_eq!(back, v);
    }
}
