//! `witness serve` refuses arguments it does not know: several of its flags
//! carry security meaning (`--trusted-proxy`, the disk reserve), and a
//! misspelt one used to do nothing at all (independent review of 0.7.3).

use std::process::Command;

fn serve(extra: &[&str]) -> (Option<i32>, String) {
    let dir = std::env::temp_dir().join(format!("wl-serve-flags-{}", std::process::id()));
    let out = Command::new(env!("CARGO_BIN_EXE_witness-log"))
        .args(["witness", "serve"])
        .arg(&dir)
        .args(extra)
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn unknown_or_valueless_flags_are_refused_before_anything_starts() {
    for (args, want) in [
        (vec!["--trusted-proxi", "10.0.0.0/8"], "unknown argument"),
        (vec!["--open-enrolment"], "unknown argument"),
        (vec!["--trusted-proxy"], "requires a value"),
        (
            vec!["--min-free-mib", "--open-enrollment"],
            "requires a value",
        ),
    ] {
        let (code, err) = serve(&args);
        assert_eq!(code, Some(2), "{args:?}: {err}");
        assert!(err.contains(want), "{args:?}: {err}");
    }
}
