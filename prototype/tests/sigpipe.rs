//! Regression for `xrust version | head -n 1`: a closed stdout must not panic.
//!
//! Rust ignores `SIGPIPE`, which turns the write into `EPIPE` and makes
//! `println!` panic. RemnaNode's `init-env.sh` reads only the first line of
//! `xrust version`, so every container start used to print a panic trace.
#![cfg(unix)]

use std::process::{Command, Stdio};

fn version_with_closed_stdout() -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_xrust"))
        .arg("version")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn xrust version");
    // Close the read end before the child writes. The first write must fail
    // with EPIPE and terminate the process by SIGPIPE, never panic.
    drop(child.stdout.take());
    let output = child.wait_with_output().expect("wait for xrust version");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn version_survives_closed_stdout() {
    for attempt in 1..=20 {
        let stderr = version_with_closed_stdout();
        assert!(
            !stderr.contains("panicked"),
            "attempt {attempt}: panic on closed stdout: {stderr}"
        );
    }
}
