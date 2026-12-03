//! `dbvalet completions`, checked by each shell's own parser.

use std::process::Command;

use crate::support::{DBVALET, text};

#[test]
#[ignore = "e2e: needs bash, zsh and fish"]
fn each_completion_script_parses_in_its_own_shell() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("e2e-completions");
    std::fs::create_dir_all(&dir).unwrap();
    for shell in ["bash", "zsh", "fish"] {
        let generated = Command::new(DBVALET)
            .args(["completions", shell])
            .output()
            .unwrap();
        assert!(
            generated.status.success(),
            "{shell}: {}",
            text(&generated.stderr)
        );
        assert!(
            text(&generated.stdout).contains("dbvalet"),
            "{shell} printed no script"
        );
        let script = dir.join(format!("dbvalet.{shell}"));
        std::fs::write(&script, &generated.stdout).unwrap();

        let parsed = Command::new(shell).arg("-n").arg(&script).output().unwrap();

        assert!(
            parsed.status.success(),
            "{shell} -n: {}{}",
            text(&parsed.stdout),
            text(&parsed.stderr)
        );
    }
}
