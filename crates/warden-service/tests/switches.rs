//! The tests that change a machine stay off on a developer's own.
//!
//! Some tests register a service, make a user, install Warden's service
//! or have Windows make a disk. Each of them runs only where a variable
//! of its own says, in as many words, that the machine may be changed,
//! and only the workflows of CI say so, on a runner that is deleted
//! when the job ends. The check that the author runs on his own
//! computer, `scripts\win\check.ps1`, takes every one of those
//! variables away before it starts the tests, so that a variable which
//! was left in a shell changes nothing there.
//!
//! That only holds for as long as the script knows every variable. So
//! this test reads the workflows for the variables that carry those
//! words and looks for each of them in the script. On every system:
//! both are only read.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// The words that allow a test to change the machine.
const MAY_BE_CHANGED: &str = "this-machine-may-be-changed";

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The variables that the workflows give those words to.
fn switches() -> BTreeSet<String> {
    let folder = repository().join(".github/workflows");
    let mut found = BTreeSet::new();
    for entry in fs::read_dir(&folder).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "yml") {
            continue;
        }
        for line in fs::read_to_string(&path).unwrap().lines() {
            // A comment may speak of the words. A line that sets a
            // variable to them is a name, a colon and the words.
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim().trim_matches(['"', '\'']);
            if value == MAY_BE_CHANGED {
                found.insert(name.trim().to_owned());
            }
        }
    }
    found
}

#[test]
fn the_check_for_a_developers_computer_takes_every_switch_away() {
    let switches = switches();
    // The four that are there as this is written. A workflow that
    // sets none of them would make the test below say nothing.
    for known in [
        "WARDEN_AUTOSTART_TESTS",
        "WARDEN_SECOND_USER_TESTS",
        "WARDEN_SERVICE_INSTALL_TESTS",
        "WARDEN_DISK_TESTS",
    ] {
        assert!(
            switches.contains(known),
            "{known} is not among {switches:?}"
        );
    }
    let script = fs::read_to_string(repository().join("scripts/win/check.ps1")).unwrap();
    for switch in &switches {
        assert!(
            switch
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'),
            "{switch:?} is no name of a variable"
        );
        let taken_away = format!("Remove-Item Env:{switch} -ErrorAction SilentlyContinue");
        assert!(
            script
                .lines()
                .any(|line| line.trim() == taken_away.as_str()),
            "scripts/win/check.ps1 does not take {switch} away before it runs the tests"
        );
    }
}
