//! The kit for the virtual machine and the installer agree on names.
//!
//! `scripts/win/service-kit.ps1` runs on a machine that no test reaches,
//! by hand, with a restart in the middle. It looks for what the installer
//! makes by the names the installer gives it, and removes what a run left
//! behind by the same names. If a name changed here and not there, the
//! script would look in the wrong place and call the machine clean. So
//! the names are compared, on every system: the script is only read.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use warden_service::installed::{
    COMMAND_LINE_PROGRAM, LOG_FILE, PRIVILEGES, RULES_FILE, SERVICE_ARGUMENT, SERVICE_NAME,
    SERVICE_PROGRAM,
};

fn script(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/win")
        .join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[test]
fn the_kit_knows_the_installed_service_by_the_names_the_installer_gives_it() {
    let text = String::from_utf8(script("service-kit.ps1")).unwrap();
    for name in [
        format!("$serviceName = '{SERVICE_NAME}'"),
        // The two folders, under the folders that Windows has for
        // programs and for their data.
        "Join-Path $env:ProgramFiles 'Warden'".to_owned(),
        "Join-Path $env:ProgramData 'Warden'".to_owned(),
        format!("Join-Path $state '{LOG_FILE}'"),
        format!("Join-Path $programs '{COMMAND_LINE_PROGRAM}'"),
        format!("Join-Path $kit '{COMMAND_LINE_PROGRAM}'"),
        format!("Join-Path $kit '{SERVICE_PROGRAM}'"),
        format!("Join-Path $programs '{RULES_FILE}'"),
        // How Windows starts it, as the script expects to read it back.
        format!("\\{SERVICE_PROGRAM}`\" {SERVICE_ARGUMENT}\""),
        // The privileges, in the order of the alphabet, as the service
        // writes them into its log and the script reads them there.
        PRIVILEGES.join(", "),
        PRIVILEGES.join(","),
        // What switches the automated test on, and tells it where the
        // programs are: read by `tests/installed.rs`.
        "$env:WARDEN_SERVICE_INSTALL_TESTS = 'this-machine-may-be-changed'".to_owned(),
        "$env:WARDEN_SECOND_USER_TESTS = 'this-machine-may-be-changed'".to_owned(),
        "$env:WARDEN_KIT_PROGRAMS = $kit".to_owned(),
        // The account that the test makes, which the script looks for
        // afterwards: `tests/common/second.rs`.
        "$testUser = 'warden-test-user'".to_owned(),
    ] {
        assert!(text.contains(&name), "the kit's script has no {name:?}");
    }
}

#[cfg(windows)]
mod common;

/// The account's name here and in the test that makes it are one name.
#[cfg(windows)]
#[test]
fn the_kit_looks_for_the_account_that_the_test_makes() {
    assert_eq!(common::second::NAME, "warden-test-user");
}

#[test]
fn the_kit_is_made_of_characters_that_every_windows_reads_the_same() {
    // A script that is started by hand in a virtual machine, by the
    // PowerShell that comes with Windows: plain ASCII, and the line
    // endings of Windows, or a line of a comment can swallow the next.
    for name in ["service-kit.ps1", "service-kit.cmd"] {
        let bytes = script(name);
        assert!(bytes.is_ascii(), "{name} has a character that is not ASCII");
        let without = String::from_utf8(bytes).unwrap().replace("\r\n", "");
        assert!(
            !without.contains('\n') && !without.contains('\r'),
            "{name} has a line that does not end the way Windows ends lines"
        );
    }
}
