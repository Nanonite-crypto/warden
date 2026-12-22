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

/// The command lines that the script hands to `cmd.exe`, as they are
/// written in it: what stands between the quotation marks after
/// `Invoke-Tool` or `Invoke-Warden`, with PowerShell's own escapes left
/// as they are.
fn command_lines(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (number, line) in text.lines().enumerate() {
        for call in ["Invoke-Tool \"", "Invoke-Warden \""] {
            let Some(at) = line.find(call) else { continue };
            let rest = &line[at + call.len()..];
            let mut command = String::new();
            let mut characters = rest.chars();
            while let Some(character) = characters.next() {
                match character {
                    // PowerShell's escape: the next character is taken
                    // as it is, a quotation mark too.
                    '`' => {
                        command.push(character);
                        command.extend(characters.next());
                    }
                    '"' => break,
                    other => command.push(other),
                }
            }
            found.push((number + 1, command));
        }
    }
    found
}

#[test]
fn no_command_line_of_the_kit_has_a_parenthesis_that_cmd_would_take_for_its_own() {
    // The script runs a tool as `cmd /c "(the command line) 2>&1"`. A
    // parenthesis in an argument ends that pair early, and `cmd.exe`
    // then says that the rest "was unexpected at this time". That is
    // how the first rehearsal on CI ended, at the `icacls` that closes
    // a folder to users. It shows only on Windows, at run time, so the
    // script is read for it here.
    let text = String::from_utf8(script("service-kit.ps1")).unwrap();
    let lines = command_lines(&text);
    assert!(
        lines.len() >= 10,
        "found only {} command lines in the kit's script: is this still how it runs a tool?",
        lines.len()
    );
    let mut with_a_caret = 0;
    for (number, command) in lines {
        let mut before = ' ';
        for character in command.chars() {
            if character == '(' || character == ')' {
                assert_eq!(
                    before, '^',
                    "line {number} of the kit's script hands cmd.exe a parenthesis without a caret: {command}"
                );
                with_a_caret += 1;
            }
            before = character;
        }
    }
    // The one command that has them: full rights for administrators and
    // for the system, for the folder and what is in it, twice.
    assert_eq!(with_a_caret, 8, "the icacls line of the kit's script");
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
