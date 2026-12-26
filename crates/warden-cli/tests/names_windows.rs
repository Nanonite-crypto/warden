//! A file whose name Windows reads as something else, through the real
//! `warden`: a scan finds it and prints a path that names it, and the
//! quarantine, given that path, takes that file and not the one next to
//! it whose name Windows would make of it.
//!
//! The engine and the quarantine have tests of their own for this. This
//! one is about the seam between them, which is text: what one command
//! prints is what a person hands to the next.
//!
//! Nothing here is malware. The file that is found holds harmless bytes
//! that a throwaway database names.

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;

const THREAT: &[u8] = b"harmless bytes that the test database calls a threat";
const CLEAN: &[u8] = b"a clean file that has done nothing";

fn warden() -> Command {
    let mut command = assert_cmd::cargo_bin_cmd!("warden");
    command
        .env_remove("WARDEN_SIGDB")
        .env_remove("WARDEN_RULES")
        .env_remove("WARDEN_QUARANTINE")
        .env_remove("SOURCE_DATE_EPOCH");
    command
}

/// The path in the form that Windows takes as it is written.
fn literal(path: &Path) -> PathBuf {
    PathBuf::from(format!(r"\\?\{}", path.display()))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A folder `files` with a clean `setup.exe` and, next to it, the file
/// `setup.exe.` that a database in the same place calls a threat.
struct Scene {
    dir: tempfile::TempDir,
}

impl Scene {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let scene = Self { dir };
        fs::create_dir(scene.files()).unwrap();
        fs::write(scene.files().join("setup.exe"), CLEAN).unwrap();
        fs::write(literal(&scene.files().join("setup.exe.")), THREAT).unwrap();

        let list = scene.dir.path().join("hashes.txt");
        let digest = warden_sigdb::hex::encode(&warden_engine::sha256(THREAT));
        fs::write(&list, format!("{digest}\n")).unwrap();
        warden()
            .args(["sigdb", "build", "--name", "Test.Name", "--out"])
            .arg(scene.database())
            .arg("--hashes")
            .arg(&list)
            .assert()
            .success();
        scene
    }

    fn files(&self) -> PathBuf {
        self.dir.path().join("files")
    }

    fn database(&self) -> PathBuf {
        self.dir.path().join("test.wdb")
    }

    fn store(&self) -> PathBuf {
        self.dir.path().join("quarantine")
    }

    /// The names in `files`, in order, each as it is written.
    fn listed(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.files())
            .unwrap()
            .map(|item| item.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// What the file of exactly this name holds, if there is one.
    fn content(&self, name: &str) -> Option<Vec<u8>> {
        fs::read(literal(&self.files().join(name))).ok()
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        // By its literal path, so that nothing with such a name is left
        // for whoever clears the temporary folder.
        let _ = fs::remove_file(literal(&self.files().join("setup.exe.")));
    }
}

#[test]
fn the_path_that_a_scan_reports_is_the_file_that_the_quarantine_takes() {
    let scene = Scene::new();
    let dotted = literal(&scene.files().join("setup.exe."));

    // The scan, as JSON: one detection, and its path is the file with the
    // dot, in the form that names it.
    let scanned = warden()
        .arg("scan")
        .arg(scene.files())
        .arg("--sigdb")
        .arg(scene.database())
        .args(["--json", "--no-progress"])
        .output()
        .unwrap();
    assert_eq!(scanned.status.code(), Some(1), "{}", text(&scanned.stderr));
    let report: serde_json::Value = serde_json::from_slice(&scanned.stdout).unwrap();
    let detections = report["detections"].as_array().unwrap();
    assert_eq!(detections.len(), 1, "{report:#}");
    let reported = detections[0]["path"].as_str().unwrap().to_owned();
    assert_eq!(Path::new(&reported), dotted);
    assert_eq!(report["stats"]["files_scanned"], 2);
    // The folder that was scanned is written the ordinary way.
    assert_eq!(
        Path::new(report["roots"][0].as_str().unwrap()),
        scene.files()
    );

    // The same scan for a person: the path stands in quotes, so that a
    // dot or a space at its end is seen to belong to it.
    let printed = warden()
        .arg("scan")
        .arg(scene.files())
        .arg("--sigdb")
        .arg(scene.database())
        .arg("--no-progress")
        .output()
        .unwrap();
    let printed = text(&printed.stdout);
    assert!(
        printed.contains(&format!("\"{reported}\"")),
        "the path is not printed in quotes:\n{printed}"
    );

    // The quarantine, given the path as the scan reported it.
    let added = warden()
        .args(["quarantine", "add", "--dir"])
        .arg(scene.store())
        .arg(&reported)
        .output()
        .unwrap();
    assert!(
        added.status.success(),
        "{}\n{}",
        text(&added.stdout),
        text(&added.stderr)
    );
    assert!(
        text(&added.stdout).contains(&format!("Quarantined  \"{reported}\"")),
        "{}",
        text(&added.stdout)
    );
    assert_eq!(scene.listed(), ["setup.exe"]);
    assert_eq!(scene.content("setup.exe").as_deref(), Some(CLEAN));

    // What it holds is the file that was found.
    let listed = warden()
        .args(["quarantine", "list", "--json", "--dir"])
        .arg(scene.store())
        .output()
        .unwrap();
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    let entries = listed["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{listed:#}");
    assert_eq!(entries[0]["original_path"], reported.as_str());
    assert_eq!(entries[0]["sha256"], detections[0]["sha256"]);
    let id = entries[0]["id"].as_str().unwrap().to_owned();

    // A second scan of the folder finds nothing.
    warden()
        .arg("scan")
        .arg(scene.files())
        .arg("--sigdb")
        .arg(scene.database())
        .arg("--no-progress")
        .assert()
        .success();

    // And back: under its own name, next to its namesake.
    let restored = warden()
        .args(["quarantine", "restore", &id, "--dir"])
        .arg(scene.store())
        .output()
        .unwrap();
    assert!(
        restored.status.success(),
        "{}\n{}",
        text(&restored.stdout),
        text(&restored.stderr)
    );
    assert_eq!(scene.listed(), ["setup.exe", "setup.exe."]);
    assert_eq!(scene.content("setup.exe.").as_deref(), Some(THREAT));
    assert_eq!(scene.content("setup.exe").as_deref(), Some(CLEAN));
}

#[test]
fn asked_for_by_its_ordinary_path_the_file_with_the_dot_is_the_one_that_goes() {
    // What a person types who has read the name in a listing of the
    // folder: no prefix, and the dot.
    let scene = Scene::new();
    let typed = scene.files().join("setup.exe.");
    let added = warden()
        .args(["quarantine", "add", "--dir"])
        .arg(scene.store())
        .arg(&typed)
        .output()
        .unwrap();
    assert!(
        added.status.success(),
        "{}\n{}",
        text(&added.stdout),
        text(&added.stderr)
    );
    assert_eq!(scene.listed(), ["setup.exe"]);
    assert_eq!(scene.content("setup.exe").as_deref(), Some(CLEAN));
}

#[test]
fn an_exclusion_of_the_clean_file_does_not_hide_the_one_with_the_dot() {
    let scene = Scene::new();
    let scanned = warden()
        .arg("scan")
        .arg(scene.files())
        .arg("--sigdb")
        .arg(scene.database())
        .arg("--exclude")
        .arg(scene.files().join("setup.exe"))
        .args(["--json", "--no-progress"])
        .output()
        .unwrap();
    assert_eq!(scanned.status.code(), Some(1), "{}", text(&scanned.stderr));
    let report: serde_json::Value = serde_json::from_slice(&scanned.stdout).unwrap();
    assert_eq!(report["detections"].as_array().unwrap().len(), 1);
    assert_eq!(report["stats"]["files_scanned"], 1);
    assert_eq!(report["stats"]["excluded"], 1);
}
