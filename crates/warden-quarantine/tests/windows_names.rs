//! Names that Windows reads as something else than they say, and the
//! quarantine.
//!
//! Windows drops a dot or a space from the end of a name, and takes `NUL`
//! in any folder for the device that swallows what is written to it. A
//! path that begins with `\\?\` is taken as it is written. The engine's
//! tests of the same name say what a scan sees of a file with such a
//! name. These say what the quarantine does when it is asked to take one.
//!
//! A scan lists a folder, and a listing gives every name as it is
//! written. When the quarantine is asked for the file named `setup.exe.`,
//! the file that goes has to be that one, and not `setup.exe` next to it.
//! The quarantine therefore takes a path as it is written, whichever way
//! it is given: the ordinary one, or the form that begins with `\\?\`.
//!
//! Before it did, the first four of these failed. Asked for `setup.exe.`
//! it took the clean `setup.exe` and left the file it was asked for, and
//! the names that stood alone it could not find.
//!
//! Nothing here is malware. The files are made-up bytes.

#![cfg(windows)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use warden_quarantine::{Entry, Quarantine, QuarantineError, Reason, RestoreOptions};

/// The content of the file that the quarantine is asked to take.
const WANTED: &[u8] = b"the file that the quarantine is asked to take";

/// The content of a file that has done nothing and has to stay.
const BYSTANDER: &[u8] = b"a file that nobody asked about";

fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    warden_sigdb::hex::encode(&sha2::Sha256::digest(bytes))
}

/// The path in the form that Windows takes as it is written.
fn literal(path: &Path) -> PathBuf {
    PathBuf::from(format!(r"\\?\{}", path.display()))
}

/// A temporary folder with a quarantine and a folder `files` in it.
struct Scene {
    dir: tempfile::TempDir,
}

impl Scene {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("files")).unwrap();
        Self { dir }
    }

    fn quarantine(&self) -> Quarantine {
        let (quarantine, recovered) = Quarantine::open(self.dir.path().join("quarantine")).unwrap();
        assert!(recovered.is_empty(), "{recovered:?}");
        quarantine
    }

    /// Where a file of this name is, as a listing of the folder says it.
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join("files").join(name)
    }

    /// Makes a file whose name is exactly `name`.
    fn file(&self, name: &str, bytes: &[u8]) {
        fs::write(literal(&self.path(name)), bytes).unwrap();
    }

    /// What a file of exactly this name holds, if there is one.
    fn content(&self, name: &str) -> Option<Vec<u8>> {
        fs::read(literal(&self.path(name))).ok()
    }

    /// The names in `files`, in order, each as it is written.
    fn listed(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.dir.path().join("files"))
            .unwrap()
            .map(|item| item.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Scene {
    /// Removes the files by their literal paths, so that nothing with a
    /// name like these is left for whoever clears the temporary folder.
    fn drop(&mut self) {
        let files = literal(&self.dir.path().join("files"));
        if let Ok(listing) = fs::read_dir(&files) {
            for item in listing.flatten() {
                let _ = fs::remove_file(item.path());
            }
        }
    }
}

/// What came of asking the quarantine for a file, in words that fit a
/// test log: which content it took, or why it took none.
fn said(result: &Result<Entry, QuarantineError>) -> String {
    match result {
        Ok(entry) if entry.info.sha256 == sha256(WANTED) => {
            format!(
                "took the file it was asked for, recorded as {}",
                entry.info.original_path
            )
        }
        Ok(entry) if entry.info.sha256 == sha256(BYSTANDER) => {
            format!(
                "took the bystander, recorded as {}",
                entry.info.original_path
            )
        }
        Ok(entry) => format!(
            "took {} bytes that are neither file, recorded as {}",
            entry.info.size, entry.info.original_path
        ),
        Err(error) => format!("took nothing: {error}"),
    }
}

/// Asks the quarantine for the file `name` by `asked`, and then to put it
/// back. Says what happened, and holds that the file went, that it alone
/// went, and that it came back under its own name with its content.
fn take_and_put_back(scene: &Scene, name: &str, asked: &Path, others: &[&str]) {
    let quarantine = scene.quarantine();
    let mut everything: Vec<String> = others.iter().map(|&other| other.to_owned()).collect();
    everything.push(name.to_owned());
    everything.sort();
    assert_eq!(scene.listed(), everything, "before");

    let result = quarantine.add(asked, Reason::note("a test"));
    let after = scene.listed();
    println!(
        "asked for {name:?}: {}; left in the folder: {after:?}",
        said(&result)
    );

    let entry = result.unwrap();
    assert_eq!(
        entry.info.sha256,
        sha256(WANTED),
        "the content that was taken"
    );
    // Where the file was is kept in the ordinary way of writing it if
    // that names the file, and otherwise in the form that does.
    let kept = Path::new(&entry.info.original_path);
    assert_eq!(
        warden_path::is_literal(kept),
        !warden_path::windows_reads_as_written(name),
        "{kept:?}"
    );
    assert_eq!(kept.file_name().unwrap().to_string_lossy(), name);
    let mut remaining: Vec<String> = others.iter().map(|&other| other.to_owned()).collect();
    remaining.sort();
    assert_eq!(after, remaining, "what is left in the folder");
    for other in others {
        assert_eq!(scene.content(other).as_deref(), Some(BYSTANDER), "{other}");
    }

    let restored = quarantine.restore(&entry.info.id, &RestoreOptions::default());
    println!(
        "put back: {}; in the folder: {:?}",
        match &restored {
            Ok(restored) => format!("to {}, notes {:?}", restored.path.display(), restored.notes),
            Err(error) => format!("failed: {error}"),
        },
        scene.listed()
    );
    restored.unwrap();
    assert_eq!(scene.listed(), everything, "after it was put back");
    assert_eq!(scene.content(name).as_deref(), Some(WANTED), "{name}");
    for other in others {
        assert_eq!(scene.content(other).as_deref(), Some(BYSTANDER), "{other}");
    }
    assert!(quarantine.list().unwrap().entries.is_empty());
}

/// The path as a listing of the folder gives it and a report carries it.
fn as_listed(name: &str, others: &[&str]) {
    let scene = Scene::new();
    for other in others {
        scene.file(other, BYSTANDER);
    }
    scene.file(name, WANTED);
    let asked = scene.path(name);
    take_and_put_back(&scene, name, &asked, others);
}

/// The same path in the form that Windows takes as it is written.
fn as_written(name: &str, others: &[&str]) {
    let scene = Scene::new();
    for other in others {
        scene.file(other, BYSTANDER);
    }
    scene.file(name, WANTED);
    let asked = literal(&scene.path(name));
    take_and_put_back(&scene, name, &asked, others);
}

#[test]
fn a_file_with_an_ordinary_name_is_taken_and_put_back() {
    as_listed("ordinary.bin", &["bystander.bin"]);
}

#[test]
fn the_file_with_the_dot_is_taken_and_not_its_namesake_without() {
    as_listed("setup.exe.", &["setup.exe"]);
}

#[test]
fn a_file_whose_name_ends_in_a_dot_is_taken_and_put_back() {
    as_listed("invoice.exe.", &[]);
}

#[test]
fn a_file_whose_name_ends_in_a_space_is_taken_and_put_back() {
    as_listed("invoice.exe ", &[]);
}

#[test]
fn a_file_named_like_the_null_device_is_taken_and_put_back() {
    as_listed("NUL", &[]);
}

#[test]
fn a_file_in_a_folder_whose_name_ends_in_a_dot_is_taken_and_put_back() {
    let scene = Scene::new();
    let quarantine = scene.quarantine();
    let folder = literal(&scene.path("folder."));
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("inside.bin"), WANTED).unwrap();
    // A folder without the dot, with a file of the same name in it.
    fs::create_dir(scene.path("folder")).unwrap();
    fs::write(scene.path("folder").join("inside.bin"), BYSTANDER).unwrap();

    let result = quarantine.add(
        &scene.path("folder.").join("inside.bin"),
        Reason::note("a test"),
    );
    println!("asked for the file in \"folder.\": {}", said(&result));
    let restored = result
        .as_ref()
        .ok()
        .map(|entry| quarantine.restore(&entry.info.id, &RestoreOptions::default()));
    let back = fs::read(folder.join("inside.bin")).ok();
    let bystander = fs::read(scene.path("folder").join("inside.bin")).ok();
    let _ = fs::remove_file(folder.join("inside.bin"));
    let _ = fs::remove_dir(&folder);
    let _ = fs::remove_file(scene.path("folder").join("inside.bin"));
    let _ = fs::remove_dir(scene.path("folder"));

    assert_eq!(result.unwrap().info.sha256, sha256(WANTED));
    restored.unwrap().unwrap();
    assert_eq!(back.as_deref(), Some(WANTED));
    assert_eq!(bystander.as_deref(), Some(BYSTANDER));
}

#[test]
fn a_device_is_not_taken_for_a_file() {
    let scene = Scene::new();
    let quarantine = scene.quarantine();
    let result = quarantine.add(Path::new(r"\\.\NUL"), Reason::note("a test"));
    println!("asked for the device: {}", said(&result));
    assert!(matches!(result, Err(QuarantineError::Io { .. })));
    assert!(quarantine.list().unwrap().entries.is_empty());
}

#[test]
fn by_its_literal_path_the_file_with_the_dot_is_taken_and_not_its_namesake() {
    as_written("setup.exe.", &["setup.exe"]);
}

#[test]
fn by_its_literal_path_a_file_whose_name_ends_in_a_space_is_taken_and_put_back() {
    as_written("invoice.exe ", &[]);
}

#[test]
fn by_its_literal_path_a_file_named_like_the_null_device_is_taken_and_put_back() {
    as_written("NUL", &[]);
}
