//! A file that is handed to the quarantine open, and a quarantine that
//! keeps to its own folder.
//!
//! The quarantine of a program that takes files for others, with rights
//! that are not its own, is handed each file open and removes nothing
//! itself: it writes the entry, and whoever holds the file removes it.
//! What these tests hold it to:
//!
//! - the entry, its records and the folders that hold them are on the
//!   disk before the file is asked to go;
//! - a file that does not go leaves nothing in the quarantine;
//! - what is cut off is settled inside the quarantine's folder, and
//!   nothing outside of it is looked at, written or removed;
//! - a program that works by paths does not get into such a folder.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use warden_quarantine::{
    CUT_OFF, CutOff, EntryInfo, Handed, KeptWith, Operation, Outcome, Quarantine, QuarantineError,
    Reason, Recovered, RestoreOptions, Step,
};

/// The kind of record that these tests keep with an entry.
const TAKEN: &str = "taken";

fn content(seed: u8, len: usize) -> Vec<u8> {
    let mut state = u32::from(seed) + 7;
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect()
}

struct Scene {
    dir: tempfile::TempDir,
}

impl Scene {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("files")).unwrap();
        Self { dir }
    }

    fn store(&self) -> PathBuf {
        self.dir.path().join("quarantine")
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.path().join("files").join(name)
    }

    fn open(&self) -> (Quarantine, Vec<Recovered>) {
        Quarantine::open_keeping_to_itself(self.store()).unwrap()
    }

    /// The names in one folder of the store, sorted.
    fn in_the_store(&self, folder: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.store().join(folder))
            .unwrap()
            .map(|item| item.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// That the store holds nothing: no entry, no record, no note and
    /// nothing half-written.
    fn holds_nothing(&self) {
        for folder in ["items", "attached", "journal", "tmp"] {
            assert_eq!(self.in_the_store(folder), Vec::<String>::new(), "{folder}");
        }
    }
}

/// `file`, open, as somebody who took it for another would hand it
/// over, with one record to keep.
fn handed<'a>(open: &'a mut fs::File, path: &Path) -> Handed<'a> {
    let kept = KeptWith::of_open(open, None).unwrap();
    Handed {
        content: open,
        path: path.to_path_buf(),
        times: kept.times,
        unix: kept.unix,
        windows: kept.windows,
        reason: Reason::note("handed over"),
        looked_at: None,
        at_most: None,
        records: vec![(TAKEN.to_owned(), b"{\"by\":\"somebody\"}".to_vec())],
    }
}

/// Removes the file at `path`, as whoever holds a file would through
/// what they hold.
fn removing(path: &Path) -> impl FnMut(&EntryInfo) -> Result<(), String> + '_ {
    move |_| fs::remove_file(path).map_err(|error| error.to_string())
}

#[test]
fn a_file_that_is_handed_over_open_is_on_the_disk_with_its_records_before_it_is_asked_to_go() {
    let scene = Scene::new();
    let (quarantine, recovered) = scene.open();
    assert!(recovered.is_empty());
    assert!(quarantine.keeps_to_itself());
    let path = scene.file("a.bin");
    let bytes = content(1, 70_000);
    fs::write(&path, &bytes).unwrap();

    let mut open = fs::File::open(&path).unwrap();
    let asked = AtomicUsize::new(0);
    let entry = quarantine
        .add_handed(handed(&mut open, &path), &mut |info| {
            // The moment at which the file is asked to go: the entry
            // has its name, its record lies beside it, and the note of
            // what is going on is still there.
            asked.fetch_add(1, Ordering::SeqCst);
            assert_eq!(scene.in_the_store("items").len(), 1);
            assert_eq!(
                scene.in_the_store("attached"),
                [format!("{}.{TAKEN}", info.id)]
            );
            assert_eq!(scene.in_the_store("journal").len(), 1);
            assert_eq!(scene.in_the_store("tmp"), Vec::<String>::new());
            assert!(path.exists(), "the quarantine removes nothing itself");
            assert_eq!(info.size, 70_000);
            fs::remove_file(&path).map_err(|error| error.to_string())
        })
        .unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 1, "asked once");
    assert!(!path.exists());
    assert_eq!(entry.info.size, 70_000);
    assert_eq!(entry.info.original_path, path.to_string_lossy());
    assert_eq!(entry.info.reason, Reason::note("handed over"));
    assert_eq!(scene.in_the_store("journal"), Vec::<String>::new());

    let listing = quarantine.list().unwrap();
    assert_eq!(listing.entries.len(), 1);
    assert_eq!(listing.entries[0].info, entry.info);
    assert_eq!(
        quarantine.attached(&entry.info.id, TAKEN).unwrap().unwrap(),
        b"{\"by\":\"somebody\"}"
    );
    // The bytes in the store are not the file.
    let stored = fs::read(&entry.file).unwrap();
    assert!(!stored.windows(64).any(|window| window == &bytes[..64]));
    // And the entry is one that the next opening finds whole, with
    // nothing to settle.
    drop(quarantine);
    let (quarantine, recovered) = scene.open();
    assert!(recovered.is_empty());
    assert_eq!(quarantine.list().unwrap().entries.len(), 1);
    assert!(
        quarantine
            .attached(&entry.info.id, CUT_OFF)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_file_that_does_not_go_leaves_nothing_in_the_quarantine() {
    let scene = Scene::new();
    let (quarantine, _) = scene.open();
    let path = scene.file("stays.bin");
    fs::write(&path, content(2, 9_000)).unwrap();

    let mut open = fs::File::open(&path).unwrap();
    let error = quarantine
        .add_handed(handed(&mut open, &path), &mut |_| {
            Err("a program uses it".to_owned())
        })
        .unwrap_err();
    let QuarantineError::NotRemoved { path: said, why } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(said, &path.display().to_string());
    assert_eq!(why, "a program uses it");
    assert_eq!(
        error.to_string(),
        format!(
            "{} could not be removed, so it was not quarantined: a program uses it",
            path.display()
        )
    );
    scene.holds_nothing();
    assert_eq!(fs::read(&path).unwrap(), content(2, 9_000));
}

#[test]
fn a_content_that_goes_on_after_the_most_that_is_taken_is_refused_and_nothing_is_left() {
    let scene = Scene::new();
    let (quarantine, _) = scene.open();
    let path = scene.file("large.bin");
    fs::write(&path, content(3, 4_097)).unwrap();

    for (most, fits) in [(4_096, false), (4_097, true)] {
        let mut open = fs::File::open(&path).unwrap();
        let mut handed = handed(&mut open, &path);
        handed.at_most = Some(most);
        let mut asked = 0;
        let taken = quarantine.add_handed(handed, &mut |_| {
            asked += 1;
            // The file stays, so that the next round has it too.
            Err("kept for the test".to_owned())
        });
        if fits {
            assert!(
                matches!(taken, Err(QuarantineError::NotRemoved { .. })),
                "{taken:?}"
            );
            assert_eq!(asked, 1);
        } else {
            let Err(QuarantineError::TooLarge { limit, .. }) = taken else {
                panic!("{taken:?}");
            };
            assert_eq!(limit, 4_096);
            assert_eq!(asked, 0, "a file that is too large is not asked to go");
        }
        scene.holds_nothing();
    }
}

#[test]
fn a_content_that_no_guard_looked_at_is_not_taken() {
    let scene = Scene::new();
    let (quarantine, _) = scene.open();
    let path = scene.file("other.bin");
    fs::write(&path, content(4, 500)).unwrap();

    let mut open = fs::File::open(&path).unwrap();
    let mut handed = handed(&mut open, &path);
    handed.looked_at = Some([7; 32]);
    let mut asked = 0;
    let taken = quarantine.add_handed(handed, &mut |_| {
        asked += 1;
        Ok(())
    });
    assert!(
        matches!(taken, Err(QuarantineError::Changed { .. })),
        "{taken:?}"
    );
    assert_eq!(asked, 0);
    scene.holds_nothing();
    assert!(path.exists());
}

/// A content that fails in the middle.
struct Fails {
    left: usize,
}

impl Read for Fails {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Err(io::Error::other("the stick was pulled out"));
        }
        let read = self.left.min(buffer.len());
        buffer[..read].fill(0x5a);
        self.left -= read;
        Ok(read)
    }
}

#[test]
fn a_content_that_cannot_be_read_to_its_end_leaves_nothing() {
    let scene = Scene::new();
    let (quarantine, _) = scene.open();
    let mut fails = Fails { left: 100_000 };
    let taken = quarantine.add_handed(
        Handed {
            content: &mut fails,
            path: scene.file("gone.bin"),
            times: KeptWith::default().times,
            unix: None,
            windows: None,
            reason: Reason::default(),
            looked_at: None,
            at_most: None,
            records: Vec::new(),
        },
        &mut |_| Ok(()),
    );
    let Err(QuarantineError::Io { context, source }) = taken else {
        panic!("{taken:?}");
    };
    assert!(context.starts_with("cannot copy "), "{context}");
    assert_eq!(source.to_string(), "the stick was pulled out");
    scene.holds_nothing();
}

#[test]
fn a_record_under_a_name_that_is_none_is_refused_before_anything_is_written() {
    let scene = Scene::new();
    let (quarantine, _) = scene.open();
    let path = scene.file("named.bin");
    fs::write(&path, b"content").unwrap();
    let mut open = fs::File::open(&path).unwrap();
    let mut handed = handed(&mut open, &path);
    handed.records = vec![("../outside".to_owned(), Vec::new())];
    let taken = quarantine.add_handed(handed, &mut |_| Ok(()));
    assert!(
        matches!(taken, Err(QuarantineError::BadRecordName(_))),
        "{taken:?}"
    );
    scene.holds_nothing();
    assert!(path.exists());
}

/// Cuts a taking off after `step`, the way a power cut would, and
/// opens the quarantine again.
fn cut_off_after(scene: &Scene, step: Step, path: &Path) -> (Quarantine, Vec<Recovered>) {
    let (mut quarantine, _) = scene.open();
    quarantine.interrupt_after(step);
    let mut open = fs::File::open(path).unwrap();
    let taken = quarantine.add_handed(handed(&mut open, path), &mut removing(path));
    assert!(
        matches!(taken, Err(QuarantineError::Interrupted(at)) if at == step),
        "{taken:?}"
    );
    drop(open);
    drop(quarantine);
    scene.open()
}

#[test]
fn a_taking_that_is_cut_off_before_its_copy_is_whole_is_undone_inside_the_store() {
    // Cut off right after the note, and cut off in the middle of the
    // copy: the note, the records that go with the entry, and a copy
    // without an end.
    for half_a_copy in [false, true] {
        let scene = Scene::new();
        let path = scene.file("cut.bin");
        fs::write(&path, content(5, 30_000)).unwrap();
        let step = if half_a_copy {
            Step::EntryWritten
        } else {
            Step::Noted
        };
        {
            let (mut quarantine, _) = scene.open();
            quarantine.interrupt_after(step);
            let mut open = fs::File::open(&path).unwrap();
            let taken = quarantine.add_handed(handed(&mut open, &path), &mut removing(&path));
            assert!(
                matches!(taken, Err(QuarantineError::Interrupted(at)) if at == step),
                "{taken:?}"
            );
        }
        if half_a_copy {
            let copies = scene.in_the_store("tmp");
            assert_eq!(copies.len(), 1, "{copies:?}");
            let copy = scene.store().join("tmp").join(&copies[0]);
            let whole = fs::read(&copy).unwrap();
            fs::write(&copy, &whole[..whole.len() / 2]).unwrap();
            assert_eq!(scene.in_the_store("attached").len(), 1);
        }
        let (quarantine, recovered) = scene.open();
        assert_eq!(recovered.len(), 1, "{step:?}");
        assert_eq!(recovered[0].operation, Operation::Quarantine);
        assert_eq!(recovered[0].outcome, Outcome::Undone, "{step:?}");
        assert_eq!(recovered[0].path, path.to_string_lossy());
        assert_eq!(
            recovered[0].to_string(),
            format!(
                "Quarantining {} had been cut off before the copy was complete. It was undone: the file is where it was",
                path.display()
            )
        );
        scene.holds_nothing();
        assert_eq!(fs::read(&path).unwrap(), content(5, 30_000), "{step:?}");
        assert!(quarantine.list().unwrap().entries.is_empty());
    }
}

#[test]
fn a_copy_whose_name_the_disk_does_not_take_is_taken_out_and_the_file_is_not_asked_to_go() {
    // The file can lie on another disk than the quarantine, and two
    // disks keep no order between them: the copy's name has to be on
    // its disk before the file is asked to go from its own.
    let scene = Scene::new();
    let path = scene.file("kept.bin");
    fs::write(&path, content(9, 5_000)).unwrap();
    let (mut quarantine, _) = scene.open();
    quarantine.fail_to_write_names_through();
    let mut open = fs::File::open(&path).unwrap();
    let mut asked = 0;
    let taken = quarantine.add_handed(handed(&mut open, &path), &mut |_| {
        asked += 1;
        Ok(())
    });
    assert!(
        matches!(
            &taken,
            Err(QuarantineError::Io { context, .. })
                if context.contains("through to the quarantine's disk, so the file was left where it is")
        ),
        "{taken:?}"
    );
    assert_eq!(asked, 0, "the file was asked to go");
    scene.holds_nothing();
    assert_eq!(fs::read(&path).unwrap(), content(9, 5_000));
}

#[test]
fn a_taking_that_is_cut_off_after_the_copy_is_safe_is_kept_and_marked_and_nothing_outside_is_touched()
 {
    // After the entry has its name the file is still at its place; after
    // the removal it is gone. The quarantine looks at neither: the entry
    // is kept either way, and says that the file may still be there.
    //
    // A copy that is whole and had not got its name is given it then,
    // and is the same case from there on: with the name written through
    // before the file is asked to go, its file was not touched, but a
    // whole copy is never removed on that belief.
    for (step, still_there) in [
        (Step::EntryWritten, true),
        (Step::EntryCommitted, true),
        (Step::OriginalRemoved, false),
    ] {
        let scene = Scene::new();
        let path = scene.file("safe.bin");
        fs::write(&path, content(6, 12_345)).unwrap();
        let (quarantine, recovered) = cut_off_after(&scene, step, &path);
        assert_eq!(recovered.len(), 1, "{step:?}");
        assert_eq!(recovered[0].outcome, Outcome::Marked, "{step:?}");
        let id = recovered[0].id.clone();
        assert_eq!(
            recovered[0].to_string(),
            format!(
                "Quarantining {} had been cut off after the copy was safe. The file is in quarantine as {id}, and it may also still be at its place: that was not looked at",
                path.display()
            )
        );
        // Nothing outside of the store was touched.
        assert_eq!(path.exists(), still_there, "{step:?}");
        if still_there {
            assert_eq!(fs::read(&path).unwrap(), content(6, 12_345));
        }
        // The entry is whole, with the record that it was given and the
        // mark that the quarantine gave it.
        let listing = quarantine.list().unwrap();
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(listing.entries[0].info.id, id);
        assert_eq!(listing.entries[0].info.size, 12_345);
        assert!(quarantine.attached(&id, TAKEN).unwrap().is_some());
        let mark: CutOff =
            serde_json::from_slice(&quarantine.attached(&id, CUT_OFF).unwrap().unwrap()).unwrap();
        assert_eq!(mark.path, path.to_string_lossy());
        assert_eq!(scene.in_the_store("journal"), Vec::<String>::new());
        // The next opening has nothing more to settle, and the mark
        // stays for as long as the entry does.
        drop(quarantine);
        let (quarantine, recovered) = scene.open();
        assert!(recovered.is_empty());
        assert!(quarantine.attached(&id, CUT_OFF).unwrap().is_some());
        // Removing the entry for good takes its records with it.
        quarantine.delete(&id).unwrap();
        scene.holds_nothing();
    }
}

#[test]
fn a_file_that_is_gone_is_taken_whatever_becomes_of_the_note_about_it() {
    // The last thing that a taking does is to clear its note. If that
    // fails, the file is gone from its place all the same, so the
    // answer is the entry and not an error: an error would have whoever
    // asked believe that the file is where it was.
    let scene = Scene::new();
    let path = scene.file("gone.bin");
    fs::write(&path, content(8, 4_000)).unwrap();
    let (quarantine, _) = scene.open();
    let journal = scene.store().join("journal");
    let mut note = None;
    let mut open = fs::File::open(&path).unwrap();
    let taken = quarantine
        .add_handed(handed(&mut open, &path), &mut |_| {
            fs::remove_file(&path).map_err(|error| error.to_string())?;
            // Something that cannot be removed as a file is put where
            // the note was.
            let name = journal.join(&scene.in_the_store("journal")[0]);
            note = Some((name.clone(), fs::read(&name).unwrap()));
            fs::remove_file(&name).unwrap();
            fs::create_dir(&name).unwrap();
            fs::write(name.join("in the way"), b"x").unwrap();
            Ok(())
        })
        .unwrap();
    drop(open);
    assert!(!path.exists());
    let listing = quarantine.list().unwrap();
    assert_eq!(listing.entries.len(), 1);
    assert_eq!(listing.entries[0].info.id, taken.info.id);
    assert_eq!(scene.in_the_store("journal").len(), 1);

    // With the note as it was written, the next opening settles it as
    // for a taking that was cut off after the copy was safe: the entry
    // is kept and marked. More caution than was needed, and nothing is
    // lost by it.
    let (name, bytes) = note.unwrap();
    fs::remove_dir_all(&name).unwrap();
    fs::write(&name, bytes).unwrap();
    drop(quarantine);
    let (quarantine, recovered) = scene.open();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].outcome, Outcome::Marked);
    assert_eq!(recovered[0].id, taken.info.id);
    assert_eq!(quarantine.list().unwrap().entries.len(), 1);
    assert!(
        quarantine
            .attached(&taken.info.id, CUT_OFF)
            .unwrap()
            .is_some()
    );
    assert_eq!(scene.in_the_store("journal"), Vec::<String>::new());
}

#[test]
fn a_program_that_works_by_paths_does_not_get_into_a_quarantine_that_keeps_to_itself() {
    let scene = Scene::new();
    let (quarantine, _) = scene.open();
    // While the folder is held: the answer comes at once, and no lock is
    // waited for.
    let refused = Quarantine::open(scene.store()).unwrap_err();
    assert!(
        matches!(refused, QuarantineError::KeptThroughHandles { .. }),
        "{refused:?}"
    );
    assert!(
        refused.to_string().ends_with(
            "is kept by a program that takes and returns files through handles, and is not used by a path"
        ),
        "{refused}"
    );
    // The quarantine itself takes no file by a path and puts none back
    // to one: both would be done with the program's own rights.
    let path = scene.file("by-path.bin");
    fs::write(&path, b"content").unwrap();
    let by_path = quarantine.add(&path, Reason::default()).unwrap_err();
    assert!(
        matches!(by_path, QuarantineError::KeptThroughHandles { .. }),
        "{by_path:?}"
    );
    assert!(path.exists());
    let mut open = fs::File::open(&path).unwrap();
    let entry = quarantine
        .add_handed(handed(&mut open, &path), &mut removing(&path))
        .unwrap();
    let back = quarantine
        .restore(&entry.info.id, &RestoreOptions::default())
        .unwrap_err();
    assert!(
        matches!(back, QuarantineError::KeptThroughHandles { .. }),
        "{back:?}"
    );
    assert!(!path.exists());
    assert_eq!(quarantine.list().unwrap().entries.len(), 1);
    // And when nobody holds it any more, it is still such a folder.
    drop(quarantine);
    let refused = Quarantine::open(scene.store()).unwrap_err();
    assert!(
        matches!(refused, QuarantineError::KeptThroughHandles { .. }),
        "{refused:?}"
    );
}

#[test]
fn a_quarantine_that_keeps_to_itself_does_not_wait_for_another_program_that_has_its_folder() {
    let scene = Scene::new();
    let (first, _) = scene.open();
    let second = Quarantine::open_keeping_to_itself(scene.store()).unwrap_err();
    assert!(
        matches!(second, QuarantineError::HeldByAnother { .. }),
        "{second:?}"
    );
    assert!(
        second
            .to_string()
            .ends_with("is held by another program at this moment"),
        "{second}"
    );
    drop(first);
    let (again, recovered) = scene.open();
    assert!(recovered.is_empty());
    assert!(again.keeps_to_itself());
}

#[test]
fn an_entry_is_read_by_its_whole_identifier_and_by_nothing_less() {
    let scene = Scene::new();
    let (quarantine, _) = scene.open();
    let path = scene.file("one.bin");
    fs::write(&path, content(9, 333)).unwrap();
    let mut open = fs::File::open(&path).unwrap();
    let entry = quarantine
        .add_handed(handed(&mut open, &path), &mut removing(&path))
        .unwrap();
    let id = entry.info.id.clone();
    assert_eq!(quarantine.entry(&id).unwrap(), entry);
    // The beginning of an identifier names nothing here, and neither
    // does anything that is no identifier.
    for none in [
        &id[..8],
        "",
        "../../lock",
        "0123456789abcdeg",
        &id.to_uppercase(),
    ] {
        let missing = quarantine.entry(none).unwrap_err();
        assert!(
            matches!(missing, QuarantineError::NotFound(_)),
            "{none:?}: {missing:?}"
        );
    }
    // An entry file that cannot be used is said to be that.
    fs::write(&entry.file, b"not an entry").unwrap();
    let damaged = quarantine.entry(&id).unwrap_err();
    assert!(
        matches!(damaged, QuarantineError::Damaged { .. }),
        "{damaged:?}"
    );
}

#[test]
fn a_note_of_an_operation_by_a_path_is_kept_and_nothing_at_its_place_is_touched() {
    // A folder that was a quarantine of the other kind, with an
    // operation that was cut off after its copy was safe: the program
    // that works by paths would now go and remove the file. The one
    // that keeps to itself does not, and keeps the note.
    let scene = Scene::new();
    let path = scene.file("old.bin");
    fs::write(&path, content(8, 2_000)).unwrap();
    {
        let (mut quarantine, _) = Quarantine::open(scene.store()).unwrap();
        quarantine.interrupt_after(Step::EntryCommitted);
        let cut = quarantine.add(&path, Reason::default());
        assert!(
            matches!(cut, Err(QuarantineError::Interrupted(_))),
            "{cut:?}"
        );
    }
    for _ in 0..2 {
        let (quarantine, recovered) = scene.open();
        assert_eq!(recovered.len(), 1);
        let Outcome::LeftAlone(why) = &recovered[0].outcome else {
            panic!("{:?}", recovered[0]);
        };
        assert!(why.contains("settles nothing at a file's place"), "{why}");
        assert_eq!(fs::read(&path).unwrap(), content(8, 2_000));
        assert_eq!(scene.in_the_store("journal").len(), 1, "the note is kept");
        assert_eq!(quarantine.list().unwrap().entries.len(), 1);
    }
}

#[test]
fn two_files_are_taken_at_once() {
    let scene = Scene::new();
    let (quarantine, _) = scene.open();
    let quarantine = Arc::new(quarantine);
    let paths: Vec<PathBuf> = (0..8u8)
        .map(|number| {
            let path = scene.file(&format!("{number}.bin"));
            fs::write(&path, content(number, 200_000)).unwrap();
            path
        })
        .collect();
    std::thread::scope(|threads| {
        for path in &paths {
            let quarantine = Arc::clone(&quarantine);
            threads.spawn(move || {
                let mut open = fs::File::open(path).unwrap();
                quarantine
                    .add_handed(handed(&mut open, path), &mut removing(path))
                    .unwrap();
            });
        }
    });
    let listing = quarantine.list().unwrap();
    assert_eq!(listing.entries.len(), 8);
    assert!(listing.damaged.is_empty());
    let mut taken: Vec<&str> = listing
        .entries
        .iter()
        .map(|entry| entry.info.original_path.as_str())
        .collect();
    taken.sort_unstable();
    let mut asked: Vec<String> = paths
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    asked.sort();
    assert_eq!(taken, asked);
    assert_eq!(scene.in_the_store("attached").len(), 8);
    assert_eq!(scene.in_the_store("journal"), Vec::<String>::new());
    assert!(paths.iter().all(|path| !path.exists()));
}
