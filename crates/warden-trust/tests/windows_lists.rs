//! A check that asks about listed signers, against Windows itself and
//! over a real connection.
//!
//! Such a check has Windows say whether a signature holds, with what
//! Windows has stored. Where Windows cannot say whether a certificate
//! of a listed publisher's chain was revoked, the check fetches the
//! issuer's list of revoked certificates itself, at a computer that the
//! trust list names, and Windows says whether the certificate is on it.
//! The rules of that are tested on every system, with a stand-in for
//! Windows. These tests have no stand-in.
//!
//! The first needs a file that nobody hands out: one signed under a
//! chain whose certificates say that their lists are at an address of
//! this machine. CI makes it, and the lists, on a machine that is
//! thrown away afterwards (`.github/scripts/signed-test-files.ps1` and
//! `revocation-lists.ps1`), and points `WARDEN_SIGNED_FIXTURES` at
//! them. The test listens at that address and serves what each of its
//! cases calls for. Without the variable it passes with a note, unless
//! `WARDEN_REQUIRE_SIGNED_FIXTURES` is `1`, as it is in CI.
//!
//! The second asks about files of Microsoft's that are on the machine,
//! with the trust list that is compiled into the program, and so asks
//! Microsoft's own computers for their lists.

#![cfg(windows)]
#![allow(clippy::unwrap_used)]
// A test that says why it was skipped, or what it found, may print.
#![allow(clippy::disallowed_macros)]

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use warden_engine::ByName;
use warden_trust::{
    Examination, Found, Network, Options, Reason, Revocation, Route, Signer, Trust, TrustList,
    Verifier,
};

/// Where the certificates of the test chain say that their lists are.
/// `signed-test-files.ps1` wrote it into them.
const PORT: u16 = 47921;
const PUBLISHERS: &str = "/publisher.crl";
const AUTHORITYS: &str = "/authority.crl";

fn required(variable: &str) -> bool {
    std::env::var(variable).is_ok_and(|value| value == "1")
}

/// The folder with the signed test files, or nothing, with a note, where
/// there is none and none is required.
fn fixtures() -> Option<PathBuf> {
    match std::env::var_os("WARDEN_SIGNED_FIXTURES") {
        Some(folder) if Path::new(&folder).join("listed.exe").exists() => {
            Some(PathBuf::from(folder))
        }
        _ if required("WARDEN_REQUIRE_SIGNED_FIXTURES") => {
            panic!("WARDEN_SIGNED_FIXTURES does not point at a folder with listed.exe")
        }
        _ => {
            eprintln!("skipped: WARDEN_SIGNED_FIXTURES is not set, see docs/TESTING.md");
            None
        }
    }
}

/// What the listener does with a call for a path.
#[derive(Clone)]
enum Serves {
    /// Answers "200" with these bytes and their length.
    List(Vec<u8>),
    /// Sends these bytes as the whole answer.
    Raw(Vec<u8>),
    /// Takes the call and never answers.
    Silence,
}

/// A listener at the address that the test chain's certificates name.
/// It keeps every request that it is sent.
struct Lists {
    served: Arc<Mutex<HashMap<String, Serves>>>,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Lists {
    fn listening() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", PORT)).unwrap_or_else(|error| {
            panic!("the test cannot listen at 127.0.0.1:{PORT}, where the test chain says its lists are: {error}")
        });
        let served: Arc<Mutex<HashMap<String, Serves>>> = Arc::default();
        let requests: Arc<Mutex<Vec<String>>> = Arc::default();
        let (serving, kept) = (served.clone(), requests.clone());
        std::thread::spawn(move || {
            // Calls that are not answered stay open for as long as the
            // test runs.
            let mut silent: Vec<TcpStream> = Vec::new();
            for mut stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut request = Vec::new();
                let mut piece = [0u8; 1024];
                while !request.windows(4).any(|four| four == b"\r\n\r\n")
                    && request.len() < 16 * 1024
                {
                    match stream.read(&mut piece) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&piece[..read]),
                    }
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                let path = request.split(' ').nth(1).unwrap_or_default().to_owned();
                kept.lock().unwrap().push(request);
                let serves = serving.lock().unwrap().get(&path).cloned();
                match serves {
                    Some(Serves::List(list)) => {
                        let _ = stream.write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                list.len()
                            )
                            .as_bytes(),
                        );
                        let _ = stream.write_all(&list);
                    }
                    Some(Serves::Raw(answer)) => {
                        let _ = stream.write_all(&answer);
                    }
                    Some(Serves::Silence) => silent.push(stream),
                    None => {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
            }
        });
        Self { served, requests }
    }

    /// From now on, a call for `path` gets this.
    fn serve(&self, path: &str, what: Serves) {
        self.served.lock().unwrap().insert(path.to_owned(), what);
    }

    /// The requests that came since the last time this was asked.
    fn requests(&self) -> Vec<String> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

/// The request that the check makes for `path`: five lines.
fn request_for(path: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    )
}

/// A trust list with the test chain's publisher on it. `computers` is
/// the line that names whom to ask, or nothing.
fn list_with_the_test_publisher(
    root_sha256: &str,
    file_sha256: &str,
    computers: &str,
) -> TrustList {
    TrustList::parse(&format!(
        r#"
[[publisher]]
name = "Warden Test Listed Publisher"
common_name = "Warden Test Listed Publisher"
organization = "Warden Test"
anchor = "sha256:{root_sha256}"
{computers}
signs = "One test file of this project's own making."
reason = "For the test of a check that asks about listed signers."
added = 2026-12-25

[[publisher.evidence]]
file = 'listed.exe'
sha256 = "{file_sha256}"
route = "embedded"
seen = 2026-12-25
machine = "a machine of this project's CI"
"#
    ))
    .expect("the test's trust list")
}

fn signer(examination: &Examination, route: Route) -> &Signer {
    match examination
        .routes
        .iter()
        .find(|report| report.route == route)
        .map(|report| &report.found)
    {
        Some(Found::Valid { signer, .. }) => signer,
        other => panic!("{route:?} found no valid signature: {other:?}"),
    }
}

fn reason(examination: &Examination) -> Option<Reason> {
    match &examination.trust {
        Trust::NotTrusted { reason, .. } => Some(*reason),
        Trust::Trusted { .. } => None,
    }
}

fn detail(examination: &Examination) -> &str {
    match &examination.trust {
        Trust::NotTrusted { detail, .. } => detail,
        Trust::Trusted { .. } => panic!("trusted: {:?}", examination.trust),
    }
}

const ON_THE_LIST_NOW: &str = "in the signer's chain is on its issuer's list of revoked certificates now; whether it was when the file was signed is not asked";

#[test]
#[allow(clippy::too_many_lines)]
fn a_listed_signers_chain_is_asked_about_and_windows_judges_what_comes() {
    let Some(folder) = fixtures() else {
        return;
    };
    let file = folder.join("listed.exe");
    let list = |name: &str| {
        std::fs::read(folder.join("lists").join(name))
            .unwrap_or_else(|error| panic!("lists\\{name}: {error}"))
    };
    let (publisher_good, publisher_revoked) =
        (list("publisher-good.crl"), list("publisher-revoked.crl"));
    let (authority_good, authority_revoked) =
        (list("authority-good.crl"), list("authority-revoked.crl"));
    let lists = Lists::listening();
    let good = || {
        lists.serve(PUBLISHERS, Serves::List(publisher_good.clone()));
        lists.serve(AUTHORITYS, Serves::List(authority_good.clone()));
    };

    // What Windows says by itself, with what it has stored: the
    // signature holds, and of the two certificates below the root it
    // cannot say whether they were revoked.
    let by_itself = Verifier::new(
        TrustList::builtin().unwrap(),
        Options {
            network: Network::Never,
        },
    )
    .examine(&file, None, true);
    println!("{}", serde_json::to_string_pretty(&by_itself).unwrap());
    let found = signer(&by_itself, Route::Embedded);
    assert_eq!(
        found
            .chain
            .iter()
            .map(|certificate| certificate.subject.as_str())
            .collect::<Vec<_>>(),
        [
            "Warden Test Listed Publisher",
            "Warden Test Listed Authority",
            "Warden Test Listed Root"
        ]
    );
    assert_eq!(found.revocation, Revocation::Unknown);
    let root = found.chain[2].sha256.clone();
    let sha256 = by_itself.sha256.clone().expect("the file's SHA-256");
    let here = format!("revocation_hosts = [\"127.0.0.1:{PORT}\"]");
    let asking = |computers: &str| {
        Verifier::new(
            list_with_the_test_publisher(&root, &sha256, computers),
            Options {
                network: Network::AboutListed,
            },
        )
    };
    let examine = |verifier: &Verifier, label: &str| {
        let began = Instant::now();
        let examination = verifier.examine(&file, None, false);
        println!(
            "{label}: {:?} after {:?}",
            examination.trust,
            began.elapsed()
        );
        examination
    };

    // A check that asks nobody leaves it at that, also with the
    // publisher on its list, and the listener hears nothing.
    good();
    let never = Verifier::new(
        list_with_the_test_publisher(&root, &sha256, &here),
        Options {
            network: Network::Never,
        },
    );
    let examination = examine(&never, "a check that asks nobody");
    assert_eq!(reason(&examination), Some(Reason::RevocationUnknown));
    assert_eq!(lists.requests(), Vec::<String>::new());

    // Both lists are served and name nothing: the file is trusted.
    // Each certificate below the root was asked about once, the
    // publisher's first, with a request of five lines.
    let verifier = asking(&here);
    let examination = examine(&verifier, "both lists name nothing");
    assert_eq!(
        examination.trust,
        Trust::Trusted {
            publisher: "Warden Test Listed Publisher".to_owned(),
            route: Route::Embedded
        }
    );
    assert_eq!(
        signer(&examination, Route::Embedded).revocation,
        Revocation::Checked
    );
    assert_eq!(
        lists.requests(),
        [request_for(PUBLISHERS), request_for(AUTHORITYS)]
    );
    // The same check, asked again: it remembers, and asks nobody.
    assert!(
        examine(&verifier, "the same check again")
            .trust
            .is_trusted()
    );
    assert_eq!(lists.requests(), Vec::<String>::new());
    // Windows itself has not kept what it was handed: asked without
    // the lists, it knows no more than before.
    let examination = examine(&never, "a check that asks nobody, afterwards");
    assert_eq!(reason(&examination), Some(Reason::RevocationUnknown));

    // The authority's list names the publisher's certificate. The file
    // is not trusted, the first answer ended it, and the check
    // remembers which answer it was.
    lists.serve(PUBLISHERS, Serves::List(publisher_revoked.clone()));
    let verifier = asking(&here);
    for label in ["the publisher's certificate is on its list", "and again"] {
        let examination = examine(&verifier, label);
        assert_eq!(reason(&examination), Some(Reason::Invalid));
        assert_eq!(
            detail(&examination),
            format!("the certificate of Warden Test Listed Publisher {ON_THE_LIST_NOW}")
        );
    }
    assert_eq!(lists.requests(), [request_for(PUBLISHERS)]);

    // The root's list names the authority's certificate.
    good();
    lists.serve(AUTHORITYS, Serves::List(authority_revoked.clone()));
    let examination = examine(&asking(&here), "the authority's certificate is on its list");
    assert_eq!(reason(&examination), Some(Reason::Invalid));
    assert_eq!(
        detail(&examination),
        format!("the certificate of Warden Test Listed Authority {ON_THE_LIST_NOW}")
    );
    assert_eq!(
        lists.requests(),
        [request_for(PUBLISHERS), request_for(AUTHORITYS)]
    );

    // A list that is another issuer's is no answer about a certificate:
    // the root's list where the authority's is asked for, and the
    // other way round. Each is a genuine list, and names nothing.
    good();
    lists.serve(PUBLISHERS, Serves::List(authority_good.clone()));
    let examination = examine(
        &asking(&here),
        "the root's list for the publisher's certificate",
    );
    assert_eq!(reason(&examination), Some(Reason::RevocationUnknown));
    assert!(
        detail(&examination).contains("what 127.0.0.1 sent is no list for this certificate"),
        "{}",
        detail(&examination)
    );
    assert_eq!(lists.requests(), [request_for(PUBLISHERS)]);
    good();
    lists.serve(AUTHORITYS, Serves::List(publisher_good.clone()));
    let examination = examine(
        &asking(&here),
        "the authority's list for its own certificate",
    );
    assert_eq!(reason(&examination), Some(Reason::RevocationUnknown));
    assert!(
        detail(&examination).contains("what 127.0.0.1 sent is no list for this certificate"),
        "{}",
        detail(&examination)
    );
    assert_eq!(lists.requests().len(), 2);

    // Where the trust list names another computer, or none, nobody is
    // asked: the listener hears nothing.
    good();
    for (computers, says) in [
        (
            format!("revocation_hosts = [\"127.0.0.1:{}\"]", PORT + 1),
            "does not name that computer",
        ),
        (
            "revocation_hosts = [\"lists.example.com\"]".to_owned(),
            "does not name that computer",
        ),
        (String::new(), "names no computer"),
    ] {
        let examination = examine(
            &asking(&computers),
            "a trust list that names another computer, or none",
        );
        assert_eq!(reason(&examination), Some(Reason::RevocationUnknown));
        assert!(
            detail(&examination).contains(says),
            "{}",
            detail(&examination)
        );
        assert_eq!(lists.requests(), Vec::<String>::new());
    }

    // A computer that does not answer as one that has the list. None
    // of it is followed, logged in to or taken, and each is one request.
    let elsewhere = "/elsewhere.crl";
    lists.serve(elsewhere, Serves::List(publisher_good.clone()));
    for (label, answer) in [
        (
            "sends its callers elsewhere",
            format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{PORT}{elsewhere}\r\nContent-Length: 0\r\n\r\n").into_bytes(),
        ),
        (
            "wants its callers to log in",
            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ),
        (
            "has no such list",
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ),
        (
            "does not say how long the list is",
            [b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".as_slice(), publisher_good.as_slice()].concat(),
        ),
        (
            "sends the list in pieces",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec(),
        ),
        (
            "sends something that is no list",
            b"HTTP/1.1 200 OK\r\nContent-Length: 21\r\n\r\n<html>not here</html>".to_vec(),
        ),
        (
            "ends the answer early",
            b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nhalf".to_vec(),
        ),
    ] {
        good();
        lists.serve(PUBLISHERS, Serves::Raw(answer));
        let examination = examine(&asking(&here), label);
        assert_eq!(reason(&examination), Some(Reason::RevocationUnknown), "{label}");
        println!("    {}", detail(&examination));
        let requests = lists.requests();
        assert_eq!(requests, [request_for(PUBLISHERS)], "{label}");
        assert!(
            !requests[0].to_ascii_lowercase().contains("authorization"),
            "{label}"
        );
    }

    // A computer that takes the call and never answers costs the six
    // seconds that a chain has, and no more.
    good();
    lists.serve(PUBLISHERS, Serves::Silence);
    let verifier = asking(&here);
    let began = Instant::now();
    let examination = examine(&verifier, "takes the call and never answers");
    let took = began.elapsed();
    assert_eq!(reason(&examination), Some(Reason::RevocationUnknown));
    assert!(
        detail(&examination).contains("did not answer"),
        "{}",
        detail(&examination)
    );
    assert!(
        took >= Duration::from_secs(5) && took < Duration::from_secs(12),
        "{took:?}"
    );
    assert_eq!(lists.requests(), [request_for(PUBLISHERS)]);
    // The next file of that publisher does not wait again.
    let began = Instant::now();
    let examination = examine(&verifier, "the next file, right after");
    assert_eq!(reason(&examination), Some(Reason::RevocationUnknown));
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(lists.requests(), Vec::<String>::new());

    // And a scan that is stopped while the question is out does not
    // wait for the answer.
    let verifier = asking(&here);
    let stop = Arc::new(AtomicBool::new(false));
    let stopper = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            stop.store(true, Ordering::SeqCst);
        })
    };
    let open = File::open(&file).expect("the file, open as a scan has it");
    let began = Instant::now();
    let examination =
        verifier.examine_open_while(&open, None, false, ByName::AsItself(&file), &|| {
            stop.load(Ordering::SeqCst)
        });
    let took = began.elapsed();
    stopper.join().unwrap();
    println!(
        "a scan that is stopped: {:?} after {took:?}",
        examination.trust
    );
    assert_eq!(reason(&examination), Some(Reason::RevocationUnknown));
    assert!(
        detail(&examination).contains("the scan was stopped"),
        "{}",
        detail(&examination)
    );
    assert!(took < Duration::from_secs(3), "{took:?}");
    assert_eq!(lists.requests(), [request_for(PUBLISHERS)]);

    // After all of it, the lists that name nothing still make the file
    // trusted: nothing that was served before is in the way.
    good();
    assert!(
        examine(&asking(&here), "both lists name nothing, at the end")
            .trust
            .is_trusted()
    );
}

/// Files of Microsoft's that a Windows has, by the two publishers on
/// the trust list.
fn files_of_microsofts() -> Vec<PathBuf> {
    let of = |variable: &str, otherwise: &str| {
        PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| otherwise.into()))
    };
    let windows = of("SystemRoot", "C:\\Windows");
    let programs = of("ProgramFiles", "C:\\Program Files");
    let programs_x86 = of("ProgramFiles(x86)", "C:\\Program Files (x86)");
    vec![
        windows.join("System32").join("ntdll.dll"),
        windows.join("System32").join("kernel32.dll"),
        windows.join("System32").join("cmd.exe"),
        windows.join("System32").join("whoami.exe"),
        windows.join("System32").join("notepad.exe"),
        windows.join("explorer.exe"),
        programs.join("PowerShell").join("7").join("pwsh.exe"),
        programs_x86
            .join("Microsoft")
            .join("Edge")
            .join("Application")
            .join("msedge.exe"),
    ]
}

/// The trust list that is compiled into the program names, for each of
/// its publishers, the computers that may be asked for the lists of
/// that publisher's chain. This holds it against the files that this
/// machine has: every certificate of their chains has to name a list at
/// one of those computers, and no list may call one of them revoked.
///
/// The check asks Microsoft's computers for this, over the network. A
/// machine without a network, or a computer of Microsoft's that does
/// not answer, is no failure: the file is then left as it was, which is
/// what a check does that could not ask. What fails this test is a
/// certificate that names its list somewhere else, or nowhere, and a
/// list that names a certificate.
#[test]
fn files_of_microsofts_are_asked_about_where_the_trust_list_says() {
    let list = || TrustList::builtin().expect("the built-in list");
    let never = Verifier::new(
        list(),
        Options {
            network: Network::Never,
        },
    );
    let asking = Verifier::new(
        list(),
        Options {
            network: Network::AboutListed,
        },
    );
    let (mut listed, mut known, mut cleared, mut unanswered) = (0, 0, 0, 0);
    for path in files_of_microsofts() {
        if !path.exists() {
            println!("{}: not on this machine", path.display());
            continue;
        }
        let by_itself = never.examine(&path, None, false);
        if !matches!(reason(&by_itself), None | Some(Reason::RevocationUnknown)) {
            println!(
                "{}: not a listed publisher's: {:?}",
                path.display(),
                by_itself.trust
            );
            continue;
        }
        listed += 1;
        let began = Instant::now();
        let asked = asking.examine(&path, None, false);
        let took = began.elapsed();
        let chain = asked
            .routes
            .iter()
            .find_map(|report| match &report.found {
                Found::Valid { signer, .. } => Some(
                    signer
                        .chain
                        .iter()
                        .map(|certificate| certificate.subject.clone())
                        .collect::<Vec<_>>()
                        .join(" < "),
                ),
                _ => None,
            })
            .unwrap_or_default();
        match (reason(&by_itself), reason(&asked)) {
            (None, None) => {
                known += 1;
                println!("{}: Windows knew by itself ({chain})", path.display());
            }
            (Some(Reason::RevocationUnknown), None) => {
                cleared += 1;
                println!(
                    "{}: cleared by lists that the check fetched, in {took:?} ({chain})",
                    path.display()
                );
            }
            (_, Some(Reason::RevocationUnknown)) => {
                let why = detail(&asked);
                assert!(
                    !why.contains("does not name that computer"),
                    "{}: a certificate of its chain names a list at a computer that trust/publishers.toml does not name for its publisher. Microsoft has moved a list, and the entry has to follow. {why}",
                    path.display()
                );
                assert!(
                    !why.contains("names no list")
                        && !why.contains("names no computer")
                        && !why.contains("could not be read for the place of its list"),
                    "{}: the check can never find out about this chain. {why}",
                    path.display()
                );
                unanswered += 1;
                println!("{}: no answer in {took:?}: {why} ({chain})", path.display());
            }
            (before, after) => panic!(
                "{}: a list calls a certificate of its chain revoked, or the answer changed for another reason: {before:?} became {after:?}: {:?}",
                path.display(),
                asked.trust
            ),
        }
    }
    println!(
        "{listed} files of listed publishers: {known} that Windows knew about by itself, {cleared} cleared by lists that the check fetched, {unanswered} without an answer"
    );
    if required("WARDEN_REQUIRE_SIGNED_FIXTURES") {
        assert!(
            listed >= 4,
            "only {listed} files of listed publishers were found"
        );
    }
}
