//! One question about one certificate: is it on its issuer's list?
//!
//! Three things are put together here, and each is somebody else's:
//!
//! 1. Where the list is: [read out of the certificate](crate::points),
//!    and held against the computers that the trust list names for the
//!    publisher ([`places_to_ask`]).
//! 2. The list: [fetched](crate::request) with a request that can do
//!    nothing but fetch.
//! 3. Whether the certificate is on it: for [Windows](Judge) to say,
//!    which is handed the list and may ask nobody. It checks that the
//!    issuer signed the list, that the list is in its time, and that it
//!    is a list for this certificate and not one for other kinds of
//!    certificate or of changes only.
//!
//! Nothing here decides what a list means. What comes back from an
//! address is bytes until Windows has called them a list.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::asking::Asked;
use crate::points;
use crate::request::{Fetched, Place, Requests, shorten};
use crate::signature::Certificate;

/// What Windows makes of a list that it is handed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Judged {
    /// The list is the issuer's, for this certificate and in its time,
    /// and the certificate is not on it. With the day on which the
    /// list runs out, where it says one.
    NotRevoked(Option<SystemTime>),
    /// The list is all that, and the certificate is on it.
    Revoked,
    /// What was handed over is no such list. With why.
    NoList(String),
}

/// Says whether a certificate is on a list, without asking anybody.
pub(crate) trait Judge {
    /// Whether `certificate` is on `list`, taken as the list of revoked
    /// certificates that `issuer` keeps for it.
    ///
    /// The judge does not ask whether the key of `issuer` signed the
    /// certificate: on CI's Windows it took an authority of the same
    /// name with another key, with that authority's own list
    /// (`docs/TESTING.md`, "What Windows asks about a certificate,
    /// tried"). Whoever calls this hands over the certificate that
    /// stands above `certificate` in a chain which Windows built and
    /// found to hold, and nothing else.
    fn judged(&self, certificate: &Certificate, issuer: &Certificate, list: &[u8]) -> Judged;
}

/// Asks at the places that `certificate` names for its list, where
/// `computers` allows, and has `judge` say what the list says of it.
///
/// The places are asked in the certificate's order, each with an even
/// share of the `limit` that is left, until one of them has a list
/// that the judge takes.
pub(crate) fn ask(
    requests: &Requests,
    judge: &dyn Judge,
    certificate: &Certificate,
    issuer: &Certificate,
    computers: &[String],
    limit: Duration,
    stopped: &dyn Fn() -> bool,
) -> Asked {
    let addresses = match points::lists_of(&certificate.encoded.0) {
        Ok(addresses) => addresses,
        Err(why) => return Asked::NothingToAsk(why),
    };
    let places = match places_to_ask(&addresses, computers) {
        Ok(places) => places,
        Err(why) => return Asked::NothingToAsk(why),
    };
    let began = Instant::now();
    let mut last = String::new();
    for (index, place) in places.iter().enumerate() {
        let left = limit.saturating_sub(began.elapsed());
        if left.is_zero() {
            break;
        }
        let share = left / (places.len() - index) as u32;
        match requests.fetch(place, share, stopped) {
            Fetched::Bytes(list) => match judge.judged(certificate, issuer, &list) {
                Judged::NotRevoked(until) => return Asked::NotRevoked(until),
                Judged::Revoked => return Asked::Revoked,
                // Perhaps the next place has the list.
                Judged::NoList(why) => {
                    last = format!(
                        "what {} sent is no list for this certificate: {why}",
                        place.computer
                    );
                }
            },
            Fetched::NoAnswer(why) => last = why,
            // No request was made at this place. If none was made for
            // this question at all, nobody was asked, and that is
            // nobody's answer. If an earlier place was asked and came
            // to nothing, that is what the question came to: it is
            // remembered, and counted where it waited, like any other.
            Fetched::NotNow(why) if last.is_empty() => return Asked::NotNow(why),
            Fetched::NotNow(_) => break,
            Fetched::Stopped => return Asked::Stopped,
        }
    }
    if last.is_empty() {
        last = "the time for the question was over before anybody was asked".to_owned();
    }
    Asked::NoAnswer(last)
}

/// A day as Windows counts one: in ten-millionths of a second since the
/// first day of 1601. A count of nothing is no day, which is how a list
/// reads that names none.
// Windows' side calls this, and the tests on every system.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn day_of(count: u64) -> Option<SystemTime> {
    /// From the first day of 1601 to the first day of 1970.
    const TO_1970: u64 = 116_444_736_000_000_000;
    const IN_A_SECOND: u64 = 10_000_000;
    if count == 0 {
        return None;
    }
    let length =
        |count: u64| Duration::new(count / IN_A_SECOND, (count % IN_A_SECOND) as u32 * 100);
    Some(match count.checked_sub(TO_1970) {
        Some(after) => UNIX_EPOCH
            .checked_add(length(after))
            // Later than this system can say: far enough.
            .unwrap_or(UNIX_EPOCH + Duration::from_secs(u64::from(u32::MAX))),
        // Before 1970, which is over on every computer.
        None => UNIX_EPOCH
            .checked_sub(length(TO_1970 - count))
            .unwrap_or(UNIX_EPOCH),
    })
}

/// The places where a certificate's list may be asked for: of the
/// addresses that the certificate names, those that are read as an
/// address for plain HTTP at a computer that the publisher's entry on
/// the trust list names, in the certificate's order.
///
/// An entry names a computer by its full name, with a colon and a port
/// where the port is not 80. A name is compared whole, with no regard
/// for upper and lower case, and nothing stands for "any". An address
/// elsewhere is passed over: nobody is asked there, and the others are
/// none the worse for it.
///
/// What comes back is what a request is made with: the address is read
/// once, here, and the computer and the port of a place are the
/// entry's.
///
/// # Errors
///
/// If no place is left, with why not, for a person to read.
pub(crate) fn places_to_ask(
    addresses: &[String],
    computers: &[String],
) -> Result<Vec<Place>, String> {
    if computers.is_empty() {
        return Err(
            "the trust list names no computer that may be asked about this publisher's certificates"
                .to_owned(),
        );
    }
    if addresses.is_empty() {
        return Err(
            "the certificate names no list of revoked certificates, and nothing else is asked for"
                .to_owned(),
        );
    }
    let mut places = Vec::new();
    let mut first_refusal = None;
    for address in addresses {
        let place = match Place::read(address) {
            Ok(place) => place,
            Err(why) => {
                first_refusal.get_or_insert(why);
                continue;
            }
        };
        let named = computers.iter().find_map(|entry| {
            let (name, port) = match entry.split_once(':') {
                Some((name, port)) => (name, port.parse().ok()?),
                None => (entry.as_str(), 80),
            };
            (place.port == port && place.computer.eq_ignore_ascii_case(name)).then_some(name)
        });
        match named {
            Some(name) => places.push(Place {
                computer: name.to_owned(),
                ..place
            }),
            None => {
                first_refusal.get_or_insert(format!(
                    "the certificate names {}, and the trust list does not name that computer for this publisher",
                    shorten(address)
                ));
            }
        }
    }
    if places.is_empty() {
        return Err(
            first_refusal.unwrap_or_else(|| "the certificate names no place to ask".to_owned())
        );
    }
    Ok(places)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io;
    use std::net::{SocketAddr, TcpStream};
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::points::tests::{SIGNER, decoded};
    use crate::request::Network;
    use crate::request::tests::Listener;
    use crate::signature::Encoded;

    /// A judge that says what it is told to, and keeps what it was
    /// handed.
    struct Says {
        says: Judged,
        handed: Mutex<Vec<(String, String, Vec<u8>)>>,
    }

    impl Says {
        fn that(says: Judged) -> Self {
            Self {
                says,
                handed: Mutex::new(Vec::new()),
            }
        }
    }

    impl Judge for Says {
        fn judged(&self, certificate: &Certificate, issuer: &Certificate, list: &[u8]) -> Judged {
            self.handed.lock().unwrap().push((
                certificate.subject.clone(),
                issuer.subject.clone(),
                list.to_vec(),
            ));
            self.says.clone()
        }
    }

    fn named(subject: &str, encoded: Vec<u8>) -> Certificate {
        Certificate {
            subject: subject.to_owned(),
            sha256: subject.to_owned(),
            encoded: Encoded(encoded),
        }
    }

    /// A certificate that names these addresses for its list, as the
    /// reader of certificates reads one: the plain fields empty, and
    /// one pointer for each address.
    fn certificate_that_names(addresses: &[String]) -> Certificate {
        fn value(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut value = vec![tag];
            match content.len() {
                length @ 0..=0x7F => value.push(length as u8),
                length @ 0x80..=0xFF => value.extend([0x81, length as u8]),
                length => value.extend([0x82, (length >> 8) as u8, length as u8]),
            }
            value.extend_from_slice(content);
            value
        }
        let pointers: Vec<u8> = addresses
            .iter()
            .flat_map(|address| {
                value(
                    0x30,
                    &value(0xA0, &value(0xA0, &value(0x86, address.as_bytes()))),
                )
            })
            .collect();
        let addition = value(
            0x30,
            &[
                value(0x06, &[0x55, 0x1D, 0x1F]),
                value(0x04, &value(0x30, &pointers)),
            ]
            .concat(),
        );
        let mut signed = [
            value(0xA0, &value(0x02, &[2])),
            value(0x02, &[1]),
            value(0x30, &[]),
            value(0x30, &[]),
            value(0x30, &[]),
            value(0x30, &[]),
            value(0x30, &[]),
        ]
        .concat();
        signed.extend(value(0xA3, &value(0x30, &addition)));
        named(
            "signer",
            value(
                0x30,
                &[value(0x30, &signed), value(0x30, &[]), value(0x03, &[0])].concat(),
            ),
        )
    }

    fn issuer() -> Certificate {
        named("authority", Vec::new())
    }

    fn never() -> bool {
        false
    }

    const LIST: &[u8] = b"these bytes stand in for a list of revoked certificates";
    const A_SECOND: Duration = Duration::from_secs(1);

    fn at(listener: &Listener, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", listener.port)
    }

    fn the_computer_of(listener: &Listener) -> Vec<String> {
        vec![format!("127.0.0.1:{}", listener.port)]
    }

    #[test]
    fn the_list_is_fetched_where_the_certificate_says_and_the_judge_is_handed_it() {
        let listener = Listener::that_serves(LIST);
        let certificate = certificate_that_names(&[at(&listener, "/lists/authority.crl")]);
        let day = SystemTime::UNIX_EPOCH + Duration::from_secs(1_900_000_000);
        for (says, asked) in [
            (Judged::NotRevoked(Some(day)), Asked::NotRevoked(Some(day))),
            (Judged::NotRevoked(None), Asked::NotRevoked(None)),
            (Judged::Revoked, Asked::Revoked),
        ] {
            let judge = Says::that(says);
            let came = ask(
                &Requests::new(),
                &judge,
                &certificate,
                &issuer(),
                &the_computer_of(&listener),
                A_SECOND * 5,
                &never,
            );
            assert_eq!(came, asked);
            // The certificate, the one above it, and the bytes as they
            // came.
            assert_eq!(
                *judge.handed.lock().unwrap(),
                [("signer".to_owned(), "authority".to_owned(), LIST.to_vec())]
            );
        }
        assert!(
            listener.requests.lock().unwrap()[0]
                .starts_with("GET /lists/authority.crl HTTP/1.1\r\n")
        );
    }

    #[test]
    fn what_a_computer_sent_is_no_answer_until_the_judge_calls_it_a_list() {
        let listener = Listener::that_serves(b"anything at all");
        let certificate = certificate_that_names(&[at(&listener, "/a.crl")]);
        let judge = Says::that(Judged::NoList(
            "it is not signed by this certificate's issuer".to_owned(),
        ));
        let came = ask(
            &Requests::new(),
            &judge,
            &certificate,
            &issuer(),
            &the_computer_of(&listener),
            A_SECOND * 5,
            &never,
        );
        assert_eq!(
            came,
            Asked::NoAnswer(
                "what 127.0.0.1 sent is no list for this certificate: it is not signed by this certificate's issuer"
                    .to_owned()
            )
        );
    }

    #[test]
    fn nobody_is_asked_at_a_computer_that_the_list_does_not_name() {
        let listener = Listener::that_serves(LIST);
        let certificate = certificate_that_names(&[at(&listener, "/a.crl")]);
        let judge = Says::that(Judged::NotRevoked(None));
        for computers in [
            Vec::new(),
            vec!["lists.example.com".to_owned()],
            // The same computer at another port.
            vec![format!(
                "127.0.0.1:{}",
                listener.port.wrapping_add(1).max(1)
            )],
            vec!["127.0.0.1".to_owned()],
        ] {
            let came = ask(
                &Requests::new(),
                &judge,
                &certificate,
                &issuer(),
                &computers,
                A_SECOND * 5,
                &never,
            );
            assert!(matches!(came, Asked::NothingToAsk(_)), "{came:?}");
        }
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(listener.calls.load(Ordering::SeqCst), 0);
        assert!(judge.handed.lock().unwrap().is_empty());
    }

    #[test]
    fn a_certificate_that_names_no_list_or_cannot_be_read_has_nothing_to_ask() {
        let judge = Says::that(Judged::NotRevoked(None));
        let computers = vec!["lists.warden-test.example".to_owned()];
        for (certificate, why) in [
            (
                certificate_that_names(&[]),
                "names no list of revoked certificates",
            ),
            (
                named("signer", b"not a certificate".to_vec()),
                "could not be read",
            ),
            // A certificate out of a chain that a test wrote down by
            // its names has no bytes.
            (named("signer", Vec::new()), "could not be read"),
        ] {
            match ask(
                &Requests::new(),
                &judge,
                &certificate,
                &issuer(),
                &computers,
                A_SECOND,
                &never,
            ) {
                Asked::NothingToAsk(said) => assert!(said.contains(why), "{said}"),
                other => panic!("{other:?}"),
            }
        }
    }

    /// A network in which every name leads to one listener of this
    /// computer. It keeps the names that were looked up.
    pub(crate) struct LeadsTo {
        port: u16,
        pub looked_up: Mutex<Vec<(String, u16)>>,
    }

    impl LeadsTo {
        pub(crate) fn the_listener_at(port: u16) -> Self {
            Self {
                port,
                looked_up: Mutex::new(Vec::new()),
            }
        }
    }

    impl Network for LeadsTo {
        fn look_up(&self, computer: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
            self.looked_up
                .lock()
                .unwrap()
                .push((computer.to_owned(), port));
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], self.port))])
        }

        fn connect(&self, to: SocketAddr, within: Duration) -> io::Result<TcpStream> {
            TcpStream::connect_timeout(&to, within)
        }
    }

    #[test]
    fn a_real_certificate_is_asked_about_where_it_says() {
        // A certificate that OpenSSL made, which names
        // http://lists.warden-test.example/full.crl. The name is looked
        // up at the usual port, and the request is for that path at
        // that name.
        let listener = Listener::that_serves(LIST);
        let network = Arc::new(LeadsTo::the_listener_at(listener.port));
        let certificate = named("signer", decoded(SIGNER));
        let judge = Says::that(Judged::NotRevoked(None));
        let came = ask(
            &Requests::over(network.clone()),
            &judge,
            &certificate,
            &issuer(),
            &["lists.warden-test.example".to_owned()],
            A_SECOND * 5,
            &never,
        );
        assert_eq!(came, Asked::NotRevoked(None));
        assert_eq!(
            *network.looked_up.lock().unwrap(),
            [("lists.warden-test.example".to_owned(), 80)]
        );
        let requests = listener.requests.lock().unwrap();
        assert!(
            requests[0]
                .starts_with("GET /full.crl HTTP/1.1\r\nHost: lists.warden-test.example\r\n"),
            "{requests:?}"
        );
        assert_eq!(judge.handed.lock().unwrap()[0].2, LIST);

        // And with a list that names another computer, no name is
        // looked up at all.
        let came = ask(
            &Requests::over(network.clone()),
            &judge,
            &certificate,
            &issuer(),
            &["lists.warden-test.example.org".to_owned()],
            A_SECOND * 5,
            &never,
        );
        assert!(matches!(came, Asked::NothingToAsk(_)), "{came:?}");
        assert_eq!(network.looked_up.lock().unwrap().len(), 1);
    }

    #[test]
    fn of_two_places_the_second_is_asked_when_the_first_has_no_list() {
        // The first says that it has none, the second serves it.
        let first =
            Listener::that_sends(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec());
        let second = Listener::that_serves(LIST);
        let certificate = certificate_that_names(&[at(&first, "/a.crl"), at(&second, "/b.crl")]);
        let computers = vec![
            format!("127.0.0.1:{}", first.port),
            format!("127.0.0.1:{}", second.port),
        ];
        let judge = Says::that(Judged::NotRevoked(None));
        let came = ask(
            &Requests::new(),
            &judge,
            &certificate,
            &issuer(),
            &computers,
            A_SECOND * 5,
            &never,
        );
        assert_eq!(came, Asked::NotRevoked(None));
        assert_eq!(first.calls.load(Ordering::SeqCst), 1);
        assert_eq!(second.calls.load(Ordering::SeqCst), 1);

        // And where the list names only the second, the first is not
        // called at all.
        let judge = Says::that(Judged::NotRevoked(None));
        let came = ask(
            &Requests::new(),
            &judge,
            &certificate,
            &issuer(),
            &computers[1..],
            A_SECOND * 5,
            &never,
        );
        assert_eq!(came, Asked::NotRevoked(None));
        assert_eq!(first.calls.load(Ordering::SeqCst), 1);
        assert_eq!(second.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_place_that_does_not_answer_leaves_time_for_the_next() {
        let silent = Listener::that(Box::new(|stream, _| {
            std::thread::sleep(Duration::from_secs(30));
            drop(stream);
        }));
        let good = Listener::that_serves(LIST);
        let certificate = certificate_that_names(&[at(&silent, "/a.crl"), at(&good, "/b.crl")]);
        let computers = vec![
            format!("127.0.0.1:{}", silent.port),
            format!("127.0.0.1:{}", good.port),
        ];
        let judge = Says::that(Judged::NotRevoked(None));
        let began = Instant::now();
        let came = ask(
            &Requests::new(),
            &judge,
            &certificate,
            &issuer(),
            &computers,
            A_SECOND * 2,
            &never,
        );
        // The first got half of the time, and its request had ended
        // when the second place's turn came.
        assert_eq!(came, Asked::NotRevoked(None));
        let took = began.elapsed();
        assert!(took >= A_SECOND && took < A_SECOND * 4, "{took:?}");
    }

    /// A network in which the look-up of one name does not come back
    /// until the test says so, and every other name leads to one
    /// listener of this computer.
    struct HangsAt {
        name: &'static str,
        port: u16,
        let_go: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl Network for HangsAt {
        fn look_up(&self, computer: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
            if computer == self.name {
                let _ = self.let_go.lock().unwrap().recv();
                return Err(io::Error::other("the test is over"));
            }
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], self.port))])
        }

        fn connect(&self, to: SocketAddr, within: Duration) -> io::Result<TcpStream> {
            TcpStream::connect_timeout(&to, within)
        }
    }

    #[test]
    fn a_place_whose_name_is_never_found_is_what_the_question_came_to() {
        // Two places. The look-up of the first one's name does not come
        // back, so the second is not asked while it is out. The
        // question was asked all the same, at the first, and what came
        // of that is its answer: something to remember, and no "nobody
        // was asked".
        let good = Listener::that_serves(LIST);
        let (let_go, held) = std::sync::mpsc::channel();
        let network = Arc::new(HangsAt {
            name: "lost.example.com",
            port: good.port,
            let_go: Mutex::new(held),
        });
        let certificate = certificate_that_names(&[
            "http://lost.example.com/a.crl".to_owned(),
            "http://lists.example.com/b.crl".to_owned(),
        ]);
        let computers = vec![
            "lost.example.com".to_owned(),
            "lists.example.com".to_owned(),
        ];
        let judge = Says::that(Judged::NotRevoked(None));
        let requests = Requests::over(network);
        let came = ask(
            &requests,
            &judge,
            &certificate,
            &issuer(),
            &computers,
            A_SECOND,
            &never,
        );
        match came {
            Asked::NoAnswer(why) => assert!(
                why.contains("lost.example.com did not answer within"),
                "{why}"
            ),
            other => panic!("{other:?}"),
        }
        assert_eq!(good.calls.load(Ordering::SeqCst), 0);

        // The next question finds that look-up still out, and no
        // request of its own was made: that one is nobody's answer.
        let other = certificate_that_names(&["http://lists.example.com/b.crl".to_owned()]);
        let came = ask(
            &requests,
            &judge,
            &other,
            &issuer(),
            &computers,
            A_SECOND,
            &never,
        );
        assert!(matches!(came, Asked::NotNow(_)), "{came:?}");
        drop(let_go);
    }

    #[test]
    fn a_question_whose_scan_is_stopped_is_stopped() {
        let silent = Listener::that(Box::new(|stream, _| {
            std::thread::sleep(Duration::from_secs(30));
            drop(stream);
        }));
        let certificate = certificate_that_names(&[at(&silent, "/a.crl")]);
        let judge = Says::that(Judged::NotRevoked(None));
        let began = Instant::now();
        let stop_after = Duration::from_millis(300);
        let came = ask(
            &Requests::new(),
            &judge,
            &certificate,
            &issuer(),
            &the_computer_of(&silent),
            A_SECOND * 5,
            &|| began.elapsed() >= stop_after,
        );
        assert_eq!(came, Asked::Stopped);
        assert!(began.elapsed() < A_SECOND * 2);
    }

    fn texts(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|text| (*text).to_owned()).collect()
    }

    #[test]
    fn a_day_as_windows_counts_one() {
        assert_eq!(day_of(0), None);
        assert_eq!(day_of(116_444_736_000_000_000), Some(UNIX_EPOCH));
        // The first day of December 2126, which is when the lists of
        // the tests run out.
        assert_eq!(
            day_of(116_444_736_000_000_000 + 4_951_756_800 * 10_000_000),
            Some(UNIX_EPOCH + Duration::from_secs(4_951_756_800))
        );
        assert_eq!(
            day_of(116_444_736_000_000_000 + 15_000_000 + 1),
            Some(UNIX_EPOCH + Duration::new(1, 500_000_100))
        );
        // A day before 1970 is a day that is over.
        let early = day_of(1).expect("a day");
        assert!(early <= UNIX_EPOCH, "{early:?}");
    }

    #[test]
    fn a_list_is_asked_for_only_at_a_computer_that_the_entry_names() {
        let list = texts(&["www.example.test", "lists.example.test"]);
        let places = places_to_ask(
            &texts(&[
                "http://www.example.test/a.crl",
                // Upper and lower case are one name, and the place has
                // the entry's.
                "http://LISTS.Example.TEST/b.crl",
            ]),
            &list,
        )
        .unwrap();
        assert_eq!(
            places
                .iter()
                .map(|place| (place.computer.as_str(), place.port, place.path.as_str()))
                .collect::<Vec<_>>(),
            [
                ("www.example.test", 80, "/a.crl"),
                ("lists.example.test", 80, "/b.crl")
            ]
        );

        // An address elsewhere is passed over, and the one that the
        // list names is asked at.
        let places = places_to_ask(
            &texts(&[
                "http://lists.example.org/a.crl",
                "ldap://www.example.test/cn=a",
                "http://www.example.test/a.crl",
            ]),
            &list,
        )
        .unwrap();
        assert_eq!(places.len(), 1);
        assert_eq!(places[0].text, "http://www.example.test/a.crl");

        // A name is compared whole: no part of one, and nothing that
        // ends in one.
        for computer in [
            "example.test",
            "evil-www.example.test",
            "www.example.test.evil.example",
            "www.example.tes",
            "www",
        ] {
            let why =
                places_to_ask(&texts(&[&format!("http://{computer}/a.crl")]), &list).unwrap_err();
            assert!(
                why.contains(computer) && why.contains("does not name that computer"),
                "{computer}: {why}"
            );
        }
    }

    #[test]
    fn an_entry_without_a_port_means_the_usual_one_and_no_other() {
        let list = texts(&["www.example.test", "127.0.0.1:47913"]);
        assert!(places_to_ask(&texts(&["http://www.example.test/a.crl"]), &list).is_ok());
        assert!(places_to_ask(&texts(&["http://www.example.test:80/a.crl"]), &list).is_ok());
        assert!(places_to_ask(&texts(&["http://www.example.test:8080/a.crl"]), &list).is_err());

        let places = places_to_ask(&texts(&["http://127.0.0.1:47913/a.crl"]), &list).unwrap();
        assert_eq!(
            (places[0].computer.as_str(), places[0].port),
            ("127.0.0.1", 47913)
        );
        assert!(places_to_ask(&texts(&["http://127.0.0.1:47914/a.crl"]), &list).is_err());
        assert!(places_to_ask(&texts(&["http://127.0.0.1/a.crl"]), &list).is_err());
    }

    #[test]
    fn nothing_but_an_address_for_plain_http_without_a_login_is_asked_at() {
        let list = texts(&["www.example.test"]);
        for (address, why) in [
            (
                "https://www.example.test/a.crl",
                "no address for plain HTTP",
            ),
            ("ldap://www.example.test/cn=a", "no address for plain HTTP"),
            (
                "http://somebody:secret@www.example.test/a.crl",
                "a name or a password",
            ),
            ("http://www.example.test/a\r\nb.crl", "no printable ASCII"),
            ("not an address", "no printable ASCII"),
        ] {
            let error = places_to_ask(&texts(&[address]), &list).unwrap_err();
            assert!(error.contains(why), "{address}: {error}");
        }
    }

    #[test]
    fn an_entry_that_names_no_computer_lets_nobody_be_asked() {
        let why = places_to_ask(&texts(&["http://www.example.test/a.crl"]), &[]).unwrap_err();
        assert!(why.contains("names no computer"), "{why}");
        // And a certificate that names no address has nobody to ask.
        let why = places_to_ask(&[], &texts(&["www.example.test"])).unwrap_err();
        assert!(
            why.contains("names no list of revoked certificates"),
            "{why}"
        );
    }

    #[test]
    fn an_address_in_a_sentence_is_cut_short_and_harmless() {
        let long = format!("http://elsewhere.example.test/{}", "a".repeat(500));
        let why = places_to_ask(&texts(&[&long]), &texts(&["www.example.test"])).unwrap_err();
        assert!(why.chars().count() < 300, "{}", why.chars().count());
        let why = places_to_ask(
            &texts(&["http://www.example.test/\u{7}\u{1b}[2J"]),
            &texts(&["www.example.test"]),
        )
        .unwrap_err();
        assert!(!why.contains('\u{7}') && !why.contains('\u{1b}'), "{why:?}");
    }
}
