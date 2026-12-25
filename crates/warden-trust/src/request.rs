//! One plain request for a list of revoked certificates.
//!
//! A check that asks [about listed signers](crate::Network) fetches the
//! list that a certificate's issuer keeps, and has Windows judge it.
//! Windows has a fetcher of its own, and the check does not use it: on
//! CI's Windows that fetcher followed an address that sent it elsewhere,
//! offered to log in where it was sent back to the computer itself, and
//! went on reading from an address long after its caller had its
//! answer (`docs/TESTING.md`, "What Windows asks about a certificate,
//! tried"). An address for such a list is one for plain HTTP, so
//! whoever sits between the computer and the authority can be the one
//! that answers.
//!
//! So the request is made here, and it can do nothing but this:
//!
//! - **One `GET`**, over TCP, to the computer and for the path that the
//!   address names. What is sent is five lines that say nothing about
//!   the program or the computer.
//! - **Nothing is followed.** An answer that is not "200" is no answer,
//!   wherever it says to go.
//! - **Nobody is logged in to.** There is no code here that could.
//! - **A bound on everything**: the address's length, the answer's head
//!   in bytes and in lines, the list's size, which the answer has to
//!   say beforehand, and the time for all of it together.
//! - **It can be given up.** The request runs on a thread of its own.
//!   Whoever waits for it stops waiting when its scan is stopped or the
//!   time is over, and the thread ends by itself soon after. One thing
//!   has no limit, the system's look-up of a name, so there is one such
//!   thread at a time: while one is still out, no other request is
//!   made.
//!
//! What comes back is bytes. Whether they are a list, whose, for which
//! certificates and in its time, is for Windows to say.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

/// The largest list that is taken, in bytes. The lists of the
/// authorities on the trust list have about a thousand.
pub(crate) const LARGEST_LIST: usize = 1024 * 1024;

/// The most bytes that the head of an answer may have.
const LARGEST_HEAD: usize = 8 * 1024;

/// The most lines that the head of an answer may have.
const MOST_LINES: usize = 64;

/// The longest address that is read.
const LONGEST_ADDRESS: usize = 2_048;

/// The most addresses of one name that are tried.
const MOST_ADDRESSES: usize = 8;

/// How long a wait lasts before whoever waits looks whether to go on.
const SLICE: Duration = Duration::from_millis(100);

/// How long a request that was given up after its name was found is
/// waited for to end. A system may let a wait for bytes run a little
/// longer than it was told to.
const LINGER: Duration = Duration::from_secs(1);

/// Where a list is: an address as a certificate writes it, read
/// strictly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    /// As it stands in the certificate.
    pub text: String,
    /// The computer's name, in lower case.
    pub computer: String,
    /// The port: 80 where the address names none.
    pub port: u16,
    /// What is asked of the computer: everything from the first slash
    /// after its name, as it is written.
    pub path: String,
}

impl Place {
    /// Reads an address. It has to be one for plain HTTP, of printable
    /// ASCII from end to end, with a computer's name of letters,
    /// digits, hyphens and dots, a port in digits if it names one, and
    /// nothing else before the path: no name and no password.
    ///
    /// A character that is not printable ASCII is refused and not
    /// passed on in another form: the path is sent as it is written,
    /// and a line break in it would be a line of the request that the
    /// certificate wrote.
    ///
    /// # Errors
    ///
    /// With what is wrong with it, for a person to read.
    pub(crate) fn read(text: &str) -> Result<Self, String> {
        let shown = shorten(text);
        if text.len() > LONGEST_ADDRESS {
            return Err(format!(
                "the address {shown} is longer than {LONGEST_ADDRESS} characters"
            ));
        }
        if !text.bytes().all(|byte| (0x21..=0x7E).contains(&byte)) {
            return Err(format!(
                "the address {shown} has a character in it that is no printable ASCII"
            ));
        }
        let scheme = "http://";
        let Some(rest) = text
            .get(..scheme.len())
            .filter(|start| start.eq_ignore_ascii_case(scheme))
            .map(|_| &text[scheme.len()..])
        else {
            return Err(format!(
                "{shown} is no address for plain HTTP, and nothing else is called"
            ));
        };
        let (authority, path) = match rest.find('/') {
            Some(at) => rest.split_at(at),
            None => (rest, "/"),
        };
        if authority.contains('@') {
            return Err(format!(
                "the address {shown} has a name or a password in it"
            ));
        }
        if path.contains('#') {
            return Err(format!(
                "the address {shown} has a part after a # in it, which no request sends"
            ));
        }
        let (name, port) = match authority.split_once(':') {
            Some((name, port)) => {
                let digits = !port.is_empty()
                    && port.len() <= 5
                    && !port.starts_with('0')
                    && port.bytes().all(|byte| byte.is_ascii_digit());
                match port.parse::<u16>() {
                    Ok(port) if digits => (name, port),
                    _ => {
                        return Err(format!("the address {shown} has a port that is no port"));
                    }
                }
            }
            None => (authority, 80),
        };
        let parts_are_names = name.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
        if name.is_empty() || name.len() > 253 || !parts_are_names {
            return Err(format!(
                "the address {shown} names no computer in a way that is read here"
            ));
        }
        Ok(Self {
            text: text.to_owned(),
            computer: name.to_ascii_lowercase(),
            port,
            path: path.to_owned(),
        })
    }

    /// The computer as a request names it: with its port where that is
    /// not the usual one.
    fn host(&self) -> String {
        if self.port == 80 {
            self.computer.clone()
        } else {
            format!("{}:{}", self.computer, self.port)
        }
    }
}

/// An address, or anything else that came from outside, for a
/// sentence: cut short, and without what a terminal would act on.
pub(crate) fn shorten(text: &str) -> String {
    let mut short: String = text
        .chars()
        .take(120)
        .map(|character| {
            if character.is_ascii_graphic() || character == ' ' {
                character
            } else {
                '?'
            }
        })
        .collect();
    if text.chars().count() > 120 {
        short.push('…');
    }
    short
}

/// What a request needs of the network. Everything else in it is
/// arithmetic on bytes.
pub(crate) trait Network: Send + Sync + 'static {
    /// The addresses that a computer's name leads to. This may take as
    /// long as it likes: it is called on a thread that can be given up.
    ///
    /// # Errors
    ///
    /// If the name leads nowhere.
    fn look_up(&self, computer: &str, port: u16) -> io::Result<Vec<SocketAddr>>;

    /// A connection to `to`, made within `within` or not at all.
    ///
    /// # Errors
    ///
    /// If nothing answers there in that time.
    fn connect(&self, to: SocketAddr, within: Duration) -> io::Result<TcpStream>;
}

/// The network as the system has it: its own look-up of names, which
/// is not trusted and need not be, and a connection without a proxy.
pub(crate) struct Direct;

impl Network for Direct {
    fn look_up(&self, computer: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        (computer, port).to_socket_addrs().map(Iterator::collect)
    }

    fn connect(&self, to: SocketAddr, within: Duration) -> io::Result<TcpStream> {
        TcpStream::connect_timeout(&to, within)
    }
}

/// What came of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fetched {
    /// What the computer sent as the list: as many bytes as it had said.
    Bytes(Vec<u8>),
    /// Nothing that can be used came, in the time or at all. With why.
    NoAnswer(String),
    /// No request was made, because an earlier one that was given up
    /// has not ended. That says nothing about this address.
    NotNow(String),
    /// Whoever asked was stopped while the request was out.
    Stopped,
}

/// Makes requests, one at a time.
pub(crate) struct Requests {
    network: Arc<dyn Network>,
    out: Arc<Out>,
}

/// What is known of the request whose thread is out.
#[derive(Default)]
struct Out {
    /// Whether one is.
    there: AtomicBool,
    /// Whether it is past the look-up of its name. All that it does
    /// from there on has a limit, so it ends, and can be waited for.
    name_found: AtomicBool,
}

impl std::fmt::Debug for Requests {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Requests")
            .field("out", &self.out.there.load(Ordering::SeqCst))
            .finish()
    }
}

/// Says that a request's thread has ended, also when it ends by a
/// fault.
struct Ended(Arc<Out>);

impl Drop for Ended {
    fn drop(&mut self) {
        // In this order: nobody who finds no request out finds a name
        // that was found for the one before.
        self.0.name_found.store(false, Ordering::SeqCst);
        self.0.there.store(false, Ordering::SeqCst);
    }
}

impl Requests {
    /// Over the network as the system has it.
    pub(crate) fn new() -> Self {
        Self::over(Arc::new(Direct))
    }

    /// Over a network that it is handed.
    pub(crate) fn over(network: Arc<dyn Network>) -> Self {
        Self {
            network,
            out: Arc::default(),
        }
    }

    /// Asks the computer at `place` for what is there, and waits for it
    /// for `limit` at most, and no longer than until `stopped` says
    /// yes.
    pub(crate) fn fetch(
        &self,
        place: &Place,
        limit: Duration,
        stopped: &dyn Fn() -> bool,
    ) -> Fetched {
        if stopped() {
            return Fetched::Stopped;
        }
        let deadline = Instant::now() + limit;
        // One request at a time. One that was given up can still be
        // out. If it is past the look-up of its name, it ends soon, and
        // is waited for inside this request's own limit. A look-up has
        // no limit: while one is out, nobody waits and no request is
        // made.
        while self.out.there.swap(true, Ordering::SeqCst) {
            let left = deadline.saturating_duration_since(Instant::now());
            if !self.out.name_found.load(Ordering::SeqCst) || left.is_zero() {
                return Fetched::NotNow(
                    "a request that was given up has not ended yet, and no other is made meanwhile"
                        .to_owned(),
                );
            }
            std::thread::sleep(left.min(SLICE / 4));
            if stopped() {
                return Fetched::Stopped;
            }
        }
        let ended = Ended(Arc::clone(&self.out));
        let given_up = Arc::new(AtomicBool::new(false));
        let (answer, answered) = mpsc::channel();
        let started = {
            let (network, place, given_up, out) = (
                Arc::clone(&self.network),
                place.clone(),
                Arc::clone(&given_up),
                Arc::clone(&self.out),
            );
            std::thread::Builder::new()
                .name("warden-list-request".to_owned())
                .spawn(move || {
                    let ended = ended;
                    let came = request(&*network, &place, deadline, &given_up, &out.name_found);
                    // First "ended", then the answer: whoever gets the
                    // answer may ask again at once.
                    drop(ended);
                    let _ = answer.send(came);
                })
        };
        if started.is_err() {
            // The closure was dropped with `ended` in it.
            return Fetched::NoAnswer("no thread could be started for the request".to_owned());
        }
        loop {
            match answered.recv_timeout(SLICE) {
                Ok(Ok(bytes)) => return Fetched::Bytes(bytes),
                Ok(Err(why)) => return Fetched::NoAnswer(why),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Fetched::NoAnswer("the request ended without a result".to_owned());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            if stopped() {
                given_up.store(true, Ordering::SeqCst);
                return Fetched::Stopped;
            }
            // The thread keeps to the limit in all that has one. What
            // has none is given up here, a moment after.
            if Instant::now() >= deadline + SLICE {
                given_up.store(true, Ordering::SeqCst);
                // Once the name is found, all that the thread does has
                // a limit, so it ends within a moment of being given
                // up. It is waited for that moment: whoever asks next,
                // at another place, then finds no request out. The
                // look-up of a name has no limit, and is not waited
                // for.
                if self.out.name_found.load(Ordering::SeqCst) {
                    let _ = answered.recv_timeout(LINGER);
                }
                return Fetched::NoAnswer(format!(
                    "{} did not answer within {}",
                    place.host(),
                    in_words(limit)
                ));
            }
        }
    }
}

/// A limit for a sentence.
fn in_words(limit: Duration) -> String {
    match limit.as_millis() {
        1_000 => "a second".to_owned(),
        millis if millis % 1_000 == 0 => format!("{} seconds", millis / 1_000),
        millis => format!("{millis} thousandths of a second"),
    }
}

/// The request itself, on its own thread. What the computer sent as the
/// list, or why there is none.
fn request(
    network: &dyn Network,
    place: &Place,
    deadline: Instant,
    given_up: &AtomicBool,
    name_found: &AtomicBool,
) -> Result<Vec<u8>, String> {
    let host = place.host();
    let left = || deadline.saturating_duration_since(Instant::now());
    let over = |doing: &str| -> Result<(), String> {
        if given_up.load(Ordering::SeqCst) {
            Err("the request was given up".to_owned())
        } else if left().is_zero() {
            Err(format!("{host} did not {doing} in time"))
        } else {
            Ok(())
        }
    };

    let addresses = network
        .look_up(&place.computer, place.port)
        .map_err(|error| format!("the name {} leads nowhere: {error}", place.computer))?;
    name_found.store(true, Ordering::SeqCst);
    if addresses.is_empty() {
        return Err(format!("the name {} leads to no address", place.computer));
    }
    over("answer")?;

    // Each address gets an even share of what is left, so that one
    // which does not answer does not use up the time of the next.
    let tried = addresses.len().min(MOST_ADDRESSES);
    let mut stream = None;
    let mut last = String::new();
    for (index, address) in addresses.iter().take(tried).enumerate() {
        over("answer")?;
        let share = left() / (tried - index) as u32;
        match network.connect(*address, share.max(Duration::from_millis(1))) {
            Ok(connected) => {
                stream = Some(connected);
                break;
            }
            Err(error) => last = error.to_string(),
        }
    }
    let Some(mut stream) = stream else {
        return Err(format!("{host} could not be reached: {}", shorten(&last)));
    };

    // Five lines, which say what is asked for and of whom, and nothing
    // of who asks.
    let asked = format!(
        "GET {} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        place.path
    );
    stream
        .set_write_timeout(Some(left().max(Duration::from_millis(1))))
        .and_then(|()| stream.write_all(asked.as_bytes()))
        .map_err(|error| format!("{host} did not take the request: {error}"))?;

    // The head: up to an empty line, and no more than its bound.
    let mut taken: Vec<u8> = Vec::with_capacity(2 * 1024);
    let head_ends = loop {
        if let Some(at) = taken.windows(4).position(|four| four == b"\r\n\r\n") {
            break at;
        }
        if taken.len() >= LARGEST_HEAD {
            return Err(format!(
                "{host} sent a head of more than {LARGEST_HEAD} bytes"
            ));
        }
        over("answer")?;
        if read_some(&mut stream, &mut taken, LARGEST_HEAD + 4, left())? == Some(0) {
            return Err(format!("{host} ended the answer before its head was over"));
        }
    };
    let length = list_length(&taken[..head_ends], &host)?;

    // The list: as many bytes as the head said, and what comes after
    // them is not looked at.
    let mut list = taken.split_off(head_ends + 4);
    list.truncate(length);
    while list.len() < length {
        over("send the whole list")?;
        if read_some(&mut stream, &mut list, length, left())? == Some(0) {
            return Err(format!(
                "{host} ended the answer after {} of {length} bytes",
                list.len()
            ));
        }
    }
    Ok(list)
}

/// Reads what has come, into `into` and no further than to `most`
/// bytes in all, and waits a short while for it at most. How many
/// bytes came: `Some(0)` if the other side has ended, `None` if nothing
/// came in that while.
fn read_some(
    stream: &mut TcpStream,
    into: &mut Vec<u8>,
    most: usize,
    left: Duration,
) -> Result<Option<usize>, String> {
    let room = most.saturating_sub(into.len()).min(16 * 1024);
    if room == 0 {
        return Ok(None);
    }
    let wait = left.min(SLICE).max(Duration::from_millis(1));
    stream
        .set_read_timeout(Some(wait))
        .map_err(|error| format!("the connection could not be given a limit: {error}"))?;
    let mut piece = vec![0u8; room];
    match stream.read(&mut piece) {
        Ok(read) => {
            into.extend_from_slice(&piece[..read]);
            Ok(Some(read))
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(format!("the connection broke: {error}")),
    }
}

/// Reads the head of an answer and says how long the list is that
/// follows it. The answer has to be "200", has to say the length, once
/// and in digits, and may say nothing of a coding of what it sends:
/// then what follows is those bytes and nothing else.
fn list_length(head: &[u8], host: &str) -> Result<usize, String> {
    let Ok(head) = std::str::from_utf8(head) else {
        return Err(format!("{host} sent a head that is no text"));
    };
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let is_200 = ["HTTP/1.1 200", "HTTP/1.0 200"].iter().any(|start| {
        status
            .strip_prefix(start)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
    });
    if !is_200 {
        let shown: String = shorten(status).chars().take(60).collect();
        return Err(format!(
            "{host} answered \"{shown}\", and only \"200\" is an answer: nothing is followed, and nobody is logged in to"
        ));
    }
    let mut length = None;
    for (number, line) in lines.enumerate() {
        if number >= MOST_LINES {
            return Err(format!(
                "{host} sent a head of more than {MOST_LINES} lines"
            ));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!("{host} sent a line in its head that is none"));
        };
        let value = value.trim_matches(|character| character == ' ' || character == '\t');
        if name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-encoding")
        {
            return Err(format!(
                "{host} sent the list in a coding, and only a list as it is is taken"
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            let digits = !value.is_empty()
                && value.len() <= 9
                && value.bytes().all(|byte| byte.is_ascii_digit());
            let said = value.parse::<usize>().ok().filter(|_| digits);
            match (said, length) {
                (Some(said), None) => length = Some(said),
                (Some(_), Some(_)) => {
                    return Err(format!("{host} said twice how long the list is"));
                }
                (None, _) => {
                    return Err(format!(
                        "{host} said how long the list is in a way that is no number"
                    ));
                }
            }
        }
    }
    match length {
        None => Err(format!(
            "{host} did not say how long the list is, and no list is taken without that"
        )),
        Some(0) => Err(format!("{host} sent a list of no bytes")),
        Some(length) if length > LARGEST_LIST => Err(format!(
            "{host} has a list of {length} bytes, and no more than {LARGEST_LIST} are taken"
        )),
        Some(length) => Ok(length),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::TcpListener;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    use super::*;

    /// What a listener of a test does with a call: handed the
    /// connection after the request was read, and the request.
    type Does = Box<dyn Fn(TcpStream, &str) + Send + Sync>;

    /// A listener at a port of this computer that the system chose.
    /// It keeps every request that it was sent.
    pub(crate) struct Listener {
        pub port: u16,
        pub requests: Arc<Mutex<Vec<String>>>,
        pub calls: Arc<AtomicUsize>,
    }

    impl Listener {
        /// Takes calls, reads each request to its empty line, and does
        /// `does` with it, each on a thread of its own.
        pub(crate) fn that(does: Does) -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of this computer");
            let port = listener.local_addr().unwrap().port();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let calls = Arc::new(AtomicUsize::new(0));
            let (kept, counted, does) = (requests.clone(), calls.clone(), Arc::new(does));
            std::thread::spawn(move || {
                for mut stream in listener.incoming().flatten() {
                    counted.fetch_add(1, Ordering::SeqCst);
                    let (kept, does) = (kept.clone(), does.clone());
                    std::thread::spawn(move || {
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
                        kept.lock().unwrap().push(request.clone());
                        does(stream, &request);
                    });
                }
            });
            Self {
                port,
                requests,
                calls,
            }
        }

        /// One that sends `answer` and ends the connection.
        pub(crate) fn that_sends(answer: Vec<u8>) -> Self {
            Self::that(Box::new(move |mut stream, _| {
                let _ = stream.write_all(&answer);
            }))
        }

        /// One that serves `list` as an honest computer does.
        pub(crate) fn that_serves(list: &[u8]) -> Self {
            Self::that_sends(served(list))
        }

        pub(crate) fn place(&self, path: &str) -> Place {
            Place::read(&format!("http://127.0.0.1:{}{path}", self.port)).unwrap()
        }
    }

    /// An honest answer with `list` in it.
    pub(crate) fn served(list: &[u8]) -> Vec<u8> {
        let mut answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            list.len()
        )
        .into_bytes();
        answer.extend_from_slice(list);
        answer
    }

    fn never() -> bool {
        false
    }

    fn no_answer(fetched: &Fetched) -> &str {
        match fetched {
            Fetched::NoAnswer(why) => why,
            other => panic!("not \"no answer\": {other:?}"),
        }
    }

    const A_SECOND: Duration = Duration::from_secs(1);
    /// 55 bytes.
    const LIST: &[u8] = b"these bytes stand in for a list of revoked certificates";

    #[test]
    fn a_request_is_five_lines_that_say_nothing_of_who_asks() {
        let listener = Listener::that_serves(LIST);
        let fetched = Requests::new().fetch(
            &listener.place("/pki/crl/An%20Authority(1).crl?as=written"),
            A_SECOND * 5,
            &never,
        );
        assert_eq!(fetched, Fetched::Bytes(LIST.to_vec()));
        assert_eq!(
            *listener.requests.lock().unwrap(),
            [format!(
                "GET /pki/crl/An%20Authority(1).crl?as=written HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                listener.port
            )]
        );
    }

    #[test]
    fn an_address_is_read_strictly() {
        let place = Place::read("HTTP://Lists.Example.COM/a/B.crl").unwrap();
        assert_eq!(
            (place.computer.as_str(), place.port, place.path.as_str()),
            ("lists.example.com", 80, "/a/B.crl")
        );
        assert_eq!(place.host(), "lists.example.com");
        let place = Place::read("http://lists.example.com:8080").unwrap();
        assert_eq!(
            (place.port, place.path.as_str(), place.host().as_str()),
            (8080, "/", "lists.example.com:8080")
        );
        assert_eq!(
            Place::read("http://127.0.0.1:47913/a.crl").unwrap().port,
            47913
        );

        for (address, why) in [
            (
                "https://lists.example.com/a.crl",
                "no address for plain HTTP",
            ),
            ("ldap://lists.example.com/cn=a", "no address for plain HTTP"),
            ("file:///c:/a.crl", "no address for plain HTTP"),
            ("lists.example.com/a.crl", "no address for plain HTTP"),
            ("http:/lists.example.com/a.crl", "no address for plain HTTP"),
            ("", "no address for plain HTTP"),
            (
                "http://somebody:secret@lists.example.com/a.crl",
                "a name or a password",
            ),
            (
                "http://somebody@lists.example.com/a.crl",
                "a name or a password",
            ),
            ("http://lists.example.com/a.crl#part", "after a #"),
            ("http:///a.crl", "names no computer"),
            ("http://lists..example.com/a.crl", "names no computer"),
            ("http://-lists.example.com/a.crl", "names no computer"),
            ("http://lists_example.com/a.crl", "names no computer"),
            ("http://[::1]/a.crl", "no port"),
            ("http://lists.example.com:/a.crl", "no port"),
            ("http://lists.example.com:080/a.crl", "no port"),
            ("http://lists.example.com:65536/a.crl", "no port"),
            ("http://lists.example.com:80:80/a.crl", "no port"),
            // A line break in the path would be a line of the request.
            (
                "http://lists.example.com/a.crl\r\nHost: elsewhere",
                "no printable ASCII",
            ),
            ("http://lists.example.com/a b.crl", "no printable ASCII"),
            ("http://lists.example.com/a\u{0}.crl", "no printable ASCII"),
            ("http://lists.example.com/\u{e4}.crl", "no printable ASCII"),
            ("http://lists.ex\u{430}mple.com/a.crl", "no printable ASCII"),
        ] {
            let error = Place::read(address).expect_err(address);
            assert!(error.contains(why), "{address:?}: {error}");
            assert!(
                error
                    .bytes()
                    .all(|byte| byte == b' ' || !byte.is_ascii_control()),
                "{error:?}"
            );
        }
        let long = format!("http://lists.example.com/{}", "a".repeat(LONGEST_ADDRESS));
        assert!(Place::read(&long).unwrap_err().contains("longer than"));
    }

    #[test]
    fn nothing_listens() {
        // A port that was just given back: nobody is there.
        let port = TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let place = Place::read(&format!("http://127.0.0.1:{port}/a.crl")).unwrap();
        let fetched = Requests::new().fetch(&place, A_SECOND * 5, &never);
        assert!(
            no_answer(&fetched).contains("could not be reached"),
            "{fetched:?}"
        );
    }

    #[test]
    fn an_address_that_takes_the_call_and_never_answers_costs_the_limit_and_no_more() {
        let listener = Listener::that(Box::new(|stream, _| {
            std::thread::sleep(Duration::from_secs(30));
            drop(stream);
        }));
        let began = Instant::now();
        let fetched = Requests::new().fetch(&listener.place("/a.crl"), A_SECOND / 2, &never);
        let took = began.elapsed();
        assert!(no_answer(&fetched).contains("in time"), "{fetched:?}");
        assert!(took >= A_SECOND / 2 && took < A_SECOND * 3, "{took:?}");
    }

    #[test]
    fn an_address_that_sends_a_byte_at_a_time_costs_the_limit_and_no_more() {
        for whole in [
            // The head a byte at a time, and the list a byte at a time.
            b"HTTP/1.1 200 OK\r\nContent-Length: 54\r\n\r\n".to_vec(),
            served(LIST),
        ] {
            let listener = Listener::that(Box::new(move |mut stream, _| {
                for (sent, byte) in whole.iter().enumerate() {
                    // The head of the second one at once.
                    if whole.len() < 60 || sent > whole.len() - LIST.len() {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    if stream.write_all(&[*byte]).is_err() {
                        return;
                    }
                }
                std::thread::sleep(Duration::from_secs(30));
            }));
            let began = Instant::now();
            let fetched = Requests::new().fetch(&listener.place("/a.crl"), A_SECOND / 2, &never);
            let took = began.elapsed();
            assert!(no_answer(&fetched).contains("in time"), "{fetched:?}");
            assert!(took >= A_SECOND / 2 && took < A_SECOND * 3, "{took:?}");
        }
    }

    #[test]
    fn an_address_that_sends_without_end_is_read_no_further_than_it_said() {
        // It promises more than is taken: turned down at the head.
        let listener = Listener::that(Box::new(|mut stream, _| {
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4294967295\r\nConnection: close\r\n\r\n",
            );
            let zeros = [0u8; 64 * 1024];
            while stream.write_all(&zeros).is_ok() {}
        }));
        let began = Instant::now();
        let fetched = Requests::new().fetch(&listener.place("/a.crl"), A_SECOND * 5, &never);
        assert!(
            no_answer(&fetched).contains("how long the list is in a way that is no number"),
            "{fetched:?}"
        );
        assert!(began.elapsed() < A_SECOND * 3);

        // A length that is a number and too large.
        let listener = Listener::that_sends(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                LARGEST_LIST + 1
            )
            .into_bytes(),
        );
        let fetched = Requests::new().fetch(&listener.place("/a.crl"), A_SECOND * 5, &never);
        assert!(
            no_answer(&fetched).contains("no more than 1048576 are taken"),
            "{fetched:?}"
        );

        // It says a length and sends more: what it said is taken, and
        // the rest is not read.
        let sent = Arc::new(AtomicUsize::new(0));
        let listener = {
            let sent = sent.clone();
            Listener::that(Box::new(move |mut stream, _| {
                let _ = stream.write_all(&served(LIST));
                let zeros = [0u8; 64 * 1024];
                while stream.write_all(&zeros).is_ok() {
                    sent.fetch_add(zeros.len(), Ordering::SeqCst);
                }
            }))
        };
        let fetched = Requests::new().fetch(&listener.place("/a.crl"), A_SECOND * 5, &never);
        assert_eq!(fetched, Fetched::Bytes(LIST.to_vec()));
        // The connection is closed with the request, and the sender
        // comes to an end: it does not get a hundred megabytes out.
        std::thread::sleep(Duration::from_millis(300));
        let after = sent.load(Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(sent.load(Ordering::SeqCst), after);
        assert!(after < 100 * 1024 * 1024, "{after}");
    }

    #[test]
    fn the_largest_list_is_taken_whole() {
        let list: Vec<u8> = (0..LARGEST_LIST)
            .map(|number| (number % 251) as u8)
            .collect();
        let listener = Listener::that_serves(&list);
        let fetched = Requests::new().fetch(&listener.place("/a.crl"), A_SECOND * 20, &never);
        assert_eq!(fetched, Fetched::Bytes(list));
    }

    #[test]
    fn an_answer_that_says_go_elsewhere_is_no_answer_and_nobody_goes() {
        let elsewhere = Listener::that_serves(LIST);
        let to = format!("http://127.0.0.1:{}/moved.crl", elsewhere.port);
        for status in [
            "301 Moved Permanently",
            "302 Found",
            "307 Temporary Redirect",
        ] {
            let listener = Listener::that_sends(
                format!("HTTP/1.1 {status}\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n")
                    .into_bytes(),
            );
            let fetched = Requests::new().fetch(&listener.place("/a.crl"), A_SECOND * 5, &never);
            let why = no_answer(&fetched);
            assert!(
                why.contains(&format!("answered \"HTTP/1.1 {status}\""))
                    && why.contains("nothing is followed"),
                "{why}"
            );
            assert_eq!(listener.calls.load(Ordering::SeqCst), 1);
        }
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(elsewhere.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn an_answer_that_wants_a_login_is_no_answer_and_nothing_is_offered() {
        let listener = Listener::that(Box::new(|mut stream, _| {
            let _ = stream.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n",
            );
            // Whatever else the caller has to say.
            let mut more = [0u8; 1024];
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = stream.read(&mut more);
        }));
        let fetched = Requests::new().fetch(&listener.place("/a.crl"), A_SECOND * 5, &never);
        assert!(
            no_answer(&fetched).contains("answered \"HTTP/1.1 401 Unauthorized\""),
            "{fetched:?}"
        );
        std::thread::sleep(Duration::from_millis(700));
        let requests = listener.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(
            !requests[0].to_ascii_lowercase().contains("authorization"),
            "{requests:?}"
        );
    }

    #[test]
    fn only_a_plain_answer_that_says_its_length_once_is_taken() {
        let list = String::from_utf8_lossy(LIST);
        let length = LIST.len();
        for (answer, why) in [
            // No length: what follows would be "everything until the end".
            (
                format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{list}"),
                "did not say how long",
            ),
            (
                format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n36\r\n{list}\r\n0\r\n\r\n"
                ),
                "in a coding",
            ),
            (
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nContent-Encoding: gzip\r\n\r\n{list}"
                ),
                "in a coding",
            ),
            (
                format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {length}\r\nTRANSFER-ENCODING: identity\r\n\r\n{list}"
                ),
                "in a coding",
            ),
            (
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nContent-Length: {length}\r\n\r\n{list}"
                ),
                "said twice",
            ),
            (
                format!("HTTP/1.1 200 OK\r\nContent-Length: +{length}\r\n\r\n{list}"),
                "no number",
            ),
            (
                format!("HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n{list}"),
                "no number",
            ),
            (
                format!("HTTP/1.1 200 OK\r\nContent-Length: 0x36\r\n\r\n{list}"),
                "no number",
            ),
            (
                format!("HTTP/1.1 200 OK\r\nContent-Length: {length}, {length}\r\n\r\n{list}"),
                "no number",
            ),
            (
                format!("HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\n{list}"),
                "no number",
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_owned(),
                "of no bytes",
            ),
            (
                format!(
                    "HTTP/1.1 200 OK\r\nno colon here\r\nContent-Length: {length}\r\n\r\n{list}"
                ),
                "a line in its head that is none",
            ),
            // Another answer than "200", in every disguise.
            (
                format!("HTTP/1.1 2000 OK\r\nContent-Length: {length}\r\n\r\n{list}"),
                "only \"200\" is an answer",
            ),
            (
                format!("HTTP/1.1 206 Partial Content\r\nContent-Length: {length}\r\n\r\n{list}"),
                "only \"200\" is an answer",
            ),
            (
                format!("HTTP/2 200\r\nContent-Length: {length}\r\n\r\n{list}"),
                "only \"200\" is an answer",
            ),
            (
                format!("200 OK\r\nContent-Length: {length}\r\n\r\n{list}"),
                "only \"200\" is an answer",
            ),
            (
                format!("\r\nHTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{list}"),
                "only \"200\" is an answer",
            ),
            (
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_owned(),
                "answered \"HTTP/1.1 404 Not Found\"",
            ),
            (
                "not an answer at all\r\n\r\n".to_owned(),
                "only \"200\" is an answer",
            ),
            // The list ends before it is whole.
            (
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{list}",
                    length + 1
                ),
                "after 55 of 56 bytes",
            ),
            // And an answer that ends in its head.
            (
                "HTTP/1.1 200 OK\r\nContent-Len".to_owned(),
                "before its head was over",
            ),
        ] {
            let listener = Listener::that_sends(answer.clone().into_bytes());
            let fetched = Requests::new().fetch(&listener.place("/a.crl"), A_SECOND * 5, &never);
            assert!(no_answer(&fetched).contains(why), "{answer:?}: {fetched:?}");
        }
        // What is taken: with or without a word after "200", in either
        // of the two versions, and with the length written in any case.
        for answer in [
            format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{list}"),
            format!("HTTP/1.1 200\r\nCONTENT-LENGTH:{length}\r\n\r\n{list}"),
            format!(
                "HTTP/1.0 200 Fine\r\ncontent-length:   {length}  \r\nX-Other: 1\r\n\r\n{list}"
            ),
        ] {
            let listener = Listener::that_sends(answer.clone().into_bytes());
            let fetched = Requests::new().fetch(&listener.place("/a.crl"), A_SECOND * 5, &never);
            assert_eq!(fetched, Fetched::Bytes(LIST.to_vec()), "{answer:?}");
        }
    }

    #[test]
    fn a_head_has_a_bound_in_bytes_and_in_lines() {
        let padding = format!("X-Padding: {}\r\n", "a".repeat(1_000));
        let long = format!(
            "HTTP/1.1 200 OK\r\n{}Content-Length: 54\r\n\r\n",
            padding.repeat(9)
        );
        let listener = Listener::that_sends(long.into_bytes());
        let fetched = Requests::new().fetch(&listener.place("/a.crl"), A_SECOND * 5, &never);
        assert!(
            no_answer(&fetched).contains("a head of more than 8192 bytes"),
            "{fetched:?}"
        );

        let many = format!(
            "HTTP/1.1 200 OK\r\n{}Content-Length: 54\r\n\r\n",
            "X: 1\r\n".repeat(MOST_LINES)
        );
        let listener = Listener::that_sends(many.into_bytes());
        let fetched = Requests::new().fetch(&listener.place("/a.crl"), A_SECOND * 5, &never);
        assert!(
            no_answer(&fetched).contains("a head of more than 64 lines"),
            "{fetched:?}"
        );

        // A head without an end, sent at once.
        let listener = Listener::that_sends(vec![b'a'; 64 * 1024]);
        let fetched = Requests::new().fetch(&listener.place("/a.crl"), A_SECOND * 5, &never);
        assert!(
            no_answer(&fetched).contains("a head of more than 8192 bytes"),
            "{fetched:?}"
        );
    }

    #[test]
    fn what_a_computer_sent_is_shown_cut_short_and_harmless() {
        let listener = Listener::that_sends(
            format!("HTTP/1.1 500 \u{1b}[2J\u{7}{}\r\n\r\n", "a".repeat(500)).into_bytes(),
        );
        let fetched = Requests::new().fetch(&listener.place("/a.crl"), A_SECOND * 5, &never);
        let why = no_answer(&fetched);
        assert!(why.len() < 300, "{}", why.len());
        assert!(!why.contains('\u{1b}') && !why.contains('\u{7}'), "{why:?}");
    }

    #[test]
    fn a_request_whose_scan_is_stopped_is_given_up_at_once() {
        let listener = Listener::that(Box::new(|stream, _| {
            std::thread::sleep(Duration::from_secs(30));
            drop(stream);
        }));
        let requests = Requests::new();
        // Stopped before anything: nobody is called.
        assert_eq!(
            requests.fetch(&listener.place("/a.crl"), A_SECOND * 2, &|| true),
            Fetched::Stopped
        );
        assert_eq!(listener.calls.load(Ordering::SeqCst), 0);

        let stop = Arc::new(AtomicBool::new(false));
        let stopper = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                stop.store(true, Ordering::SeqCst);
            })
        };
        let began = Instant::now();
        let fetched = requests.fetch(&listener.place("/a.crl"), A_SECOND * 2, &|| {
            stop.load(Ordering::SeqCst)
        });
        let took = began.elapsed();
        stopper.join().unwrap();
        assert_eq!(fetched, Fetched::Stopped);
        assert!(took < Duration::from_millis(1_500), "{took:?}");

        // The request that was given up is still out for a moment, and
        // no other is made meanwhile: that is said as what it is, and
        // not as the address's fault.
        let good = Listener::that_serves(LIST);
        match requests.fetch(&good.place("/a.crl"), A_SECOND * 2, &never) {
            Fetched::NotNow(why) => assert!(why.contains("has not ended yet"), "{why}"),
            // It can have ended by now on a slow machine.
            Fetched::Bytes(_) => {}
            other => panic!("{other:?}"),
        }
        // It ends by itself soon after it was given up.
        let began = Instant::now();
        loop {
            match requests.fetch(&good.place("/a.crl"), A_SECOND * 2, &never) {
                Fetched::Bytes(bytes) => {
                    assert_eq!(bytes, LIST);
                    break;
                }
                Fetched::NotNow(_) => {
                    assert!(began.elapsed() < A_SECOND * 5, "the request did not end");
                    std::thread::sleep(Duration::from_millis(50));
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// A network whose look-up of names does not come back until the
    /// test says so, and whose connections are the system's.
    struct Lost {
        found: Mutex<mpsc::Receiver<Vec<SocketAddr>>>,
        asked: AtomicUsize,
    }

    impl Network for Lost {
        fn look_up(&self, _: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.found
                .lock()
                .unwrap()
                .recv()
                .map_err(|_| io::Error::other("the test is over"))
        }

        fn connect(&self, to: SocketAddr, within: Duration) -> io::Result<TcpStream> {
            Direct.connect(to, within)
        }
    }

    #[test]
    fn a_name_that_is_never_found_costs_the_limit_once_and_nobody_else_is_asked_meanwhile() {
        let listener = Listener::that_serves(LIST);
        let (find, found) = mpsc::channel();
        let network = Arc::new(Lost {
            found: Mutex::new(found),
            asked: AtomicUsize::new(0),
        });
        let requests = Requests::over(network.clone());
        let place = Place::read("http://lists.example.com/a.crl").unwrap();

        let began = Instant::now();
        let fetched = requests.fetch(&place, A_SECOND / 2, &never);
        let took = began.elapsed();
        assert_eq!(
            no_answer(&fetched),
            "lists.example.com did not answer within 500 thousandths of a second"
        );
        assert!(took >= A_SECOND / 2 && took < A_SECOND * 3, "{took:?}");

        // The look-up is still out. Nobody starts another, and that
        // costs no time.
        let began = Instant::now();
        for _ in 0..3 {
            assert!(matches!(
                requests.fetch(&place, A_SECOND / 2, &never),
                Fetched::NotNow(_)
            ));
        }
        assert!(began.elapsed() < A_SECOND / 4);
        assert_eq!(network.asked.load(Ordering::SeqCst), 1);

        // It comes back at last, with an address that nobody waits for
        // any more. After that, requests are made again.
        let found = vec![SocketAddr::from(([127, 0, 0, 1], listener.port))];
        find.send(found.clone()).unwrap();
        find.send(found).unwrap();
        let began = Instant::now();
        loop {
            match requests.fetch(&place, A_SECOND * 2, &never) {
                Fetched::NotNow(_) => {
                    assert!(began.elapsed() < A_SECOND * 5, "the look-up did not end");
                    std::thread::sleep(Duration::from_millis(20));
                }
                fetched => {
                    assert_eq!(fetched, Fetched::Bytes(LIST.to_vec()));
                    break;
                }
            }
        }
        assert_eq!(network.asked.load(Ordering::SeqCst), 2);
        // Nobody waited for the first answer, and nobody was called
        // with it.
        assert_eq!(listener.calls.load(Ordering::SeqCst), 1);
    }

    /// A network in which one name leads to an address that does not
    /// take the call, for as long as the call is given, and every other
    /// name to a listener of this computer.
    struct OneDoesNotTakeTheCall {
        name: &'static str,
        port: u16,
    }

    impl Network for OneDoesNotTakeTheCall {
        fn look_up(&self, computer: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
            Ok(vec![if computer == self.name {
                SocketAddr::from(([192, 0, 2, 1], 80))
            } else {
                SocketAddr::from(([127, 0, 0, 1], self.port))
            }])
        }

        fn connect(&self, to: SocketAddr, within: Duration) -> io::Result<TcpStream> {
            if to.port() == 80 {
                std::thread::sleep(within);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "nobody took the call",
                ));
            }
            Direct.connect(to, within)
        }
    }

    #[test]
    fn a_request_waits_inside_its_own_limit_for_one_before_it_that_is_sure_to_end() {
        // A scan is stopped while its request waits for an address to
        // take the call. The request's thread is past the look-up of
        // its name, so it ends when the time for the call is over, and
        // not before. The next request, of another scan, does not come
        // back with "not now": it waits for that, inside its own limit,
        // and is then made.
        let listener = Listener::that_serves(LIST);
        let requests = Requests::over(Arc::new(OneDoesNotTakeTheCall {
            name: "slow.example.com",
            port: listener.port,
        }));
        let slow = Place::read("http://slow.example.com/a.crl").unwrap();
        let good = Place::read("http://lists.example.com/b.crl").unwrap();
        let began = Instant::now();
        let stop_after = Duration::from_millis(200);
        assert_eq!(
            requests.fetch(&slow, A_SECOND, &|| began.elapsed() >= stop_after),
            Fetched::Stopped
        );
        assert!(began.elapsed() < A_SECOND / 2, "{:?}", began.elapsed());

        let fetched = requests.fetch(&good, A_SECOND * 5, &never);
        let took = began.elapsed();
        assert_eq!(fetched, Fetched::Bytes(LIST.to_vec()));
        // It waited until the first one's time for the call was over.
        assert!(took >= A_SECOND && took < A_SECOND * 3, "{took:?}");

        // With a limit that is over before that, it is "not now", and
        // nobody was called for it.
        let began = Instant::now();
        assert_eq!(
            requests.fetch(&slow, A_SECOND * 2, &|| began.elapsed() >= stop_after),
            Fetched::Stopped
        );
        let calls = listener.calls.load(Ordering::SeqCst);
        match requests.fetch(&good, A_SECOND / 2, &never) {
            Fetched::NotNow(why) => assert!(why.contains("has not ended yet"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(listener.calls.load(Ordering::SeqCst), calls);
        // And a scan that is stopped while it waits so is stopped.
        let began = Instant::now();
        assert_eq!(
            requests.fetch(&good, A_SECOND * 5, &|| began.elapsed() >= stop_after),
            Fetched::Stopped
        );
        assert!(began.elapsed() < A_SECOND, "{:?}", began.elapsed());
    }

    /// A network that says where a name leads, and whose first
    /// addresses do not answer.
    struct TwoAddresses {
        leads_to: Vec<SocketAddr>,
        silent: Vec<SocketAddr>,
        waited: Mutex<Vec<Duration>>,
    }

    impl Network for TwoAddresses {
        fn look_up(&self, _: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
            Ok(self.leads_to.clone())
        }

        fn connect(&self, to: SocketAddr, within: Duration) -> io::Result<TcpStream> {
            if self.silent.contains(&to) {
                self.waited.lock().unwrap().push(within);
                std::thread::sleep(within);
                return Err(io::Error::new(io::ErrorKind::TimedOut, "nobody answered"));
            }
            Direct.connect(to, within)
        }
    }

    #[test]
    fn of_several_addresses_one_that_does_not_answer_leaves_time_for_the_next() {
        let listener = Listener::that_serves(LIST);
        let silent = SocketAddr::from(([192, 0, 2, 1], 80));
        let network = Arc::new(TwoAddresses {
            leads_to: vec![silent, SocketAddr::from(([127, 0, 0, 1], listener.port))],
            silent: vec![silent],
            waited: Mutex::new(Vec::new()),
        });
        let requests = Requests::over(network.clone());
        let place = Place::read("http://lists.example.com/a.crl").unwrap();
        let fetched = requests.fetch(&place, A_SECOND, &never);
        assert_eq!(fetched, Fetched::Bytes(LIST.to_vec()));
        // The first of two got half of the time.
        let waited = network.waited.lock().unwrap()[0];
        assert!(
            waited > Duration::from_millis(350) && waited <= Duration::from_millis(500),
            "{waited:?}"
        );
        // And the request named the computer by its name.
        assert!(listener.requests.lock().unwrap()[0].contains("\r\nHost: lists.example.com\r\n"));

        // A name that leads to nothing but silence, or to nothing.
        let network = Arc::new(TwoAddresses {
            leads_to: vec![silent; 20],
            silent: vec![silent],
            waited: Mutex::new(Vec::new()),
        });
        let fetched = Requests::over(network.clone()).fetch(&place, A_SECOND / 2, &never);
        assert!(matches!(fetched, Fetched::NoAnswer(_)), "{fetched:?}");
        assert!(network.waited.lock().unwrap().len() <= MOST_ADDRESSES);
        let network = Arc::new(TwoAddresses {
            leads_to: Vec::new(),
            silent: Vec::new(),
            waited: Mutex::new(Vec::new()),
        });
        let fetched = Requests::over(network).fetch(&place, A_SECOND, &never);
        assert_eq!(
            no_answer(&fetched),
            "the name lists.example.com leads to no address"
        );
    }

    #[test]
    fn a_name_that_the_system_does_not_know() {
        // The ending is kept for names that are none.
        let place = Place::read("http://warden-test.invalid/a.crl").unwrap();
        let fetched = Requests::new().fetch(&place, A_SECOND * 5, &never);
        assert!(matches!(fetched, Fetched::NoAnswer(_)), "{fetched:?}");
    }

    #[test]
    fn a_limit_in_words() {
        assert_eq!(in_words(Duration::from_secs(6)), "6 seconds");
        assert_eq!(in_words(Duration::from_secs(1)), "a second");
        assert_eq!(
            in_words(Duration::from_millis(500)),
            "500 thousandths of a second"
        );
    }
}
