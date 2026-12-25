//! A probe, not a test: what Windows says of signatures, of the chains
//! of their certificates and of whether a certificate was revoked,
//! without the network and with it. It prints and asserts nothing, and
//! it lives on a branch of its own that is not merged.
#![allow(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::cast_possible_truncation
)]

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::time::Instant;

use sha2::{Digest, Sha256};

use crate::signature::hex;

use windows_sys::Win32::Foundation::{FILETIME, GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Cryptography::{
    CERT_CHAIN_CONTEXT, CERT_CONTEXT, CERT_CONTEXT_REVOCATION_TYPE, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    CERT_REVOCATION_PARA, CERT_REVOCATION_STATUS, CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION,
    CERT_VERIFY_REV_ACCUMULATIVE_TIMEOUT_FLAG, CRYPT_GET_URL_FROM_EXTENSION, CRYPT_URL_ARRAY,
    CertCreateCertificateContext, CertFreeCertificateContext, CertGetNameStringW,
    CertVerifyRevocation, CryptGetObjectUrl, HCERTSTORE, PKCS_7_ASN_ENCODING,
    URL_OID_CERTIFICATE_CRL_DIST_POINT, URL_OID_CERTIFICATE_ISSUER, URL_OID_CERTIFICATE_OCSP,
    X509_ASN_ENCODING,
};
use windows_sys::Win32::Security::WinTrust::{
    CRYPT_PROVIDER_SGNR, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_BLOB_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_BLOB,
    WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
    WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTD_UICONTEXT_EXECUTE, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust,
};
use windows_sys::core::{GUID, PCSTR};

const PACKAGE_SIGNATURE_SUBJECT: GUID = GUID::from_u128(0x5598cff1_68db_4340_b57f_1cacf88c9a51);
const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

/// `CERT_REVOCATION_PARA` with the fields that Windows' header has
/// under `CERT_REVOCATION_PARA_HAS_EXTRA_FIELDS`, which the bindings
/// leave out. The function goes by `cb_size`.
#[repr(C)]
struct RevocationPara {
    cb_size: u32,
    issuer: *const CERT_CONTEXT,
    stores: u32,
    store_list: *mut HCERTSTORE,
    crl_store: HCERTSTORE,
    time_to_use: *mut FILETIME,
    url_retrieval_timeout: u32,
    check_freshness_time: i32,
    freshness_time: u32,
    current_time: *mut FILETIME,
    crl_info: *mut c_void,
    cache_resync: *mut FILETIME,
    chain_para: *mut c_void,
}

/// One certificate of a chain, as Windows left it after a question.
struct Element {
    subject: String,
    der: Vec<u8>,
    errors: u32,
    info: u32,
    /// `None`: nothing was left about revocation. `Some(n)`: the result.
    revocation: Option<u32>,
}

struct Chain {
    errors: u32,
    info: u32,
    elements: Vec<Element>,
}

struct Signer {
    kind: u32,
    error: u32,
    as_of: u64,
    chain: Option<Chain>,
    counter: Vec<Signer>,
}

unsafe fn wide(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut length = 0;
    // SAFETY: the caller hands a string that ends in a zero.
    while unsafe { *text.add(length) } != 0 && length < 8192 {
        length += 1;
    }
    // SAFETY: `length` units were just read.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) })
}

unsafe fn subject_of(certificate: *const CERT_CONTEXT) -> String {
    // SAFETY: a live certificate, as the caller promises.
    let needed = unsafe {
        CertGetNameStringW(
            certificate,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null(),
            ptr::null_mut(),
            0,
        )
    };
    let mut buffer = vec![0_u16; needed as usize + 1];
    // SAFETY: as above, with a buffer of the length that is said.
    unsafe {
        CertGetNameStringW(
            certificate,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        );
    }
    // SAFETY: Windows wrote a string that ends in a zero, or nothing
    // into a buffer of zeros.
    unsafe { wide(buffer.as_ptr()) }
}

unsafe fn read_chain(chain: *const CERT_CHAIN_CONTEXT) -> Option<Chain> {
    if chain.is_null() {
        return None;
    }
    // SAFETY: a live chain context, as the caller promises.
    let (errors, info, chains, first) = unsafe {
        (
            (*chain).TrustStatus.dwErrorStatus,
            (*chain).TrustStatus.dwInfoStatus,
            (*chain).cChain,
            (*chain).rgpChain,
        )
    };
    let mut elements = Vec::new();
    if chains != 0 && !first.is_null() {
        // SAFETY: at least one simple chain.
        let simple = unsafe { *first };
        if !simple.is_null() {
            // SAFETY: not null.
            let (count, list) = unsafe { ((*simple).cElement as usize, (*simple).rgpElement) };
            if !list.is_null() && count <= 32 {
                // SAFETY: `count` pointers, as the chain says.
                for &element in unsafe { std::slice::from_raw_parts(list, count) } {
                    if element.is_null() {
                        continue;
                    }
                    // SAFETY: one element of a live chain.
                    let (certificate, errors, info, revocation) = unsafe {
                        (
                            (*element).pCertContext,
                            (*element).TrustStatus.dwErrorStatus,
                            (*element).TrustStatus.dwInfoStatus,
                            (*element).pRevocationInfo,
                        )
                    };
                    if certificate.is_null() {
                        continue;
                    }
                    // SAFETY: a live certificate with its bytes.
                    let der = unsafe {
                        std::slice::from_raw_parts(
                            (*certificate).pbCertEncoded,
                            (*certificate).cbCertEncoded as usize,
                        )
                        .to_vec()
                    };
                    elements.push(Element {
                        // SAFETY: as above.
                        subject: unsafe { subject_of(certificate) },
                        der,
                        errors,
                        info,
                        revocation: if revocation.is_null() {
                            None
                        } else {
                            // SAFETY: not null, part of the chain.
                            Some(unsafe { (*revocation).dwRevocationResult })
                        },
                    });
                }
            }
        }
    }
    Some(Chain {
        errors,
        info,
        elements,
    })
}

unsafe fn read_signer(signer: *const CRYPT_PROVIDER_SGNR) -> Signer {
    // SAFETY: a live signer of a state that is open.
    unsafe {
        Signer {
            kind: (*signer).dwSignerType,
            error: (*signer).dwError,
            as_of: (u64::from((*signer).sftVerifyAsOf.dwHighDateTime) << 32)
                | u64::from((*signer).sftVerifyAsOf.dwLowDateTime),
            chain: read_chain((*signer).pChainContext),
            counter: Vec::new(),
        }
    }
}

enum Asked<'a> {
    File(&'a Path),
    Package(&'a [u8]),
}

/// Asks Windows about one signature, and reads every signer and every
/// countersigner that it left in its state.
fn ask(asked: &Asked<'_>, network: bool) -> (i32, u32, Vec<Signer>, u128) {
    let name: Vec<u16> = "checked.exe\0".encode_utf16().collect();
    let package_name: Vec<u16> = "AppxSignature.p7x\0".encode_utf16().collect();
    let file;
    let mut file_info;
    let mut blob_info;
    let (choice, target) = match asked {
        Asked::File(path) => {
            file = File::open(path).unwrap();
            file_info = WINTRUST_FILE_INFO {
                cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
                pcwszFilePath: name.as_ptr(),
                hFile: file.as_raw_handle(),
                pgKnownSubject: ptr::null_mut(),
            };
            (
                WTD_CHOICE_FILE,
                WINTRUST_DATA_0 {
                    pFile: &raw mut file_info,
                },
            )
        }
        Asked::Package(bytes) => {
            blob_info = WINTRUST_BLOB_INFO {
                cbStruct: size_of::<WINTRUST_BLOB_INFO>() as u32,
                gSubject: PACKAGE_SIGNATURE_SUBJECT,
                pcwszDisplayName: package_name.as_ptr(),
                cbMemObject: bytes.len() as u32,
                pbMemObject: bytes.as_ptr().cast_mut(),
                cbMemSignedMsg: 0,
                pbMemSignedMsg: ptr::null_mut(),
            };
            (
                WTD_CHOICE_BLOB,
                WINTRUST_DATA_0 {
                    pBlob: &raw mut blob_info,
                },
            )
        }
    };
    let mut flags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_DISABLE_MD2_MD4;
    if !network {
        flags |= WTD_CACHE_ONLY_URL_RETRIEVAL;
    }
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: ptr::null_mut(),
        pSIPClientData: ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        dwUnionChoice: choice,
        Anonymous: target,
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: ptr::null_mut(),
        pwszURLReference: ptr::null_mut(),
        dwProvFlags: flags,
        dwUIContext: WTD_UICONTEXT_EXECUTE,
        pSignatureSettings: ptr::null_mut(),
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let started = Instant::now();
    // SAFETY: as in `windows.rs`: everything that `data` points to lives
    // longer than the two calls.
    let status = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &raw mut action,
            (&raw mut data).cast::<c_void>(),
        )
    };
    let took = started.elapsed().as_millis();
    let mut signers = Vec::new();
    let mut count = 0;
    if !data.hWVTStateData.is_null() {
        // SAFETY: the state is open until the call below.
        let provider = unsafe { WTHelperProvDataFromStateData(data.hWVTStateData) };
        if !provider.is_null() {
            // SAFETY: not null.
            count = unsafe { (*provider).csSigners };
            for index in 0..count.min(8) {
                // SAFETY: an index below the count; "not a countersigner".
                let signer = unsafe { WTHelperGetProvSignerFromChain(provider, index, 0, 0) };
                if signer.is_null() {
                    continue;
                }
                // SAFETY: not null, part of the open state.
                let mut read = unsafe { read_signer(signer) };
                // SAFETY: as above.
                let counters = unsafe { (*signer).csCounterSigners };
                for counter in 0..counters.min(8) {
                    // SAFETY: a countersigner's index below their count.
                    let other =
                        unsafe { WTHelperGetProvSignerFromChain(provider, index, 1, counter) };
                    if !other.is_null() {
                        // SAFETY: not null, part of the open state.
                        read.counter.push(unsafe { read_signer(other) });
                    }
                }
                signers.push(read);
            }
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: frees the state of the first call.
    unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &raw mut action,
            (&raw mut data).cast::<c_void>(),
        );
    }
    (status, count, signers, took)
}

/// The addresses that a certificate names: where a list of revoked
/// certificates is, whom to ask about this one, and where its
/// issuer's certificate is.
fn addresses(der: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    // SAFETY: the bytes and their length go together.
    let certificate =
        unsafe { CertCreateCertificateContext(ENCODING, der.as_ptr(), der.len() as u32) };
    if certificate.is_null() {
        return vec!["(not read as a certificate)".to_owned()];
    }
    let kinds: [(&str, PCSTR); 3] = [
        ("list", URL_OID_CERTIFICATE_CRL_DIST_POINT),
        ("ocsp", URL_OID_CERTIFICATE_OCSP),
        ("issuer", URL_OID_CERTIFICATE_ISSUER),
    ];
    for (kind, oid) in kinds {
        let mut bytes = 0_u32;
        // SAFETY: asks for the size that is needed.
        let sized = unsafe {
            CryptGetObjectUrl(
                oid,
                certificate.cast::<c_void>(),
                CRYPT_GET_URL_FROM_EXTENSION,
                ptr::null_mut(),
                &raw mut bytes,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if sized == 0 || bytes == 0 {
            continue;
        }
        let mut buffer = vec![0_u64; (bytes as usize).div_ceil(8)];
        // SAFETY: a buffer of at least `bytes` bytes, aligned for the
        // pointers that Windows writes into it.
        let got = unsafe {
            CryptGetObjectUrl(
                oid,
                certificate.cast::<c_void>(),
                CRYPT_GET_URL_FROM_EXTENSION,
                buffer.as_mut_ptr().cast::<CRYPT_URL_ARRAY>(),
                &raw mut bytes,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if got == 0 {
            continue;
        }
        // SAFETY: Windows filled the array, which points into the buffer.
        unsafe {
            let array = buffer.as_ptr().cast::<CRYPT_URL_ARRAY>();
            for index in 0..((*array).cUrl as usize).min(16) {
                found.push(format!("{kind} {}", wide(*(*array).rgwszUrl.add(index))));
            }
        }
    }
    // SAFETY: made above.
    unsafe { CertFreeCertificateContext(certificate) };
    found
}

/// Asks about each certificate of a chain but its last whether it was
/// revoked, by the certificate and its issuer alone: no file, no
/// signature. One line for each.
fn revocation(chain: &[Vec<u8>], network: bool, limit_ms: u32) -> Vec<String> {
    let contexts: Vec<*const CERT_CONTEXT> = chain
        .iter()
        .map(|der| {
            // SAFETY: the bytes and their length go together.
            unsafe { CertCreateCertificateContext(ENCODING, der.as_ptr(), der.len() as u32) }
                .cast_const()
        })
        .collect();
    let mut said = Vec::new();
    if contexts.iter().any(|context| context.is_null()) {
        said.push("a certificate could not be read".to_owned());
    } else {
        for index in 0..contexts.len().saturating_sub(1) {
            let para = RevocationPara {
                cb_size: size_of::<RevocationPara>() as u32,
                issuer: contexts[index + 1],
                stores: 0,
                store_list: ptr::null_mut(),
                crl_store: ptr::null_mut(),
                time_to_use: ptr::null_mut(),
                url_retrieval_timeout: limit_ms,
                check_freshness_time: 0,
                freshness_time: 0,
                current_time: ptr::null_mut(),
                crl_info: ptr::null_mut(),
                cache_resync: ptr::null_mut(),
                chain_para: ptr::null_mut(),
            };
            let mut status = CERT_REVOCATION_STATUS {
                cbSize: size_of::<CERT_REVOCATION_STATUS>() as u32,
                ..Default::default()
            };
            let list = [contexts[index].cast::<c_void>()];
            let mut flags = CERT_VERIFY_REV_ACCUMULATIVE_TIMEOUT_FLAG;
            if !network {
                flags |= CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION;
            }
            let started = Instant::now();
            // SAFETY: one live certificate, its issuer in `para`, whose
            // size says which fields it has, and a status of the right
            // size.
            let good = unsafe {
                CertVerifyRevocation(
                    ENCODING,
                    CERT_CONTEXT_REVOCATION_TYPE,
                    1,
                    list.as_ptr(),
                    flags,
                    (&raw const para).cast::<CERT_REVOCATION_PARA>(),
                    &raw mut status,
                )
            };
            // SAFETY: reads the calling thread's last error.
            let last = unsafe { GetLastError() };
            said.push(format!(
                "certificate {index}: {}; error 0x{:08x}, reason {}, last error 0x{last:08x}; {} ms",
                if good != 0 { "not revoked" } else { "NO ANSWER OR REVOKED" },
                status.dwError,
                status.dwReason,
                started.elapsed().as_millis()
            ));
        }
    }
    for context in contexts {
        if !context.is_null() {
            // SAFETY: made above.
            unsafe { CertFreeCertificateContext(context) };
        }
    }
    said
}

/// Asks Windows whether the first certificate of `chain` was revoked,
/// without the network, and hands it `lists` in a store of its own to
/// look in. What it said, and what became of each list on its way into
/// the store.
fn revocation_by_lists(chain: &[Vec<u8>], lists: &[&[u8]]) -> String {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_STORE_ADD_ALWAYS, CERT_STORE_PROV_MEMORY, CertAddEncodedCRLToStore, CertCloseStore,
        CertOpenStore,
    };

    let contexts: Vec<*const CERT_CONTEXT> = chain
        .iter()
        .map(|der| {
            // SAFETY: the bytes and their length go together.
            unsafe { CertCreateCertificateContext(ENCODING, der.as_ptr(), der.len() as u32) }
                .cast_const()
        })
        .collect();
    if contexts.len() < 2 || contexts.iter().any(|context| context.is_null()) {
        return "a certificate could not be read".to_owned();
    }
    // SAFETY: a store in memory, which nothing else knows of.
    let store = unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, ptr::null()) };
    let mut taken = Vec::new();
    for list in lists {
        // SAFETY: the bytes and their length go together; the store is
        // open.
        let added = unsafe {
            CertAddEncodedCRLToStore(
                store,
                ENCODING,
                list.as_ptr(),
                list.len() as u32,
                CERT_STORE_ADD_ALWAYS,
                ptr::null_mut(),
            )
        };
        // SAFETY: reads the calling thread's last error.
        let last = unsafe { GetLastError() };
        taken.push(if added != 0 {
            "taken into the store".to_owned()
        } else {
            format!("NOT taken into the store, error 0x{last:08x}")
        });
    }
    let para = RevocationPara {
        cb_size: size_of::<RevocationPara>() as u32,
        issuer: contexts[1],
        stores: 0,
        store_list: ptr::null_mut(),
        crl_store: if lists.is_empty() {
            ptr::null_mut()
        } else {
            store
        },
        time_to_use: ptr::null_mut(),
        url_retrieval_timeout: 0,
        check_freshness_time: 0,
        freshness_time: 0,
        current_time: ptr::null_mut(),
        crl_info: ptr::null_mut(),
        cache_resync: ptr::null_mut(),
        chain_para: ptr::null_mut(),
    };
    let mut status = CERT_REVOCATION_STATUS {
        cbSize: size_of::<CERT_REVOCATION_STATUS>() as u32,
        ..Default::default()
    };
    let asked = [contexts[0].cast::<c_void>()];
    let started = Instant::now();
    // SAFETY: one live certificate, its issuer and a store in `para`,
    // and a status of the right size. Nothing is fetched.
    let good = unsafe {
        CertVerifyRevocation(
            ENCODING,
            CERT_CONTEXT_REVOCATION_TYPE,
            1,
            asked.as_ptr(),
            CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION,
            (&raw const para).cast::<CERT_REVOCATION_PARA>(),
            &raw mut status,
        )
    };
    let said = format!(
        "{}; error 0x{:08x}, reason {}; {} ms; the lists: {}",
        if good != 0 {
            "not revoked"
        } else {
            "NO ANSWER OR REVOKED"
        },
        status.dwError,
        status.dwReason,
        started.elapsed().as_millis(),
        if taken.is_empty() {
            "none".to_owned()
        } else {
            taken.join(", ")
        }
    );
    for context in contexts {
        // SAFETY: made above.
        unsafe { CertFreeCertificateContext(context) };
    }
    // SAFETY: opened above, closed once.
    unsafe { CertCloseStore(store, 0) };
    said
}

/// What Windows makes of a list of revoked certificates that it is
/// handed, when it may ask nobody.
#[test]
fn probe_what_windows_makes_of_a_list_that_it_is_handed() {
    let Some(folder) = std::env::var_os("WARDEN_PROBE_FILES").map(PathBuf::from) else {
        println!("PROBE5 no certificates were made for this probe");
        return;
    };
    let read = |name: &str| std::fs::read(folder.join(name)).unwrap();
    let chain = |name: &str| {
        vec![
            read(&format!("{name}.cer")),
            read(&format!("root-{name}.cer")),
        ]
    };
    let say = |label: &str, said: String| println!("PROBE5 {label}: {said}");

    say("1. handed nothing", revocation_by_lists(&chain("c"), &[]));
    say(
        "2. handed its issuer's list, which does not name it",
        revocation_by_lists(&chain("c"), &[&read("c.crl")]),
    );
    say(
        "3. the same once more, handed nothing",
        revocation_by_lists(&chain("c"), &[]),
    );
    say(
        "4. handed its issuer's list, which names it",
        revocation_by_lists(&chain("d"), &[&read("d.crl")]),
    );
    say(
        "5. the same once more, handed nothing",
        revocation_by_lists(&chain("d"), &[]),
    );
    say(
        "6. handed a list whose time is over",
        revocation_by_lists(&chain("h"), &[&read("h.crl")]),
    );
    say(
        "7. handed a list of another issuer",
        revocation_by_lists(&chain("i"), &[&read("i.crl")]),
    );
    say(
        "8. handed bytes that are no list",
        revocation_by_lists(&chain("g"), &[&read("garbage.crl")]),
    );
    say(
        "9. handed another certificate's list, which is of another issuer",
        revocation_by_lists(&chain("d"), &[&read("c.crl")]),
    );
    say(
        "10. handed two lists, of which the second is its issuer's and names it",
        revocation_by_lists(&chain("d"), &[&read("c.crl"), &read("d.crl")]),
    );
    say(
        "11. a certificate that names no address, handed its issuer's list",
        revocation_by_lists(&chain("e"), &[&read("e.crl")]),
    );
    // A list that its issuer signed and that somebody changed on the
    // way: one byte in the middle.
    let mut changed = read("c.crl");
    let middle = changed.len() / 2;
    changed[middle] ^= 0x01;
    say(
        "12. handed its issuer's list with one byte changed",
        revocation_by_lists(&chain("c"), &[&changed]),
    );
    // And the last byte, which is in the signature.
    let mut signature = read("c.crl");
    let last = signature.len() - 1;
    signature[last] ^= 0x01;
    say(
        "13. handed its issuer's list with a byte of the signature changed",
        revocation_by_lists(&chain("c"), &[&signature]),
    );
    say(
        "14. a list that is not valid yet",
        revocation_by_lists(&chain("f"), &[&read("f-early.crl")]),
    );
}

/// The kinds of list that are not a list for a signer's certificate,
/// though its issuer signed them: handed to Windows one at a time, with
/// nobody to ask. The certificates and the lists were made beforehand,
/// with another program, and are files of this branch.
#[test]
fn probe_what_windows_makes_of_the_kinds_of_list() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/scripts/probe-lists");
    let read = |name: &str| std::fs::read(folder.join(name)).unwrap();
    let signer = vec![read("signer.cer"), read("root.cer")];
    let say = |label: &str, list: &str| {
        println!(
            "PROBE6 {label} ({list}): {}",
            revocation_by_lists(&signer, &[&read(list)])
        );
    };
    println!(
        "PROBE6 handed nothing: {}",
        revocation_by_lists(&signer, &[])
    );
    say("a full list that does not name it", "full.crl");
    say("a full list that names it", "names-it.crl");
    say(
        "a list for authorities' certificates only",
        "idp-ca-only.crl",
    );
    say(
        "the same, and it names the certificate",
        "names-it-ca-only.crl",
    );
    say("a list for users' certificates only", "idp-user-only.crl");
    say(
        "a list for the place that the certificate names",
        "idp-same-point.crl",
    );
    say(
        "a list for another place than the certificate names",
        "idp-other-point.crl",
    );
    say("a list of only some reasons", "idp-some-reasons.crl");
    say(
        "a list that its issuer makes for others",
        "idp-indirect.crl",
    );
    say("a list of changes alone", "delta.crl");
    say(
        "the same, and it names the certificate",
        "names-it-delta.crl",
    );
    say(
        "a list with a part that is not known and must be",
        "unknown-critical.crl",
    );
    say(
        "a list with a part that is not known and need not be",
        "unknown-plain.crl",
    );
    say("a list whose time is over", "expired.crl");
    say("a list whose time has not come", "early.crl");
    say(
        "a list of another authority with the same name",
        "other-key.crl",
    );
    // With the other authority's certificate handed over as the
    // issuer, for comparison: then it is its list.
    println!(
        "PROBE6 the same, with that authority's certificate as the issuer: {}",
        revocation_by_lists(
            &[read("signer.cer"), read("other-root.cer")],
            &[&read("other-key.crl")]
        )
    );
    // Two lists at once: one that does not count, and the full one.
    println!(
        "PROBE6 a list of changes and the full list that names it: {}",
        revocation_by_lists(&signer, &[&read("delta.crl"), &read("names-it.crl")])
    );
    println!(
        "PROBE6 a list for authorities only and the full list: {}",
        revocation_by_lists(&signer, &[&read("idp-ca-only.crl"), &read("full.crl")])
    );
}

/// What Windows has stored of what it fetched for this user.
fn stored() -> BTreeSet<String> {
    let output = Command::new("certutil").arg("-urlcache").output().unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| line.contains("://"))
        .map(str::to_owned)
        .collect()
}

fn newly(before: &BTreeSet<String>, label: &str) -> BTreeSet<String> {
    let now = stored();
    let new: Vec<&String> = now.difference(before).collect();
    println!(
        "PROBE   stored since the last look ({label}): {} new of {}",
        new.len(),
        now.len()
    );
    for address in new {
        println!("PROBE     + {address}");
    }
    now
}

/// One element of DER: its tag, its content and what follows it.
fn element_of(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first & 0x80 == 0 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let length = rest[..count]
            .iter()
            .fold(0usize, |so_far, &byte| (so_far << 8) | byte as usize);
        (length, &rest[count..])
    };
    if rest.len() < length {
        return None;
    }
    Some((tag, &rest[..length], &rest[length..]))
}

/// The number that a certificate's issuer gave it, as a question to an
/// authority about one certificate writes it.
fn number_of(der: &[u8]) -> String {
    let number = || {
        let (_, certificate, _) = element_of(der)?;
        let (_, signed, _) = element_of(certificate)?;
        let (tag, content, rest) = element_of(signed)?;
        // The version comes first, where it is written at all.
        let (tag, content) = if tag == 0xa0 {
            let (tag, content, _) = element_of(rest)?;
            (tag, content)
        } else {
            (tag, content)
        };
        (tag == 0x02).then(|| hex(content))
    };
    number().unwrap_or_else(|| "not read".to_owned())
}

fn print_chain(indent: &str, chain: &Chain, with_addresses: bool) {
    println!(
        "PROBE {indent}chain: errors 0x{:08x}, info 0x{:08x}, {} certificates",
        chain.errors,
        chain.info,
        chain.elements.len()
    );
    for (index, element) in chain.elements.iter().enumerate() {
        println!(
            "PROBE {indent}  {index}: {:?}; errors 0x{:08x}, info 0x{:08x}, revocation {:?}; number {}, sha256 {}",
            element.subject,
            element.errors,
            element.info,
            element.revocation,
            number_of(&element.der),
            &hex(&Sha256::digest(&element.der))[..16]
        );
        if with_addresses {
            for address in addresses(&element.der) {
                println!("PROBE {indent}       names {address}");
            }
        }
    }
}

fn print_answer(label: &str, answer: &(i32, u32, Vec<Signer>, u128), with_addresses: bool) {
    println!(
        "PROBE   {label}: status 0x{:08x}, {} signers, {} ms",
        answer.0 as u32, answer.1, answer.3
    );
    for (index, signer) in answer.2.iter().enumerate() {
        println!(
            "PROBE     signer {index}: kind {}, error 0x{:08x}, as of {}, {} countersigners",
            signer.kind,
            signer.error,
            signer.as_of,
            signer.counter.len()
        );
        match &signer.chain {
            Some(chain) => print_chain("      ", chain, with_addresses),
            None => println!("PROBE       no chain"),
        }
        for (other, counter) in signer.counter.iter().enumerate() {
            println!(
                "PROBE       countersigner {other}: kind {}, error 0x{:08x}, as of {}",
                counter.kind, counter.error, counter.as_of
            );
            match &counter.chain {
                Some(chain) => print_chain("          ", chain, with_addresses),
                None => println!("PROBE           no chain"),
            }
        }
    }
}

fn packages() -> Vec<PathBuf> {
    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "Get-AppxPackage | Where-Object { $_.InstallLocation -and (Test-Path -LiteralPath (Join-Path $_.InstallLocation 'AppxSignature.p7x')) } | Select-Object -First 40 -ExpandProperty InstallLocation",
        ])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect()
}

#[test]
fn probe_what_windows_asks_and_of_whom() {
    println!(
        "PROBE the extended CERT_REVOCATION_PARA has {} bytes, the short one {}",
        size_of::<RevocationPara>(),
        size_of::<CERT_REVOCATION_PARA>()
    );
    let mut subjects: Vec<(String, Option<PathBuf>, Option<Vec<u8>>)> = Vec::new();
    for path in [
        r"C:\Program Files\dotnet\dotnet.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\Mozilla Firefox\firefox.exe",
        r"C:\Program Files\Git\cmd\git.exe",
        r"C:\Program Files\PowerShell\7\pwsh.exe",
    ] {
        if Path::new(path).is_file() {
            subjects.push((path.to_owned(), Some(PathBuf::from(path)), None));
        } else {
            println!("PROBE not on this machine: {path}");
        }
    }
    let all = packages();
    println!("PROBE {} packages with a signature file", all.len());
    // One of the Store's own, and the first two others.
    let mut taken = 0;
    for folder in &all {
        let name = folder.file_name().unwrap().to_string_lossy().into_owned();
        let wanted = name.starts_with("Microsoft.SecHealthUI") || taken < 2;
        if !wanted {
            continue;
        }
        match std::fs::read(folder.join("AppxSignature.p7x")) {
            Ok(bytes) => {
                taken += 1;
                subjects.push((format!("the signature file of {name}"), None, Some(bytes)));
            }
            Err(error) => println!("PROBE not read: the signature file of {name}: {error}"),
        }
    }

    let mut seen = stored();
    println!("PROBE stored at the start: {} addresses", seen.len());
    for (label, path, bytes) in &subjects {
        println!("PROBE ===== {label}");
        let asked = match (path, bytes) {
            (Some(path), _) => Asked::File(path),
            (None, Some(bytes)) => Asked::Package(bytes),
            (None, None) => continue,
        };

        let first = ask(&asked, false);
        print_answer("A. Windows, without the network", &first, true);
        seen = newly(&seen, "after A");

        // The chains that Windows built: the first signer's, and its
        // countersigners'.
        let mut chains: Vec<(String, Vec<Vec<u8>>)> = Vec::new();
        if let Some(signer) = first.2.first() {
            if let Some(chain) = &signer.chain {
                chains.push((
                    "the signer's chain".to_owned(),
                    chain
                        .elements
                        .iter()
                        .map(|element| element.der.clone())
                        .collect(),
                ));
            }
            for (index, counter) in signer.counter.iter().enumerate() {
                if let Some(chain) = &counter.chain {
                    chains.push((
                        format!("the chain of countersigner {index}"),
                        chain
                            .elements
                            .iter()
                            .map(|element| element.der.clone())
                            .collect(),
                    ));
                }
            }
        }

        for (name, chain) in &chains {
            for line in revocation(chain, false, 15_000) {
                println!(
                    "PROBE   B. {name}, asked by its certificates, without the network: {line}"
                );
            }
        }
        seen = newly(&seen, "after B");

        // Only the signer's chain is asked about with the network here.
        if let Some((name, chain)) = chains.first() {
            for line in revocation(chain, true, 15_000) {
                println!("PROBE   C. {name}, asked by its certificates, WITH the network: {line}");
            }
        }
        seen = newly(&seen, "after C");

        let again = ask(&asked, false);
        print_answer("D. Windows, without the network, once more", &again, false);
        seen = newly(&seen, "after D");

        let online = ask(&asked, true);
        print_answer("E. Windows, WITH the network", &online, false);
        seen = newly(&seen, "after E");

        let last = ask(&asked, false);
        print_answer("F. Windows, without the network, at the end", &last, false);
        seen = newly(&seen, "after F");
    }
}

/// Takes every call at `port` and never answers. Says how many came.
fn hangs(port: u16) -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let came = Arc::new(AtomicUsize::new(0));
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let count = Arc::clone(&came);
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            held.push(stream);
        }
    });
    came
}

/// Serves the files of `folder` at `port`, one request a call, and
/// keeps what each caller sent.
fn serves(port: u16, folder: PathBuf) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    let asked = Arc::new(Mutex::new(Vec::new()));
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let kept = Arc::clone(&asked);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut request = Vec::new();
            let mut piece = [0_u8; 1024];
            while !request.windows(4).any(|four| four == b"\r\n\r\n") && request.len() < 8192 {
                match stream.read(&mut piece) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => request.extend_from_slice(&piece[..read]),
                }
            }
            let text = String::from_utf8_lossy(&request).into_owned();
            let path = text
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .trim_start_matches('/')
                .to_owned();
            kept.lock().unwrap().push(text.replace("\r\n", " | "));
            let answer = match std::fs::read(folder.join(&path)) {
                Ok(bytes) if !path.contains("..") && !path.is_empty() => {
                    let mut answer = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    )
                    .into_bytes();
                    answer.extend_from_slice(&bytes);
                    answer
                }
                _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec(),
            };
            let _ = stream.write_all(&answer);
        }
    });
    asked
}

/// How a listener that does not behave answers.
#[derive(Clone, Copy)]
enum Unkind {
    /// The head of an answer at once, then the file a byte a second.
    Trickles,
    /// The head of an answer that promises four gigabytes, then zeros
    /// for as long as they are taken.
    Floods,
    /// The first line of an answer, a byte a second.
    Stalls,
    /// The head of an answer that promises no length, then zeros for
    /// as long as they are taken.
    FloodsUnsized,
}

/// Takes every call at `port`, reads what is asked and answers as
/// `how` says. Says how many bytes it has sent after the head, and how
/// many calls came.
fn unkind(
    port: u16,
    folder: PathBuf,
    how: Unkind,
) -> (
    std::sync::Arc<std::sync::atomic::AtomicU64>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    let sent = Arc::new(AtomicU64::new(0));
    let came = Arc::new(AtomicUsize::new(0));
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let (count, calls) = (Arc::clone(&sent), Arc::clone(&came));
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            calls.fetch_add(1, Ordering::SeqCst);
            let count = Arc::clone(&count);
            let folder = folder.clone();
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let mut request = Vec::new();
                let mut piece = [0_u8; 1024];
                while !request.windows(4).any(|four| four == b"\r\n\r\n") && request.len() < 8192 {
                    match stream.read(&mut piece) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&piece[..read]),
                    }
                }
                let text = String::from_utf8_lossy(&request).into_owned();
                let path = text
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .trim_start_matches('/')
                    .to_owned();
                match how {
                    Unkind::Trickles => {
                        let Ok(bytes) = std::fs::read(folder.join(&path)) else {
                            return;
                        };
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        );
                        if stream.write_all(head.as_bytes()).is_err() {
                            return;
                        }
                        for byte in bytes {
                            if stream.write_all(&[byte]).is_err() || stream.flush().is_err() {
                                return;
                            }
                            count.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(std::time::Duration::from_secs(1));
                        }
                    }
                    Unkind::Floods | Unkind::FloodsUnsized => {
                        let head = if matches!(how, Unkind::Floods) {
                            "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: 4294967295\r\nConnection: close\r\n\r\n"
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nConnection: close\r\n\r\n"
                        };
                        if stream.write_all(head.as_bytes()).is_err() {
                            return;
                        }
                        let zeros = vec![0_u8; 64 * 1024];
                        // No more than two gigabytes, whatever is taken.
                        while count.load(Ordering::SeqCst) < 2 * 1024 * 1024 * 1024 {
                            match stream.write(&zeros) {
                                Ok(0) | Err(_) => return,
                                Ok(written) => {
                                    count.fetch_add(written as u64, Ordering::SeqCst);
                                }
                            }
                        }
                    }
                    Unkind::Stalls => {
                        for byte in b"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\n" {
                            if stream.write_all(&[*byte]).is_err() || stream.flush().is_err() {
                                return;
                            }
                            count.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(std::time::Duration::from_secs(1));
                        }
                    }
                }
            });
        }
    });
    (sent, came)
}

/// How many bytes Windows keeps of what it fetched, for this account.
fn kept_bytes() -> u64 {
    let Ok(home) = std::env::var("USERPROFILE") else {
        return 0;
    };
    let folder = Path::new(&home).join("AppData\\LocalLow\\Microsoft\\CryptnetUrlCache\\Content");
    std::fs::read_dir(folder)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| entry.metadata().ok())
                .map(|metadata| metadata.len())
                .sum()
        })
        .unwrap_or(0)
}

/// The other half of a question that is asked in a process of its own:
/// this test does nothing unless it is told which certificates to ask
/// about. It waits for a line first, so that whoever started it can
/// put it under a limit before it calls anybody.
#[test]
fn probe_child_asks() {
    let Ok(chain) = std::env::var("WARDEN_PROBE_CHILD_CHAIN") else {
        return;
    };
    let limit = std::env::var("WARDEN_PROBE_CHILD_LIMIT")
        .ok()
        .and_then(|limit| limit.parse().ok())
        .unwrap_or(6_000);
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    let chain: Vec<Vec<u8>> = chain
        .split(';')
        .map(|path| std::fs::read(path).unwrap())
        .collect();
    for line in revocation(&chain, true, limit) {
        println!("CHILD {line}");
    }
    println!("CHILD done");
}

/// What a process of its own, started for one question, said, how it
/// ended and after how long, and the most memory it had.
struct Child {
    said: String,
    ended: String,
    ms: u128,
    peak: u64,
}

/// Asks about `chain` in a process of its own, under a job that ends
/// with it and, if `memory` says so, lets it have no more than that.
/// A process that has not ended after `patience` is ended.
fn in_a_child(chain: &[PathBuf], limit: u32, memory: Option<usize>, patience: u64) -> Child {
    use std::io::{Read, Write};
    use std::os::windows::io::AsRawHandle;
    use std::process::Stdio;

    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    };

    let paths: Vec<String> = chain
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "probe::probe_child_asks",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("WARDEN_PROBE_CHILD_CHAIN", paths.join(";"))
        .env("WARDEN_PROBE_CHILD_LIMIT", limit.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // SAFETY: no name and no security attributes; the handle is closed
    // at the end of this function.
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    assert!(!job.is_null(), "a job");
    // SAFETY: a structure of plain numbers, for which all zeros is a
    // value.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    if let Some(memory) = memory {
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        limits.ProcessMemoryLimit = memory;
    }
    // SAFETY: the structure is the one that this class of information
    // takes, with its size.
    let set = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    assert!(set != 0, "the job's limits");
    // SAFETY: both handles are open.
    let assigned = unsafe { AssignProcessToJobObject(job, child.as_raw_handle().cast()) };
    assert!(assigned != 0, "the process in the job");

    // Only now is the process told to go.
    let started = Instant::now();
    let mut stdin = child.stdin.take().unwrap();
    let _ = stdin.write_all(b"go\n");
    drop(stdin);
    let mut stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut said = String::new();
        let _ = stdout.read_to_string(&mut said);
        said
    });
    let mut ended = None;
    while started.elapsed().as_secs() < patience {
        if let Ok(Some(status)) = child.try_wait() {
            ended = Some(format!("by itself, {status}"));
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let ms = started.elapsed().as_millis();
    let ended = ended.unwrap_or_else(|| {
        // SAFETY: the job is open.
        unsafe { TerminateJobObject(job, 99) };
        let status = child.wait().unwrap();
        format!("ENDED BY ITS PARENT after {patience} s, {status}")
    });
    // SAFETY: as above, to read what the job counted.
    let mut counted: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the structure and its size go together.
    unsafe {
        QueryInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw mut counted).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ptr::null_mut(),
        );
    }
    let said = reader.join().unwrap();
    // SAFETY: the job's handle, closed once.
    unsafe { windows_sys::Win32::Foundation::CloseHandle(job) };
    Child {
        said: said
            .lines()
            .filter_map(|line| line.find("CHILD").map(|at| &line[at..]))
            .collect::<Vec<_>>()
            .join(" / "),
        ended,
        ms,
        peak: counted.PeakProcessMemoryUsed as u64,
    }
}

/// Whether a question that a process of its own asked serves the
/// process that started it, and what a limit on such a process is
/// worth against an address that sends without end.
#[test]
fn probe_what_a_child_fetches() {
    use std::sync::atomic::Ordering;

    let dir = std::env::temp_dir().join(format!("warden-probe-child-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // A signature of the runner's own, which nobody here has asked
    // about yet: this test is the first of the three.
    let program = Path::new(r"C:\Program Files\dotnet\dotnet.exe");
    if program.exists() {
        let asked = Asked::File(program);
        let first = ask(&asked, false);
        print_answer("G. this process, without the network", &first, false);
        let chain: Vec<PathBuf> = first
            .2
            .first()
            .and_then(|signer| signer.chain.as_ref())
            .map(|chain| {
                chain
                    .elements
                    .iter()
                    .enumerate()
                    .map(|(index, element)| {
                        let path = dir.join(format!("{index}.cer"));
                        std::fs::write(&path, &element.der).unwrap();
                        path
                    })
                    .collect()
            })
            .unwrap_or_default();
        let child = in_a_child(&chain, 6_000, None, 30);
        println!(
            "PROBE3 a process of its own asked about that chain with the network: {}; it ended {}, after {} ms, with at most {} bytes of memory",
            child.said, child.ended, child.ms, child.peak
        );
        let again = ask(&asked, false);
        print_answer(
            "H. this process once more, without the network, after the other one asked",
            &again,
            false,
        );
    } else {
        println!("PROBE3 not on this machine: {}", program.display());
    }

    let Some(folder) = std::env::var_os("WARDEN_PROBE_FILES").map(PathBuf::from) else {
        println!("PROBE3 no certificates were made for this probe");
        return;
    };
    let (flooded, calls) = unkind(47917, folder.clone(), Unkind::Floods);
    let chain = |name: &str| {
        vec![
            folder.join(format!("{name}.cer")),
            folder.join(format!("root-{name}.cer")),
        ]
    };
    let watch = |label: &str| {
        for wait in [0_u64, 5, 5, 10] {
            std::thread::sleep(std::time::Duration::from_secs(wait));
            println!(
                "PROBE3   {label}: sent without end so far {} bytes, in {} calls",
                flooded.load(Ordering::SeqCst),
                calls.load(Ordering::SeqCst)
            );
        }
    };

    let child = in_a_child(&chain("r"), 6_000, None, 30);
    println!(
        "PROBE3 an address that sends without end, asked by a process of its own with no limit on its memory: {}; it ended {}, after {} ms, with at most {} bytes of memory",
        child.said, child.ended, child.ms, child.peak
    );
    watch("after that process");

    let child = in_a_child(&chain("s"), 6_000, Some(64 * 1024 * 1024), 30);
    println!(
        "PROBE3 the same, with no more than 64 MiB for the process: {}; it ended {}, after {} ms, with at most {} bytes of memory",
        child.said, child.ended, child.ms, child.peak
    );
    watch("after the process with a limit");

    let child = in_a_child(&chain("t"), 6_000, Some(64 * 1024 * 1024), 2);
    println!(
        "PROBE3 the same, and ended by its parent after two seconds: {}; it ended {}, after {} ms, with at most {} bytes of memory",
        child.said, child.ended, child.ms, child.peak
    );
    watch("after the process that was ended");

    // Zeros without end and without a promised length.
    let (unsized_sent, unsized_calls) = unkind(47918, folder.clone(), Unkind::FloodsUnsized);
    let child = in_a_child(&chain("u"), 6_000, Some(64 * 1024 * 1024), 30);
    println!(
        "PROBE3 zeros without end and without a promised length, no more than 64 MiB for the process: {}; it ended {}, after {} ms, with at most {} bytes of memory; sent {} bytes in {} calls",
        child.said,
        child.ended,
        child.ms,
        child.peak,
        unsized_sent.load(Ordering::SeqCst),
        unsized_calls.load(Ordering::SeqCst)
    );
    std::thread::sleep(std::time::Duration::from_secs(5));
    println!(
        "PROBE3   five seconds later: sent {} bytes in {} calls",
        unsized_sent.load(Ordering::SeqCst),
        unsized_calls.load(Ordering::SeqCst)
    );
    let child = in_a_child(&chain("w"), 6_000, None, 30);
    println!(
        "PROBE3 the same with no limit on the memory: {}; it ended {}, after {} ms, with at most {} bytes of memory; sent {} bytes in {} calls",
        child.said,
        child.ended,
        child.ms,
        child.peak,
        unsized_sent.load(Ordering::SeqCst),
        unsized_calls.load(Ordering::SeqCst)
    );

    // A byte a second, and a parent that does not wait for the limit.
    let (trickled, trickle_calls) = unkind(47919, folder.clone(), Unkind::Trickles);
    let child = in_a_child(&chain("v"), 6_000, Some(64 * 1024 * 1024), 1);
    println!(
        "PROBE3 a list a byte a second, and a parent that ends the process after one second: {}; it ended {}, after {} ms; sent {} bytes in {} calls",
        child.said,
        child.ended,
        child.ms,
        trickled.load(Ordering::SeqCst),
        trickle_calls.load(Ordering::SeqCst)
    );
    std::thread::sleep(std::time::Duration::from_secs(5));
    println!(
        "PROBE3   five seconds later: sent {} bytes in {} calls",
        trickled.load(Ordering::SeqCst),
        trickle_calls.load(Ordering::SeqCst)
    );

    // And that a limit on the memory does not keep an honest question
    // from being answered: a chain of the runner's own that nobody has
    // asked about yet.
    let program = Path::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe");
    if program.exists() {
        let asked = Asked::File(program);
        let first = ask(&asked, false);
        print_answer("I. this process, without the network", &first, false);
        let chain: Vec<PathBuf> = first
            .2
            .first()
            .and_then(|signer| signer.chain.as_ref())
            .map(|chain| {
                chain
                    .elements
                    .iter()
                    .enumerate()
                    .map(|(index, element)| {
                        let path = dir.join(format!("chrome-{index}.cer"));
                        std::fs::write(&path, &element.der).unwrap();
                        path
                    })
                    .collect()
            })
            .unwrap_or_default();
        let child = in_a_child(&chain, 6_000, Some(64 * 1024 * 1024), 30);
        println!(
            "PROBE3 a process of its own with no more than 64 MiB asked about that chain: {}; it ended {}, after {} ms, with at most {} bytes of memory",
            child.said, child.ended, child.ms, child.peak
        );
        let again = ask(&asked, false);
        print_answer(
            "J. this process once more, without the network, after the other one asked",
            &again,
            false,
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Answers every request at `port` with `answer`, which is handed the
/// path that was asked for, and keeps what each caller sent: every
/// request of a call, for as long as the caller goes on.
fn answers(port: u16, answer: fn(&str) -> String) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    let asked = Arc::new(Mutex::new(Vec::new()));
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let kept = Arc::clone(&asked);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let kept = Arc::clone(&kept);
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(8)));
                loop {
                    let mut request = Vec::new();
                    let mut piece = [0_u8; 1024];
                    while !request.windows(4).any(|four| four == b"\r\n\r\n")
                        && request.len() < 16384
                    {
                        match stream.read(&mut piece) {
                            Ok(0) | Err(_) => return,
                            Ok(read) => request.extend_from_slice(&piece[..read]),
                        }
                    }
                    let text = String::from_utf8_lossy(&request).into_owned();
                    let path = text.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    // What a caller offers to log in with is not printed:
                    // only that it did, with which scheme and how long.
                    let shown: Vec<String> = text
                        .split("\r\n")
                        .filter(|line| !line.is_empty())
                        .map(|line| match line.split_once(':') {
                            Some((name, value))
                                if name.eq_ignore_ascii_case("authorization")
                                    || name.eq_ignore_ascii_case("proxy-authorization") =>
                            {
                                let value = value.trim();
                                let scheme = value.split_whitespace().next().unwrap_or("");
                                format!("{name}: {scheme} AND {} MORE CHARACTERS", value.len())
                            }
                            _ => line.to_owned(),
                        })
                        .collect();
                    kept.lock().unwrap().push(shown.join(" | "));
                    if stream.write_all(answer(&path).as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    asked
}

/// What an address can make Windows do beside answering: go somewhere
/// else, and log in.
#[test]
fn probe_what_an_address_can_ask_for() {
    let Some(folder) = std::env::var_os("WARDEN_PROBE_FILES").map(PathBuf::from) else {
        println!("PROBE4 no certificates were made for this probe");
        return;
    };
    let chain = |name: &str| {
        vec![
            std::fs::read(folder.join(format!("{name}.cer"))).unwrap(),
            std::fs::read(folder.join(format!("root-{name}.cer"))).unwrap(),
        ]
    };
    // "Go elsewhere": to another port of this computer, and to another
    // name that leads to it.
    let moved = answers(47920, |path| {
        let to = match path {
            "/xa.crl" => "http://127.0.0.1:47921/xa-moved.crl",
            "/xb.crl" => "http://probe-two.warden-test.example:47921/xb-moved.crl",
            // To an address that wants a login: this computer by its
            // number, by a name without a dot, and by a full name.
            "/xc.crl" => "http://127.0.0.1:47922/xc-moved.crl",
            "/xd.crl" => "http://probe-short:47922/xd-moved.crl",
            "/xe.crl" => "http://probe-two.warden-test.example:47922/xe-moved.crl",
            "/xf.crl" => "http://localhost:47922/xf-moved.crl",
            _ => "http://127.0.0.1:47921/nothing.crl",
        };
        format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n")
    });
    let served = serves(47921, folder.clone());
    // "Log in first."
    let login = answers(47922, |_| {
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n".to_owned()
    });

    let ask = |label: &str, name: &str| {
        let started = Instant::now();
        for line in revocation(&chain(name), true, 6_000) {
            println!("PROBE4 {label}: {line}");
        }
        println!("PROBE4   {} ms in all", started.elapsed().as_millis());
    };
    for name in ["xa", "xb", "xc", "xd", "xe", "xf", "za", "zb", "zc"] {
        for address in addresses(&std::fs::read(folder.join(format!("{name}.cer"))).unwrap()) {
            println!("PROBE4 certificate {name} names {address}");
        }
    }
    ask(
        "1. its address says: go to another port of this computer",
        "xa",
    );
    ask("2. its address says: go to another name", "xb");
    for request in moved.lock().unwrap().iter() {
        println!("PROBE4   the address that sends callers on was sent: {request}");
    }
    for request in served.lock().unwrap().iter() {
        println!("PROBE4   the place that callers were sent on to was sent: {request}");
    }
    ask(
        "2a. a full name says: go to this computer by its number, which wants a login",
        "xc",
    );
    ask(
        "2b. a full name says: go to a name without a dot, which wants a login",
        "xd",
    );
    ask(
        "2c. a full name says: go to another full name, which wants a login",
        "xe",
    );
    ask(
        "2d. a full name says: go to localhost, which wants a login",
        "xf",
    );
    ask(
        "3. its address says: log in first; the address is this computer by its number",
        "za",
    );
    ask(
        "4. the same; the address is a full name that leads to this computer",
        "zb",
    );
    ask(
        "5. the same; the address is a name without a dot that leads to this computer",
        "zc",
    );
    std::thread::sleep(std::time::Duration::from_secs(2));
    for request in login.lock().unwrap().iter() {
        println!("PROBE4   the address that wants a login was sent: {request}");
    }
}

#[test]
fn probe_what_a_question_about_a_certificate_does() {
    use std::sync::atomic::Ordering;

    let Some(folder) = std::env::var_os("WARDEN_PROBE_FILES").map(PathBuf::from) else {
        println!("PROBE2 no certificates were made for this probe");
        return;
    };
    let der = |name: &str| std::fs::read(folder.join(format!("{name}.cer"))).unwrap();
    let came = hangs(47912);
    let asked = serves(47913, folder.clone());
    let (trickled, trickle_calls) = unkind(47914, folder.clone(), Unkind::Trickles);
    let (flooded, flood_calls) = unkind(47915, folder.clone(), Unkind::Floods);
    let (stalled, stall_calls) = unkind(47916, folder.clone(), Unkind::Stalls);
    let chain = |name: &str| vec![der(name), der(&format!("root-{name}"))];
    let ask = |label: &str, name: &str, network: bool, limit: u32| {
        let started = Instant::now();
        for line in revocation(&chain(name), network, limit) {
            println!("PROBE2 {label}: {line}");
        }
        println!(
            "PROBE2   {} ms in all; calls taken and never answered so far: {}; requests served so far: {}",
            started.elapsed().as_millis(),
            came.load(Ordering::SeqCst),
            asked.lock().unwrap().len()
        );
    };
    for name in [
        "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q",
    ] {
        for address in addresses(&der(name)) {
            println!("PROBE2 certificate {name} names {address}");
        }
    }
    let before = stored();

    ask(
        "1. nothing listens at its address, limit 5 s",
        "a",
        true,
        5_000,
    );
    ask("2. the same once more", "a", true, 5_000);
    ask(
        "3. its address takes the call and never answers, limit 10 s",
        "b",
        true,
        10_000,
    );
    ask("4. the same once more, limit 10 s", "b", true, 10_000);
    ask(
        "5. another certificate, same kind of address, limit 4 s",
        "j",
        true,
        4_000,
    );
    ask(
        "6. its address serves a list that does not name it",
        "c",
        true,
        5_000,
    );
    ask("7. the same without the network", "c", false, 5_000);
    ask(
        "8. its address serves a list that names it",
        "d",
        true,
        5_000,
    );
    ask("9. the same without the network", "d", false, 5_000);
    ask("10. it names no address", "e", true, 5_000);
    ask(
        "11. its address says that there is no such list",
        "f",
        true,
        5_000,
    );
    ask(
        "12. its address serves bytes that are no list",
        "g",
        true,
        5_000,
    );
    ask(
        "13. its address serves a list whose time is over",
        "h",
        true,
        5_000,
    );
    ask(
        "14. its address serves a list of another issuer",
        "i",
        true,
        5_000,
    );
    ask("15. the list that names it, once more", "d", true, 5_000);
    ask(
        "16. its address takes the call and never answers, limit 6 s",
        "k",
        true,
        6_000,
    );
    ask(
        "17. its first address never answers and its second serves a list, limit 6 s",
        "l",
        true,
        6_000,
    );
    ask("18. the same once more", "l", true, 6_000);

    println!(
        "PROBE2 before the listeners that do not behave: this process: {}",
        {
            let asked = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!(
                    "$p = Get-Process -Id {}; \"private $($p.PrivateMemorySize64) working $($p.WorkingSet64) threads $($p.Threads.Count)\"",
                    std::process::id()
                ),
            ])
            .output();
            match asked {
                Ok(output) => String::from_utf8_lossy(&output.stdout).trim().to_owned(),
                Err(error) => format!("not asked: {error}"),
            }
        }
    );
    let unkindly = |label: &str, name: &str, limit: u32| {
        let kept = kept_bytes();
        ask(label, name, true, limit);
        println!(
            "PROBE2   sent after the head so far: a byte a second {} (calls {}), without end {} (calls {}), a first line a byte a second {} (calls {}); what Windows keeps grew by {} bytes",
            trickled.load(Ordering::SeqCst),
            trickle_calls.load(Ordering::SeqCst),
            flooded.load(Ordering::SeqCst),
            flood_calls.load(Ordering::SeqCst),
            stalled.load(Ordering::SeqCst),
            stall_calls.load(Ordering::SeqCst),
            kept_bytes().saturating_sub(kept)
        );
    };
    unkindly(
        "19. its address sends a list a byte a second, limit 6 s",
        "m",
        6_000,
    );
    unkindly("20. the same once more", "m", 6_000);
    unkindly(
        "21. its address sends the first line of an answer a byte a second, limit 6 s",
        "p",
        6_000,
    );
    unkindly(
        "22. its address sends zeros without end, limit 6 s",
        "n",
        6_000,
    );
    unkindly("23. the same once more", "n", 6_000);
    unkindly(
        "24. its address is a name that nobody knows, limit 6 s",
        "o",
        6_000,
    );
    unkindly("25. the same once more", "o", 6_000);
    unkindly("26. a byte a second, with a limit of 20 s", "q", 20_000);
    // What goes on after a question is over: for two minutes, what the
    // listeners were still able to send, how much memory this process
    // has, and what Windows keeps.
    let memory = || {
        let asked = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!(
                    "$p = Get-Process -Id {}; \"private $($p.PrivateMemorySize64) working $($p.WorkingSet64) threads $($p.Threads.Count)\"",
                    std::process::id()
                ),
            ])
            .output();
        match asked {
            Ok(output) => String::from_utf8_lossy(&output.stdout).trim().to_owned(),
            Err(error) => format!("not asked: {error}"),
        }
    };
    let begun = Instant::now();
    for _ in 0..13 {
        println!(
            "PROBE2 {} s after the last question: a byte a second {} (calls {}), without end {} (calls {}), a first line {} (calls {}); this process: {}; Windows keeps {} bytes",
            begun.elapsed().as_secs(),
            trickled.load(Ordering::SeqCst),
            trickle_calls.load(Ordering::SeqCst),
            flooded.load(Ordering::SeqCst),
            flood_calls.load(Ordering::SeqCst),
            stalled.load(Ordering::SeqCst),
            stall_calls.load(Ordering::SeqCst),
            memory(),
            kept_bytes()
        );
        std::thread::sleep(std::time::Duration::from_secs(10));
    }

    for request in asked.lock().unwrap().iter() {
        println!(
            "PROBE2 a request that was served: {}",
            &request[..request.len().min(400)]
        );
    }
    newly(
        &before,
        "after the questions about the certificates made here",
    );
}
