//! What Warden asks of Windows about a signature.
//!
//! Three questions, one for each route: does the signature inside this
//! executable hold, is this file listed in a catalogue whose signature
//! holds, and does the signature of this package hold. Each goes to
//! `WinVerifyTrust`, the function Windows itself uses, and each answer
//! comes back with the chain of certificates Windows built, from which
//! this module reads who signed, whether the chain ends in a root of
//! Microsoft's, and whether revocation was checked.
//!
//! A fourth question is about a certificate and not about a signature:
//! is it on this list of revoked certificates? The list is handed over,
//! and Windows asks nobody: see [`judged`].
//!
//! Nothing here decides anything. Which signers count is for the trust
//! list, and which route may be tried for which file is for the caller.
//!
//! Windows is asked about a file through an open handle and is told no
//! path of the file: see [`NAME_FOR_WINDOWS`]. And a file that a scan
//! has open is opened once more for the check from the open file
//! itself, by no name: see [`once_more`].
//!
//! This is the only module of the crate with `unsafe` code. Each block is
//! one call of a Windows function, or reads memory that such a call handed
//! out, with what makes it sound written next to it.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Seek, SeekFrom};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::time::SystemTime;

use sha2::{Digest, Sha256};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_COMPLETE_IF_OPLOCKED, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT,
    NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    CERT_E_CHAINING, CERT_E_EXPIRED, CERT_E_PURPOSE, CERT_E_REVOCATION_FAILURE, CERT_E_REVOKED,
    CERT_E_UNTRUSTEDCA, CERT_E_UNTRUSTEDROOT, CERT_E_WRONG_USAGE, CRYPT_E_NO_REVOCATION_CHECK,
    CRYPT_E_REVOCATION_OFFLINE, CRYPT_E_REVOKED, ERROR_NO_TOKEN, HANDLE, INVALID_HANDLE_VALUE,
    NTE_BAD_ALGID, NTSTATUS, RtlNtStatusToDosError, STATUS_OPLOCK_BREAK_IN_PROGRESS,
    TRUST_E_BAD_DIGEST, TRUST_E_CERT_SIGNATURE, TRUST_E_COUNTER_SIGNER, TRUST_E_EXPLICIT_DISTRUST,
    TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN,
    TRUST_E_SUBJECT_NOT_TRUSTED, UNICODE_STRING,
};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_SHA1_ALGORITHM, BCRYPT_SHA256_ALGORITHM, CERT_CHAIN_CONTEXT,
    CERT_CHAIN_POLICY_MICROSOFT_ROOT, CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_STATUS,
    CERT_CONTEXT, CERT_CONTEXT_REVOCATION_TYPE, CERT_NAME_ATTR_TYPE, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    CERT_REVOCATION_PARA, CERT_REVOCATION_STATUS, CERT_STORE_ADD_ALWAYS, CERT_STORE_PROV_MEMORY,
    CERT_TRUST_IS_OFFLINE_REVOCATION, CERT_TRUST_IS_REVOKED, CERT_TRUST_REVOCATION_STATUS_UNKNOWN,
    CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION, CRL_CONTEXT, CertAddEncodedCRLToStore, CertCloseStore,
    CertCreateCertificateContext, CertFreeCRLContext, CertFreeCertificateContext,
    CertGetNameStringW, CertOpenStore, CertVerifyCertificateChainPolicy, CertVerifyRevocation,
    HCERTSTORE, MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG, PKCS_7_ASN_ENCODING,
    X509_ASN_ENCODING, szOID_COMMON_NAME, szOID_ORGANIZATION_NAME,
};
use windows_sys::Win32::Security::WinTrust::{
    DRIVER_ACTION_VERIFY, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_BLOB_INFO,
    WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_BLOB, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
    WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, WTD_REVOKE_WHOLECHAIN,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTD_UICONTEXT_EXECUTE,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows_sys::Win32::Security::{
    SECURITY_QUALITY_OF_SERVICE, SecurityIdentification, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
use windows_sys::core::{GUID, PCWSTR};

use crate::asking::Asked;
use crate::authority::{self, Judge, Judged};
use crate::request::Requests;
use crate::signature::{Certificate, Encoded, Found, Revocation, Signer, hex};
use crate::verify::{Network, Options, Os, Question};

/// The name that Windows is told beside the handle of a file whose
/// signature it is asked about.
///
/// Windows wants a name there. It reads the file through the handle,
/// and takes the name for a name: on the machines of this project's CI
/// the answers did not change with it, see the test below. One thing a
/// name can decide all the same, as a review of this project tried it
/// on a Windows 11: its ending picks the reader for kinds of files
/// that Windows tells by their ending, scripts for one, and a signed
/// program that is called a script is then read as a script, and its
/// signature does not fit.
///
/// So the name is this module's own, and one for every file. Every file
/// that Windows is asked about here is a Windows executable by its own
/// bytes, which the caller looked at before it asked, and the name says
/// no more than that. The file's path does not come here at all: text
/// that somebody else wrote does not reach Windows, and does not pick
/// how a file is read.
const NAME_FOR_WINDOWS: &str = "checked.exe";

/// What the second opening of a file asks for: its bytes, what the
/// system knows about it, and to wait for each of its own requests,
/// which is how a `File` of the standard library reads.
const TO_CHECK: u32 = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

/// What tells Windows that the bytes it is handed are the signature file
/// of an app package. Microsoft's own reader of packages passes the same
/// value.
const PACKAGE_SIGNATURE_SUBJECT: GUID = GUID::from_u128(0x5598cff1_68db_4340_b57f_1cacf88c9a51);
/// Most catalogues that are looked at for one file. A file is in one, or
/// in a few when updates replaced each other.
const MAX_CATALOGS: usize = 16;
/// Most certificates a chain is read for.
const MAX_CHAIN: usize = 32;
/// Room for the longest hash a catalogue uses.
const MAX_HASH_BYTES: usize = 64;
/// How Windows is told that bytes are a certificate, or a list of
/// revoked certificates, in the encoding that both have.
const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

/// Windows, asked through `WinVerifyTrust`.
pub(crate) struct Windows {
    options: Options,
    /// What fetches a list of revoked certificates, for a check that
    /// asks about listed signers. Windows fetches none for such a
    /// check.
    requests: Requests,
}

impl Windows {
    pub(crate) fn new(options: Options) -> Self {
        Self {
            options,
            requests: Requests::new(),
        }
    }

    /// Has Windows check one signature, and reads who made it.
    fn verify(&self, subject: Subject<'_>) -> Checked {
        let mut file_info;
        let mut catalog_info;
        let mut blob_info;
        let (choice, target) = match subject {
            Subject::File { path, handle } => {
                file_info = WINTRUST_FILE_INFO {
                    cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
                    pcwszFilePath: path.as_ptr(),
                    hFile: handle,
                    pgKnownSubject: ptr::null_mut(),
                };
                (
                    WTD_CHOICE_FILE,
                    WINTRUST_DATA_0 {
                        pFile: &raw mut file_info,
                    },
                )
            }
            Subject::Member {
                catalog,
                tag,
                path,
                handle,
                hash,
                admin,
            } => {
                catalog_info = WINTRUST_CATALOG_INFO {
                    cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                    dwCatalogVersion: 0,
                    pcwszCatalogFilePath: catalog.as_ptr(),
                    pcwszMemberTag: tag.as_ptr(),
                    pcwszMemberFilePath: path.as_ptr(),
                    hMemberFile: handle,
                    pbCalculatedFileHash: hash.as_mut_ptr(),
                    cbCalculatedFileHash: hash.len() as u32,
                    pcCatalogContext: ptr::null_mut(),
                    hCatAdmin: admin,
                };
                (
                    WTD_CHOICE_CATALOG,
                    WINTRUST_DATA_0 {
                        pCatalog: &raw mut catalog_info,
                    },
                )
            }
            Subject::PackageSignature { bytes, name } => {
                blob_info = WINTRUST_BLOB_INFO {
                    cbStruct: size_of::<WINTRUST_BLOB_INFO>() as u32,
                    gSubject: PACKAGE_SIGNATURE_SUBJECT,
                    pcwszDisplayName: name.as_ptr(),
                    cbMemObject: bytes.len() as u32,
                    // Windows only reads the bytes; the type of the field
                    // is what asks for a pointer that could be written to.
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
        // Only one of the three ways lets Windows ask whom it sees fit.
        // On the other two it goes by what it has stored: a check that
        // asks about listed signers asks for itself, about certificates
        // and not about a signature.
        if self.options.network != Network::AsWindowsSeesFit {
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

        // SAFETY: `action` and `data` are valid for the call. `data` points
        // to the one of the three structures above that matches
        // `dwUnionChoice`, and that structure points to strings that end
        // in a zero, to a handle that is open, or to bytes with their
        // length, all of which the caller borrowed to this function for
        // longer than the call. The first argument asks for no window.
        let status = unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &raw mut action,
                (&raw mut data).cast::<c_void>(),
            )
        };
        let signed = if data.hWVTStateData.is_null() {
            Signed::Unsaid
        } else {
            // SAFETY: the call above stored a state handle, and it is
            // closed only below.
            unsafe { signer_of(data.hWVTStateData) }
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: as for the first call. This one frees the state that
        // the first one allocated, and nothing reads that state after it.
        unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &raw mut action,
                (&raw mut data).cast::<c_void>(),
            );
        }
        Checked { status, signed }
    }
}

/// What `WinVerifyTrust` is asked about.
enum Subject<'a> {
    /// The signature inside a file.
    File { path: &'a [u16], handle: HANDLE },
    /// A file as a member of a catalogue.
    Member {
        catalog: &'a [u16],
        tag: &'a [u16],
        path: &'a [u16],
        handle: HANDLE,
        hash: &'a mut [u8],
        admin: isize,
    },
    /// The signature file of an app package, in memory.
    PackageSignature { bytes: &'a [u8], name: &'a [u16] },
}

/// What `WinVerifyTrust` said, and who signed if it got that far.
struct Checked {
    status: i32,
    signed: Signed,
}

/// What the state of a `WinVerifyTrust` call says about who signed.
enum Signed {
    /// Nothing that can be read: it names no signer, or no chain.
    Unsaid,
    /// A chain of a form that this check does not read: one of more
    /// than one part.
    Unread,
    /// The signer, and the chain that Windows built.
    By {
        signer: Signer,
        /// Whether Windows itself has a certificate of the chain below
        /// its root as revoked.
        revoked: bool,
    },
}

impl Os for Windows {
    fn once_more(&self, open: &File) -> io::Result<File> {
        once_more(open)
    }

    fn embedded(&self, file: &File) -> Found {
        self.embedded_as(&in_utf16(NAME_FOR_WINDOWS), file)
    }

    fn catalog(&self, file: &File) -> Found {
        self.catalog_as(&in_utf16(NAME_FOR_WINDOWS), file)
    }

    fn package_signature(&self, signature_file: &[u8]) -> Found {
        if u32::try_from(signature_file.len()).is_err() {
            return Found::Invalid {
                why: "the signature file of the file's package is too large".to_owned(),
            };
        }
        let name = in_utf16("AppxSignature.p7x");
        let checked = self.verify(Subject::PackageSignature {
            bytes: signature_file,
            name: &name,
        });
        found(checked, None)
    }

    fn revoked(&self, question: &Question<'_>, stopped: &dyn Fn() -> bool) -> Asked {
        // With no rights but the program's own. A scan that reads for
        // a caller puts the caller's rights on around each opening and
        // takes them off again, and a check is not called with them
        // on. That is the engine's rule, and this is where it has to
        // hold, so it is looked at here and not taken on trust: with a
        // caller's rights on, the question would be the caller's
        // errand at the publisher's computer, and Windows would judge
        // the list as the caller. A thread that acts for somebody asks
        // nothing, and neither does one of which Windows does not say.
        match acts_for_nobody() {
            Ok(true) => {}
            Ok(false) => {
                return Asked::NotNow(
                    "nobody was asked, because the thread that checks acts for somebody else at \
                     this moment, and the check asks with no rights but the program's own"
                        .to_owned(),
                );
            }
            Err(error) => {
                return Asked::NotNow(format!(
                    "nobody was asked, because Windows did not say for whom the thread that \
                     checks acts ({error}), and the check asks with no rights but the program's \
                     own"
                ));
            }
        }
        // The list is fetched by this program's own request, which can
        // do nothing but fetch, and Windows is handed what came. Windows
        // itself fetches nothing here: its own fetcher goes where it is
        // sent on to and offers a login where it sees fit, with the
        // rights of the process that it is in (`docs/TESTING.md`, "What
        // Windows asks about a certificate, tried").
        authority::ask(
            &self.requests,
            self,
            question.certificate,
            question.issuer,
            question.computers,
            question.limit,
            stopped,
        )
    }
}

impl Judge for Windows {
    fn judged(&self, certificate: &Certificate, issuer: &Certificate, list: &[u8]) -> Judged {
        judged(&certificate.encoded.0, &issuer.encoded.0, list)
    }
}

/// Whether the calling thread acts for nobody but the program: it has
/// nobody's identity on. An error where Windows does not say.
fn acts_for_nobody() -> io::Result<bool> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the first argument stands for this thread, and `token` is
    // a place for one handle, which the call fills in if it succeeds.
    // The third argument has the look made with the program's own
    // rights, so that an identity which may not look at itself does not
    // read as none.
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut token) };
    if opened != 0 {
        // SAFETY: the call succeeded, so `token` is an open handle that
        // nothing else owns. It is closed here.
        drop(unsafe { OwnedHandle::from_raw_handle(token) });
        return Ok(false);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_NO_TOKEN) {
        Ok(true)
    } else {
        Err(error)
    }
}

/// A certificate as Windows holds one that it read from its bytes.
struct Held(*const CERT_CONTEXT);

impl Held {
    /// `None` if Windows does not read the bytes as a certificate.
    fn of(encoded: &[u8]) -> Option<Self> {
        let length = u32::try_from(encoded.len())
            .ok()
            .filter(|length| *length > 0)?;
        // SAFETY: the bytes go with their length. Windows copies them,
        // so what comes back does not point into `encoded`.
        let held = unsafe { CertCreateCertificateContext(ENCODING, encoded.as_ptr(), length) };
        (!held.is_null()).then_some(Self(held))
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // SAFETY: made by `of`, not null, and let go of once, here.
        unsafe {
            CertFreeCertificateContext(self.0);
        }
    }
}

/// A store in memory, which nothing but this module knows of.
struct InMemory(HCERTSTORE);

impl Drop for InMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: opened by `judged`, and closed once, here.
            unsafe {
                CertCloseStore(self.0, 0);
            }
        }
    }
}

/// A list of revoked certificates as Windows holds one in a store.
struct HeldList(*const CRL_CONTEXT);

impl Drop for HeldList {
    fn drop(&mut self) {
        // SAFETY: handed out by the call that put the list into the
        // store, not null, and let go of once, here.
        unsafe {
            CertFreeCRLContext(self.0);
        }
    }
}

/// Has Windows say whether a certificate is on a list of revoked
/// certificates, taken as the list that `issuer` keeps for it. Windows
/// is handed the list and asks nobody.
///
/// What Windows checks, and this function does not: that the key of
/// `issuer` signed the list, that the list is in its time, and that it
/// is a list for this certificate, which leaves out a list for the
/// certificates of authorities only, one for another place than the
/// certificate names, one of some reasons only, one of changes alone,
/// and one with a part that has to be understood and is not. The tests
/// below hand it each of these.
///
/// What Windows does not check: that the key of `issuer` signed the
/// certificate. Handed another authority of the same name, and that
/// authority's list, it answers from that list; only an authority of
/// another name is turned down (the test
/// `windows_goes_by_the_issuer_that_it_is_handed`). So the issuer has
/// to be right before it comes here: see [`Judge::judged`].
///
/// The bytes of the list came over the network, from a computer that
/// the trust list names, and are read here by Windows' own reader for
/// such lists, in this process. That is the reader which Windows itself
/// hands every list that it fetches, and this process already has
/// Windows read the certificates and signatures of whatever file it is
/// handed to scan.
fn judged(certificate: &[u8], issuer: &[u8], list: &[u8]) -> Judged {
    let Some(certificate) = Held::of(certificate) else {
        return Judged::NoList(
            "Windows does not read the certificate that is asked about".to_owned(),
        );
    };
    let Some(issuer) = Held::of(issuer) else {
        return Judged::NoList("Windows does not read the certificate of the issuer".to_owned());
    };
    let Ok(length) = u32::try_from(list.len()) else {
        return Judged::NoList("it is too large to hand to Windows".to_owned());
    };
    // SAFETY: asks for a new store in memory, and passes nothing that
    // points anywhere.
    let store = InMemory(unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, ptr::null()) });
    if store.0.is_null() {
        return Judged::NoList(format!(
            "Windows made no store to put it in: {}",
            io::Error::last_os_error()
        ));
    }
    let mut taken: *mut CRL_CONTEXT = ptr::null_mut();
    // SAFETY: the store is open, the bytes go with their length, and
    // `taken` is room for the one pointer that the call hands out.
    // Windows copies the bytes.
    let added = unsafe {
        CertAddEncodedCRLToStore(
            store.0,
            ENCODING,
            list.as_ptr(),
            length,
            CERT_STORE_ADD_ALWAYS,
            &raw mut taken,
        )
    };
    if added == 0 || taken.is_null() {
        let number = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Judged::NoList(format!(
            "Windows does not read it as a list of revoked certificates (Windows error 0x{:08X})",
            number as u32
        ));
    }
    let taken = HeldList(taken);

    let parameters = CERT_REVOCATION_PARA {
        cbSize: size_of::<CERT_REVOCATION_PARA>() as u32,
        // Whoever calls this hands over, as the issuer, the certificate
        // that stands above this one in the chain which Windows built
        // for a signature and found to hold, and nothing else
        // (`Verifier::settled`). It has to be so. Windows holds the
        // list against the key of the issuer that it is handed here,
        // and does not ask whether that key signed the certificate:
        // `docs/TESTING.md`, "What Windows asks about a certificate,
        // tried", and the test
        // `windows_goes_by_the_issuer_that_it_is_handed` below.
        pIssuerCert: issuer.0,
        cCertStore: 0,
        rgCertStore: ptr::null_mut(),
        hCrlStore: store.0,
        pftTimeToUse: ptr::null_mut(),
    };
    let mut status = CERT_REVOCATION_STATUS {
        cbSize: size_of::<CERT_REVOCATION_STATUS>() as u32,
        dwIndex: 0,
        dwError: 0,
        dwReason: 0,
        fHasFreshnessTime: 0,
        dwFreshnessTime: 0,
    };
    let about = [certificate.0.cast::<c_void>()];
    // SAFETY: `about` holds one live certificate, and the count says
    // one. `parameters` and `status` state their own sizes and live
    // through the call, and the issuer and the store that `parameters`
    // points to are live. The flag keeps Windows from asking anybody:
    // it goes by the store that it is handed, and by what it has stored
    // itself.
    let not_revoked = unsafe {
        CertVerifyRevocation(
            ENCODING,
            CERT_CONTEXT_REVOCATION_TYPE,
            1,
            about.as_ptr(),
            CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION,
            &raw const parameters,
            &raw mut status,
        )
    };
    if not_revoked != 0 {
        // SAFETY: `taken` holds a live list.
        return Judged::NotRevoked(unsafe { runs_out(taken.0) });
    }
    if status.dwError == CRYPT_E_REVOKED as u32 {
        return Judged::Revoked;
    }
    Judged::NoList(format!(
        "Windows finds no answer about this certificate in it (Windows error 0x{:08X})",
        status.dwError
    ))
}

/// The day on which a list runs out, if it names one.
///
/// # Safety
///
/// `list` must point to a live list of revoked certificates, as Windows
/// holds one.
unsafe fn runs_out(list: *const CRL_CONTEXT) -> Option<SystemTime> {
    // SAFETY: live, as the caller promises. What it points to here is
    // the list as Windows read it, which is part of the same thing.
    let read = unsafe { (*list).pCrlInfo };
    if read.is_null() {
        return None;
    }
    // SAFETY: not null, and part of the list.
    let day = unsafe { (*read).NextUpdate };
    authority::day_of(u64::from(day.dwHighDateTime) << 32 | u64::from(day.dwLowDateTime))
}

impl Windows {
    /// Asks about the signature inside the file that is open, telling
    /// Windows `name` beside it. The check says [`NAME_FOR_WINDOWS`]
    /// there, always. A test says other names, to show what a name
    /// does.
    fn embedded_as(&self, name: &[u16], file: &File) -> Found {
        rewind(file);
        let checked = self.verify(Subject::File {
            path: name,
            handle: file.as_raw_handle(),
        });
        match found(checked, None) {
            // The caller asks only about a file that has a signature
            // table.
            Found::Nothing => Found::Invalid {
                why: "Windows finds no signature it can check in the file's signature table"
                    .to_owned(),
            },
            other => other,
        }
    }

    /// Looks the file that is open up in the catalogues of Windows,
    /// telling Windows `name` beside it, as
    /// [`embedded_as`](Self::embedded_as) does.
    fn catalog_as(&self, name: &[u16], file: &File) -> Found {
        let mut answer = Found::Nothing;
        // Newer catalogues list SHA-256 hashes, older ones SHA-1.
        for (algorithm, algorithm_name) in [
            (BCRYPT_SHA256_ALGORITHM, "SHA-256"),
            (BCRYPT_SHA1_ALGORITHM, "SHA-1"),
        ] {
            let Some(admin) = CatalogAdmin::acquire(algorithm) else {
                answer = more_telling(
                    answer,
                    Found::Failed {
                        why: "the catalogues of Windows could not be opened".to_owned(),
                    },
                );
                continue;
            };
            rewind(file);
            let Some(mut hash) = admin.hash_of(file) else {
                answer = more_telling(
                    answer,
                    Found::Failed {
                        why: "Windows could not work out the hash that its catalogues list the \
                              file by"
                            .to_owned(),
                    },
                );
                continue;
            };
            let tag: Vec<u16> = hex(&hash)
                .to_ascii_uppercase()
                .encode_utf16()
                .chain(Some(0))
                .collect();

            // The catalogue the last call returned. Zero starts the
            // enumeration.
            let mut previous: isize = 0;
            for looked_at in 1..=MAX_CATALOGS {
                // SAFETY: `admin` is open and the hash is passed with its
                // length. `previous` is zero, or the catalogue context the
                // last call returned; the function takes that one over and
                // releases it, whatever it returns.
                let current = unsafe {
                    CryptCATAdminEnumCatalogFromHash(
                        admin.0,
                        hash.as_ptr(),
                        hash.len() as u32,
                        0,
                        &raw mut previous,
                    )
                };
                if current == 0 {
                    break;
                }
                let mut info = CATALOG_INFO {
                    cbStruct: size_of::<CATALOG_INFO>() as u32,
                    wszCatalogFile: [0; 260],
                };
                // SAFETY: `current` is the context the call above returned,
                // and `info` is a structure of the size it states.
                let named = unsafe { CryptCATCatalogInfoFromContext(current, &raw mut info, 0) };
                if named != 0 && info.wszCatalogFile.contains(&0) {
                    rewind(file);
                    let checked = self.verify(Subject::Member {
                        catalog: &info.wszCatalogFile,
                        tag: &tag,
                        path: name,
                        handle: file.as_raw_handle(),
                        hash: &mut hash,
                        admin: admin.0,
                    });
                    let place =
                        format!("{} (by {algorithm_name})", file_name(&info.wszCatalogFile));
                    let this = found(checked, Some(place));
                    if matches!(this, Found::Valid { .. }) {
                        admin.release(current);
                        return this;
                    }
                    answer = more_telling(answer, this);
                }
                if looked_at == MAX_CATALOGS {
                    // Nothing asks for the next one, so this one is still
                    // this function's to release.
                    admin.release(current);
                } else {
                    previous = current;
                }
            }
        }
        answer
    }
}

/// An open handle to the catalogues of Windows, for one hash algorithm.
struct CatalogAdmin(isize);

impl CatalogAdmin {
    fn acquire(algorithm: PCWSTR) -> Option<Self> {
        let mut handle: isize = 0;
        let subsystem = DRIVER_ACTION_VERIFY;
        // SAFETY: `handle` is a place for the handle, `subsystem` is a
        // GUID that lives through the call, `algorithm` is one of the two
        // constant strings of the bindings, which end in a zero, and the
        // remaining arguments are the documented "none".
        let acquired = unsafe {
            CryptCATAdminAcquireContext2(
                &raw mut handle,
                &raw const subsystem,
                algorithm,
                ptr::null(),
                0,
            )
        };
        (acquired != 0 && handle != 0).then_some(Self(handle))
    }

    /// The hash by which catalogues list this file. For an executable
    /// that is the hash a signature would cover, not the hash of all its
    /// bytes.
    fn hash_of(&self, file: &File) -> Option<Vec<u8>> {
        let mut hash = vec![0u8; MAX_HASH_BYTES];
        let mut length = hash.len() as u32;
        // SAFETY: the context is open, the file handle belongs to `file`,
        // which is borrowed for the call, and the buffer is passed with
        // its length, which the function replaces by the length it used.
        let done = unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                self.0,
                file.as_raw_handle(),
                &raw mut length,
                hash.as_mut_ptr(),
                0,
            )
        };
        if done == 0 || length == 0 || length as usize > hash.len() {
            return None;
        }
        hash.truncate(length as usize);
        Some(hash)
    }

    fn release(&self, catalog: isize) {
        // SAFETY: `catalog` is a context that an enumeration with this
        // handle returned and that nothing has released yet.
        unsafe {
            CryptCATAdminReleaseCatalogContext(self.0, catalog, 0);
        }
    }
}

impl Drop for CatalogAdmin {
    fn drop(&mut self) {
        // SAFETY: the handle was acquired in `acquire` and is released
        // exactly once, here.
        unsafe {
            CryptCATAdminReleaseContext(self.0, 0);
        }
    }
}

/// Of two things that were found on the way to no valid signature, the
/// one that says more: a signature that does not hold before a failure to
/// ask, and either before nothing at all. Of two of a kind, the first.
fn more_telling(so_far: Found, new: Found) -> Found {
    fn weight(found: &Found) -> u8 {
        match found {
            Found::Valid { .. } => 3,
            Found::Invalid { .. } => 2,
            Found::Failed { .. } => 1,
            Found::Nothing | Found::NotApplicable { .. } => 0,
        }
    }
    if weight(&new) > weight(&so_far) {
        new
    } else {
        so_far
    }
}

/// Turns what `WinVerifyTrust` said into what a route found.
fn found(checked: Checked, place: Option<String>) -> Found {
    let about_revocation = matches!(
        checked.status,
        CERT_E_REVOCATION_FAILURE | CRYPT_E_REVOCATION_OFFLINE | CRYPT_E_NO_REVOCATION_CHECK
    );
    // What Windows knows comes before what it lets pass. A computer can
    // be set so that Windows calls a signature good although it has a
    // certificate of the chain as revoked. Such a signature does not
    // hold here, on any way, and it is not one of which revocation is
    // "not known": nobody is to be asked about it, and no list of
    // another day is to clear what Windows knows.
    if (checked.status == 0 || about_revocation)
        && matches!(checked.signed, Signed::By { revoked: true, .. })
    {
        return Found::Invalid {
            why: "Windows has a certificate of the signer's chain as revoked, whatever this computer is set to make of that"
                .to_owned(),
        };
    }
    match checked.status {
        0 => match checked.signed {
            Signed::By { signer, .. } => Found::Valid { signer, place },
            Signed::Unread => Found::Failed {
                why: "Windows accepts the signature, and its chain of certificates has a form that this check does not read: it is of more than one part"
                    .to_owned(),
            },
            Signed::Unsaid => Found::Failed {
                why: "Windows accepts the signature and does not say who made it".to_owned(),
            },
        },
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            Found::Nothing
        }
        // The signature holds as far as Windows got; what it could not
        // find out is whether a certificate was revoked. Windows turned
        // the signature down for that, and the signer says so: where
        // exactly Windows missed an answer, in the signer's chain or
        // beside it, cannot be told from here.
        _ if about_revocation => match checked.signed {
            Signed::By { mut signer, .. } => {
                signer.revocation = Revocation::Unknown;
                signer.accepted = false;
                Found::Valid { signer, place }
            }
            Signed::Unread | Signed::Unsaid => Found::Invalid {
                why: meaning(checked.status),
            },
        },
        other => Found::Invalid {
            why: meaning(other),
        },
    }
}

/// What an error of `WinVerifyTrust` means, with its number.
fn meaning(status: i32) -> String {
    let text = match status {
        TRUST_E_BAD_DIGEST => "the file was changed after it was signed",
        CERT_E_REVOKED => "a certificate of the signer's chain has been revoked",
        CERT_E_EXPIRED => {
            "a certificate of the signer's chain was not valid at the time that counts"
        }
        CERT_E_UNTRUSTEDROOT => {
            "the signer's chain ends in a root that this machine does not trust"
        }
        CERT_E_CHAINING | CERT_E_UNTRUSTEDCA => {
            "the signer's chain of certificates does not lead to a root that this machine trusts"
        }
        TRUST_E_EXPLICIT_DISTRUST => {
            "the signer's certificate is marked as not trusted on this machine"
        }
        TRUST_E_SUBJECT_NOT_TRUSTED => "Windows does not trust the signature",
        TRUST_E_CERT_SIGNATURE => "the signature of a certificate in the chain does not check",
        TRUST_E_COUNTER_SIGNER => "the timestamp of the signature does not check",
        CERT_E_WRONG_USAGE | CERT_E_PURPOSE => {
            "the signer's certificate is not one for signing code"
        }
        NTE_BAD_ALGID => "the signature uses a hash that is no longer accepted",
        CERT_E_REVOCATION_FAILURE | CRYPT_E_REVOCATION_OFFLINE | CRYPT_E_NO_REVOCATION_CHECK => {
            "it could not be found out whether a certificate of the signer's chain was revoked"
        }
        _ => "Windows rejects the signature",
    };
    format!("{text} (Windows error 0x{:08X})", status as u32)
}

/// Reads who signed out of the state of a `WinVerifyTrust` call.
///
/// # Safety
///
/// `state` must be the state handle that a `WinVerifyTrust` call with
/// `WTD_STATEACTION_VERIFY` stored, and that call's state must not have
/// been closed yet.
unsafe fn signer_of(state: HANDLE) -> Signed {
    // SAFETY: `state` is a live state handle, as the caller promises. The
    // function returns a pointer into that state, or null.
    let provider = unsafe { WTHelperProvDataFromStateData(state) };
    if provider.is_null() {
        return Signed::Unsaid;
    }
    // SAFETY: `provider` came from the call above. Signer number 0 is the
    // first one, and the last two arguments say "not a countersigner".
    let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, 0, 0) };
    if signer.is_null() {
        return Signed::Unsaid;
    }
    // SAFETY: not null, and it points into the state, which lives until
    // the caller closes it after this function has returned.
    let chain = unsafe { (*signer).pChainContext };
    if chain.is_null() {
        return Signed::Unsaid;
    }
    // SAFETY: not null, and part of the same state. The fields read here
    // are the ones Windows documents: how many simple chains there are,
    // and the array of pointers to them.
    let (chains, first) = unsafe { ((*chain).cChain, (*chain).rgpChain) };
    // One part, from the signer's certificate to a root that the
    // machine trusts. A chain of more parts ends in a list of trusted
    // certificates in place of a root, and the certificates of its
    // other parts would not be read here. Whoever goes by this chain
    // counts on having every certificate below the root, so such a
    // chain is not read at all.
    if chains == 0 || first.is_null() {
        return Signed::Unsaid;
    }
    if chains != 1 {
        return Signed::Unread;
    }
    // SAFETY: the array has at least one entry, as just checked.
    let simple = unsafe { *first };
    if simple.is_null() {
        return Signed::Unsaid;
    }
    // SAFETY: not null; the count and the array of the chain's elements.
    let (count, elements) = unsafe { ((*simple).cElement as usize, (*simple).rgpElement) };
    if count == 0 || count > MAX_CHAIN || elements.is_null() {
        return Signed::Unsaid;
    }
    // SAFETY: `elements` points to `count` pointers, as the chain states.
    let elements = unsafe { std::slice::from_raw_parts(elements, count) };

    let mut certificates = Vec::with_capacity(count);
    let mut revocation = Revocation::Checked;
    let mut revoked = false;
    let mut signer_certificate: *const CERT_CONTEXT = ptr::null();
    for (index, &element) in elements.iter().enumerate() {
        if element.is_null() {
            return Signed::Unsaid;
        }
        // SAFETY: not null, one element of the chain; the fields read are
        // its certificate, its status bits and what a revocation check
        // left behind.
        let (certificate, status, revocation_info) = unsafe {
            (
                (*element).pCertContext,
                (*element).TrustStatus.dwErrorStatus,
                (*element).pRevocationInfo,
            )
        };
        if certificate.is_null() {
            return Signed::Unsaid;
        }
        if index == 0 {
            signer_certificate = certificate;
        }
        // SAFETY: `certificate` is not null and belongs to the chain. Its
        // encoded form is a pointer and a length that go together.
        let encoded = unsafe {
            let (bytes, length) = (
                (*certificate).pbCertEncoded,
                (*certificate).cbCertEncoded as usize,
            );
            if bytes.is_null() {
                return Signed::Unsaid;
            }
            std::slice::from_raw_parts(bytes, length)
        };
        certificates.push(Certificate {
            // SAFETY: `certificate` is a live certificate of the chain.
            subject: unsafe { name(certificate, CERT_NAME_SIMPLE_DISPLAY_TYPE, ptr::null()) },
            sha256: hex(&Sha256::digest(encoded)),
            encoded: Encoded(encoded.to_vec()),
        });

        // Revocation is asked for every certificate below the root. The
        // root is the last element; nobody can revoke a root but its
        // owner, by taking it out of the store.
        if index + 1 < count {
            // SAFETY: when it is not null, it points to the result of the
            // revocation check for this element, inside the same chain.
            let result = (!revocation_info.is_null())
                .then(|| unsafe { (*revocation_info).dwRevocationResult });
            // Revoked, by what Windows knows: that is not "not known",
            // whatever Windows goes on to say of the signature.
            if status & CERT_TRUST_IS_REVOKED != 0 || result == Some(CRYPT_E_REVOKED as u32) {
                revoked = true;
            }
            let unknown = status
                & (CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION)
                != 0;
            if unknown || result != Some(0) {
                revocation = Revocation::Unknown;
            }
        }
    }

    let signer = Signer {
        // SAFETY: the first element's certificate, checked not to be null
        // in the loop, which ran at least once.
        common_name: unsafe {
            name(
                signer_certificate,
                CERT_NAME_ATTR_TYPE,
                szOID_COMMON_NAME.cast(),
            )
        },
        // SAFETY: as above.
        organization: unsafe {
            name(
                signer_certificate,
                CERT_NAME_ATTR_TYPE,
                szOID_ORGANIZATION_NAME.cast(),
            )
        },
        chain: certificates,
        // SAFETY: `chain` is the live chain context read above.
        microsoft_root: unsafe { ends_in_a_microsoft_root(chain) },
        revocation,
        // Whoever reads the answer that this state belongs to says
        // otherwise where Windows turned the signature down.
        accepted: true,
    };
    Signed::By { signer, revoked }
}

/// Asks Windows whether a chain ends in one of Microsoft's own roots.
///
/// Windows compares the root's key with the keys it knows, so a root that
/// somebody installed under Microsoft's name does not pass. The check
/// knows two groups of roots and is asked for one at a time: the ones
/// Windows itself is signed under, and the one Microsoft's applications
/// are signed under.
///
/// # Safety
///
/// `chain` must point to a live certificate chain context.
unsafe fn ends_in_a_microsoft_root(chain: *const CERT_CHAIN_CONTEXT) -> bool {
    [
        0,
        MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG,
    ]
    .into_iter()
    .any(|flags| {
        let parameters = CERT_CHAIN_POLICY_PARA {
            cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
            dwFlags: flags,
            pvExtraPolicyPara: ptr::null_mut(),
        };
        let mut status = CERT_CHAIN_POLICY_STATUS {
            cbSize: size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
            // Anything but "passed", in case the call leaves it alone.
            dwError: u32::MAX,
            lChainIndex: 0,
            lElementIndex: 0,
            pvExtraPolicyStatus: ptr::null_mut(),
        };
        // SAFETY: `chain` is live, as the caller promises, and the two
        // structures are of the sizes they state and live through the
        // call.
        let asked = unsafe {
            CertVerifyCertificateChainPolicy(
                CERT_CHAIN_POLICY_MICROSOFT_ROOT,
                chain,
                &raw const parameters,
                &raw mut status,
            )
        };
        asked != 0 && status.dwError == 0
    })
}

/// Reads one name out of a certificate: the display name, or one field of
/// the subject.
///
/// # Safety
///
/// `certificate` must point to a live certificate context, and `field`
/// must be null or the object identifier that goes with `kind`, as a
/// string that ends in a zero.
unsafe fn name(certificate: *const CERT_CONTEXT, kind: u32, field: *const c_void) -> String {
    let mut buffer = [0u16; 512];
    // SAFETY: the certificate and the field are what the caller promises,
    // and the buffer is passed with its length.
    let written = unsafe {
        CertGetNameStringW(
            certificate,
            kind,
            0,
            field,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        )
    };
    // The count includes the zero at the end, and is 1 for "no such
    // field".
    let length = (written as usize).saturating_sub(1).min(buffer.len());
    String::from_utf16_lossy(&buffer[..length])
}

/// A name as Windows takes one: UTF-16 with a zero at the end.
fn in_utf16(name: &str) -> Vec<u16> {
    name.encode_utf16().chain(Some(0)).collect()
}

/// Opens the file that `open` is once more, for a check: from the open
/// file itself and by no name.
///
/// A scan read the file through `open`, and the check has to be about
/// that file. A path is gone through anew at every opening, and by the
/// time of the check it can lead to another file, or to something that
/// is no file. So no path is used. Windows' layer below, the function
/// that every opening goes through in the end, opens a name beside an
/// open handle, and with an empty name it opens what the handle is open
/// on. That is the one call here.
///
/// What is asked for with it:
///
/// - **Readers beside it, and nobody else.** While the second opening
///   lasts, nobody can open the file to write to it or to remove or
///   rename it, so the routes of a check look at one and the same
///   content. If somebody already has the file open in such a way,
///   Windows refuses, and the check says that it could not be made.
/// - **Not to wait for another program.** A program can ask Windows to
///   be told before somebody else gets a file that it has open, and
///   the usual opening then waits until that program answers, for as
///   long as the program likes. Here Windows is told to come back at
///   once. It then either refuses, or it opens the file while the other
///   program is still being asked: what is read through such an opening
///   would wait for that program after all, so it is closed unread, and
///   the answer is that the file is held.
/// - **A file.** What is open is a file that was read, and the word
///   that it is to be no folder costs nothing.
/// - **Whoever is asking, in full.** Windows asks anew who is opening,
///   also when a file is opened from itself, so the rights that the
///   thread has on at this moment count: the caller has those of the
///   scan on. If what is opened should be no file on a disk after all
///   but something that answers, it learns who asked and cannot act for
///   them.
///
/// The second opening has a place in the file of its own. Reading
/// through it moves nothing for the scan's opening.
///
/// # Errors
///
/// What Windows said, in the form of the usual errors, and
/// [`io::ErrorKind::WouldBlock`] for a file that another program holds
/// back.
fn once_more(open: &File) -> io::Result<File> {
    // No name: what is opened is what the handle beside it is open on.
    let no_name = UNICODE_STRING {
        Length: 0,
        MaximumLength: 0,
        Buffer: ptr::null_mut(),
    };
    let whose = SECURITY_QUALITY_OF_SERVICE {
        Length: size_of::<SECURITY_QUALITY_OF_SERVICE>() as u32,
        ImpersonationLevel: SecurityIdentification,
        ContextTrackingMode: 0,
        EffectiveOnly: true,
    };
    let what = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: open.as_raw_handle(),
        ObjectName: &raw const no_name,
        Attributes: 0,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: &raw const whose,
    };
    let mut handle: HANDLE = ptr::null_mut();
    let mut how_it_went = IO_STATUS_BLOCK::default();
    // SAFETY: `handle` and `how_it_went` are places for what the
    // function writes. `what`, and the name and the words about whose
    // rights that it points to, live through the call; the name has no
    // bytes, and none are read of it. The handle beside the name belongs
    // to `open`, which is borrowed for the call. Nothing is created: the
    // disposition is to open what is there, so no size and no extended
    // attributes are given.
    let status: NTSTATUS = unsafe {
        NtCreateFile(
            &raw mut handle,
            TO_CHECK,
            &raw const what,
            &raw mut how_it_went,
            ptr::null(),
            0,
            FILE_SHARE_READ,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_COMPLETE_IF_OPLOCKED,
            ptr::null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: the function takes a number and gives a number.
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    // SAFETY: the call succeeded, so `handle` is an open handle that
    // nobody else has, and the file closes it.
    let again = unsafe { File::from_raw_handle(handle) };
    if status == STATUS_OPLOCK_BREAK_IN_PROGRESS {
        // Opened, and another program is still being asked to let go.
        // Closed here, unread.
        drop(again);
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "another program holds the file back, and the check does not wait for that",
        ));
    }
    Ok(again)
}

/// The last part of a path that is given as UTF-16 with a zero at the
/// end.
fn file_name(path: &[u16]) -> String {
    let end = path
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(path.len());
    let text = String::from_utf16_lossy(&path[..end]);
    match text.rsplit(['\\', '/']).next() {
        Some(name) if !name.is_empty() => name.to_owned(),
        _ => text,
    }
}

/// Puts the file's read position back to the start. The functions of
/// Windows that read through a handle read from where it stands.
fn rewind(mut file: &File) {
    // Nothing can be done about a failure here, and the function that
    // reads next reports its own.
    let _ = file.seek(SeekFrom::Start(0));
}

#[cfg(test)]
mod tests {
    //! What the check leans on about Windows, asked of Windows itself:
    //! that it reads a signature through the open file whatever name it
    //! is told, what the second opening of a file is and does, and what
    //! it makes of a list of revoked certificates that it is handed.
    //!
    //! Nothing here is malware or looks like it. The files are a few
    //! bytes of text, files of Windows that are on every machine, and
    //! certificates and lists that were made for these tests and stand
    //! for nobody. No test here changes the machine: no certificate is
    //! put into a store of Windows', and nobody is asked over the
    //! network but a listener of the test's own.

    use std::io::Read;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::{Duration, Instant};

    use warden_engine::ByName;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_IO_PENDING, ERROR_SHARING_VIOLATION, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::{
        ACL, ACL_REVISION, DACL_SECURITY_INFORMATION, ImpersonateSelf, InitializeAcl,
        InitializeSecurityDescriptor, PROTECTED_DACL_SECURITY_INFORMATION, RevertToSelf,
        SECURITY_DESCRIPTOR, SecurityImpersonation, SetFileSecurityW, SetSecurityDescriptorDacl,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_OVERLAPPED, FILE_ID_INFO, FILE_SHARE_DELETE, FILE_SHARE_WRITE,
        FileIdInfo, GetFileInformationByHandleEx,
    };
    use windows_sys::Win32::System::IO::{DeviceIoControl, OVERLAPPED};
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_REQUEST_BATCH_OPLOCK, FSCTL_REQUEST_OPLOCK, OPLOCK_LEVEL_CACHE_HANDLE,
        OPLOCK_LEVEL_CACHE_READ, OPLOCK_LEVEL_CACHE_WRITE, REQUEST_OPLOCK_CURRENT_VERSION,
        REQUEST_OPLOCK_INPUT_BUFFER, REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
        REQUEST_OPLOCK_OUTPUT_BUFFER,
    };
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
        PAGE_READWRITE, UnmapViewOfFile,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

    use super::*;
    use crate::authority::tests::LeadsTo;
    use crate::list::TrustList;
    use crate::request::tests::Listener;
    use crate::signature::{Examination, Reason, Route, Trust};
    use crate::verify::Verifier;

    /// Shared with everybody, in every way.
    const WITH_EVERYBODY: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    /// What Windows says when a file is open elsewhere in a way that
    /// does not go together with what is asked.
    const IN_USE: i32 = ERROR_SHARING_VIOLATION as i32;

    /// A path as Windows takes it: UTF-16 with a zero at the end.
    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    /// A file as a scan has it when the check is asked: opened the usual
    /// way, which shares it with everybody, and read to its end.
    fn as_a_scan_has_it(path: &Path) -> File {
        let mut open = File::open(path).expect("the file, opened as a scan opens it");
        let mut read = Vec::new();
        open.read_to_end(&mut read).expect("the file, read");
        open
    }

    /// The second opening, tried for a while where it has to come
    /// about. A file that was just written or just let go of can be
    /// open elsewhere for a moment, in a program that watches what is
    /// written on the machine.
    fn once_more_soon(open: &File) -> File {
        let mut said = String::new();
        for _ in 0..200 {
            match once_more(open) {
                Ok(again) => return again,
                Err(error) => said = error.to_string(),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the file was not opened once more: {said}");
    }

    /// The number of what Windows said, if it said one.
    fn number<T>(result: &io::Result<T>) -> Option<i32> {
        result.as_ref().err().and_then(io::Error::raw_os_error)
    }

    /// What became of an attempt, in a few words, to print.
    fn in_words<T>(result: &io::Result<T>) -> String {
        match result {
            Ok(_) => "opened".to_owned(),
            Err(error) => format!("not opened: {error}"),
        }
    }

    /// Which file a handle is open on: the number of the volume, and
    /// the number that the file has on it.
    fn which(file: &File) -> (u64, [u8; 16]) {
        let mut number = FILE_ID_INFO::default();
        // SAFETY: the handle is open for as long as `file` lives.
        // `number` is writable for the length that is given with it,
        // and the function writes no further.
        let asked = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileIdInfo,
                (&raw mut number).cast::<c_void>(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        };
        assert_ne!(asked, 0, "{}", io::Error::last_os_error());
        (number.VolumeSerialNumber, number.FileId.Identifier)
    }

    /// The files of Windows that the tests ask about. Some of them are
    /// signed in the file and some in a catalogue, on every
    /// installation.
    fn files_of_windows() -> Vec<PathBuf> {
        let root =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()));
        let program_files = PathBuf::from(
            std::env::var_os("ProgramFiles").unwrap_or_else(|| "C:\\Program Files".into()),
        );
        vec![
            root.join("System32").join("cmd.exe"),
            root.join("System32").join("whoami.exe"),
            root.join("System32").join("notepad.exe"),
            root.join("System32").join("ntdll.dll"),
            root.join("explorer.exe"),
            program_files.join("PowerShell").join("7").join("pwsh.exe"),
            program_files.join("dotnet").join("dotnet.exe"),
        ]
    }

    /// Windows is handed an open file and a name. The check counts on
    /// Windows reading the open file, and it tells Windows one name of
    /// its own for every file.
    ///
    /// Shown here, each time through a second opening as the check
    /// makes it: files of Windows whose signature holds under the
    /// check's name get the same answer under a path that is not
    /// there and under the path of a file that nobody signed. And the
    /// other way round: a file that nobody signed is not vouched for
    /// under the path of any of those files of Windows. So no name
    /// makes Windows read another file than the one that is open.
    ///
    /// What the ending of a name does is printed and not judged: a
    /// review of this project saw on a Windows 11 that a signed program
    /// under the name of a script is read as a script. That is why the
    /// check's name is one that it chose.
    #[test]
    fn windows_reads_the_open_file_whatever_name_it_is_told() {
        let windows = Windows::new(Options {
            network: Network::Never,
        });
        let dir = tempfile::tempdir().expect("a temporary folder");
        let nowhere = dir.path().join("no-such-folder").join("no-such-file.exe");
        let another = dir.path().join("nobody-signed-this.exe");
        std::fs::write(&another, b"not a program, and not signed").expect("a file");
        let ours = in_utf16(NAME_FOR_WINDOWS);

        let mut held = Vec::new();
        for path in files_of_windows() {
            let Ok(scanned) = File::open(&path) else {
                continue;
            };
            let file = once_more_soon(&scanned);
            for route in ["in the file", "in a catalogue"] {
                let ask = |name: &[u16]| match route {
                    "in the file" => windows.embedded_as(name, &file),
                    _ => windows.catalog_as(name, &file),
                };
                let by_our_name = ask(&ours);
                if !matches!(by_our_name, Found::Valid { .. }) {
                    continue;
                }
                // And that is what the check itself gets.
                let as_the_check_asks = match route {
                    "in the file" => windows.embedded(&file),
                    _ => windows.catalog(&file),
                };
                assert_eq!(as_the_check_asks, by_our_name, "{}", path.display());
                for (what, named) in [
                    ("a path that is not there", &nowhere),
                    ("another file's path", &another),
                ] {
                    assert_eq!(
                        ask(&wide(named)),
                        by_our_name,
                        "{}: the signature {route}, asked with {what}",
                        path.display()
                    );
                }
                held.push((path.clone(), route));
            }
        }
        println!(
            "{} signatures, each asked about under three names with the same answer: {}",
            held.len(),
            held.iter()
                .map(|(path, route)| format!(
                    "{} {route}",
                    path.file_name().unwrap_or_default().to_string_lossy()
                ))
                .collect::<Vec<_>>()
                .join(", ")
        );
        // Windows has files of its own that are signed one way or the
        // other on every installation.
        assert!(
            held.len() >= 2,
            "only {} signatures were found to ask about",
            held.len()
        );

        // The other way round: what nobody signed, under the names of
        // files that are signed.
        let scanned = as_a_scan_has_it(&another);
        let file = once_more_soon(&scanned);
        for name in std::iter::once(ours.clone()).chain(held.iter().map(|(path, _)| wide(path))) {
            for (route, said) in [
                ("in the file", windows.embedded_as(&name, &file)),
                ("in a catalogue", windows.catalog_as(&name, &file)),
            ] {
                assert!(
                    !matches!(said, Found::Valid { .. }),
                    "a file that nobody signed, asked about {route} under the name {}: {said:?}",
                    String::from_utf16_lossy(&name)
                );
            }
        }

        // What the ending of the name does, for the record.
        if let Some((path, _)) = held.iter().find(|(_, route)| *route == "in the file") {
            let scanned = File::open(path).expect("a file of Windows");
            let file = once_more_soon(&scanned);
            let said: Vec<String> = [
                "checked.exe",
                "checked.dll",
                "checked",
                "checked.txt",
                "checked.msi",
                "checked.ps1",
                "checked.js",
                "checked.vbs",
            ]
            .iter()
            .map(|name| match windows.embedded_as(&in_utf16(name), &file) {
                Found::Valid { .. } => format!("{name}: holds"),
                other => format!("{name}: {other:?}"),
            })
            .collect();
            println!(
                "the signature in {}, asked about under names with other endings: {}",
                path.file_name().unwrap_or_default().to_string_lossy(),
                said.join("; ")
            );
        }
    }

    /// Maps the file at `path` so that it can be written to through
    /// memory, and closes every handle to it. The mapping stays until
    /// it is taken away.
    fn mapped_to_write(path: &Path) -> MEMORY_MAPPED_VIEW_ADDRESS {
        let file = File::options()
            .read(true)
            .write(true)
            .open(path)
            .expect("the file, opened to map it");
        // SAFETY: the handle is open. No rights of its own and no name
        // are given to the mapping, and a size of zero means the size
        // of the file, which has bytes.
        let mapping = unsafe {
            CreateFileMappingW(
                file.as_raw_handle(),
                ptr::null(),
                PAGE_READWRITE,
                0,
                0,
                ptr::null(),
            )
        };
        assert!(!mapping.is_null(), "{}", io::Error::last_os_error());
        // SAFETY: `mapping` was just made. The whole file is mapped,
        // from its start.
        let view = unsafe { MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 0) };
        assert!(!view.Value.is_null(), "{}", io::Error::last_os_error());
        // SAFETY: the handle of the mapping is this function's own and
        // is closed once. The view keeps the mapping there.
        unsafe { CloseHandle(mapping) };
        view
    }

    /// Sets the list of access rights of the file at `path` as a whole.
    /// With `nobody`, to a list with nothing on it that takes nothing
    /// over from the folder: nobody may read the file from then on,
    /// and its owner can still change the list. Otherwise to no list
    /// at all, by which Windows lets everybody do everything, for a
    /// file that is about to be thrown away.
    fn rights_of(path: &Path, nobody: bool) {
        let mut empty = ACL::default();
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let name = wide(path);
        let list: *const ACL = if nobody {
            &raw const empty
        } else {
            ptr::null()
        };
        // SAFETY: `empty` is room for a list without entries, which is
        // as long as its head, and `descriptor` is room for a
        // description in the form that points to its parts. Both live
        // through the calls, as does `name`, which ends in a zero. The
        // number 1 is the one revision of such a description that
        // there is.
        let set = unsafe {
            InitializeAcl(&raw mut empty, size_of::<ACL>() as u32, ACL_REVISION) != 0
                && InitializeSecurityDescriptor((&raw mut descriptor).cast(), 1) != 0
                && SetSecurityDescriptorDacl((&raw mut descriptor).cast(), 1, list, 0) != 0
                && SetFileSecurityW(
                    name.as_ptr(),
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    (&raw mut descriptor).cast(),
                ) != 0
        };
        assert!(set, "{}", io::Error::last_os_error());
    }

    /// What the second opening of a file is, each thing asked of
    /// Windows: the same file, with a place in it of its own; beside
    /// it readers and nobody who could change the file; refused where
    /// somebody could already; the file that was read and not what has
    /// its name now; and opened with whatever rights count at that
    /// moment, not with those of the first opening.
    #[test]
    fn a_file_that_is_open_is_opened_once_more_from_itself_and_by_no_name() {
        const SCANNED: &[u8] = b"what the scan read";
        let dir = tempfile::tempdir().expect("a temporary folder");
        let path = dir.path().join("scanned.bin");
        std::fs::write(&path, SCANNED).expect("a file");
        let mut scanned = as_a_scan_has_it(&path);
        let at_its_end = SCANNED.len() as u64;
        assert_eq!(scanned.stream_position().unwrap(), at_its_end);

        // The same file, with a place in it of its own.
        let mut again = once_more_soon(&scanned);
        assert_eq!(which(&again), which(&scanned));
        assert_eq!(again.stream_position().unwrap(), 0);
        let mut read = Vec::new();
        again.read_to_end(&mut read).unwrap();
        assert_eq!(read, SCANNED);
        assert_eq!(scanned.stream_position().unwrap(), at_its_end);

        // While it lasts, readers come in, and nobody who could change
        // the file.
        let reader = File::open(&path);
        let writer = File::options().write(true).open(&path);
        let removed = std::fs::remove_file(&path);
        let renamed = std::fs::rename(&path, dir.path().join("renamed.bin"));
        assert!(reader.is_ok(), "a reader: {}", in_words(&reader));
        assert_eq!(number(&writer), Some(IN_USE), "{}", in_words(&writer));
        assert_eq!(number(&removed), Some(IN_USE), "{}", in_words(&removed));
        assert_eq!(number(&renamed), Some(IN_USE), "{}", in_words(&renamed));
        drop((reader, again));
        // With the second opening closed, the file is anybody's again.
        let writer = File::options()
            .write(true)
            .open(&path)
            .expect("the file, opened to write once the second opening is closed");

        // Somebody has the file open in a way that could change it:
        // refused, though they share it with everybody.
        let with_a_writer = once_more(&scanned);
        drop(writer);
        let remover = File::options()
            .access_mode(DELETE)
            .share_mode(WITH_EVERYBODY)
            .open(&path)
            .expect("the file, opened to remove it");
        let with_a_remover = once_more(&scanned);
        drop(remover);
        assert_eq!(number(&with_a_writer), Some(IN_USE));
        assert_eq!(number(&with_a_remover), Some(IN_USE));

        // A program has the file mapped to write to it through memory,
        // and no handle to it any more: refused while that lasts.
        let view = mapped_to_write(&path);
        let while_mapped = once_more(&scanned);
        // SAFETY: `view` is the address that the mapping was given, and
        // nothing reads or writes there.
        let unmapped = unsafe { UnmapViewOfFile(view) };
        assert_ne!(unmapped, 0, "{}", io::Error::last_os_error());
        let began = Instant::now();
        let after = (0..300).find_map(|_| {
            once_more(&scanned).ok().or_else(|| {
                std::thread::sleep(Duration::from_millis(10));
                None
            })
        });
        println!(
            "a file that a program has mapped to write to, with no handle to it: {}; with the \
             mapping taken away: {} after {:?}",
            in_words(&while_mapped),
            if after.is_some() {
                "opened"
            } else {
                "still not opened"
            },
            began.elapsed()
        );
        assert!(while_mapped.is_err());
        drop((while_mapped, after));

        // The file that was read, and not what has its name now.
        let moved = dir.path().join("moved away.bin");
        std::fs::rename(&path, &moved).expect("another name for the file that was read");
        std::fs::write(&path, b"another file, under the name of the first").expect("a file");
        let mut again = once_more_soon(&scanned);
        let mut read = Vec::new();
        again.read_to_end(&mut read).unwrap();
        assert_eq!(read, SCANNED);
        assert_eq!(which(&again), which(&scanned));
        assert_ne!(which(&again), which(&File::open(&path).unwrap()));
        drop(again);

        // Windows asks anew who is opening. Since the scan opened the
        // file, reading it was taken from everybody: the second opening
        // is refused, and the first still reads.
        rights_of(&moved, true);
        let closed_since = once_more(&scanned);
        let mut read = Vec::new();
        let first_still_reads = scanned
            .seek(SeekFrom::Start(0))
            .and_then(|_| scanned.read_to_end(&mut read));
        rights_of(&moved, false);
        assert_eq!(
            number(&closed_since),
            Some(ERROR_ACCESS_DENIED as i32),
            "{}",
            in_words(&closed_since)
        );
        assert!(first_still_reads.is_ok(), "{first_still_reads:?}");
        assert_eq!(read, SCANNED);

        // A file that was removed while the scan has it open: printed
        // and not judged. Either it is opened, and is the file that
        // was read, or it is not, and the check says that it could not
        // be made.
        std::fs::remove_file(&moved).expect("the file that was read, removed");
        let removed_since = once_more(&scanned);
        println!(
            "a file that was removed while a scan has it open: {}",
            in_words(&removed_since)
        );
        if let Ok(mut again) = removed_since {
            let mut read = Vec::new();
            again.read_to_end(&mut read).unwrap();
            assert_eq!(read, SCANNED);
        }
    }

    /// How a program holds a file in these tests. Each is a way of
    /// opening it and a thing that Windows is asked: to tell the
    /// program before somebody else gets the file.
    #[derive(Clone, Copy, Debug)]
    enum Held {
        /// Open to remove or rename the file, shared with readers, and
        /// to be told before somebody gets it who does not go together
        /// with that. Windows gives this beside a scan that has the
        /// file open.
        ToRemoveIt,
        /// Open for nothing but what the system knows about the file,
        /// and to be told before anybody reads or writes.
        ForWhatIsKnownOfIt,
        /// Open to read, and to be told before anybody else opens the
        /// file at all, which Windows gives while nobody else has the
        /// file open.
        Alone,
    }

    /// A hold on a file. Made, kept and let go of on one thread.
    struct Hold {
        /// Kept for what closing it does.
        _file: File,
        told: HANDLE,
    }

    impl Hold {
        fn once(path: &Path, how: Held) -> Result<Self, String> {
            let mut options = File::options();
            match how {
                Held::ToRemoveIt => options.access_mode(DELETE).share_mode(FILE_SHARE_READ),
                Held::ForWhatIsKnownOfIt => options
                    .access_mode(FILE_READ_ATTRIBUTES)
                    .share_mode(WITH_EVERYBODY),
                Held::Alone => options.read(true).share_mode(WITH_EVERYBODY),
            };
            let file = options
                .custom_flags(FILE_FLAG_OVERLAPPED)
                .open(path)
                .map_err(|error| format!("it was not opened: {error}"))?;
            // SAFETY: an event without a name and with the default
            // rights, which stays set once it is set.
            let told = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            assert!(!told.is_null(), "{}", io::Error::last_os_error());
            // What is asked for, where Windows answers, and where it
            // writes when it tells the holder. None of the three is
            // ever given back: Windows may read and write there for as
            // long as the file is open, and a little memory that a
            // test keeps is the price of not having to know exactly
            // how long.
            let waiting: &'static mut OVERLAPPED = Box::leak(Box::new(OVERLAPPED {
                hEvent: told,
                ..Default::default()
            }));
            let level = match how {
                Held::ToRemoveIt => Some(OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE),
                Held::ForWhatIsKnownOfIt => Some(
                    OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_WRITE | OPLOCK_LEVEL_CACHE_HANDLE,
                ),
                Held::Alone => None,
            };
            let asked = match level {
                Some(level) => {
                    let asked_for: &'static REQUEST_OPLOCK_INPUT_BUFFER =
                        Box::leak(Box::new(REQUEST_OPLOCK_INPUT_BUFFER {
                            StructureVersion: REQUEST_OPLOCK_CURRENT_VERSION as u16,
                            StructureLength: size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u16,
                            RequestedOplockLevel: level,
                            Flags: REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
                        }));
                    let answer: &'static mut REQUEST_OPLOCK_OUTPUT_BUFFER =
                        Box::leak(Box::new(REQUEST_OPLOCK_OUTPUT_BUFFER::default()));
                    // SAFETY: the file is open for as long as `file`
                    // lives. What is handed over is readable and what
                    // is asked back is writable for the lengths that
                    // are given with them, and all three live for the
                    // rest of the program.
                    unsafe {
                        DeviceIoControl(
                            file.as_raw_handle(),
                            FSCTL_REQUEST_OPLOCK,
                            ptr::from_ref(asked_for).cast(),
                            size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u32,
                            ptr::from_mut(answer).cast(),
                            size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>() as u32,
                            ptr::null_mut(),
                            &raw mut *waiting,
                        )
                    }
                }
                // SAFETY: the file is open for as long as `file` lives,
                // nothing is handed over or asked back, so those
                // pointers may be null with a length of zero, and
                // `waiting` lives for the rest of the program.
                None => unsafe {
                    DeviceIoControl(
                        file.as_raw_handle(),
                        FSCTL_REQUEST_BATCH_OPLOCK,
                        ptr::null(),
                        0,
                        ptr::null_mut(),
                        0,
                        ptr::null_mut(),
                        &raw mut *waiting,
                    )
                },
            };
            let error = io::Error::last_os_error();
            // Given, when Windows says that its answer is still to
            // come: the answer is the telling.
            if asked == 0 && error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_IO_PENDING)
            {
                return Ok(Self { _file: file, told });
            }
            // SAFETY: the event is open and this function's own.
            unsafe { CloseHandle(told) };
            drop(file);
            Err(format!("the hold was not given: {asked}, {error}"))
        }

        /// Whether Windows has told the holder that somebody else
        /// wants the file.
        fn was_told(&self) -> bool {
            // SAFETY: the event is open for as long as `self` is.
            unsafe { WaitForSingleObject(self.told, 0) == WAIT_OBJECT_0 }
        }
    }

    impl Drop for Hold {
        fn drop(&mut self) {
            // SAFETY: the event is open, is this value's own, and is
            // closed once. The file is closed after it, with the
            // value, which is what lets go of the file.
            unsafe { CloseHandle(self.told) };
        }
    }

    /// A program that holds a file and never lets go when it is told,
    /// as a thread of the test. It lets go when the test says so, and
    /// by itself after a minute: whatever waits for the file then goes
    /// on, so that a test which went wrong ends instead of waiting for
    /// good.
    struct Holder {
        done: Option<mpsc::Sender<()>>,
        told: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Holder {
        /// Holds the file at `path`, trying for the hold as many times
        /// as `tries`. Comes back when the hold is there, or with what
        /// Windows said to the last try.
        fn of(path: &Path, how: Held, tries: usize) -> Result<Self, String> {
            let (ready, is_ready) = mpsc::channel();
            let (done, is_done) = mpsc::channel::<()>();
            let told = Arc::new(AtomicBool::new(false));
            let path = path.to_path_buf();
            let thread = {
                let told = Arc::clone(&told);
                std::thread::spawn(move || {
                    let mut said = String::new();
                    let hold = (0..tries).find_map(|_| match Hold::once(&path, how) {
                        Ok(hold) => Some(hold),
                        Err(why) => {
                            said = why;
                            std::thread::sleep(Duration::from_millis(10));
                            None
                        }
                    });
                    let Some(hold) = hold else {
                        let _ = ready.send(Err(said));
                        return;
                    };
                    let _ = ready.send(Ok(()));
                    let until = Instant::now() + Duration::from_secs(60);
                    while Instant::now() < until {
                        if hold.was_told() {
                            told.store(true, Ordering::SeqCst);
                        }
                        match is_done.recv_timeout(Duration::from_millis(10)) {
                            Err(RecvTimeoutError::Timeout) => {}
                            _ => break,
                        }
                    }
                    drop(hold);
                })
            };
            match is_ready.recv().expect("the holder says how it went") {
                Ok(()) => Ok(Self {
                    done: Some(done),
                    told,
                    thread: Some(thread),
                }),
                Err(said) => {
                    thread.join().expect("the holder, ended");
                    Err(said)
                }
            }
        }

        /// Whether Windows has told the holder so far that somebody
        /// else wants the file.
        fn was_told(&self) -> bool {
            self.told.load(Ordering::SeqCst)
        }

        /// The same, a moment later: the holder looks every few
        /// milliseconds.
        fn was_told_by_now(&self) -> bool {
            std::thread::sleep(Duration::from_millis(100));
            self.was_told()
        }

        /// Ends the program, which lets go of the file.
        fn ended(mut self) {
            drop(self.done.take());
            self.thread.take().unwrap().join().unwrap();
        }
    }

    /// The usual way to open a file for a check, which is how the check
    /// opened files before it was handed them open: by the path, for
    /// reading, shared with readers. The control of the tests below, on
    /// a thread of its own because it can wait. Nobody waits for that
    /// thread without a bound.
    struct Usual {
        came_to: mpsc::Receiver<String>,
        said: Option<String>,
    }

    fn the_usual_opening(path: &Path) -> Usual {
        let (done, came_to) = mpsc::channel();
        let path = path.to_path_buf();
        std::thread::spawn(move || {
            let began = Instant::now();
            let usual = File::options()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(&path);
            let _ = done.send(format!("{} after {:?}", in_words(&usual), began.elapsed()));
        });
        Usual {
            came_to,
            said: None,
        }
    }

    impl Usual {
        /// Whether it is still waiting when `time` has gone by.
        fn is_still_waiting_after(&mut self, time: Duration) -> bool {
            self.said = self.came_to.recv_timeout(time).ok();
            self.said.is_none()
        }

        /// What became of it, once whoever it waited for has let go.
        fn came_to(self) -> String {
            self.said.unwrap_or_else(|| {
                self.came_to
                    .recv_timeout(Duration::from_secs(30))
                    .expect("the usual opening, which has nobody left to wait for")
            })
        }
    }

    /// A program can hold a file that a scan has open so that the
    /// usual opening of it waits, for as long as the program likes.
    /// The second opening as the check makes it does not wait: it is
    /// refused, or it is closed unread and the file is said to be
    /// held.
    ///
    /// The first kind of hold is taken after the scan opened the file,
    /// as a program would that wants the check to wait. Windows has to
    /// give it, or the test fails: without it nothing is shown. The
    /// usual opening is the control. It is still waiting after a time
    /// in which the second opening has come back twice.
    ///
    /// The second kind is tried the same way, and Windows may give it
    /// or not: what happened is printed. The third is one that
    /// Windows gives for certain, taken before anybody else has the
    /// file open, and it shows what the second opening does with the
    /// one answer of Windows that comes with an open file and means
    /// "not yet".
    #[test]
    fn the_second_opening_does_not_wait_for_a_program_that_holds_the_file() {
        let soon = Duration::from_secs(2);
        let dir = tempfile::tempdir().expect("a temporary folder");

        // A program that comes after the scan, to remove the file.
        let path = dir.path().join("to remove.bin");
        std::fs::write(&path, b"what the scan read").expect("a file");
        let scanned = as_a_scan_has_it(&path);
        let holder = Holder::of(&path, Held::ToRemoveIt, 200)
            .unwrap_or_else(|said| panic!("Windows gave no hold beside a scan: {said}"));
        let began = Instant::now();
        let alone = once_more(&scanned);
        let alone_took = began.elapsed();
        let told_by_it = holder.was_told_by_now();
        let mut usual = the_usual_opening(&path);
        let still_waiting = usual.is_still_waiting_after(Duration::from_secs(3));
        let told_by_the_usual = holder.was_told_by_now();
        let began = Instant::now();
        let beside_a_waiter = once_more(&scanned);
        let beside_took = began.elapsed();
        holder.ended();
        let usual = usual.came_to();
        println!(
            "a file that a scan has open, and that a program then holds open to remove it, \
             shared with readers, to be told before anybody else gets it: opened once more: {} \
             in {alone_took:?}; Windows had told the holder by then: {told_by_it}; the usual \
             opening: still waiting after three seconds: {still_waiting}; Windows had told the \
             holder by then: {told_by_the_usual}; opened once more while the usual opening \
             waited: {} in {beside_took:?}; when the holder let go, the usual opening: {usual}",
            in_words(&alone),
            in_words(&beside_a_waiter)
        );
        assert!(alone.is_err() && alone_took < soon);
        assert!(
            still_waiting,
            "the usual opening did not wait for the holder"
        );
        assert!(beside_a_waiter.is_err() && beside_took < soon);
        drop(scanned);

        // A program that comes after the scan and opens the file for
        // what is known of it only.
        let path = dir.path().join("for what is known of it.bin");
        std::fs::write(&path, b"what the scan read").expect("a file");
        let scanned = as_a_scan_has_it(&path);
        match Holder::of(&path, Held::ForWhatIsKnownOfIt, 20) {
            Err(said) => println!(
                "a file that a scan has open, and that a program then opens for what is known of \
                 it only, to be told before anybody reads or writes: Windows gave no such hold \
                 here: {said}"
            ),
            Ok(holder) => {
                let began = Instant::now();
                let again = once_more(&scanned);
                let took = began.elapsed();
                let told = holder.was_told_by_now();
                holder.ended();
                println!(
                    "a file that a scan has open, and that a program then opens for what is \
                     known of it only, to be told before anybody reads or writes: opened once \
                     more: {} in {took:?}; Windows had told the holder by then: {told}",
                    in_words(&again)
                );
                assert!(took < soon);
            }
        }
        drop(scanned);

        // A hold that Windows gives for certain: on a file that nobody
        // else has open. Opened beside it for what is known of the file
        // only, which Windows lets by without telling the holder, and
        // then once more from there, which asks for the file's bytes.
        let path = dir.path().join("alone.bin");
        std::fs::write(&path, b"what nobody read yet").expect("a file");
        let holder = Holder::of(&path, Held::Alone, 200)
            .unwrap_or_else(|said| panic!("Windows gave no hold on a file of the test's: {said}"));
        let beside = File::options()
            .access_mode(FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(WITH_EVERYBODY)
            .open(&path);
        let told_before = holder.was_told_by_now();
        let began = Instant::now();
        let again = beside.as_ref().map_err(ToString::to_string).map(once_more);
        let took = began.elapsed();
        let told = holder.was_told_by_now();
        holder.ended();
        let again = again.expect("the file, opened for what is known of it beside the holder");
        println!(
            "a file that a program holds, having been alone with it, opened beside the holder \
             for what is known of it only: Windows had told the holder by then: {told_before}; \
             opened once more from there: {} in {took:?}; Windows had told the holder by then: \
             {told}",
            in_words(&again)
        );
        assert_eq!(
            again.as_ref().err().map(io::Error::kind),
            Some(io::ErrorKind::WouldBlock),
            "{}",
            in_words(&again)
        );
        assert!(took < soon);
    }

    /// The whole check of a file that a scan has open, with Windows
    /// itself: it is about the file that was read, and what stands at
    /// the file's path by then is not opened.
    ///
    /// A file of Windows is copied and read as a scan reads it. Then
    /// the copy gets another name, and a file that nobody signed is put
    /// under the first name, held by a program that Windows tells
    /// before anybody opens it. The check through what is open finds
    /// the signature of Windows in the file, by the file's path and by
    /// no name, and the holder is not told. Opened by its path, as the
    /// check was made before, the holder is told: that is the control.
    ///
    /// Whether the file is trusted in the end is printed and not
    /// judged here: that also takes an answer about revocation, which
    /// Windows gets over the network.
    #[test]
    fn a_check_through_what_is_open_opens_nothing_at_the_path_of_the_file() {
        let list = TrustList::builtin().expect("the built-in list");
        let verifier = Verifier::with_os(list, Box::new(Windows::new(Options::default())));
        let dir = tempfile::tempdir().expect("a temporary folder");
        let path = dir.path().join("tool.bin");

        // A file of Windows that is signed in the file itself: a copy
        // of it has that signature too.
        let windows = Windows::new(Options {
            network: Network::Never,
        });
        let signed = files_of_windows().into_iter().find(|path| {
            File::open(path)
                .is_ok_and(|file| matches!(windows.embedded(&file), Found::Valid { .. }))
        });
        let Some(signed) = signed else {
            panic!("no file of Windows was found that is signed in the file itself");
        };
        std::fs::copy(&signed, &path).expect("a copy of a file of Windows");
        let scanned = as_a_scan_has_it(&path);

        std::fs::rename(&path, dir.path().join("moved away.bin")).expect("another name");
        std::fs::write(&path, b"another file, under the name of the first").expect("a file");
        let holder = Holder::of(&path, Held::Alone, 200)
            .unwrap_or_else(|said| panic!("Windows gave no hold on a file of the test's: {said}"));

        let by_its_path = verifier.examine_open(&scanned, None, true, ByName::AsItself(&path));
        let by_no_name = verifier.examine_open(&scanned, None, true, ByName::Never);
        let told_by_the_check = holder.was_told_by_now();

        // The control: the file at the path, opened by the path.
        let mut usual = the_usual_opening(&path);
        let _ = usual.is_still_waiting_after(Duration::from_secs(1));
        let told_by_the_usual = holder.was_told_by_now();
        holder.ended();
        let usual = usual.came_to();
        println!(
            "a copy of {} that was read and then given another name, with a file that a program \
             holds put under its first name: checked through what is open, by its path: {:?}; \
             by no name: {:?}; Windows had told the holder by then: {told_by_the_check}; the \
             file at the path, opened by the path: {usual}; Windows had told the holder by \
             then: {told_by_the_usual}",
            signed.display(),
            by_its_path.trust,
            by_no_name.trust
        );
        let found_by = |examination: &Examination, route: Route| {
            examination
                .routes
                .iter()
                .find(|report| report.route == route)
                .map(|report| report.found.clone())
        };
        for examination in [&by_its_path, &by_no_name] {
            assert!(
                matches!(
                    found_by(examination, Route::Embedded),
                    Some(Found::Valid { .. })
                ),
                "{examination:?}"
            );
        }
        // By its path, a package was looked for and none is there. By
        // no name, none was looked for, and the answer says so where it
        // lists what was tried.
        assert_eq!(found_by(&by_its_path, Route::Package), Some(Found::Nothing));
        assert!(
            matches!(
                found_by(&by_no_name, Route::Package),
                Some(Found::NotApplicable { .. })
            ),
            "{:?}",
            found_by(&by_no_name, Route::Package)
        );
        assert!(!told_by_the_check, "the check opened the file at the path");
        assert!(told_by_the_usual, "the control did not reach the holder");

        // And what was read has to be what is checked: with another
        // digest the file counts as changed.
        let other = [0u8; 32];
        let changed = verifier.examine_open(&scanned, Some(&other), false, ByName::Never);
        assert!(
            matches!(
                changed.trust,
                Trust::NotTrusted {
                    reason: Reason::Changed,
                    ..
                }
            ),
            "{:?}",
            changed.trust
        );
    }

    // --- A list of revoked certificates that Windows is handed ------------

    /// The certificates and the lists of `tests/lists`. They were made
    /// for these tests with another program, as `make.sh` there says,
    /// and stand for nobody: an authority, a second one of the same
    /// name with another key, a third of another name, and a
    /// certificate of the first one's making, which names
    /// `http://lists.warden-test.example/full.crl` as the place of its
    /// list.
    mod made_up {
        macro_rules! file {
            ($name:literal) => {
                include_bytes!(concat!("../tests/lists/", $name)).as_slice()
            };
        }

        pub const SIGNER: &[u8] = file!("signer.cer");
        pub const ROOT: &[u8] = file!("root.cer");
        pub const OTHER_ROOT: &[u8] = file!("other-root.cer");
        pub const OTHER_AUTHORITY: &[u8] = file!("other-authority.cer");

        pub const FULL: &[u8] = file!("full.crl");
        pub const NAMES_IT: &[u8] = file!("names-it.crl");
        pub const USER_ONLY: &[u8] = file!("user-only.crl");
        pub const SAME_POINT: &[u8] = file!("same-point.crl");
        pub const UNKNOWN_PLAIN: &[u8] = file!("unknown-plain.crl");
        pub const EARLY: &[u8] = file!("early.crl");

        pub const CA_ONLY: &[u8] = file!("ca-only.crl");
        pub const NAMES_IT_CA_ONLY: &[u8] = file!("names-it-ca-only.crl");
        pub const OTHER_POINT: &[u8] = file!("other-point.crl");
        pub const SOME_REASONS: &[u8] = file!("some-reasons.crl");
        pub const INDIRECT: &[u8] = file!("indirect.crl");
        pub const DELTA: &[u8] = file!("delta.crl");
        pub const NAMES_IT_DELTA: &[u8] = file!("names-it-delta.crl");
        pub const UNKNOWN_CRITICAL: &[u8] = file!("unknown-critical.crl");
        pub const EXPIRED: &[u8] = file!("expired.crl");
        pub const NAMES_IT_EXPIRED: &[u8] = file!("names-it-expired.crl");
        pub const OTHER_KEY: &[u8] = file!("other-key.crl");
        pub const OTHER_AUTHORITYS: &[u8] = file!("other-authority.crl");
    }

    /// When the lists of the tests run out: the first day of December
    /// 2126, as `make.sh` wrote it into them.
    fn when_the_lists_run_out() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(4_951_756_800)
    }

    /// What Windows makes of `list` for the made-up certificate with
    /// its own authority as the issuer. Printed, for the record of a
    /// run.
    fn of_the_signer(label: &str, list: &[u8]) -> Judged {
        let said = judged(made_up::SIGNER, made_up::ROOT, list);
        println!("{label}: {said:?}");
        said
    }

    #[test]
    fn windows_says_whether_a_certificate_is_on_a_list_that_it_is_handed() {
        assert_eq!(
            of_the_signer("a full list that does not name it", made_up::FULL),
            Judged::NotRevoked(Some(when_the_lists_run_out()))
        );
        assert_eq!(
            of_the_signer("a full list that names it", made_up::NAMES_IT),
            Judged::Revoked
        );
        // Lists that say what they are for, and are for this
        // certificate: one for the certificates of users, one for the
        // place that the certificate names, and one with a part that
        // Windows does not know and need not.
        for (label, list) in [
            ("a list for users' certificates only", made_up::USER_ONLY),
            (
                "a list for the place that the certificate names",
                made_up::SAME_POINT,
            ),
            (
                "a list with a part that is not known and need not be",
                made_up::UNKNOWN_PLAIN,
            ),
        ] {
            assert_eq!(
                of_the_signer(label, list),
                Judged::NotRevoked(Some(when_the_lists_run_out())),
                "{label}"
            );
        }
        // Asked twice, it says the same: nothing of the first question
        // is left in the way of the second.
        assert_eq!(
            of_the_signer("the list that names it, once more", made_up::NAMES_IT),
            Judged::Revoked
        );
        assert_eq!(
            of_the_signer("the full list, once more", made_up::FULL),
            Judged::NotRevoked(Some(when_the_lists_run_out()))
        );
    }

    #[test]
    fn a_list_that_is_not_one_for_the_certificate_is_no_answer_to_windows() {
        let mut changed = made_up::FULL.to_vec();
        // A byte in the middle of what the authority signed: the list's
        // day, which becomes the third of December in place of the
        // second.
        let at = changed
            .windows(2)
            .position(|pair| pair == [0x17, 0x0D])
            .expect("the list's day")
            + 7;
        assert_eq!(changed[at], b'2');
        changed[at] = b'3';
        let mut other_signature = made_up::FULL.to_vec();
        let last = other_signature.len() - 1;
        other_signature[last] ^= 0x01;
        let garbage: Vec<u8> = (1..=64).collect();

        for (label, list) in [
            (
                "a list for authorities' certificates only",
                made_up::CA_ONLY,
            ),
            (
                "the same, and it names the certificate",
                made_up::NAMES_IT_CA_ONLY,
            ),
            (
                "a list for another place than the certificate names",
                made_up::OTHER_POINT,
            ),
            ("a list of only some reasons", made_up::SOME_REASONS),
            ("a list that its issuer makes for others", made_up::INDIRECT),
            ("a list of changes alone", made_up::DELTA),
            (
                "the same, and it names the certificate",
                made_up::NAMES_IT_DELTA,
            ),
            (
                "a list with a part that is not known and must be",
                made_up::UNKNOWN_CRITICAL,
            ),
            ("a list whose time is over", made_up::EXPIRED),
            (
                "a list of another authority with the same name",
                made_up::OTHER_KEY,
            ),
            (
                "a list of an authority with another name",
                made_up::OTHER_AUTHORITYS,
            ),
            ("the full list with a byte changed", changed.as_slice()),
            (
                "the full list with a byte of its signature changed",
                other_signature.as_slice(),
            ),
            ("bytes that are no list", garbage.as_slice()),
            ("no bytes", [].as_slice()),
            ("a certificate in place of a list", made_up::ROOT),
        ] {
            let said = of_the_signer(label, list);
            assert!(matches!(said, Judged::NoList(_)), "{label}: {said:?}");
        }

        // A list whose time is over and which names the certificate.
        // Whatever Windows makes of it, it is not "not revoked". On
        // CI's Windows it was "revoked": what such a list names stays
        // named.
        let said = of_the_signer(
            "a list whose time is over, and it names the certificate",
            made_up::NAMES_IT_EXPIRED,
        );
        assert!(!matches!(said, Judged::NotRevoked(_)), "{said:?}");
    }

    #[test]
    fn a_list_whose_time_has_not_come_is_taken_by_windows() {
        // The list says that it begins in 2120. Windows takes it all
        // the same. This check goes by Windows here and adds no rule of
        // its own, and `docs/TRUST.md` says so. If this test fails,
        // Windows has become stricter, and that sentence can go.
        assert_eq!(
            of_the_signer("a list whose time has not come", made_up::EARLY),
            Judged::NotRevoked(Some(when_the_lists_run_out())),
            "Windows no longer takes a list whose time has not come: see the comment"
        );
    }

    #[test]
    fn windows_goes_by_the_issuer_that_it_is_handed() {
        let ask = |label: &str, issuer: &[u8], list: &[u8]| {
            let said = judged(made_up::SIGNER, issuer, list);
            println!("{label}: {said:?}");
            said
        };
        // The right list with a wrong issuer is no answer: the list is
        // not that issuer's.
        for (label, issuer) in [
            (
                "the full list, with an authority of the same name and another key as the issuer",
                made_up::OTHER_ROOT,
            ),
            (
                "the full list, with an authority of another name as the issuer",
                made_up::OTHER_AUTHORITY,
            ),
            (
                "the full list, with the certificate itself as the issuer",
                made_up::SIGNER,
            ),
        ] {
            let said = ask(label, issuer, made_up::FULL);
            assert!(matches!(said, Judged::NoList(_)), "{label}: {said:?}");
        }

        // An authority of the same name with another key, handed over
        // with its own list, is an answer to Windows. It does not ask
        // whether the key of the issuer that it is handed signed the
        // certificate. That is why the issuer is never anything but the
        // certificate above this one in a chain that Windows built and
        // found to hold. If this fails, Windows has begun to ask, and
        // the comments that say otherwise can go.
        let said = ask(
            "that other authority's list, with that authority as the issuer",
            made_up::OTHER_ROOT,
            made_up::OTHER_KEY,
        );
        assert_eq!(
            said,
            Judged::NotRevoked(Some(when_the_lists_run_out())),
            "Windows now holds a list against the certificate's own issuer as well: see the comment"
        );
        // An authority of another name, with its own list, is not: the
        // names have to go together.
        let said = ask(
            "the list of the authority with another name, with that authority as the issuer",
            made_up::OTHER_AUTHORITY,
            made_up::OTHER_AUTHORITYS,
        );
        assert!(matches!(said, Judged::NoList(_)), "{said:?}");
    }

    #[test]
    fn what_windows_does_not_read_as_a_certificate_is_no_answer() {
        for (certificate, issuer, why) in [
            (
                b"not a certificate".as_slice(),
                made_up::ROOT,
                "does not read the certificate that is asked about",
            ),
            (
                [].as_slice(),
                made_up::ROOT,
                "does not read the certificate that is asked about",
            ),
            (
                made_up::SIGNER,
                b"not a certificate".as_slice(),
                "does not read the certificate of the issuer",
            ),
            (
                made_up::SIGNER,
                made_up::FULL,
                "does not read the certificate of the issuer",
            ),
        ] {
            match judged(certificate, issuer, made_up::FULL) {
                Judged::NoList(said) => assert!(said.contains(why), "{said}"),
                other => panic!("{other:?}"),
            }
        }
    }

    /// The made-up certificate and its authority, as a chain has them.
    fn the_made_up_pair() -> (Certificate, Certificate) {
        let of = |subject: &str, encoded: &[u8]| Certificate {
            subject: subject.to_owned(),
            sha256: hex(&Sha256::digest(encoded)),
            encoded: Encoded(encoded.to_vec()),
        };
        (
            of("Warden Test Lists Signer", made_up::SIGNER),
            of("Warden Test Lists Root", made_up::ROOT),
        )
    }

    #[test]
    fn a_list_is_fetched_where_the_certificate_says_and_judged_by_windows() {
        // The whole question about one certificate, with nothing made
        // up but where the name leads: the address is read out of the
        // certificate, the list is fetched with the check's own
        // request, and Windows says what it says of the certificate.
        let (signer, root) = the_made_up_pair();
        let computers = ["lists.warden-test.example".to_owned()];
        let windows = Windows::new(Options {
            network: Network::AboutListed,
        });
        let ask = |list: &[u8]| {
            let listener = Listener::that_serves(list);
            let network = Arc::new(LeadsTo::the_listener_at(listener.port));
            let asked = authority::ask(
                &Requests::over(network.clone()),
                &windows,
                &signer,
                &root,
                &computers,
                Duration::from_secs(5),
                &|| false,
            );
            let requests = listener.requests.lock().unwrap().clone();
            let looked_up = network.looked_up.lock().unwrap().clone();
            (asked, requests, looked_up)
        };

        let (asked, requests, looked_up) = ask(made_up::FULL);
        assert_eq!(asked, Asked::NotRevoked(Some(when_the_lists_run_out())));
        assert_eq!(looked_up, [("lists.warden-test.example".to_owned(), 80)]);
        assert_eq!(
            requests,
            [
                "GET /full.crl HTTP/1.1\r\nHost: lists.warden-test.example\r\nAccept: */*\r\nConnection: close\r\n\r\n"
            ]
        );

        assert_eq!(ask(made_up::NAMES_IT).0, Asked::Revoked);

        for (label, list) in [
            ("a list whose time is over", made_up::EXPIRED),
            ("a list of changes alone", made_up::NAMES_IT_DELTA),
            ("another authority's list", made_up::OTHER_KEY),
            (
                "bytes that are no list",
                b"<html>not here</html>".as_slice(),
            ),
        ] {
            match ask(list).0 {
                Asked::NoAnswer(why) => {
                    println!("{label}: {why}");
                    assert!(
                        why.starts_with(
                            "what lists.warden-test.example sent is no list for this certificate: Windows "
                        ),
                        "{label}: {why}"
                    );
                }
                other => panic!("{label}: {other:?}"),
            }
        }

        // Where the trust list names another computer, nobody is asked.
        let listener = Listener::that_serves(made_up::FULL);
        let network = Arc::new(LeadsTo::the_listener_at(listener.port));
        let asked = authority::ask(
            &Requests::over(network.clone()),
            &windows,
            &signer,
            &root,
            &["lists.example.com".to_owned()],
            Duration::from_secs(5),
            &|| false,
        );
        assert!(matches!(asked, Asked::NothingToAsk(_)), "{asked:?}");
        assert!(network.looked_up.lock().unwrap().is_empty());
        assert_eq!(listener.calls.load(Ordering::SeqCst), 0);
    }

    /// A scan that reads for a caller has the caller's rights on around
    /// each opening. The question about a certificate is never asked
    /// with them: a thread that has anybody's identity on asks nobody,
    /// looks up no name and hands Windows no list. The identity that
    /// the thread takes on here is the test's own, which Windows keeps
    /// on a thread just as it keeps a caller's.
    #[test]
    fn a_thread_that_acts_for_somebody_else_asks_nobody() {
        let (signer, root) = the_made_up_pair();
        let computers = ["lists.warden-test.example".to_owned()];
        let listener = Listener::that_serves(made_up::FULL);
        let network = Arc::new(LeadsTo::the_listener_at(listener.port));
        let windows = Windows {
            options: Options {
                network: Network::AboutListed,
            },
            requests: Requests::over(network.clone()),
        };
        let question = Question {
            certificate: &signer,
            issuer: &root,
            computers: &computers,
            limit: Duration::from_secs(5),
        };

        // As itself the thread asks, and Windows judges what came.
        assert!(acts_for_nobody().unwrap());
        assert_eq!(
            windows.revoked(&question, &|| false),
            Asked::NotRevoked(Some(when_the_lists_run_out()))
        );
        assert_eq!(listener.calls.load(Ordering::SeqCst), 1);
        assert_eq!(network.looked_up.lock().unwrap().len(), 1);

        // With an identity on. Nothing is asserted until it is off
        // again, so that no failure leaves the thread with it.
        // SAFETY: the call takes a constant and changes this thread
        // alone.
        let taken_on = unsafe { ImpersonateSelf(SecurityImpersonation) };
        let acts = acts_for_nobody();
        let asked = (taken_on != 0).then(|| windows.revoked(&question, &|| false));
        // SAFETY: the call takes nothing and changes this thread alone.
        let laid_down = unsafe { RevertToSelf() };
        assert_ne!(taken_on, 0, "{}", io::Error::last_os_error());
        assert_ne!(laid_down, 0, "{}", io::Error::last_os_error());
        assert!(!acts.unwrap());
        match asked {
            Some(Asked::NotNow(why)) => {
                assert!(
                    why.starts_with(
                        "nobody was asked, because the thread that checks acts for somebody else"
                    ),
                    "{why}"
                );
            }
            other => panic!("{other:?}"),
        }
        // Nobody heard of it: no name was looked up, and no request
        // was made.
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(listener.calls.load(Ordering::SeqCst), 1);
        assert_eq!(network.looked_up.lock().unwrap().len(), 1);

        // And with the identity off again, the thread asks as before.
        assert!(acts_for_nobody().unwrap());
        assert_eq!(
            windows.revoked(&question, &|| false),
            Asked::NotRevoked(Some(when_the_lists_run_out()))
        );
        assert_eq!(listener.calls.load(Ordering::SeqCst), 2);
    }

    /// The trust list that is compiled into the program names, for each
    /// of its publishers, the computers that may be asked for the lists
    /// of that publisher's chain. This holds it against the files of
    /// those publishers that this machine has, and against Microsoft's
    /// own computers: every certificate of such a chain below its root
    /// has to name a list at one of the computers, and what is fetched
    /// there with the check's own request has to be a list that Windows
    /// takes for the certificate, and that does not name it.
    ///
    /// Each question is put as the check puts it, with nothing left
    /// out but the first look at what Windows has stored: so it does
    /// not matter here what Windows knows already.
    ///
    /// A machine without a network, and a computer that does not
    /// answer, are no failure: the check then leaves a file as it was.
    /// What fails this test is a certificate that names its list at a
    /// computer that the entry does not name, or nowhere, a computer
    /// that serves something which Windows does not take, and a list
    /// that names a certificate. Then Microsoft has changed something,
    /// and `trust/publishers.toml` has to follow.
    ///
    /// A list need not say when it runs out. One of Microsoft's own
    /// did not, on CI's Windows, and Windows took it. What such a list
    /// said is remembered for the quarter of an hour, as everything
    /// is.
    #[test]
    fn the_lists_of_the_listed_publishers_chains_are_where_the_trust_list_says() {
        let list = TrustList::builtin().expect("the built-in list");
        let verifier = Verifier::new(
            TrustList::builtin().expect("the built-in list"),
            Options {
                network: Network::Never,
            },
        );
        let windows = Windows::new(Options {
            network: Network::AboutListed,
        });
        let requests = Requests::new();
        let mut files = files_of_windows();
        files.push(
            PathBuf::from(
                std::env::var_os("ProgramFiles(x86)")
                    .unwrap_or_else(|| "C:\\Program Files (x86)".into()),
            )
            .join("Microsoft")
            .join("Edge")
            .join("Application")
            .join("msedge.exe"),
        );

        let mut asked_about = std::collections::HashSet::new();
        let (mut chains, mut not_revoked, mut unanswered) = (0, 0, 0);
        let mut no_day = 0;
        let mut slow_in_a_row = 0;
        // What speaks against the trust list, gathered, so that one run
        // shows all of it.
        let mut wrong: Vec<String> = Vec::new();
        'files: for path in files {
            if !path.exists() {
                continue;
            }
            let name = file_name(&wide(&path));
            let examination = verifier.examine(&path, None, true);
            for report in &examination.routes {
                let Found::Valid { signer, .. } = &report.found else {
                    continue;
                };
                let Some(publisher) = list.publisher_of(signer) else {
                    println!(
                        "{name}, {:?}: signed for {}, which is not on the list",
                        report.route, signer.common_name
                    );
                    continue;
                };
                chains += 1;
                for pair in signer.chain.windows(2) {
                    let (certificate, issuer) = (&pair[0], &pair[1]);
                    if !asked_about.insert((certificate.sha256.clone(), issuer.sha256.clone())) {
                        continue;
                    }
                    let places = crate::points::lists_of(&certificate.encoded.0);
                    let began = Instant::now();
                    let came = authority::ask(
                        &requests,
                        &windows,
                        certificate,
                        issuer,
                        &publisher.revocation_hosts,
                        Duration::from_secs(6),
                        &|| false,
                    );
                    let took = began.elapsed();
                    let said = match &came {
                        Asked::NotRevoked(Some(until)) => format!(
                            "not on its list, which runs out in {} days",
                            until
                                .duration_since(SystemTime::now())
                                .map_or(0, |left| left.as_secs() / 86_400)
                        ),
                        Asked::NotRevoked(None) => {
                            "not on its list, which names no day on which it runs out".to_owned()
                        }
                        other => format!("{other:?}"),
                    };
                    println!(
                        "{name}: {}, issued by {}, names {places:?}: {said}, after {took:?}",
                        certificate.subject, issuer.subject
                    );
                    match came {
                        Asked::NotRevoked(until) => {
                            not_revoked += 1;
                            slow_in_a_row = 0;
                            match until {
                                // A list that names a day is in its
                                // time, or Windows had not taken it.
                                Some(until) if until <= SystemTime::now() => wrong.push(format!(
                                    "Windows took a list for the certificate of {} that ran out at {until:?}",
                                    certificate.subject
                                )),
                                Some(_) => {}
                                None => no_day += 1,
                            }
                        }
                        Asked::NoAnswer(why) => {
                            if why.contains("is no list for this certificate") {
                                wrong.push(format!(
                                    "{} answered with something that Windows does not take as the list for the certificate of {}: {why}",
                                    publisher.revocation_hosts.join(" or "),
                                    certificate.subject
                                ));
                            }
                            unanswered += 1;
                            slow_in_a_row = if took >= Duration::from_secs(1) {
                                slow_in_a_row + 1
                            } else {
                                0
                            };
                        }
                        Asked::NotNow(_) => unanswered += 1,
                        Asked::Revoked => wrong.push(format!(
                            "the list that was fetched for the certificate of {} names it, in a chain that Windows calls good for {name}",
                            certificate.subject
                        )),
                        Asked::NothingToAsk(why) => wrong.push(format!(
                            "nobody can be asked about the certificate of {} in the chain of {name}: {why}. If Microsoft has moved the list, the entry for {} in trust/publishers.toml has to name the new computer",
                            certificate.subject, publisher.name
                        )),
                        Asked::Stopped => unreachable!("nothing stops this question"),
                    }
                    // Two questions in a row that waited for nothing:
                    // a machine without a network, and no reason to
                    // wait for every certificate.
                    if slow_in_a_row >= 2 {
                        println!("no network, by the look of it: nobody else is asked");
                        break 'files;
                    }
                }
            }
        }
        println!(
            "{chains} chains of listed publishers with {} certificates below a root: {not_revoked} are not on the list that was fetched for them, {no_day} of those lists name no day on which they run out, and {unanswered} certificates got no answer",
            asked_about.len()
        );
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        if std::env::var("WARDEN_REQUIRE_SIGNED_FIXTURES").is_ok_and(|value| value == "1") {
            assert!(
                asked_about.len() >= 3,
                "only {} certificates of listed publishers' chains were found on this machine",
                asked_about.len()
            );
        }
    }

    // --- What is made of Windows' answer about a signature ----------------

    fn somebody() -> Signer {
        Signer {
            common_name: "Somebody".to_owned(),
            organization: "Somebody Ltd".to_owned(),
            chain: Vec::new(),
            microsoft_root: false,
            revocation: Revocation::Unknown,
            accepted: true,
        }
    }

    fn said(status: i32, revoked: bool) -> Found {
        found(
            Checked {
                status,
                signed: Signed::By {
                    signer: somebody(),
                    revoked,
                },
            },
            None,
        )
    }

    /// The three ways in which Windows says that it could not find out
    /// whether a certificate was revoked, and turns a signature down
    /// for it.
    const NOT_FOUND_OUT: [i32; 3] = [
        CERT_E_REVOCATION_FAILURE,
        CRYPT_E_REVOCATION_OFFLINE,
        CRYPT_E_NO_REVOCATION_CHECK,
    ];

    #[test]
    fn what_windows_has_as_revoked_is_not_what_it_does_not_know() {
        // A computer can be set so that Windows calls a signature good
        // although it has a certificate of the chain as revoked. Read
        // as "not known", such a signature would be one that a check
        // asks about, and a list of another day could clear it.
        for status in [0].into_iter().chain(NOT_FOUND_OUT) {
            match said(status, true) {
                Found::Invalid { why } => assert!(why.contains("as revoked"), "{why}"),
                other => panic!("{status:#x}: {other:?}"),
            }
        }
        // Without that, the same answers are a signature that holds:
        // one that Windows calls good,
        match said(0, false) {
            Found::Valid { signer, .. } => assert!(signer.accepted),
            other => panic!("{other:?}"),
        }
        // and one that Windows turned down for not knowing, which says
        // who signed and that Windows did not accept it.
        for status in NOT_FOUND_OUT {
            match said(status, false) {
                Found::Valid { signer, .. } => {
                    assert!(!signer.accepted, "{status:#x}");
                    assert_eq!(signer.revocation, Revocation::Unknown);
                }
                other => panic!("{status:#x}: {other:?}"),
            }
        }
        // Where Windows itself says "revoked", that is what is said.
        for revoked in [false, true] {
            match said(CERT_E_REVOKED, revoked) {
                Found::Invalid { why } => assert!(why.contains("has been revoked"), "{why}"),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn a_chain_that_the_check_does_not_read_is_said_to_be_one() {
        let of = |status, signed| found(Checked { status, signed }, None);
        match of(0, Signed::Unread) {
            Found::Failed { why } => assert!(
                why.contains("a form that this check does not read"),
                "{why}"
            ),
            other => panic!("{other:?}"),
        }
        match of(0, Signed::Unsaid) {
            Found::Failed { why } => assert!(why.contains("does not say who made it"), "{why}"),
            other => panic!("{other:?}"),
        }
        // Turned down for not knowing, and no signer to name: that is
        // a signature that does not hold.
        for signed in [Signed::Unread, Signed::Unsaid] {
            assert!(matches!(
                of(CERT_E_REVOCATION_FAILURE, signed),
                Found::Invalid { .. }
            ));
        }
    }
}
