//! Where a certificate says that the list of revoked certificates is,
//! on which it would be.
//!
//! A certificate names that place itself, in a part that its issuer
//! wrote and signed with the rest: the list's "distribution points". A
//! check that asks [about listed signers](crate::Network) reads the
//! addresses out of that part, and [asks at them itself](crate::request).
//!
//! Only a pointer to a whole list is read as one. A certificate can
//! also point to a list of only some reasons for which a certificate
//! is revoked, or to a list that somebody other than its issuer keeps:
//! neither answers "is this certificate revoked", so those pointers
//! are passed over. What is fetched from an address is judged by
//! Windows in any case, which turns down a list that is none for the
//! certificate.
//!
//! Nothing here checks a certificate. It was read out of a signature
//! by Windows, in a chain that Windows found to hold; this module only
//! finds one field in it, with [the reader](crate::der) that the
//! signature area is read with.

use crate::der::{self, DerError, OBJECT_IDENTIFIER, OCTET_STRING, SEQUENCE};

/// The most addresses that are read out of one certificate.
const MOST_ADDRESSES: usize = 16;

/// The part of a certificate that holds what was added to its plain
/// fields, as field number 3 of what the issuer signed.
const EXTENSIONS: u8 = 0xA3;

/// The name of the part that says where the list is: 2.5.29.31.
const DISTRIBUTION_POINTS: &[u8] = &[0x55, 0x1D, 0x1F];

/// Field 0 of a pointer, and in it the choice "by full names".
const NAMED: u8 = 0xA0;
/// Field 1 of a pointer: the reasons that its list is for, where it is
/// not for all.
const REASONS: u8 = 0x81;
/// Field 2 of a pointer: who keeps the list, where that is not the
/// certificate's issuer.
const KEPT_BY_ANOTHER: u8 = 0xA2;
/// A name that is an address.
const ADDRESS: u8 = 0x86;

/// The addresses that a certificate names for the whole list of
/// revoked certificates that its issuer keeps, in the order in which
/// it names them. Empty if it names none.
///
/// # Errors
///
/// If the certificate cannot be read as far as that, with why.
pub(crate) fn lists_of(certificate: &[u8]) -> Result<Vec<String>, String> {
    read(certificate).map_err(|error| {
        format!(
            "the certificate could not be read for the place of its list: {}",
            match error {
                DerError::Truncated => "it ends before it is over",
                DerError::Unsupported => "it is written in a form that is not read here",
                DerError::Unexpected => "a part of it is not what stands there in a certificate",
            }
        )
    })
}

fn read(certificate: &[u8]) -> Result<Vec<String>, DerError> {
    // A certificate is what was signed, how, and the signature. What
    // was signed begins with eight plain fields at most, of which the
    // first is there only in a certificate that has additions.
    let (whole, _) = der::expect(certificate, SEQUENCE)?;
    let (signed, _) = der::expect(whole, SEQUENCE)?;
    let mut rest = signed;
    let mut additions = None;
    for _ in 0..12 {
        if rest.is_empty() {
            break;
        }
        let (tag, content, after) = der::take(rest)?;
        if tag == EXTENSIONS {
            additions = Some(content);
            break;
        }
        rest = after;
    }
    let Some(additions) = additions else {
        return Ok(Vec::new());
    };
    let (mut additions, _) = der::expect(additions, SEQUENCE)?;

    let mut addresses = Vec::new();
    let mut seen = false;
    while !additions.is_empty() {
        let (addition, after) = der::expect(additions, SEQUENCE)?;
        additions = after;
        let (name, after_name) = der::expect(addition, OBJECT_IDENTIFIER)?;
        if name != DISTRIBUTION_POINTS {
            continue;
        }
        // A certificate that says it twice says nothing that can be
        // gone by.
        if seen {
            return Err(DerError::Unexpected);
        }
        seen = true;
        // After the name: whether a reader has to understand the part,
        // which is left out where it need not, and the part itself.
        let (tag, content, after_flag) = der::take(after_name)?;
        let value = if tag == OCTET_STRING {
            content
        } else {
            der::expect(after_flag, OCTET_STRING)?.0
        };
        let (mut points, _) = der::expect(value, SEQUENCE)?;
        while !points.is_empty() {
            let (point, after) = der::expect(points, SEQUENCE)?;
            points = after;
            named_by(point, &mut addresses)?;
        }
    }
    Ok(addresses)
}

/// The addresses of one pointer, if it points to a whole list that the
/// certificate's issuer keeps.
fn named_by(point: &[u8], addresses: &mut Vec<String>) -> Result<(), DerError> {
    let mut fields = point;
    let mut names = None;
    while !fields.is_empty() {
        let (tag, content, after) = der::take(fields)?;
        fields = after;
        match tag {
            NAMED => names = Some(content),
            // Not a whole list, or not the issuer's: no pointer to
            // what is asked for.
            REASONS | KEPT_BY_ANOTHER => return Ok(()),
            _ => return Err(DerError::Unexpected),
        }
    }
    let Some(names) = names else {
        return Ok(());
    };
    // "By full names" is one choice of two. The other names the list
    // by where it stands under its issuer in a directory.
    let (tag, mut names, _) = der::take(names)?;
    if tag != NAMED {
        return Ok(());
    }
    while !names.is_empty() {
        let (tag, name, after) = der::take(names)?;
        names = after;
        if tag != ADDRESS {
            continue;
        }
        if addresses.len() >= MOST_ADDRESSES {
            return Err(DerError::Unsupported);
        }
        // An address is written in ASCII. What is not, is no address
        // that anybody is asked at, and the reader of addresses says
        // so: it is handed over as it can be shown.
        addresses.push(String::from_utf8_lossy(name).into_owned());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use base64::Engine as _;

    use super::*;

    /// A certificate that was made for these tests with OpenSSL, as an
    /// authority makes one for somebody who signs programs. It names
    /// one place: `http://lists.warden-test.example/full.crl`.
    pub(crate) const SIGNER: &str = "\
        MIIDoTCCAomgAwIBAgICEAAwDQYJKoZIhvcNAQELBQAwODEgMB4GA1UEAwwXV2FyZGVuIFByb2Jl\
        IExpc3RzIFJvb3QxFDASBgNVBAoMC1dhcmRlbiBUZXN0MB4XDTI2MTIyNTA2NDU1OVoXDTI3MDEy\
        NDA2NDU1OVowOjEiMCAGA1UEAwwZV2FyZGVuIFByb2JlIExpc3RzIFNpZ25lcjEUMBIGA1UECgwL\
        V2FyZGVuIFRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCyxBqp3atLIRkVR4zL\
        BwysfgBaKzDROOHcAufdOTQr53SeFyZpMtsOUzso3SQGoqDAcNMBGb+c+zaNoKkUBWGbsEMeYIiJ\
        LK8fyYDdmVhrWVkkH6RakdrijVIBHR1DWBeapZfrFdj1dvOpqRftmYP0TgmztRYsjfFdtUhUaM5l\
        KslmeJudC9UOkm9Xg9wcDHrn4cNwZ7lk6L8w17o8kEJJhdW0xAZ0nDAXrTvI4SC5CmILpNu4y9k8\
        gXoTlctFgsdzRpalM1zsFeT7ySpKtHGk5nopzZQDh3rks6A4N/38sYsrY8/x9mOqBE4h+76x9DxK\
        Bk9gn+QtwczG7vYlW/NJAgMBAAGjgbIwga8wDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4Aw\
        EwYDVR0lBAwwCgYIKwYBBQUHAwMwOgYDVR0fBDMwMTAvoC2gK4YpaHR0cDovL2xpc3RzLndhcmRl\
        bi10ZXN0LmV4YW1wbGUvZnVsbC5jcmwwHwYDVR0jBBgwFoAUErK8MFRg1YytW/2g8DdJi5BYWn8w\
        HQYDVR0OBBYEFLENRo+AP/39ZnMG3SI+bzpaC9AYMA0GCSqGSIb3DQEBCwUAA4IBAQChoNcNfNFm\
        utDAGBiKFE0doe5lMfe4V4ZZhqM9XjDPkogjBuU6U3TsxSfHNTvUNiNo1mBkSDlKD1QeXpBprTFg\
        uzb6O1eSo8TZflr6uIruE5tLOSSlVwSG4kIhlbdzVcXKwgjDiIIVTbLXE9EypnIXzzREN4iaEKXk\
        hGgZoAGCzivzEv8lbp4RqdvIzpqkD/B9L3/LG6fjrjuPsi7Ivs22eYrHQ8K987MR0zB7Wtgb+0A+\
        VkotA7oEicybKcL+mz7NRF5c3DOdi1ux/kEPwz7siwkvX8fgHmKxaXyZJPKhsvdi3K3vDyBBLsfS\
        NnMMPru6hbp8vyemcbm8GzPLKs5N";

    /// One with five pointers: to a list at two addresses, of which one
    /// is in a directory; to a list of only some reasons; to a list
    /// that somebody else keeps; to a list by its place under the
    /// issuer; and to a list at one address.
    const MANY: &str = "\
        MIIEaDCCA1CgAwIBAgIUOmk0ZU2cdDgU34loOzE3SZn11QYwDQYJKoZIhvcNAQELBQAwMzEbMBkG\
        A1UEAwwSV2FyZGVuIFRlc3QgUG9pbnRzMRQwEgYDVQQKDAtXYXJkZW4gVGVzdDAeFw0yNjEyMjUw\
        NjU1MjRaFw0yNzAxMjQwNjU1MjRaMDMxGzAZBgNVBAMMEldhcmRlbiBUZXN0IFBvaW50czEUMBIG\
        A1UECgwLV2FyZGVuIFRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC0nIVM78oD\
        ardmJDOTjAjzRYYDIU0tO5HTKS7qh/oxyoHws2a7YTmzP5TbgGn9Rt0JMTIjIU6bWtfvWV0qWTfK\
        VN5l8dgjtV4SVh3CnAvenkYLrRpDEmeYrudxrWPV1/cq5oKKpr4rE/YG+qFMCYIITPgAmg6wIvO/\
        kbhiQOM5flt66vZ/UKWQ6SqA1OywEmwEvU8ZMDMokkepZg2nUaGeRsx+yDUkTME/FZgUDqBBnflf\
        BNkN7W+912yt0DogndL2KKatEr+Vw9Dsh/N3dsSSFFFxoqGktTEVVQUg053kV2cGQKvSGFo0fnVd\
        tzlc5CLbxHCOjUhVZXTmQZ4YM3yHAgMBAAGjggFyMIIBbjAMBgNVHRMBAf8EAjAAMIIBPQYDVR0f\
        BIIBNDCCATAwXKBaoFiGKGh0dHA6Ly9vbmUud2FyZGVuLXRlc3QuZXhhbXBsZS9maXJzdC5jcmyG\
        LGxkYXA6Ly9kaXJlY3Rvcnkud2FyZGVuLXRlc3QuZXhhbXBsZS9jbj1saXN0MDWgL6AthitodHRw\
        Oi8vcmVhc29ucy53YXJkZW4tdGVzdC5leGFtcGxlL3NvbWUuY3JsgQIFYDBRoDGgL4YtaHR0cDov\
        L290aGVyLndhcmRlbi10ZXN0LmV4YW1wbGUvaW5kaXJlY3QuY3JsohykGjAYMRYwFAYDVQQDDA1T\
        b21lYm9keSBFbHNlMBWgE6ERMA8GA1UEAwwIcmVsYXRpdmUwL6AtoCuGKWh0dHA6Ly90d28ud2Fy\
        ZGVuLXRlc3QuZXhhbXBsZS9zZWNvbmQuY3JsMB0GA1UdDgQWBBRESR+9lZ8LLMKmUDIOxCfVubEb\
        7TANBgkqhkiG9w0BAQsFAAOCAQEAeTCvVbFP7+T/5DtniLJdck3DHi3c22muVGW/OT24EbFIostU\
        +O+9WFNJ0Xd80CAN8ZZTZWHJycynAInZMwdarqJrysIiKMm3JjiQ1BR/YySTgMWd+0rIhksvOUI5\
        2ObKHRNobun3FKwJG8qVMvySC1DDu3e/RMA5KVmRkWm3ltX9AeeKT4p0U6AbGFnR23AKPG1+sEGM\
        SZKHfSC8TvktMwHFXiCZgogCJpsPmROVBS1wo83Kgt77EnxkYbTdGbRxr4N84bP6X17BTE/x9OFz\
        AAZOzfNUmCZTtrMWXoiVVHTeybBWUFhs36USrwudUSXVIM127EDQf5BlLDYSBFf0bA==";

    /// One that names no place.
    const NONE: &str = "\
        MIIDIzCCAgugAwIBAgIUKoQwDVmj/I4UxRMGDA1pnJKDeR4wDQYJKoZIhvcNAQELBQAwMzEbMBkG\
        A1UEAwwSV2FyZGVuIFRlc3QgUG9pbnRzMRQwEgYDVQQKDAtXYXJkZW4gVGVzdDAeFw0yNjEyMjUw\
        NjU1MjRaFw0yNzAxMjQwNjU1MjRaMDMxGzAZBgNVBAMMEldhcmRlbiBUZXN0IFBvaW50czEUMBIG\
        A1UECgwLV2FyZGVuIFRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC0nIVM78oD\
        ardmJDOTjAjzRYYDIU0tO5HTKS7qh/oxyoHws2a7YTmzP5TbgGn9Rt0JMTIjIU6bWtfvWV0qWTfK\
        VN5l8dgjtV4SVh3CnAvenkYLrRpDEmeYrudxrWPV1/cq5oKKpr4rE/YG+qFMCYIITPgAmg6wIvO/\
        kbhiQOM5flt66vZ/UKWQ6SqA1OywEmwEvU8ZMDMokkepZg2nUaGeRsx+yDUkTME/FZgUDqBBnflf\
        BNkN7W+912yt0DogndL2KKatEr+Vw9Dsh/N3dsSSFFFxoqGktTEVVQUg053kV2cGQKvSGFo0fnVd\
        tzlc5CLbxHCOjUhVZXTmQZ4YM3yHAgMBAAGjLzAtMAwGA1UdEwEB/wQCMAAwHQYDVR0OBBYEFERJ\
        H72VnwsswqZQMg7EJ9W5sRvtMA0GCSqGSIb3DQEBCwUAA4IBAQBXdthA0mpYk8eD5Gh2gWmIU3KT\
        s+7wMgDyGbavGsb25/KfNyR0kVcfsp7/cGwWULEoKFZ+nLvKUMjWWgc0iaddnHzsubYiiLibp75t\
        kVWXHp4y91RP9Yxu1Mx+qOOndNyT4LiscfazOOFzhTKvC4lYp7kmWBBJ2E/f/u0ZNoN4Gg2SOgAB\
        DnA9ClHBlfy6cedlXPJn07PfOgLpUcHu1NdEiKqN63o42TGrYLpY6Pvg2JkrBnbxHbihmDDVMhwQ\
        6uHKgGt/deO6E+hN57D/dwcghs/3sPTz4rY9kavBteOVaO/YE29j7nbgc91Cxr+pYhrPr5JbjBqX\
        rijw5rgWHPVX";

    pub(crate) fn decoded(text: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .expect("a certificate of the tests")
    }

    #[test]
    fn the_place_of_its_list_is_read_out_of_a_certificate() {
        assert_eq!(
            lists_of(&decoded(SIGNER)),
            Ok(vec!["http://lists.warden-test.example/full.crl".to_owned()])
        );
        assert_eq!(lists_of(&decoded(NONE)), Ok(Vec::new()));
    }

    #[test]
    fn only_a_pointer_to_a_whole_list_of_the_issuers_own_is_read() {
        // Both addresses of the first pointer, in their order, and the
        // one of the last. Not the list of some reasons, not the one
        // that somebody else keeps, and not the one that has no
        // address.
        assert_eq!(
            lists_of(&decoded(MANY)),
            Ok(vec![
                "http://one.warden-test.example/first.crl".to_owned(),
                "ldap://directory.warden-test.example/cn=list".to_owned(),
                "http://two.warden-test.example/second.crl".to_owned(),
            ])
        );
    }

    /// One value: its tag, its length and its content.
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

    fn row(values: &[Vec<u8>]) -> Vec<u8> {
        values.concat()
    }

    /// A certificate with nothing in it but what the reader goes by:
    /// the plain fields as empty rows, and `additions` after them.
    fn certificate(additions: &[Vec<u8>]) -> Vec<u8> {
        let mut signed = row(&[
            value(0xA0, &value(0x02, &[2])),
            value(0x02, &[1]),
            value(SEQUENCE, &[]),
            value(SEQUENCE, &[]),
            value(SEQUENCE, &[]),
            value(SEQUENCE, &[]),
            value(SEQUENCE, &[]),
        ]);
        if !additions.is_empty() {
            signed.extend(value(EXTENSIONS, &value(SEQUENCE, &row(additions))));
        }
        value(
            SEQUENCE,
            &row(&[
                value(SEQUENCE, &signed),
                value(SEQUENCE, &[]),
                value(0x03, &[0]),
            ]),
        )
    }

    /// The addition that says where the list is, with these pointers.
    fn points(pointers: &[Vec<u8>]) -> Vec<u8> {
        value(
            SEQUENCE,
            &row(&[
                value(OBJECT_IDENTIFIER, DISTRIBUTION_POINTS),
                value(OCTET_STRING, &value(SEQUENCE, &row(pointers))),
            ]),
        )
    }

    /// A pointer to a whole list at these addresses.
    fn pointer(addresses: &[&str]) -> Vec<u8> {
        let names: Vec<Vec<u8>> = addresses
            .iter()
            .map(|address| value(ADDRESS, address.as_bytes()))
            .collect();
        value(SEQUENCE, &value(NAMED, &value(NAMED, &row(&names))))
    }

    #[test]
    fn a_certificate_that_is_built_here_is_read_as_one_of_openssls_is() {
        let built = certificate(&[
            // Another addition before it, which a reader has to
            // understand: the flag stands between the name and the part.
            value(
                SEQUENCE,
                &row(&[
                    value(OBJECT_IDENTIFIER, &[0x55, 0x1D, 0x13]),
                    value(0x01, &[0xFF]),
                    value(OCTET_STRING, &value(SEQUENCE, &[])),
                ]),
            ),
            points(&[
                pointer(&["http://one.example/a.crl", "http://two.example/a.crl"]),
                pointer(&["http://three.example/a.crl"]),
            ]),
        ]);
        assert_eq!(
            lists_of(&built),
            Ok(vec![
                "http://one.example/a.crl".to_owned(),
                "http://two.example/a.crl".to_owned(),
                "http://three.example/a.crl".to_owned(),
            ])
        );
        // No additions at all, and additions without this one.
        assert_eq!(lists_of(&certificate(&[])), Ok(Vec::new()));
        let other = value(
            SEQUENCE,
            &row(&[
                value(OBJECT_IDENTIFIER, &[0x55, 0x1D, 0x0E]),
                value(OCTET_STRING, &[4, 0]),
            ]),
        );
        assert_eq!(lists_of(&certificate(&[other])), Ok(Vec::new()));
        // A pointer with nothing in it, and names that are no address.
        let empty = value(SEQUENCE, &[]);
        let by_another_kind_of_name = value(
            SEQUENCE,
            &value(NAMED, &value(NAMED, &value(0xA4, &value(SEQUENCE, &[])))),
        );
        assert_eq!(
            lists_of(&certificate(&[points(&[empty, by_another_kind_of_name])])),
            Ok(Vec::new())
        );
    }

    #[test]
    fn a_certificate_that_names_the_place_twice_or_too_many_places_is_not_gone_by() {
        let twice = certificate(&[
            points(&[pointer(&["http://one.example/a.crl"])]),
            points(&[pointer(&["http://two.example/a.crl"])]),
        ]);
        assert!(lists_of(&twice).is_err());

        let many: Vec<String> = (0..=MOST_ADDRESSES)
            .map(|number| format!("http://lists{number}.example/a.crl"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(lists_of(&certificate(&[points(&[pointer(&many)])])).is_err());
        assert_eq!(
            lists_of(&certificate(&[points(&[pointer(&many[..MOST_ADDRESSES])])]))
                .unwrap()
                .len(),
            MOST_ADDRESSES
        );
    }

    #[test]
    fn an_address_that_is_no_text_is_handed_on_as_it_can_be_shown() {
        // The reader of addresses turns it down: it is not printable
        // ASCII.
        let certificate = certificate(&[points(&[value(
            SEQUENCE,
            &value(
                NAMED,
                &value(NAMED, &value(ADDRESS, &[b'h', 0xFF, 0x00, b'\n'])),
            ),
        )])]);
        let addresses = lists_of(&certificate).unwrap();
        assert_eq!(addresses.len(), 1);
        assert!(crate::request::Place::read(&addresses[0]).is_err());
    }

    #[test]
    fn what_is_cut_off_or_is_no_certificate_is_an_error_and_never_a_fault() {
        let whole = decoded(MANY);
        // Every beginning of a real certificate, and every one of its
        // bytes changed in turn: read, or turned down.
        for length in 0..whole.len() {
            assert!(lists_of(&whole[..length]).is_err(), "{length}");
        }
        for at in 0..whole.len() {
            for change in [0x01u8, 0x80, 0xFF] {
                let mut changed = whole.clone();
                changed[at] ^= change;
                if let Ok(addresses) = lists_of(&changed) {
                    assert!(addresses.len() <= MOST_ADDRESSES);
                }
            }
        }
        for bytes in [
            &b""[..],
            b"not a certificate",
            &[0x30, 0x00],
            &[0x30, 0x02, 0x30, 0x00],
            &[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF],
        ] {
            let read = lists_of(bytes);
            assert!(
                read.is_err() || read == Ok(Vec::new()),
                "{bytes:?}: {read:?}"
            );
        }
        let error = lists_of(b"not a certificate").unwrap_err();
        assert!(
            error.starts_with("the certificate could not be read for the place of its list: "),
            "{error}"
        );
    }
}
