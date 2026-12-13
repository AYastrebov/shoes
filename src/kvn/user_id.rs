//! VLESS user IDs, as Xray takes them. Upstream's parser takes only version 4 UUIDs, but panels hand
//! out others, and names.

use std::io;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};

/// The hex digits of a UUID, each group of which may follow a dash.
const GROUPS: [usize; 5] = [8, 4, 4, 4, 12];

/// Parses what Xray's `uuid.ParseString` does: 32 to 36 characters are a UUID of any version, and 1
/// to 30 are a name, which stands for its version 5 UUID in the nil namespace.
pub(crate) fn parse_user_id(user_id: &str) -> io::Result<Vec<u8>> {
    match user_id.len() {
        32..=36 => parse_uuid(user_id.as_bytes()).ok_or_else(|| invalid("not a UUID")),
        1..=30 => Ok(name_uuid(user_id)),
        _ => Err(invalid("neither a UUID nor a name of 1 to 30 bytes")),
    }
}

/// The ID is a credential, so the error does not repeat it.
fn invalid(reason: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("Invalid user_id: {reason}"),
    )
}

fn parse_uuid(mut text: &[u8]) -> Option<Vec<u8>> {
    let mut uuid = Vec::with_capacity(16);
    for group in GROUPS {
        text = text.strip_prefix(b"-").unwrap_or(text);
        let (digits, rest) = text.split_at_checked(group)?;
        for &[high, low] in digits.as_chunks::<2>().0 {
            uuid.push(hex(high)? << 4 | hex(low)?);
        }
        text = rest;
    }
    text.is_empty().then_some(uuid)
}

fn hex(digit: u8) -> Option<u8> {
    char::from(digit).to_digit(16).map(|value| value as u8)
}

fn name_uuid(name: &str) -> Vec<u8> {
    let input = [&[0; 16], name.as_bytes()].concat();
    let mut uuid = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input).as_ref()[..16].to_vec();
    uuid[6] = uuid[6] & 0x0f | 0x50;
    uuid[8] = uuid[8] & 0x3f | 0x80;
    uuid
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid(text: &str) -> Vec<u8> {
        uuid::Uuid::parse_str(text).unwrap().into_bytes().to_vec()
    }

    #[test]
    fn any_uuid() {
        for text in [
            "550e8400-e29b-41d4-a716-446655440000",
            "550E8400E29B41D4A716446655440000",
            // Version 7, version 1, and a variant that is not RFC 4122's.
            "01890a5d-ac96-774b-bcce-b302099a8057",
            "550e8400-e29b-11d4-a716-446655440000",
            "550e8400-e29b-41d4-c716-446655440000",
        ] {
            assert_eq!(parse_user_id(text).unwrap(), uuid(text), "{text}");
        }
        // Xray needs no dash in particular.
        assert_eq!(
            parse_user_id("550e8400-e29b41d4a716446655440000").unwrap(),
            uuid("550e8400-e29b-41d4-a716-446655440000")
        );
    }

    /// From gofrs/uuid's `NewV5(Nil, name)`.
    #[test]
    fn names() {
        for (name, expected) in [
            ("a", "35b65f33-a679-5e76-af3c-273ea349ede4"),
            ("TMG_74317ba5f91", "dd4748e6-1f48-5b36-bbc6-656b42ccfd75"),
            ("user@example.com", "4c37d34f-d96f-5502-ade5-e0106ac38f54"),
            ("naïve-café", "4f135e19-3bfd-5207-bc44-706d3a9b0123"),
            (
                "012345678901234567890123456789",
                "f419e679-3adc-5ca0-8896-f8785ab48bf9",
            ),
        ] {
            assert_eq!(parse_user_id(name).unwrap(), uuid(expected), "{name}");
        }
    }

    #[test]
    fn refusals_do_not_repeat_the_id() {
        for id in [
            "x".repeat(31),
            "x".repeat(32),
            "x".repeat(37),
            "é".repeat(17),
            "550e-8400e29b41d4a716446655440000".into(),
            "550e8400-e29b-41d4-a716-44665544000".into(),
            "550e8400-e29b41d4a716-4466554400001".into(),
        ] {
            let error = parse_user_id(&id).unwrap_err().to_string();
            assert!(!error.contains(&id), "{error}");
        }
        assert!(parse_user_id("").is_err());
    }
}
