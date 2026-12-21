//! Firefox on desktop.
//!
//! Taken from hellos sent by Firefox 162.0 on Linux, captured 2026-12-19. Firefox
//! repeats a failed connection without `compress_certificate`; this is its first
//! attempt, which is also what it sends when the connection succeeds. uTLS's newest
//! Firefox profile is older and differs.

use super::profile::{Body, Extension, GreaseEch, Profile};

pub(super) static PROFILE: Profile = Profile {
    grease_and_shuffle: false,
    cipher_suites: &[
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ],
    extensions: &[
        // server_name
        Extension(0, Body::Keep),
        // extended_master_secret
        Extension(23, Body::Fixed(&[])),
        // renegotiation_info
        Extension(65281, Body::Fixed(&[0])),
        // supported_groups: X25519MLKEM768, X25519, secp256r1, secp384r1, secp521r1
        Extension(10, Body::Groups(&[0x11ec, 0x001d, 0x0017, 0x0018, 0x0019])),
        // ec_point_formats: uncompressed
        Extension(11, Body::Fixed(&[1, 0])),
        // session_ticket
        Extension(35, Body::Fixed(&[])),
        // application_layer_protocol_negotiation
        Extension(16, Body::Keep),
        // status_request: OCSP
        Extension(5, Body::Fixed(&[1, 0, 0, 0, 0])),
        // delegated_credential
        Extension(34, Body::SignatureSchemes(&[0x0403, 0x0503, 0x0603])),
        // signed_certificate_timestamp
        Extension(18, Body::Fixed(&[])),
        // key_share
        Extension(51, Body::KeyShares),
        // supported_versions: TLS 1.3, TLS 1.2
        Extension(43, Body::Versions(&[0x0304, 0x0303])),
        // signature_algorithms
        Extension(
            13,
            Body::SignatureSchemes(&[
                0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
            ]),
        ),
        // cookie, only in answer to a HelloRetryRequest that has one; NSS puts it here
        Extension(44, Body::Keep),
        // psk_key_exchange_modes: psk_dhe_ke
        Extension(45, Body::Fixed(&[1, 1])),
        // record_size_limit: the TLS 1.3 maximum
        Extension(28, Body::Fixed(&[0x40, 0x01])),
        // compress_certificate: zlib, brotli, zstd
        Extension(27, Body::Fixed(&[6, 0, 1, 0, 2, 0, 3])),
        // encrypted_client_hello
        Extension(
            65037,
            Body::GreaseEch(GreaseEch {
                aeads: &[0x0001, 0x0003],
                payload_lens: &[240],
                real_public_key: false,
            }),
        ),
    ],
};
