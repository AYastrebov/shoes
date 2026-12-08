//! Completes a certificate chain that a server sent short. A Keenetic router's OpenConnect server
//! sends its Let's Encrypt certificate without the intermediate that signed it. Browsers know that
//! one already; webpki does not, and refuses the server.

use std::sync::{Arc, LazyLock};

use rustls::{
    CertificateError, DigitallySignedStruct, Error, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};

/// Let's Encrypt's intermediates, and how its new roots reach those in `webpki-roots`: from
/// <https://letsencrypt.org/certificates/> on 2026-12-08. None is a root here, so they add no trust:
/// they stand in for what the server could have sent.
static LETS_ENCRYPT: LazyLock<Vec<CertificateDer<'static>>> = LazyLock::new(|| {
    CertificateDer::pem_slice_iter(include_bytes!("lets_encrypt.pem"))
        .collect::<Result<_, _>>()
        .expect("lets_encrypt.pem is valid")
});

/// What `verifier` says, completing the chain if that is all that is wrong with it.
pub(crate) fn verify_server_cert(
    verifier: &WebPkiServerVerifier,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    server_name: &ServerName<'_>,
    ocsp_response: &[u8],
    now: UnixTime,
) -> Result<ServerCertVerified, Error> {
    complete(intermediates, &LETS_ENCRYPT, |intermediates| {
        verifier.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    })
}

/// Any other error than an unknown issuer is final.
fn complete(
    intermediates: &[CertificateDer<'_>],
    known: &[CertificateDer<'_>],
    verify: impl Fn(&[CertificateDer<'_>]) -> Result<ServerCertVerified, Error>,
) -> Result<ServerCertVerified, Error> {
    match verify(intermediates) {
        Err(Error::InvalidCertificate(CertificateError::UnknownIssuer)) => {
            verify(&[intermediates, known].concat())
        }
        verdict => verdict,
    }
}

/// [`verify_server_cert`] as a verifier.
#[derive(Debug)]
pub(crate) struct ChainVerifier(pub Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for ChainVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        verify_server_cert(
            &self.0,
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
    use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo, X509Certificate};

    use super::*;

    struct Pki {
        verifier: Arc<WebPkiServerVerifier>,
        intermediate: CertificateDer<'static>,
        leaf: CertificateDer<'static>,
        expired: CertificateDer<'static>,
    }

    fn pki(name: &str) -> Pki {
        let ca = |name: String| {
            let mut params = CertificateParams::default();
            params.distinguished_name.push(DnType::CommonName, name);
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
        };
        let key = || KeyPair::generate().unwrap();
        let root = CertifiedIssuer::self_signed(ca(format!("{name} root")), key()).unwrap();
        let intermediate =
            CertifiedIssuer::signed_by(ca(format!("{name} intermediate")), key(), &root).unwrap();
        let leaf = |until: i32| {
            let mut params = CertificateParams::new(vec!["vpn.test".into()]).unwrap();
            params.not_after = rcgen::date_time_ymd(until, 1, 1);
            params
                .signed_by(&key(), &intermediate)
                .unwrap()
                .der()
                .clone()
        };
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root.der().clone()).unwrap();
        Pki {
            verifier: WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            )
            .build()
            .unwrap(),
            leaf: leaf(4000),
            expired: leaf(2000),
            intermediate: intermediate.der().clone(),
        }
    }

    impl Pki {
        fn verify(
            &self,
            leaf: &CertificateDer<'_>,
            name: &str,
            known: &[CertificateDer<'_>],
        ) -> Result<ServerCertVerified, Error> {
            let name = ServerName::try_from(name).unwrap();
            complete(&[], known, |intermediates| {
                self.verifier
                    .verify_server_cert(leaf, intermediates, &name, &[], UnixTime::now())
            })
        }
    }

    #[test]
    fn a_chain_without_its_intermediate() {
        let ours = pki("our");
        let known = [pki("another").intermediate, ours.intermediate.clone()];
        ours.verify(&ours.leaf, "vpn.test", &known).unwrap();
    }

    #[test]
    fn what_stays_refused() {
        use CertificateError::*;
        let ours = pki("our");
        let theirs = pki("their");
        // Their intermediate too, which must not become a root.
        let known = [ours.intermediate.clone(), theirs.intermediate.clone()];
        for (leaf, name, known) in [
            (&ours.leaf, "vpn.test", &[][..]),
            (&theirs.leaf, "vpn.test", &known),
        ] {
            let error = ours.verify(leaf, name, known).unwrap_err();
            assert_eq!(error, Error::InvalidCertificate(UnknownIssuer));
        }
        let error = ours.verify(&ours.leaf, "other.test", &known).unwrap_err();
        assert!(
            matches!(
                error,
                Error::InvalidCertificate(NotValidForName | NotValidForNameContext { .. })
            ),
            "{error}"
        );
        let error = ours.verify(&ours.expired, "vpn.test", &known).unwrap_err();
        assert!(
            matches!(
                error,
                Error::InvalidCertificate(Expired | ExpiredContext { .. })
            ),
            "{error}"
        );
    }

    #[test]
    fn clients_use_it() {
        let config = crate::rustls_config_util::try_create_client_config(
            true,
            vec![],
            vec![],
            true,
            None,
            false,
            &Default::default(),
        )
        .unwrap();
        assert!(format!("{config:?}").contains("ChainVerifier"));
    }

    /// A wrong one would do nothing, and nobody would notice.
    #[test]
    fn lets_encrypt_reaches_a_root() {
        let parse = |der| X509Certificate::from_der(der).unwrap().1;
        let sequence = |content: &[u8]| {
            let length = u16::try_from(content.len()).unwrap().to_be_bytes();
            let header = match length {
                [0, short @ ..0x80] => vec![0x30, short],
                [0, byte] => vec![0x30, 0x81, byte],
                [high, low] => vec![0x30, 0x82, high, low],
            };
            [&header, content].concat()
        };
        assert_eq!(LETS_ENCRYPT.len(), 18);
        for cert in LETS_ENCRYPT.iter().map(|der| parse(der)) {
            let signed_by = |subject: &[u8], key: &SubjectPublicKeyInfo<'_>| {
                cert.issuer().as_raw() == subject && cert.verify_signature(Some(key)).is_ok()
            };
            assert!(
                LETS_ENCRYPT
                    .iter()
                    .map(|der| parse(der))
                    .any(|ca| signed_by(ca.subject().as_raw(), ca.public_key()))
                    || webpki_roots::TLS_SERVER_ROOTS.iter().any(|root| {
                        let key = sequence(&root.subject_public_key_info);
                        let (_, key) = SubjectPublicKeyInfo::from_der(&key).unwrap();
                        signed_by(&sequence(&root.subject), &key)
                    }),
                "{}",
                cert.subject()
            );
        }
    }
}
