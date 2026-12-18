//! Process-wide rustls crypto provider for reqwest-over-rustls consumers.
//!
//! `reqwest` is built with the `rustls-no-provider` feature, so the process
//! must install a [`rustls::crypto::CryptoProvider`] before any client is
//! constructed, `http` or `https` — reqwest panics building one without it.
//! Call [`ensure_crypto_provider`] before building any `reqwest::Client`, and
//! don't build one when it fails.
//!
//! The provider is graviola's (`rustls_graviola::default_provider`): pure
//! Rust with no C compiler or cmake step, so consumers cross-compile cleanly
//! to a static musl target, and its assembly is formally verified (from
//! s2n-bignum). Key exchange offers the X25519MLKEM768 post-quantum hybrid
//! first, then classical groups. The hybrid exists only in TLS 1.3, so a
//! TLS 1.2 connection negotiates a classical group.
//!
//! graviola needs CPU instructions some machines lack — on `x86_64` AES-NI,
//! PCLMULQDQ, AVX, AVX2, BMI1, and ADX (Intel Broadwell, 2014, or AMD Zen,
//! 2017, onward; many low-power Atom, Celeron, and Pentium parts lack them);
//! on `aarch64` AES, SHA2, PMULL, and NEON — and asserts them on its first
//! operation, which under `panic = "abort"` would end the process
//! mid-request. So the check runs before the provider is installed, and a CPU
//! without them gets [`UnsupportedCpu`] instead.

use std::sync::OnceLock;

/// This CPU lacks instructions the TLS provider needs, so no HTTP client can
/// be built. Deterministic: every run on this machine fails the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "TLS is unavailable: this CPU lacks instructions the TLS provider needs (x86_64: AES-NI, PCLMULQDQ, AVX2, BMI1, ADX; aarch64: AES, SHA2, PMULL, NEON)"
)]
pub struct UnsupportedCpu;

/// The first call's outcome, which every later call returns.
static OUTCOME: OnceLock<Result<(), UnsupportedCpu>> = OnceLock::new();

/// Install graviola's crypto provider as the process default, exactly once.
///
/// Idempotent and cheap to call before every client construction. A provider
/// already installed by another component is success, since the provider is
/// present either way, which is all the caller needs.
///
/// # Errors
///
/// Returns [`UnsupportedCpu`] when no provider is installed and this CPU
/// can't run graviola's; nothing is installed then, so the caller must not
/// build a client.
pub fn ensure_crypto_provider() -> Result<(), UnsupportedCpu> {
    *OUTCOME.get_or_init(install)
}

fn install() -> Result<(), UnsupportedCpu> {
    if rustls::crypto::CryptoProvider::get_default().is_some() {
        return Ok(());
    }
    if !graviola::util::is_cpu_supported() {
        return Err(UnsupportedCpu);
    }
    // `install_default` errors only when a provider was set since the check
    // above; either way a usable provider is installed, so the result is
    // ignored.
    let _ = rustls_graviola::default_provider().install_default();
    Ok(())
}

#[cfg(test)]
mod tests {
    //! In-memory handshakes (no sockets) between a client and a server that
    //! both use the installed provider. The client accepts the server's
    //! certificate without a chain check — what these pin is the protocol
    //! version and key exchange negotiated, plus graviola's signature
    //! verification and record encryption on the way.

    use std::io::{Read, Write};
    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
    };
    use rustls::{
        ClientConfig, ClientConnection, CommonState, ConnectionCommon, DigitallySignedStruct,
        NamedGroup, ProtocolVersion, ServerConfig, ServerConnection, SignatureScheme,
    };

    use super::*;

    /// A throwaway self-signed `localhost` certificate (P-256, valid until
    /// 2126) and its PKCS#8 key, DER as hex — test-only, trusted by nothing.
    /// The same fixture as `fuzi_core`'s untrusted-registry test.
    ///
    /// Regenerate: `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256
    /// -nodes -days 36500 -subj /CN=localhost -addext subjectAltName=DNS:localhost
    /// -keyout k.pem -out c.pem`, then `openssl x509 -in c.pem -outform der | xxd
    /// -p` and `openssl pkcs8 -topk8 -nocrypt -in k.pem -outform der | xxd -p`.
    const SELF_SIGNED_CERT_HEX: &str = concat!(
        "308201963082013ba00302010202143c8da2bc739d233fa19b8f95bfef10d2d38cfbda300a06082a",
        "8648ce3d04030230143112301006035504030c096c6f63616c686f73743020170d32363130323832",
        "33323533355a180f32313236313030343233323533355a30143112301006035504030c096c6f6361",
        "6c686f73743059301306072a8648ce3d020106082a8648ce3d030107034200045d7dc4c3e6efc4d9",
        "cc17d06ba38eaf3e3dfa07b49770636824874eda2781319047feb7c0c9ae615fbbd52b27ce4217f2",
        "c8b54ef04f08352db05ab831689e3796a3693067301d0603551d0e04160414a487706b627be45120",
        "90c7ac387c2d806b0e7079301f0603551d23041830168014a487706b627be4512090c7ac387c2d80",
        "6b0e7079300f0603551d130101ff040530030101ff30140603551d11040d300b82096c6f63616c68",
        "6f7374300a06082a8648ce3d0403020349003046022100cda0ac13abdbfd8e145147236f95a7e108",
        "6878bffae3c2386f6536da06e6daf6022100e51bd656c490e114536b60ccb24f72fbb0102c6faba2",
        "df5e4d56aa8b9a077789",
    );
    const SELF_SIGNED_KEY_HEX: &str = concat!(
        "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420c3a8c3d6",
        "4e85219f8f0ef898b65202bd5d395e21419a6f58c6b06259ecd51277a144034200045d7dc4c3e6ef",
        "c4d9cc17d06ba38eaf3e3dfa07b49770636824874eda2781319047feb7c0c9ae615fbbd52b27ce42",
        "17f2c8b54ef04f08352db05ab831689e3796",
    );

    fn from_hex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The process default, installed through [`ensure_crypto_provider`].
    fn installed_provider() -> Arc<CryptoProvider> {
        ensure_crypto_provider().unwrap();
        Arc::clone(CryptoProvider::get_default().unwrap())
    }

    /// Accepts any certificate, but checks the handshake signatures with the
    /// provider's own algorithms.
    #[derive(Debug)]
    struct AnyCertificate(Arc<CryptoProvider>);

    impl ServerCertVerifier for AnyCertificate {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    /// A client offering every version the provider supports.
    fn client() -> ClientConnection {
        let provider = installed_provider();
        let config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
            .with_no_client_auth();
        ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap()).unwrap()
    }

    /// A server with the fixture certificate, limited to `versions`.
    fn server(versions: &[&'static rustls::SupportedProtocolVersion]) -> ServerConnection {
        installed_provider();
        let config = ServerConfig::builder_with_protocol_versions(versions)
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(from_hex(SELF_SIGNED_CERT_HEX))],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(from_hex(SELF_SIGNED_KEY_HEX))),
            )
            .unwrap();
        ServerConnection::new(Arc::new(config)).unwrap()
    }

    /// Move every pending TLS record from `from` to `to`.
    fn transfer<A, B>(from: &mut ConnectionCommon<A>, to: &mut ConnectionCommon<B>) {
        let mut records = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut records).unwrap();
        }
        let mut pending = &records[..];
        while !pending.is_empty() {
            to.read_tls(&mut pending).unwrap();
            to.process_new_packets().unwrap();
        }
    }

    /// Pump records both ways until both sides finish the handshake, then
    /// prove the traffic keys agree with one application message each way.
    fn handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
        for _ in 0..8 {
            transfer(&mut **client, &mut **server);
            transfer(&mut **server, &mut **client);
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(
            !client.is_handshaking() && !server.is_handshaking(),
            "handshake stalled"
        );

        client.writer().write_all(b"ping").unwrap();
        transfer(&mut **client, &mut **server);
        let mut got = [0_u8; 4];
        server.reader().read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
        server.writer().write_all(b"pong").unwrap();
        transfer(&mut **server, &mut **client);
        client.reader().read_exact(&mut got).unwrap();
        assert_eq!(&got, b"pong");
    }

    fn group(connection: &CommonState) -> NamedGroup {
        connection.negotiated_key_exchange_group().unwrap().name()
    }

    #[test]
    fn ensure_is_idempotent() {
        assert_eq!(ensure_crypto_provider(), Ok(()));
        assert_eq!(ensure_crypto_provider(), Ok(()));
    }

    #[test]
    fn installed_provider_offers_the_hybrid_first() {
        let names: Vec<NamedGroup> = installed_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            names.first(),
            Some(&NamedGroup::X25519MLKEM768),
            "{names:?}"
        );
    }

    #[test]
    fn tls13_negotiates_the_post_quantum_hybrid() {
        let mut client = client();
        let mut server = server(rustls::ALL_VERSIONS);
        handshake(&mut client, &mut server);
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(group(&client), NamedGroup::X25519MLKEM768);
        assert_eq!(group(&server), NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn tls12_negotiates_a_classical_group() {
        let mut client = client();
        let mut server = server(&[&rustls::version::TLS12]);
        handshake(&mut client, &mut server);
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_2));
        let negotiated = group(&client);
        assert!(
            matches!(
                negotiated,
                NamedGroup::X25519 | NamedGroup::secp256r1 | NamedGroup::secp384r1
            ),
            "{negotiated:?}"
        );
        assert_eq!(group(&server), negotiated);
    }

    #[test]
    fn unsupported_cpu_reads_as_the_cpu_floor() {
        assert_eq!(
            UnsupportedCpu.to_string(),
            "TLS is unavailable: this CPU lacks instructions the TLS provider needs (x86_64: AES-NI, PCLMULQDQ, AVX2, BMI1, ADX; aarch64: AES, SHA2, PMULL, NEON)"
        );
    }
}
