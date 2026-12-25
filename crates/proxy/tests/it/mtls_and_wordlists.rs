use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use bytes::Bytes;
use domain::{HeaderList, WorkspaceStore};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use p12_keystore::{
    Certificate as P12Cert, EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm,
    PrivateKey as P12PrivateKey, PrivateKeyChain as P12PrivateKeyChain,
};
use policy::ScopePolicy;
use proxy::{
    ClientCertError, ClientCertPassphrase, ClientIdentity, HostPattern,
    MAX_CLIENT_CERT_INPUT_BYTES, MAX_LAYER0_WORDLIST_BYTES, PrivateKeyFormat, ReplayError,
    ReplayOptions, ReplayRequest, Upstream, WordlistCategory, all_wordlists, deduplicated_entries,
    get_wordlist, list_wordlist_metadata, replay_with_options, total_embedded_bytes,
    wordlists_by_category,
};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ED25519,
    SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

struct EphemeralCa {
    cert: Certificate,
    key: KeyPair,
}

impl EphemeralCa {
    fn new(cn: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let cert = params.self_signed(&key)?;
        Ok(Self { cert, key })
    }

    fn issue_client_cert(
        &self,
        cn: &str,
        key: &KeyPair,
    ) -> Result<Certificate, Box<dyn std::error::Error>> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        Ok(params.signed_by(key, &self.cert, &self.key)?)
    }

    fn issue_loopback_server_cert(
        &self,
        key: &KeyPair,
    ) -> Result<Certificate, Box<dyn std::error::Error>> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.subject_alt_names = vec![
            SanType::IpAddress(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            SanType::DnsName("localhost".try_into()?),
        ];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "127.0.0.1");
        params.distinguished_name = dn;
        Ok(params.signed_by(key, &self.cert, &self.key)?)
    }
}

struct DerTlv<'a> {
    tag: u8,
    value: &'a [u8],
    rest: &'a [u8],
}

/// Extract the inner SEC1 `ECPrivateKey` DER from a PKCS#8 P-256 private key DER.
fn extract_sec1_from_pkcs8_ec(pkcs8_der: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    fn read_tlv(input: &[u8]) -> Result<DerTlv<'_>, Box<dyn std::error::Error>> {
        let (&tag, rest) = input.split_first().ok_or("truncated DER tag")?;
        let (&first_len, rest) = rest.split_first().ok_or("truncated DER len")?;
        let (len, rest) = if first_len & 0x80 == 0 {
            (usize::from(first_len), rest)
        } else {
            let count = usize::from(first_len & 0x7f);
            if count == 0 || count > 4 || rest.len() < count {
                return Err("invalid DER length".into());
            }
            let mut acc = 0usize;
            for &b in &rest[..count] {
                acc = (acc << 8) | usize::from(b);
            }
            (acc, &rest[count..])
        };
        if rest.len() < len {
            return Err("truncated DER body".into());
        }
        Ok(DerTlv {
            tag,
            value: &rest[..len],
            rest: &rest[len..],
        })
    }

    let outer = read_tlv(pkcs8_der)?;
    if outer.tag != 0x30 {
        return Err("expected outer SEQUENCE".into());
    }
    let version = read_tlv(outer.value)?;
    let alg = read_tlv(version.rest)?;
    let sec1 = read_tlv(alg.rest)?;
    if sec1.tag != 0x04 {
        return Err("expected OCTET STRING for SEC1 key".into());
    }
    Ok(sec1.value.to_vec())
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn build_p12(
    leaf_der: &[u8],
    ca_der: &[u8],
    key_pkcs8_der: &[u8],
    password: &str,
    legacy_pbes1: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut ks = KeyStore::new();
    let chain = P12PrivateKeyChain::new(
        "client-key-id",
        P12PrivateKey::from_der(key_pkcs8_der)?,
        [P12Cert::from_der(leaf_der)?, P12Cert::from_der(ca_der)?],
    );
    ks.add_entry("client", KeyStoreEntry::PrivateKeyChain(chain));
    let mut writer = ks.writer(password);
    if legacy_pbes1 {
        writer = writer
            .encryption_algorithm(EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc)
            .mac_algorithm(MacAlgorithm::HmacSha1)
            .encryption_iterations(2048)
            .mac_iterations(2048);
    } else {
        writer = writer
            .encryption_algorithm(EncryptionAlgorithm::PbeWithHmacSha256AndAes256)
            .mac_algorithm(MacAlgorithm::HmacSha256)
            .encryption_iterations(2048)
            .mac_iterations(2048);
    }
    Ok(writer.write()?)
}

#[test]
fn pem_import_supports_pkcs8_ed25519_sec1_and_combined_bundles()
-> Result<(), Box<dyn std::error::Error>> {
    let ca = EphemeralCa::new("Penta Test Client CA")?;

    // 1. ECDSA P-256 PKCS#8 separate PEM + cert chain
    let ec_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let ec_leaf = ca.issue_client_cert("ec-client", &ec_key)?;
    let chain_pem = format!("{}{}", ec_leaf.pem(), ca.cert.pem());
    let key_pem = ec_key.serialize_pem();

    let id_sep = ClientIdentity::from_pem(chain_pem.as_bytes(), key_pem.as_bytes())?;
    assert_eq!(id_sep.cert_chain_len(), 2);
    assert_eq!(id_sep.key_format(), PrivateKeyFormat::Pkcs8);
    assert!(id_sep.leaf_subject().contains("ec-client"));
    assert_eq!(id_sep.leaf_sha256().len(), 64);

    // 2. Combined PEM bundle
    let combined_pem = format!("{chain_pem}\n{key_pem}");
    let id_combined = ClientIdentity::from_combined_pem(combined_pem.as_bytes())?;
    assert_eq!(id_combined.leaf_sha256(), id_sep.leaf_sha256());
    assert_eq!(id_combined.cert_chain_len(), 2);

    // 3. SEC1 EC PRIVATE KEY PEM
    let sec1_der = extract_sec1_from_pkcs8_ec(&ec_key.serialize_der())?;
    let sec1_pem = encode_pem("EC PRIVATE KEY", &sec1_der);
    let id_sec1 = ClientIdentity::from_pem(ec_leaf.pem().as_bytes(), sec1_pem.as_bytes())?;
    assert_eq!(id_sec1.key_format(), PrivateKeyFormat::Sec1);
    assert_eq!(id_sec1.leaf_sha256(), id_sep.leaf_sha256());

    // 4. Ed25519 PKCS#8 PEM
    let ed_key = KeyPair::generate_for(&PKCS_ED25519)?;
    let ed_leaf = ca.issue_client_cert("ed25519-client", &ed_key)?;
    let id_ed =
        ClientIdentity::from_pem(ed_leaf.pem().as_bytes(), ed_key.serialize_pem().as_bytes())?;
    assert_eq!(id_ed.key_format(), PrivateKeyFormat::Pkcs8);
    assert!(id_ed.leaf_subject().contains("ed25519-client"));

    Ok(())
}

#[test]
fn pkcs12_import_supports_pbes2_and_legacy_pbes1_and_rejects_wrong_password()
-> Result<(), Box<dyn std::error::Error>> {
    let ca = EphemeralCa::new("Penta PKCS12 CA")?;
    let client_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let client_leaf = ca.issue_client_cert("p12-client", &client_key)?;

    let passphrase = ClientCertPassphrase::new("p3nt4-mtls-passphrase-2026");

    // Modern PBES2 (AES-256-CBC + HMAC-SHA256)
    let p12_modern = build_p12(
        client_leaf.der().as_ref(),
        ca.cert.der().as_ref(),
        &client_key.serialize_der(),
        passphrase.as_str(),
        false,
    )?;
    let id_modern = ClientIdentity::from_pkcs12_with_passphrase(&p12_modern, &passphrase)?;
    assert_eq!(id_modern.cert_chain_len(), 2);
    assert_eq!(id_modern.key_format(), PrivateKeyFormat::Pkcs8);
    assert!(id_modern.leaf_subject().contains("p12-client"));

    // Legacy PBES1 (3DES-CBC + HMAC-SHA1)
    let p12_legacy = build_p12(
        client_leaf.der().as_ref(),
        ca.cert.der().as_ref(),
        &client_key.serialize_der(),
        passphrase.as_str(),
        true,
    )?;
    let id_legacy = ClientIdentity::from_pkcs12(&p12_legacy, passphrase.as_str())?;
    assert_eq!(id_legacy.leaf_sha256(), id_modern.leaf_sha256());
    assert_eq!(id_legacy.cert_chain_len(), 2);

    // Wrong password rejected with typed error (zero panics)
    let wrong_pw = ClientIdentity::from_pkcs12(&p12_modern, "wrong-password-123");
    assert!(
        matches!(wrong_pw, Err(ClientCertError::InvalidPkcs12Password)),
        "expected InvalidPkcs12Password, got {wrong_pw:?}"
    );

    let wrong_legacy = ClientIdentity::from_pkcs12(&p12_legacy, "not-the-right-pass");
    assert!(
        matches!(wrong_legacy, Err(ClientCertError::InvalidPkcs12Password)),
        "expected InvalidPkcs12Password for legacy PBES1, got {wrong_legacy:?}"
    );

    Ok(())
}

#[test]
fn malformed_truncated_mismatched_and_encrypted_inputs_fail_safely_without_panics()
-> Result<(), Box<dyn std::error::Error>> {
    let ca = EphemeralCa::new("Penta Adversarial CA")?;
    let key_a = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let cert_a = ca.issue_client_cert("client-a", &key_a)?;
    let key_b = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;

    // Empty inputs
    assert!(matches!(
        ClientIdentity::from_pem(b"", key_a.serialize_pem().as_bytes()),
        Err(ClientCertError::EmptyInput(_))
    ));
    assert!(matches!(
        ClientIdentity::from_pem(cert_a.pem().as_bytes(), b""),
        Err(ClientCertError::EmptyInput(_))
    ));
    assert!(matches!(
        ClientIdentity::from_pkcs12(b"", "pw"),
        Err(ClientCertError::EmptyInput(_))
    ));

    // Oversized input
    let huge = vec![b'A'; MAX_CLIENT_CERT_INPUT_BYTES + 1];
    assert!(matches!(
        ClientIdentity::from_pkcs12(&huge, "pw"),
        Err(ClientCertError::InputTooLarge { .. })
    ));

    // Mismatched certificate & private key
    let mismatch =
        ClientIdentity::from_pem(cert_a.pem().as_bytes(), key_b.serialize_pem().as_bytes());
    assert!(
        matches!(mismatch, Err(ClientCertError::KeyCertificateMismatch)),
        "expected KeyCertificateMismatch, got {mismatch:?}"
    );

    // Multiple private keys in one PEM
    let two_keys = format!("{}{}", key_a.serialize_pem(), key_b.serialize_pem());
    let multi = ClientIdentity::from_pem(cert_a.pem().as_bytes(), two_keys.as_bytes());
    assert!(matches!(multi, Err(ClientCertError::MultiplePrivateKeys)));

    // Truncated PEM (missing END marker)
    let cert_pem_str = cert_a.pem();
    let truncated_cert_pem = &cert_pem_str[..cert_pem_str.len() / 2];
    let trunc_res = ClientIdentity::from_pem(
        truncated_cert_pem.as_bytes(),
        key_a.serialize_pem().as_bytes(),
    );
    assert!(matches!(trunc_res, Err(ClientCertError::InvalidPem(_))));

    // Encrypted PEM rejected cleanly
    let fake_enc_pkcs8 = format!(
        "-----BEGIN {0}-----\nMIIB\n-----END {0}-----\n",
        "ENCRYPTED PRIVATE KEY"
    );
    assert!(matches!(
        ClientIdentity::from_pem(cert_a.pem().as_bytes(), fake_enc_pkcs8.as_bytes()),
        Err(ClientCertError::EncryptedPemUnsupported)
    ));
    let fake_enc_legacy = format!(
        "-----BEGIN {0}-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END {0}-----\n",
        "RSA PRIVATE KEY"
    );
    assert!(matches!(
        ClientIdentity::from_pem(cert_a.pem().as_bytes(), fake_enc_legacy.as_bytes()),
        Err(ClientCertError::EncryptedPemUnsupported)
    ));

    // Malformed DER inside valid PEM headers (cert & RSA PKCS#1 key)
    let bad_cert_pem = encode_pem("CERTIFICATE", b"\x30\x03\x02\x01\xff-garbage");
    assert!(matches!(
        ClientIdentity::from_pem(bad_cert_pem.as_bytes(), key_a.serialize_pem().as_bytes()),
        Err(ClientCertError::InvalidCertificate(_))
    ));
    let bad_rsa_pem = encode_pem("RSA PRIVATE KEY", b"\x30\x05\xde\xad\xbe\xef\x00");
    assert!(matches!(
        ClientIdentity::from_pem(cert_a.pem().as_bytes(), bad_rsa_pem.as_bytes()),
        Err(ClientCertError::InvalidPrivateKey(_))
    ));

    // Malformed / garbage PKCS#12 bytes
    for garbage in [
        b"\x00".as_slice(),
        b"\x30\x82\xff\xff".as_slice(),
        b"not-a-pkcs12-archive-at-all".as_slice(),
        &[0x30, 0x06, 0x02, 0x01, 0x03, 0x30, 0x01, 0x00],
    ] {
        assert!(ClientIdentity::from_pkcs12(garbage, "pw").is_err());
    }

    // Truncate a valid PKCS#12 archive at every prefix length -> zero panics, all Err
    let valid_p12 = build_p12(
        cert_a.der().as_ref(),
        ca.cert.der().as_ref(),
        &key_a.serialize_der(),
        "trunc-pass",
        false,
    )?;
    for prefix_len in (0..valid_p12.len()).step_by(17) {
        let res = ClientIdentity::from_pkcs12(&valid_p12[..prefix_len], "trunc-pass");
        assert!(
            res.is_err(),
            "truncated PKCS#12 of length {prefix_len} should fail cleanly"
        );
    }

    Ok(())
}

#[test]
fn debug_output_redacts_private_key_material_and_passphrases()
-> Result<(), Box<dyn std::error::Error>> {
    let ca = EphemeralCa::new("Penta Redaction CA")?;
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let leaf = ca.issue_client_cert("redacted-client", &key)?;
    let key_pem = key.serialize_pem();
    let key_der_hex = hex::encode(key.serialize_der());

    // Grab a distinctive non-header slice of the base64 PEM body
    let key_b64_line = key_pem
        .lines()
        .find(|line| !line.starts_with("-----") && line.len() >= 16)
        .ok_or("expected base64 PEM line")?;
    let secret_passphrase = "ULTRA_SECRET_P12_PASSPHRASE_849201";

    let pass = ClientCertPassphrase::new(secret_passphrase);
    let pass_dbg = format!("{pass:?}");
    assert!(pass_dbg.contains("[REDACTED]"));
    assert!(!pass_dbg.contains(secret_passphrase));

    let identity = Arc::new(ClientIdentity::from_pem(
        leaf.pem().as_bytes(),
        key_pem.as_bytes(),
    )?);
    let upstream =
        Upstream::direct().with_client_identity(HostPattern::parse("*")?, Arc::clone(&identity));
    let replay_opts = ReplayOptions {
        upstream: Some(&upstream),
        ..ReplayOptions::default()
    };

    for rendered in [
        format!("{identity:?}"),
        format!("{identity:#?}"),
        format!("{upstream:?}"),
        format!("{replay_opts:?}"),
    ] {
        assert!(
            rendered.contains("[REDACTED]"),
            "Debug output must explicitly mark redacted fields: {rendered}"
        );
        assert!(
            !rendered.contains(key_b64_line),
            "Debug output leaked base64 private key body!"
        );
        assert!(
            !rendered.contains(&key_der_hex[..24]),
            "Debug output leaked hex private key DER!"
        );
        assert!(
            !rendered.contains(secret_passphrase),
            "Debug output leaked passphrase!"
        );
    }

    Ok(())
}

#[test]
fn layer0_wordlists_are_curated_deduplicated_and_strictly_under_150kb() {
    let total_bytes = total_embedded_bytes();
    assert!(
        total_bytes > 4_000,
        "expected substantial curated lists, got {total_bytes} bytes"
    );
    assert!(
        total_bytes < MAX_LAYER0_WORDLIST_BYTES,
        "Layer-0 wordlists exceeded 150 KiB ceiling: {total_bytes} bytes"
    );
    assert!(
        total_bytes < 150_000,
        "Layer-0 wordlists exceeded 150,000 byte ceiling: {total_bytes} bytes"
    );

    let metadata = list_wordlist_metadata();
    assert_eq!(metadata.len(), all_wordlists().len());
    assert!(metadata.len() >= 7);

    let mut seen_ids = HashSet::new();
    for (wl, meta) in all_wordlists().iter().zip(&metadata) {
        assert!(seen_ids.insert(wl.id()));
        assert_eq!(meta.id, wl.id());
        assert_eq!(meta.name, wl.name());
        assert_eq!(meta.category, wl.category());
        assert_eq!(meta.entry_count, wl.count());
        assert_eq!(meta.byte_size, wl.byte_size());
        assert!(!meta.description.is_empty());

        let entries = wl.to_vec();
        let unique: HashSet<&str> = entries.iter().map(String::as_str).collect();
        assert_eq!(
            unique.len(),
            entries.len(),
            "wordlist '{}' contains duplicate entries",
            wl.id()
        );
    }

    assert!(get_wordlist("api-endpoints").is_some_and(|w| w.contains("openapi.json")));
    assert!(get_wordlist("http-headers").is_some_and(|w| w.contains("X-Forwarded-For")));
    assert!(get_wordlist("query-params").is_some_and(|w| w.contains("redirect_uri")));
    assert!(get_wordlist("subdomains").is_some_and(|w| w.contains("staging")));
    assert!(get_wordlist("backup-config").is_some_and(|w| w.contains(".env.production")));
    assert!(get_wordlist("auth-jwt").is_some_and(|w| w.contains("jku")));
    assert_eq!(wordlists_by_category(WordlistCategory::AuthAndJwt).len(), 1);

    let combined = deduplicated_entries(&["web-paths", "api-endpoints", "auth-jwt"]);
    let unique_combined: HashSet<&str> = combined.iter().copied().collect();
    assert_eq!(combined.len(), unique_combined.len());
}

/// Spin up a real loopback `tokio-rustls` HTTPS server requiring a client certificate signed by
/// `client_ca_der`.
async fn spawn_mtls_loopback_server(
    server_cert_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    client_ca_der: CertificateDer<'static>,
) -> Result<
    (
        std::net::SocketAddr,
        Arc<AtomicUsize>,
        oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ),
    Box<dyn std::error::Error>,
> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut client_roots = RootCertStore::empty();
    client_roots.add(client_ca_der)?;

    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider))
            .build()?;

    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_cert_chain, server_key)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let accepted_http_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&accepted_http_hits);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { continue; };
                    let acceptor = acceptor.clone();
                    let hits = Arc::clone(&hits_clone);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let hits = Arc::clone(&hits);
                            async move {
                                hits.fetch_add(1, Ordering::SeqCst);
                                let body = format!(
                                    "{{\"mtls\":\"verified\",\"path\":\"{}\"}}",
                                    req.uri().path()
                                );
                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                                Ok::<_, hyper::Error>(resp)
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(tls_stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    Ok((addr, accepted_http_hits, shutdown_tx, handle))
}

async fn send(
    request: &ReplayRequest,
    policy: &ScopePolicy,
    store: &WorkspaceStore,
    upstream: &Upstream,
) -> Result<proxy::ReplayResponse, ReplayError> {
    let options = ReplayOptions {
        upstream: Some(upstream),
        ..ReplayOptions::default()
    };
    replay_with_options(request, policy, store, options).await
}

#[tokio::test]
async fn live_loopback_mtls_replay_accepts_valid_pem_and_pkcs12_and_rejects_missing_or_untrusted_cert()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Mint Server CA + Server Leaf (127.0.0.1), Client CA + Trusted Client, Untrusted CA + Rogue Client
    let server_ca = EphemeralCa::new("Penta Live Server CA")?;
    let server_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let server_leaf = server_ca.issue_loopback_server_cert(&server_key)?;

    let client_ca = EphemeralCa::new("Penta Live Client CA")?;
    let trusted_client_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let trusted_client_leaf =
        client_ca.issue_client_cert("trusted-operator", &trusted_client_key)?;

    let rogue_ca = EphemeralCa::new("Penta Rogue Client CA")?;
    let rogue_client_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let rogue_client_leaf = rogue_ca.issue_client_cert("rogue-operator", &rogue_client_key)?;

    let (addr, server_hits, shutdown_tx, server_task) = spawn_mtls_loopback_server(
        vec![
            CertificateDer::from(server_leaf.der().to_vec()),
            CertificateDer::from(server_ca.cert.der().to_vec()),
        ],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        CertificateDer::from(client_ca.cert.der().to_vec()),
    )
    .await?;

    let store = WorkspaceStore::open_in_memory()?;
    let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
    let with_identity = |identity| {
        HostPattern::parse("*")
            .map(|every| Upstream::direct().with_client_identity(every, identity))
    };

    let req = ReplayRequest {
        method: "GET".to_string(),
        url: format!("https://{addr}/api/v1/mtls-check"),
        headers: HeaderList::new(),
        body: Vec::new(),
    };

    // Case A: Valid PEM client identity -> 200 OK
    let pem_identity = Arc::new(ClientIdentity::from_pem(
        format!("{}{}", trusted_client_leaf.pem(), client_ca.cert.pem()).as_bytes(),
        trusted_client_key.serialize_pem().as_bytes(),
    )?);
    let tls_pem = with_identity(pem_identity)?;
    let resp_pem = send(&req, &policy, &store, &tls_pem).await?;
    assert_eq!(resp_pem.status_code, 200);
    assert!(resp_pem.body_utf8.contains("\"mtls\":\"verified\""));
    assert!(resp_pem.body_utf8.contains("/api/v1/mtls-check"));
    assert_eq!(server_hits.load(Ordering::SeqCst), 1);
    // The server's CA is private: the exchange is recorded, tagged as unverified.
    let tagged = store
        .list_traffic_annotations()?
        .get(&resp_pem.traffic_id)
        .is_some_and(|a| a.tags.iter().any(|t| t == proxy::TLS_UNVERIFIED_TAG));
    assert!(tagged, "the row is not tagged unverified");
    // With strict verification the same send is refused.
    let strict = tls_pem.clone().with_strict_tls(true);
    let refused = send(&req, &policy, &store, &strict).await;
    assert!(
        matches!(refused, Err(ReplayError::Transport(_))),
        "{refused:?}"
    );
    assert_eq!(server_hits.load(Ordering::SeqCst), 1);

    // Case B: Valid PKCS#12 client identity -> 200 OK
    let p12_bytes = build_p12(
        trusted_client_leaf.der().as_ref(),
        client_ca.cert.der().as_ref(),
        &trusted_client_key.serialize_der(),
        "live-mtls-pass",
        false,
    )?;
    let p12_identity = Arc::new(ClientIdentity::from_pkcs12(&p12_bytes, "live-mtls-pass")?);
    let tls_p12 = with_identity(p12_identity)?;
    let resp_p12 = send(&req, &policy, &store, &tls_p12).await?;
    assert_eq!(resp_p12.status_code, 200);
    assert!(resp_p12.body_utf8.contains("\"mtls\":\"verified\""));
    assert_eq!(server_hits.load(Ordering::SeqCst), 2);

    // Case C: Missing client certificate -> rejected by TLS handshake
    let res_no_cert = send(&req, &policy, &store, &Upstream::direct()).await;
    assert!(
        matches!(res_no_cert, Err(ReplayError::Transport(_))),
        "expected TLS handshake rejection when client cert is missing, got {res_no_cert:?}"
    );
    assert_eq!(server_hits.load(Ordering::SeqCst), 2);

    // Case D: Untrusted/wrong client certificate -> rejected by TLS handshake
    let rogue_identity = Arc::new(ClientIdentity::from_pem(
        format!("{}{}", rogue_client_leaf.pem(), rogue_ca.cert.pem()).as_bytes(),
        rogue_client_key.serialize_pem().as_bytes(),
    )?);
    let tls_rogue = with_identity(rogue_identity)?;
    let res_rogue = send(&req, &policy, &store, &tls_rogue).await;
    assert!(
        matches!(res_rogue, Err(ReplayError::Transport(_))),
        "expected TLS handshake rejection when client cert is untrusted, got {res_rogue:?}"
    );
    assert_eq!(server_hits.load(Ordering::SeqCst), 2);

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    Ok(())
}

/// The server turns away whoever shows no certificate, so an answer means it was sent.
#[tokio::test]
async fn the_proxy_sends_a_client_certificate_only_for_the_host_it_is_saved_for()
-> Result<(), Box<dyn std::error::Error>> {
    let ca = EphemeralCa::new("Penta Proxy mTLS CA")?;
    let server_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let server_leaf = ca.issue_loopback_server_cert(&server_key)?;
    let client_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let client_leaf = ca.issue_client_cert("operator", &client_key)?;
    let (addr, hits, _shutdown, _server) = spawn_mtls_loopback_server(
        vec![CertificateDer::from(server_leaf.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        CertificateDer::from(ca.cert.der().to_vec()),
    )
    .await?;
    let identity = Arc::new(ClientIdentity::from_pem(
        client_leaf.pem().as_bytes(),
        client_key.serialize_pem().as_bytes(),
    )?);
    let upstream = Upstream::direct().with_client_identity(HostPattern::parse("*")?, identity);

    let blobs = std::env::temp_dir().join(format!("penta-proxy-mtls-{}", addr.port()));
    let own = format!("localhost:{}", addr.port());
    let running = proxy::start_proxy_with_options(
        proxy::ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            ..proxy::ProxyConfig::default()
        },
        ScopePolicy::new(vec![own.clone(), "also.example".to_string()], vec![], true)
            .for_operator(),
        WorkspaceStore::open_in_memory()?,
        domain::BlobStore::open(&blobs)?,
        domain::EventBus::new(),
        "mtls",
        proxy::ProxyStartOptions::default().with_upstream(upstream),
    )
    .await?;
    let client = reqwest::Client::builder()
        .http1_only()
        .proxy(reqwest::Proxy::all(format!("http://{}", running.addr))?)
        .add_root_certificate(reqwest::Certificate::from_pem(running.ca_pem.as_bytes())?)
        .build()?;
    for websocket in [false, true] {
        for (host, status) in [(own.as_str(), 200), ("also.example", 502)] {
            let mut request = client.get(format!("https://{own}/")).header("Host", host);
            if websocket {
                request = request
                    .header("Connection", "Upgrade")
                    .header("Upgrade", "websocket");
            }
            let answer = request.send().await?;
            assert_eq!(answer.status(), status, "{host}, websocket: {websocket}");
        }
    }
    // A rule can ask for the other host too.
    running.rewrite.upsert_rule(proxy::RewriteRule {
        id: "host".to_string(),
        name: "host".to_string(),
        enabled: true,
        priority: 1,
        phase: proxy::RewritePhase::Request,
        matcher: proxy::RewriteMatcher::default(),
        actions: vec![proxy::RewriteAction::SetHeader {
            name: "Host".to_string(),
            value: "also.example".to_string(),
        }],
    })?;
    let answer = client.get(format!("https://{own}/")).send().await?;
    assert_eq!(answer.status(), 502);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    running.shutdown();
    let _ = std::fs::remove_dir_all(&blobs);
    Ok(())
}
