//! Exercise the same TLS handshake the desktop uses, with an ephemeral,
//! self-signed certificate on loopback. No request leaves the machine.
#![cfg(any(target_os = "linux", windows))]

use rustls::{
    ServerConfig, ServerConnection,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{
    io::BufReader,
    net::TcpListener,
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};
use vault_platform::site_check::{Trust, check};

#[test]
#[ignore = "requires the openssl command to generate a disposable test certificate"]
fn a_self_signed_handshake_is_rejected_even_when_the_browser_allowed_the_site() {
    let dir = tempfile::tempdir().unwrap();
    let status = Command::new("openssl")
        .current_dir(dir.path())
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-keyout",
            "fixture.key",
            "-out",
            "fixture.crt",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    let cert = CertificateDer::from_pem_file(dir.path().join("fixture.crt")).unwrap();
    let key = PrivateKeyDer::from_pem_reader(BufReader::new(
        std::fs::File::open(dir.path().join("fixture.key")).unwrap(),
    ))
    .unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut tls = ServerConnection::new(Arc::new(config)).unwrap();
        assert!(tls.complete_io(&mut socket).is_err());
    });
    assert_eq!(check(&format!("https://{address}")), Trust::Untrusted);
    server.join().unwrap();
}
