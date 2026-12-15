//! Exercise the actual Linux native host without opening a browser or a real vault.
#![cfg(target_os = "linux")]

use std::{
    os::unix::net::UnixStream,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use vault_browser::pairing::{Envelope, PairingKey};
use vault_platform::{
    browser_link::{self, read_frame, write_frame},
    local_socket,
};

#[test]
fn chromium_and_firefox_relay_a_sealed_request_and_its_bound_answer() {
    let temp = tempfile::tempdir().unwrap();
    let runtime = temp.path().join("run");
    local_socket::private_dir(&runtime).unwrap();
    let socket = runtime.join("vault/browser.sock");
    let listener = local_socket::listen(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    for args in [
        vec![browser_link::extension_origin()],
        vec![
            "test-host.json".to_string(),
            browser_link::GECKO_ID.to_string(),
        ],
    ] {
        let key = PairingKey::generate().unwrap();
        let request = br#"{"type":"fill","url":"https://login.example"}"#;
        let (message, nonce) = key.seal_request(1, request).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_vault-desktop"))
            .args(args)
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("VAULT_HOME", temp.path())
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        write_frame(child.stdin.take().unwrap(), message.as_bytes()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let peer: UnixStream = loop {
            match listener.accept() {
                Ok((peer, _)) => break peer,
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    assert!(
                        child.try_wait().unwrap().is_none(),
                        "host exited before connecting"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("host did not connect: {err}");
                }
            }
        };
        assert_eq!(local_socket::peer_uid(&peer).unwrap(), local_socket::uid());
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let packet = read_frame(&peer).unwrap().unwrap();
        let Envelope::Sealed { counter, data } = Envelope::parse(&packet) else {
            panic!("unsealed request")
        };
        let opened = key.open_request(counter, &data).unwrap();
        assert_eq!(opened.body.as_slice(), request);
        let reply = r#"{"type":"error","code":"locked"}"#;
        write_frame(
            &peer,
            &key.seal_answer(counter, &opened.nonce, reply.as_bytes())
                .unwrap(),
        )
        .unwrap();
        drop(peer);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let answer = read_frame(output.stdout.as_slice()).unwrap().unwrap();
        assert_eq!(key.open_answer(1, &nonce, &answer).unwrap().as_str(), reply);
        assert!(key.open_answer(2, &nonce, &answer).is_none());
    }
}
