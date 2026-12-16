//! Linux desktop ↔ MCP transport. Each installed ELF has its own otherwise unused
//! system group. Keep that group only as the saved GID. Linux checks a sender's
//! explicit SCM_CREDENTIALS against its real, effective or saved IDs. A process
//! with just the user's UID cannot claim either role. See THREAT_MODEL.md §2.5.

use std::{
    fs,
    io::{self, IoSlice, IoSliceMut},
    os::{
        fd::AsRawFd,
        unix::{fs::MetadataExt, net::UnixStream},
    },
    time::Duration,
};

use nix::{
    sys::socket::{
        self, ControlMessage, ControlMessageOwned, MsgFlags, Shutdown, UnixCredentials, sockopt,
    },
    unistd::{getgroups, getresgid, getresuid, setresgid},
};

use crate::{
    browser_link::{read_frame, write_frame},
    local_socket::{self, Endpoint},
    ssh_agent::Client,
};

const APP: &str = "/usr/bin/vault-desktop";
const MCP: &str = "/usr/bin/vault-mcp";
const TIMEOUT: Duration = Duration::from_secs(3);
const DENIED: io::ErrorKind = io::ErrorKind::PermissionDenied;

/// First in both entry points, before starting threads or processing arguments.
/// Do not run the application with the package's effective group. A subsequent
/// exec of an ordinary binary replaces the saved ID with the ordinary group.
pub fn drop_effective_group() -> io::Result<()> {
    let ids = getresgid()?;
    if ids.effective != ids.real {
        setresgid(ids.real, ids.real, ids.saved)?;
        // Changing credentials can reset dumpability. Harden even a debug test install.
        if !crate::process::protect_memory() {
            return Err(DENIED.into());
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Roles {
    app: u32,
    mcp: u32,
}

fn group(groups: &str, name: &str) -> Option<u32> {
    let mut entries = groups
        .lines()
        .filter(|line| line.split(':').next() == Some(name));
    let mut fields = entries.next()?.split(':');
    let id = fields.nth(2)?.parse::<u32>().ok()?;
    if !(100..1000).contains(&id)
        || !fields.next()?.is_empty()
        || fields.next().is_some()
        || entries.next().is_some()
        || groups
            .lines()
            .filter(|line| line.split(':').nth(2).and_then(|s| s.parse().ok()) == Some(id))
            .count()
            != 1
    {
        return None;
    }
    Some(id)
}

// A delegated range can let a user claim a role from a child user namespace.
fn check_subgids(reserved: [u32; 2]) -> io::Result<()> {
    let ranges = match fs::read_to_string("/etc/subgid") {
        Ok(ranges) => ranges,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    for line in ranges
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let mut fields = line.split(':').skip(1);
        let mut number = || {
            fields
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or(DENIED)
        };
        let first = number()?;
        let count = number()?;
        if reserved
            .iter()
            .any(|id| id.checked_sub(first).is_some_and(|offset| offset < count))
        {
            return Err(DENIED.into());
        }
    }
    Ok(())
}

fn installed(path: &str, gid: u32) -> io::Result<fs::Metadata> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.uid() != 0 || meta.gid() != gid || meta.mode() & 0o7777 != 0o2755 {
        return Err(DENIED.into());
    }
    Ok(meta)
}

fn roles(desktop: bool) -> io::Result<Roles> {
    let user = getresuid()?;
    let ids = getresgid()?;
    if user.real.is_root()
        || user.real != user.effective
        || user.real != user.saved
        || ids.real != ids.effective
        || ids.saved == ids.real
        || nix::sys::prctl::get_dumpable()?
    {
        return Err(DENIED.into());
    }
    let groups = fs::read_to_string("/etc/group")?;
    let app = group(&groups, "vault-ipc-app").ok_or(DENIED)?;
    let mcp = group(&groups, "vault-ipc-mcp").ok_or(DENIED)?;
    let reserved = [app, mcp];
    if ids.saved.as_raw() != if desktop { app } else { mcp }
        || reserved.contains(&ids.real.as_raw())
        || getgroups()?
            .iter()
            .any(|id| reserved.contains(&id.as_raw()))
        || fs::read_to_string("/etc/passwd")?.lines().any(|line| {
            line.split(':')
                .nth(3)
                .and_then(|s| s.parse().ok())
                .is_some_and(|id| reserved.contains(&id))
        })
    {
        return Err(DENIED.into());
    }
    check_subgids(reserved)?;
    let desktop_file = installed(APP, app)?;
    let mcp_file = installed(MCP, mcp)?;
    let expected = if desktop { desktop_file } else { mcp_file };
    let me = fs::metadata("/proc/self/exe")?;
    if (me.dev(), me.ino()) != (expected.dev(), expected.ino()) {
        return Err(DENIED.into());
    }
    Ok(Roles { app, mcp })
}

/// Whether this desktop can enable the installed add-on.
pub fn available() -> bool {
    roles(true).is_ok()
}

fn prepare(stream: &UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    socket::setsockopt(stream, sockopt::PassCred, &true)?;
    Ok(())
}

fn prove(stream: &UnixStream, marker: u8, gid: u32) -> io::Result<()> {
    let creds = UnixCredentials::from(libc::ucred {
        pid: nix::unistd::getpid().as_raw(),
        uid: local_socket::uid(),
        gid,
    });
    let n = socket::sendmsg::<()>(
        stream.as_raw_fd(),
        &[IoSlice::new(&[marker])],
        &[ControlMessage::ScmCredentials(&creds)],
        MsgFlags::MSG_NOSIGNAL,
        None,
    )?;
    if n != 1 {
        return Err(DENIED.into());
    }
    Ok(())
}

fn verify(stream: &UnixStream, marker: u8, gid: u32) -> io::Result<()> {
    let peer = socket::getsockopt(stream, sockopt::PeerCredentials)?;
    if peer.pid() <= 0 || peer.uid() != local_socket::uid() {
        return Err(DENIED.into());
    }
    // With SO_PASSCRED Linux puts credentials first. Leave no room for a
    // rights record. The kernel closes excess FDs and we reject truncation.
    let mut control = nix::cmsg_space!(libc::ucred);
    let mut byte = [0];
    let mut buf = [IoSliceMut::new(&mut byte)];
    let msg = socket::recvmsg::<()>(
        stream.as_raw_fd(),
        &mut buf,
        Some(&mut control),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )?;
    if msg.bytes != 1
        || msg
            .flags
            .intersects(MsgFlags::MSG_CTRUNC | MsgFlags::MSG_TRUNC)
    {
        return Err(DENIED.into());
    }
    let mut messages = msg.cmsgs()?;
    let Some(ControlMessageOwned::ScmCredentials(proof)) = messages.next() else {
        return Err(DENIED.into());
    };
    if messages.next().is_some()
        || proof.uid() != peer.uid()
        || proof.pid() != peer.pid()
        || proof.gid() != gid
        || byte[0] != marker
    {
        return Err(DENIED.into());
    }
    Ok(())
}

/// A fresh, mutually authenticated socket for each protocol frame.
pub fn request(message: &[u8], wait: Duration) -> io::Result<Vec<u8>> {
    let roles = roles(false)?;
    let stream = local_socket::connect(&local_socket::desktop_runtime()?.join("mcp.sock"))?;
    prepare(&stream)?;
    prove(&stream, b'M', roles.mcp)?;
    verify(&stream, b'D', roles.app)?;
    write_frame(&stream, message)?;
    stream.set_read_timeout(Some(wait + TIMEOUT))?;
    read_frame(&stream)?.ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
}

#[derive(Debug)]
pub struct Server(Endpoint);

impl Server {
    pub fn bind() -> io::Result<Self> {
        roles(true)?;
        let endpoint = Endpoint::bind(&local_socket::desktop_runtime()?.join("mcp.sock"))?;
        socket::setsockopt(endpoint.listener(), sockopt::PassCred, &true)?;
        Ok(Self(endpoint))
    }

    /// Wake accept without connecting to a possibly replaced path.
    pub fn stop(&self) {
        let _ = socket::shutdown(self.0.listener().as_raw_fd(), Shutdown::Both);
    }

    pub fn serve_one_from_client(
        &self,
        serve: impl FnOnce(&Client, &[u8]) -> Vec<u8>,
    ) -> io::Result<()> {
        let stream = self.0.accept()?;
        prepare(&stream)?;
        let roles = roles(true)?;
        verify(&stream, b'M', roles.mcp)?;
        prove(&stream, b'D', roles.app)?;
        let message = read_frame(&stream)?.ok_or(io::ErrorKind::UnexpectedEof)?;
        let client = Client {
            program: Some(MCP.into()),
            parent: None,
        };
        write_frame(&stream, &serve(&client, &message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_distinct_empty_system_groups() {
        assert_eq!(group("app:x:911:", "app"), Some(911));
        for groups in [
            "app:x:911:user",
            "app:x:0:",
            "app:x:1000:",
            "app:x:65534:",
            "app:x:911:\nother:x:911:",
            "app:x:911:\napp:x:912:",
        ] {
            assert_eq!(group(groups, "app"), None);
        }
    }

    #[test]
    fn another_process_cannot_prove_a_connection_it_inherited() {
        use std::{os::fd::OwnedFd, process::Command};
        let (a, b) = UnixStream::pair().unwrap();
        prepare(&b).unwrap();
        let result = Command::new("/usr/bin/printf")
            .arg("M")
            .stdout(OwnedFd::from(a))
            .status()
            .unwrap();
        assert!(result.success());
        let gid = getresgid().unwrap().real.as_raw();
        assert!(verify(&b, b'M', gid).is_err());
    }

    #[test]
    fn checks_marker_and_kernel_group_and_rejects_ancillary_fds() {
        let (a, b) = UnixStream::pair().unwrap();
        prepare(&b).unwrap();
        let gid = getresgid().unwrap().real.as_raw();
        prove(&a, b'M', gid).unwrap();
        verify(&b, b'M', gid).unwrap();
        prove(&a, b'D', gid).unwrap();
        assert!(verify(&b, b'M', gid).is_err());
        prove(&a, b'M', gid).unwrap();
        assert!(verify(&b, b'M', gid.wrapping_add(1)).is_err());
        socket::sendmsg::<()>(
            a.as_raw_fd(),
            &[IoSlice::new(b"M")],
            &[ControlMessage::ScmRights(&[a.as_raw_fd()])],
            MsgFlags::empty(),
            None,
        )
        .unwrap();
        assert!(verify(&b, b'M', gid).is_err());
    }
}
