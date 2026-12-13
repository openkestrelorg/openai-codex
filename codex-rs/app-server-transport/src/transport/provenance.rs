//! Server-observed Unix peer executable identity.
//!
//! Linux compares an opened executable's file identity while the accepted
//! connection is still current. Darwin compares the audit-token-bound peer's
//! exact static-code identifier with the daemon's captured code-directory
//! hash; neither path keeps a PID as entitlement.

use codex_uds::UnixStream;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::fs::Metadata;
use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerExecutableIdentity {
    FileIdentity {
        device: u64,
        inode: u64,
    },
    /// Darwin's Security framework derives this exact static-code identifier
    /// from the process described by an audit token. It is not a designated
    /// requirement, so a different release signed by the same identity does
    /// not match. Unlike `proc_pidpath`, it never resolves a mutable pathname
    /// after accepting the peer.
    #[cfg(target_os = "macos")]
    ExactCodeDirectoryHash {
        bytes: [u8; MAX_CODE_DIRECTORY_HASH_BYTES],
        length: u8,
    },
}

#[cfg(target_os = "macos")]
const MAX_CODE_DIRECTORY_HASH_BYTES: usize = 64;

impl PeerExecutableIdentity {
    /// Compiled support only: Linux additionally requires SO_PEERPIDFD and readable procfs.
    pub const COMPILED_SUPPORTED: bool = cfg!(any(target_os = "macos", target_os = "linux"));

    /// Captures the daemon image before its listener is published. Public so
    /// a consumer crate's own self-describing target evidence (Issue 05
    /// Slice 2, `CODEX-I05-S02-R004`) can reuse the identical platform-correct
    /// capture this module already uses for accept-time peer comparison,
    /// rather than reimplementing it; this is a read-only query with no
    /// broadened side effect.
    pub fn capture_running_process() -> io::Result<Self> {
        platform::running_process_identity()
    }

    /// Verify the connected Unix peer is the same exact running code image.
    /// This is an explicit client opt-in; a prior probe does not authorize a
    /// later socket. Reconnect callers must invoke it on each new connection.
    pub fn verify_same_image_peer(stream: &UnixStream) -> io::Result<()> {
        let running = Self::capture_running_process()?;
        if !Self::from_unix_stream(stream)?.is_some_and(|peer| identities_match(running, peer)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Unix peer code identity differs",
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn current_process() -> io::Result<Self> {
        Self::capture_running_process()
    }

    #[cfg(unix)]
    pub(crate) fn from_unix_stream(stream: &UnixStream) -> io::Result<Option<Self>> {
        platform::peer_executable_identity(stream)
    }

    #[cfg(not(unix))]
    pub(crate) fn from_unix_stream(_stream: &UnixStream) -> io::Result<Option<Self>> {
        Ok(None)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn from_metadata(metadata: Metadata) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;

        Ok(Self::FileIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn static_code_identity_from_path(path: &std::path::Path) -> io::Result<Self> {
        platform::static_code_identity_from_path(path)
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn shares_designated_requirement_with(
        daemon_path: &std::path::Path,
        peer_path: &std::path::Path,
    ) -> io::Result<bool> {
        platform::peer_satisfies_designated_requirement(daemon_path, peer_path)
    }
}

/// The sole comparison boundary for a captured daemon identity and an
/// accept-time peer identity. Darwin values are exact static-code hashes, not
/// designated signing requirements.
pub(crate) fn identities_match(
    running: PeerExecutableIdentity,
    peer: PeerExecutableIdentity,
) -> bool {
    running == peer
}

#[cfg(target_os = "linux")]
mod platform {
    use super::PeerExecutableIdentity;
    use codex_uds::UnixStream;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::fd::FromRawFd;
    use std::os::fd::OwnedFd;

    pub(super) fn running_process_identity() -> io::Result<PeerExecutableIdentity> {
        PeerExecutableIdentity::from_metadata(std::fs::metadata("/proc/self/exe")?)
    }

    fn peer_pidfd(stream: &UnixStream) -> io::Result<OwnedFd> {
        let mut descriptor: libc::c_int = -1;
        let expected = std::mem::size_of_val(&descriptor) as libc::socklen_t;
        let mut length = expected;
        // SAFETY: descriptor is a correctly sized writable int output; length
        // describes it. A successful SO_PEERPIDFD transfers one owned descriptor.
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERPIDFD,
                (&mut descriptor as *mut libc::c_int).cast(),
                &mut length,
            )
        };
        if result != 0 {
            let error = io::Error::last_os_error();
            return Err(if error.raw_os_error() == Some(libc::ENOPROTOOPT) {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Linux peer identity requires SO_PEERPIDFD",
                )
            } else {
                error
            });
        }
        if descriptor < 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "missing Linux peer pidfd",
            ));
        }
        // SAFETY: success transferred this nonnegative descriptor, uniquely owned here.
        let peer = unsafe { OwnedFd::from_raw_fd(descriptor) };
        if length != expected {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid Linux peer pidfd size",
            ));
        }
        Ok(peer)
    }

    fn pid_from_fdinfo(info: &str) -> io::Result<libc::pid_t> {
        let mut values = info.lines().filter_map(|line| line.strip_prefix("Pid:"));
        let pid = values
            .next()
            .and_then(|value| value.trim().parse::<libc::pid_t>().ok());
        match pid {
            Some(pid) if pid > 0 && values.next().is_none() => Ok(pid),
            _ => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Linux peer process is unavailable in this procfs",
            )),
        }
    }

    pub(super) fn peer_executable_identity(
        stream: &UnixStream,
    ) -> io::Result<Option<PeerExecutableIdentity>> {
        let peer = peer_pidfd(stream)?;
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", peer.as_raw_fd()))?;
        let pid = pid_from_fdinfo(&info)?;
        // The open pins the executable. The post-open liveness check ties the
        // numeric procfs lookup to this peer process rather than a reused PID.
        // Linux does not provide a connect-time executable/exec-generation token:
        // this proves the peer's image at inspection, not at connect or after it.
        let executable = std::fs::File::open(format!("/proc/{pid}/exe"))?;
        let identity = PeerExecutableIdentity::from_metadata(executable.metadata()?)?;
        let mut poll = libc::pollfd {
            fd: peer.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll names one initialized pollfd and never waits (timeout 0).
        let result = unsafe { libc::poll(&mut poll, 1, 0) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if result != 0 || poll.revents != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Linux peer exited during identity verification",
            ));
        }
        Ok(Some(identity))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[tokio::test]
        async fn peer_that_exits_before_accept_helper() {
            let Some(path) = std::env::var_os("KCF_TEST_PIDFD_EXIT_SOCKET") else {
                return;
            };
            let _stream = UnixStream::connect(path)
                .await
                .expect("connect fixture socket");
        }

        #[tokio::test]
        async fn exited_socket_peer_cannot_be_replaced_by_a_numeric_pid_lookup() {
            let home = tempfile::tempdir().expect("fixture home");
            let socket = home.path().join("peer.sock");
            let mut listener = codex_uds::UnixListener::bind(&socket)
                .await
                .expect("listener");
            let output = std::process::Command::new(
                std::env::current_exe().expect("test executable"),
            )
            .env_clear()
            .env("KCF_TEST_PIDFD_EXIT_SOCKET", &socket)
            .args([
                "--exact",
                "transport::provenance::platform::tests::peer_that_exits_before_accept_helper",
                "--nocapture",
            ])
            .output()
            .expect("child process");
            assert!(
                output.status.success(),
                "helper failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            // output() reaped the peer before accept. This is an actual socket
            // negative control, not a claim that the test forces PID reuse.
            let stream = listener.accept().await.expect("queued connection");
            assert!(peer_executable_identity(&stream).is_err());
        }

        #[test]
        fn pidfd_info_requires_one_visible_live_process() {
            assert_eq!(
                pid_from_fdinfo("pos:\t0\nPid:\t123\nNSpid:\t123\n").unwrap(),
                123
            );
            for info in [
                "Pid:\t0\n",
                "Pid:\t-1\n",
                "Pid:\tbad\n",
                "NSpid:\t123\n",
                "Pid:\t123\nPid:\t456\n",
            ] {
                assert_eq!(
                    pid_from_fdinfo(info).unwrap_err().kind(),
                    io::ErrorKind::PermissionDenied
                );
            }
        }
    }
}

#[cfg(target_os = "android")]
mod platform {
    use super::PeerExecutableIdentity;
    use codex_uds::UnixStream;
    use std::io;
    use std::os::fd::AsRawFd;

    pub(super) fn running_process_identity() -> io::Result<PeerExecutableIdentity> {
        PeerExecutableIdentity::from_metadata(std::fs::metadata("/proc/self/exe")?)
    }

    pub(super) fn peer_executable_identity(
        stream: &UnixStream,
    ) -> io::Result<Option<PeerExecutableIdentity>> {
        let mut credentials = unsafe { std::mem::zeroed::<libc::ucred>() };
        let mut credentials_len: libc::socklen_t =
            std::mem::size_of::<libc::ucred>().try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid peer credential length",
                )
            })?;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut credentials as *mut _ as *mut libc::c_void,
                &mut credentials_len,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }

        // Open the procfs executable before inspecting it. The file handle
        // pins the object we compare, instead of resolving a pathname and
        // subsequently statting whatever has appeared there.
        let executable = std::fs::File::open(format!("/proc/{}/exe", credentials.pid))?;
        PeerExecutableIdentity::from_metadata(executable.metadata()?).map(Some)
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::MAX_CODE_DIRECTORY_HASH_BYTES;
    use super::PeerExecutableIdentity;
    use codex_uds::UnixStream;
    use std::io;
    use std::os::fd::AsRawFd;
    #[cfg(test)]
    use std::os::unix::ffi::OsStrExt;
    #[cfg(test)]
    use std::path::Path;

    const AUDIT_TOKEN_WORDS: usize = 8;
    type AuditToken = [u32; AUDIT_TOKEN_WORDS];
    type CfRef = *const libc::c_void;
    type Status = i32;

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecGuestAttributeAudit: CfRef;
        fn SecCodeCopySelf(flags: u32, code: *mut CfRef) -> Status;
        fn SecCodeCopyGuestWithAttributes(
            host: CfRef,
            attributes: CfRef,
            flags: u32,
            code: *mut CfRef,
        ) -> Status;
        fn SecCodeCheckValidity(code: CfRef, flags: u32, requirement: CfRef) -> Status;
        fn SecCodeCopySigningInformation(
            code: CfRef,
            flags: u32,
            information: *mut CfRef,
        ) -> Status;
        #[cfg(test)]
        fn SecStaticCodeCreateWithPath(path: CfRef, flags: u32, code: *mut CfRef) -> Status;
        #[cfg(test)]
        fn SecCodeCopyDesignatedRequirement(
            code: CfRef,
            flags: u32,
            requirement: *mut CfRef,
        ) -> Status;
        #[cfg(test)]
        fn SecStaticCodeCheckValidity(code: CfRef, flags: u32, requirement: CfRef) -> Status;
        static kSecCodeInfoUnique: CfRef;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFDataCreate(allocator: CfRef, bytes: *const u8, length: isize) -> CfRef;
        fn CFDictionaryCreateMutable(
            allocator: CfRef,
            capacity: isize,
            keys: *const libc::c_void,
            values: *const libc::c_void,
        ) -> CfRef;
        fn CFDictionarySetValue(dictionary: CfRef, key: CfRef, value: CfRef);
        fn CFDictionaryGetValue(dictionary: CfRef, key: CfRef) -> CfRef;
        fn CFDataGetLength(data: CfRef) -> isize;
        fn CFDataGetBytePtr(data: CfRef) -> *const u8;
        #[cfg(test)]
        fn CFURLCreateFromFileSystemRepresentation(
            allocator: CfRef,
            buffer: *const u8,
            buffer_length: isize,
            is_directory: bool,
        ) -> CfRef;
        fn CFRelease(value: CfRef);
    }

    pub(super) fn running_process_identity() -> io::Result<PeerExecutableIdentity> {
        let mut code = std::ptr::null();
        let status = unsafe { SecCodeCopySelf(0, &mut code) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        let identity = exact_static_code_identity(code);
        unsafe { CFRelease(code) };
        identity
    }

    pub(super) fn peer_executable_identity(
        stream: &UnixStream,
    ) -> io::Result<Option<PeerExecutableIdentity>> {
        let mut token = [0_u32; AUDIT_TOKEN_WORDS];
        let mut token_len: libc::socklen_t =
            std::mem::size_of::<AuditToken>().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid audit token length")
            })?;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERTOKEN,
                token.as_mut_ptr().cast(),
                &mut token_len,
            )
        };
        if result != 0 || token_len as usize != std::mem::size_of::<AuditToken>() {
            return Err(io::Error::last_os_error());
        }
        peer_exact_static_code_identity(&token).map(Some)
    }

    fn peer_exact_static_code_identity(token: &AuditToken) -> io::Result<PeerExecutableIdentity> {
        let data = unsafe {
            CFDataCreate(
                std::ptr::null(),
                token.as_ptr().cast(),
                std::mem::size_of::<AuditToken>() as isize,
            )
        };
        let attributes = unsafe {
            CFDictionaryCreateMutable(std::ptr::null(), 1, std::ptr::null(), std::ptr::null())
        };
        if data.is_null() || attributes.is_null() {
            if !data.is_null() {
                unsafe { CFRelease(data) };
            }
            if !attributes.is_null() {
                unsafe { CFRelease(attributes) };
            }
            return Err(io::Error::other(
                "could not construct audit-token attributes",
            ));
        }
        unsafe { CFDictionarySetValue(attributes, kSecGuestAttributeAudit, data) };
        let mut peer_code = std::ptr::null();
        let status = unsafe {
            SecCodeCopyGuestWithAttributes(std::ptr::null(), attributes, 0, &mut peer_code)
        };
        let identity = if status == 0 {
            exact_static_code_identity(peer_code)
        } else {
            Err(io::Error::from_raw_os_error(status))
        };
        for value in [peer_code, attributes, data] {
            if !value.is_null() {
                unsafe { CFRelease(value) }
            }
        }
        identity
    }

    /// `kSecCodeInfoUnique` is Security.framework's stable binary identifier
    /// for this exact static code, rather than its cross-version signing
    /// identity. Validating the dynamic `SecCode` first binds the read to the
    /// process represented by `SecCodeCopySelf` or `LOCAL_PEERTOKEN`.
    fn exact_static_code_identity(code: CfRef) -> io::Result<PeerExecutableIdentity> {
        let status = unsafe { SecCodeCheckValidity(code, 0, std::ptr::null()) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        copy_static_code_identity(code)
    }

    fn copy_static_code_identity(code: CfRef) -> io::Result<PeerExecutableIdentity> {
        let mut information = std::ptr::null();
        let status = unsafe { SecCodeCopySigningInformation(code, 0, &mut information) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        let identity = (|| {
            let unique = unsafe { CFDictionaryGetValue(information, kSecCodeInfoUnique) };
            if unique.is_null() {
                return Err(io::Error::other(
                    "signed code has no static-code identifier",
                ));
            }
            let length = unsafe { CFDataGetLength(unique) };
            if length <= 0 || length as usize > MAX_CODE_DIRECTORY_HASH_BYTES {
                return Err(io::Error::other("invalid static-code identifier length"));
            }
            let source = unsafe { CFDataGetBytePtr(unique) };
            if source.is_null() {
                return Err(io::Error::other("static-code identifier bytes unavailable"));
            }
            let mut bytes = [0; MAX_CODE_DIRECTORY_HASH_BYTES];
            unsafe {
                std::ptr::copy_nonoverlapping(source, bytes.as_mut_ptr(), length as usize);
            }
            Ok(PeerExecutableIdentity::ExactCodeDirectoryHash {
                bytes,
                length: length as u8,
            })
        })();
        unsafe { CFRelease(information) };
        identity
    }

    #[cfg(test)]
    pub(super) fn static_code_identity_from_path(
        path: &Path,
    ) -> io::Result<PeerExecutableIdentity> {
        let code = static_code_from_path(path)?;
        let status = unsafe { SecStaticCodeCheckValidity(code, 0, std::ptr::null()) };
        let identity = if status == 0 {
            copy_static_code_identity(code)
        } else {
            Err(io::Error::from_raw_os_error(status))
        };
        unsafe { CFRelease(code) };
        identity
    }

    /// Proves that the fixture pair satisfies the exact comparator used by
    /// the superseded implementation. This is deliberately test-only: the
    /// production boundary must not retain or compare a designated
    /// requirement.
    #[cfg(test)]
    pub(super) fn peer_satisfies_designated_requirement(
        daemon_path: &Path,
        peer_path: &Path,
    ) -> io::Result<bool> {
        let daemon = static_code_from_path(daemon_path)?;
        let peer = static_code_from_path(peer_path)?;
        let mut requirement = std::ptr::null();
        let status = unsafe { SecCodeCopyDesignatedRequirement(daemon, 0, &mut requirement) };
        let matches = if status == 0 {
            unsafe { SecStaticCodeCheckValidity(peer, 0, requirement) == 0 }
        } else {
            false
        };
        for value in [requirement, peer, daemon] {
            if !value.is_null() {
                unsafe { CFRelease(value) };
            }
        }
        if status == 0 {
            Ok(matches)
        } else {
            Err(io::Error::from_raw_os_error(status))
        }
    }

    #[cfg(test)]
    fn static_code_from_path(path: &Path) -> io::Result<CfRef> {
        let bytes = path.as_os_str().as_bytes();
        let url = unsafe {
            CFURLCreateFromFileSystemRepresentation(
                std::ptr::null(),
                bytes.as_ptr(),
                bytes.len() as isize,
                false,
            )
        };
        if url.is_null() {
            return Err(io::Error::other("could not construct static-code URL"));
        }
        let mut code = std::ptr::null();
        let status = unsafe { SecStaticCodeCreateWithPath(url, 0, &mut code) };
        unsafe { CFRelease(url) };
        if status == 0 {
            Ok(code)
        } else {
            Err(io::Error::from_raw_os_error(status))
        }
    }
}

#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_os = "macos"))
))]
mod platform {
    use super::PeerExecutableIdentity;
    use codex_uds::UnixStream;
    use std::io;

    pub(super) fn running_process_identity() -> io::Result<PeerExecutableIdentity> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "running executable identity is unsupported on this platform",
        ))
    }

    pub(super) fn peer_executable_identity(
        _stream: &UnixStream,
    ) -> io::Result<Option<PeerExecutableIdentity>> {
        Ok(None)
    }
}

#[cfg(not(unix))]
mod platform {
    use super::PeerExecutableIdentity;
    use std::io;

    pub(super) fn running_process_identity() -> io::Result<PeerExecutableIdentity> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "running executable identity is unsupported on this platform",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::PeerExecutableIdentity;

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn current_process_identity_is_available_on_supported_unix() {
        assert!(PeerExecutableIdentity::current_process().is_ok());
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    #[test]
    fn unsupported_platform_cannot_claim_running_image_proof() {
        assert_eq!(
            PeerExecutableIdentity::capture_running_process()
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::Unsupported
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn different_executable_has_a_different_identity() {
        let current =
            PeerExecutableIdentity::current_process().expect("current executable identity");
        let other = ["/bin/sh", "/bin/ls"]
            .into_iter()
            .find_map(|path| std::fs::metadata(path).ok())
            .and_then(|metadata| PeerExecutableIdentity::from_metadata(metadata).ok())
            .expect("shell executable identity");
        assert_ne!(current, other);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn exact_static_code_hash_rejects_same_designated_requirement_different_build() {
        use super::identities_match;
        use std::os::unix::fs::PermissionsExt;
        use std::process::Stdio;

        let temp_dir = tempfile::TempDir::new().expect("temp dir");
        let daemon_build = temp_dir.path().join("daemon-build");
        let peer_build = temp_dir.path().join("peer-build");
        tokio::fs::copy("/usr/bin/true", &daemon_build)
            .await
            .expect("true fixture should copy");
        tokio::fs::copy("/usr/bin/false", &peer_build)
            .await
            .expect("false fixture should copy");
        for path in [&daemon_build, &peer_build] {
            tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .await
                .expect("fixture should be executable");
            let mut command = tokio::process::Command::new("/usr/bin/codesign");
            command
            .args([
                "--force",
                "--sign",
                "-",
                "--identifier",
                "com.openai.codex.kcf007.shared-designated-requirement",
                "--requirements",
                "=designated => identifier \"com.openai.codex.kcf007.shared-designated-requirement\"",
            ])
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
            let status = tokio::time::timeout(std::time::Duration::from_secs(10), command.status())
                .await
                .expect("bounded ad-hoc fixture signing")
                .expect("codesign should run");
            assert!(status.success(), "codesign should succeed: {status}");
        }

        assert!(
            PeerExecutableIdentity::shares_designated_requirement_with(&daemon_build, &peer_build)
                .expect("fixtures should have inspectable designated requirements"),
            "the superseded designated-requirement comparator would authorize this pair"
        );
        let daemon_identity = PeerExecutableIdentity::static_code_identity_from_path(&daemon_build)
            .expect("daemon fixture should have static-code identity");
        let peer_identity = PeerExecutableIdentity::static_code_identity_from_path(&peer_build)
            .expect("peer fixture should have static-code identity");
        assert_ne!(daemon_identity, peer_identity);
        assert!(
            !identities_match(daemon_identity, peer_identity),
            "the exact static-code comparison must reject the old comparator's accepted pair"
        );
    }
}
