//! Optional, read-only observation of the conversation displayed by one native TUI.
//! The launch-specific socket never accepts input for the composer or app server.
use std::fmt::Display;
use std::io;

pub(crate) struct Observation {
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(unix)]
    path: std::path::PathBuf,
    #[cfg(unix)]
    socket_identity: (u64, u64),
    #[cfg(unix)]
    pane: String,
    #[cfg(unix)]
    birth: (String, String),
}

#[cfg(target_os = "linux")]
fn process_birth() -> io::Result<(String, String)> {
    let stat = std::fs::read_to_string("/proc/self/stat")?;
    let (_, fields) = stat
        .rsplit_once(')')
        .ok_or_else(|| io::Error::other("invalid proc stat"))?;
    let start = fields
        .split_whitespace()
        .nth(19)
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| io::Error::other("missing process start ticks"))?;
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    Ok((start.to_owned(), boot.trim().to_owned()))
}

#[cfg(target_os = "macos")]
fn process_birth() -> io::Result<(String, String)> {
    // Match the native launch record's C-locale UTC start time and kernel boot observation.
    let read = |command: &str, args: &[&str]| -> io::Result<String> {
        let output = std::process::Command::new(command)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .output()?;
        let text = std::str::from_utf8(&output.stdout)
            .map_err(io::Error::other)?
            .trim();
        if !output.status.success() || text.is_empty() || text.contains('\n') || text.len() > 128 {
            return Err(io::Error::other("unavailable Workgroups process birth"));
        }
        Ok(text.to_owned())
    };
    Ok((
        read(
            "/bin/ps",
            &["-p", &std::process::id().to_string(), "-o", "lstart="],
        )?,
        read("/usr/sbin/sysctl", &["-n", "kern.boottime"])?,
    ))
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn process_birth() -> io::Result<(String, String)> {
    Err(io::Error::other("Workgroups process birth unsupported"))
}

impl Observation {
    pub(crate) fn from_env() -> io::Result<Option<Self>> {
        #[cfg(unix)]
        if let Some(path) = std::env::var_os("WORKGROUPS_CODEX_OBSERVATION_SOCKET") {
            let pane = std::env::var("TMUX_PANE").map_err(io::Error::other)?;
            return Self::bind(path.into(), pane).map(Some);
        }
        Ok(None)
    }

    #[cfg(unix)]
    fn bind(path: std::path::PathBuf, pane: String) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("missing socket directory"))?;
        let metadata = std::fs::symlink_metadata(parent)?;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        if !path.is_absolute()
            || parent.canonicalize()? != parent
            || !metadata.is_dir()
            || metadata.uid() != uid
            || metadata.mode() & 0o077 != 0
        {
            return Err(io::Error::other(
                "invalid Workgroups client socket directory",
            ));
        }
        if !pane
            .strip_prefix('%')
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_digit()))
        {
            return Err(io::Error::other("missing Workgroups pane"));
        }
        let birth = process_birth()?;
        // Never replace a socket from another launch.
        let listener = tokio::net::UnixListener::bind(&path)?;
        let metadata = std::fs::symlink_metadata(&path)?;
        Ok(Self {
            listener,
            path,
            socket_identity: (metadata.dev(), metadata.ino()),
            pane,
            birth,
        })
    }
}

#[cfg(unix)]
impl Drop for Observation {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        if std::fs::symlink_metadata(&self.path)
            .is_ok_and(|m| (m.dev(), m.ino()) == self.socket_identity)
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub(crate) async fn observe(observer: &Option<Observation>, visible: Option<impl Display>) {
    #[cfg(unix)]
    if let Some(observer) = observer {
        if let Ok((stream, _)) = observer.listener.accept().await {
            // Tokio's socket stays nonblocking. An abandoned observation never delays the TUI.
            let bytes = serde_json::json!({
                "version": 1, "pane": observer.pane, "pid": std::process::id(),
                "start": observer.birth.0, "bootId": observer.birth.1,
                "thread": visible.as_ref().map(ToString::to_string),
            })
            .to_string();
            if let Ok(mut stream) = stream.into_std() {
                use std::io::Write;
                let _ = stream.write_all(bytes.as_bytes());
            }
            return;
        }
    }
    let _ = (observer, visible);
    std::future::pending::<()>().await;
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;
    use tokio::io::AsyncReadExt;

    fn directory() -> TempDir {
        let dir = TempDir::new().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[tokio::test]
    async fn switched_and_hidden_conversations_are_observed_per_client() {
        let dir = directory();
        let root = dir.path().canonicalize().unwrap();
        let a = root.join("a");
        let b = root.join("b");
        let first = Some(Observation::bind(a.clone(), "%2".into()).unwrap());
        let sibling = Some(Observation::bind(b.clone(), "%3".into()).unwrap());
        let (start, boot) = process_birth().unwrap();
        for (observer, socket, pane, selected) in [
            (&first, &a, "%2", Some("original")),
            (&sibling, &b, "%3", Some("sibling")),
            (&first, &a, "%2", Some("switched")),
            (&first, &a, "%2", None),
            (&sibling, &b, "%3", Some("sibling")),
        ] {
            let mut reader = tokio::net::UnixStream::connect(socket).await.unwrap();
            observe(observer, selected).await;
            let mut bytes = vec![];
            reader.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                serde_json::json!({
                    "version":1,"pane":pane,"pid":std::process::id(),"thread":selected,
                    "start":start,"bootId":boot,
                })
            );
        }
    }

    #[tokio::test]
    async fn refuses_unsafe_directory_occupied_launch_or_missing_pane() {
        let dir = directory();
        let root = dir.path().canonicalize().unwrap();
        let path = root.join("client");
        assert!(Observation::bind(path.clone(), "other".into()).is_err());
        let first = Observation::bind(path.clone(), "%2".into()).unwrap();
        assert!(Observation::bind(path.clone(), "%2".into()).is_err());
        std::fs::remove_file(&path).unwrap();
        let second = Observation::bind(path.clone(), "%3".into()).unwrap();
        drop(first);
        assert!(path.exists());
        drop(second);
        assert!(!path.exists());
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Observation::bind(path, "%2".into()).is_err());
    }
}
