use super::*;
use base64::Engine;
use pretty_assertions::assert_eq;

fn envelope(generation: u64) -> Envelope {
    envelope_with_expiration(generation, chrono::Utc::now().timestamp() + 3600)
}

fn envelope_with_expiration(generation: u64, expiration: i64) -> Envelope {
    let body = serde_json::json!({"exp":expiration,"jti":generation,"https://api.openai.com/auth":{"chatgpt_account_id":"account","chatgpt_user_id":"principal"}});
    let access_token = format!(
        "e30.{}.signature",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(body.to_string())
    );
    Envelope {
        version: 1,
        source: "source".into(),
        binding: "fixture#example".into(),
        account: "account".into(),
        principal: "principal".into(),
        generation,
        fingerprint: format!("{:x}", sha2::Sha256::digest(access_token.as_bytes())),
        access_token,
        expires_at: expiration,
    }
}

fn session_with_state(home: &std::path::Path, record: Envelope) -> CommandSource {
    CommandSource {
        selection: Selection {
            home: home.to_path_buf(),
            command: home.join("unused-command"),
            binding: record.binding.clone(),
            source: record.source.clone(),
            account: record.account.clone(),
            principal: record.principal.clone(),
        },
        gate: Semaphore::new(1),
        state: Mutex::new(Some(record)),
        rejected: Mutex::new(HashSet::new()),
        retry_after: AtomicI64::new(chrono::Utc::now().timestamp() + 60),
        managers: Mutex::new(Vec::new()),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn command_source_does_not_reuse_rejected_newer_disk_credential() {
    let home = command_store::private_test_home().expect("home");
    let old = envelope(1);
    let newer = envelope(2);
    command_store::commit(home.path(), &newer, &newer.auth().expect("new auth"))
        .expect("another process published newer credential");
    let source = session_with_state(home.path(), old);
    let result = source.obtain(Some(newer.fingerprint)).await;
    assert!(
        result.is_err(),
        "a credential actually rejected by the request must not become a cache success"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn command_source_coalesces_old_rejection_onto_unrejected_newer_disk_credential() {
    let home = command_store::private_test_home().expect("home");
    let old = envelope(1);
    let newer = envelope(2);
    command_store::commit(home.path(), &newer, &newer.auth().expect("new auth"))
        .expect("another process published newer credential");
    let source = session_with_state(home.path(), old.clone());
    let result = source.obtain(Some(old.fingerprint)).await;
    assert!(
        result.is_ok(),
        "an old request's rejection must not poison the new credential"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn command_source_rejection_capacity_cannot_leave_rejected_current_auth_usable() {
    let home = command_store::private_test_home().expect("home");
    let current = envelope(2);
    let auth = current.auth().expect("current auth");
    command_store::commit(home.path(), &current, &auth).expect("commit");
    let source = session_with_state(home.path(), current.clone());
    source
        .rejected
        .lock()
        .expect("rejection state")
        .extend((0..16).map(|index| format!("stale-request-fingerprint-{index}")));
    assert!(source.obtain(Some(current.fingerprint)).await.is_err());
    assert!(
        !source.usable_auth(Some(&auth)),
        "capacity must not leave the actually rejected credential ready"
    );
    assert_eq!(source.receipt(Some(&auth))["coherent"], false);
    assert!(source.rejected.lock().expect("bounded rejections").len() <= 16);
}

#[test]
fn command_selection_requires_the_external_token_mode_before_source_io() {
    assert!(CommandSource::require_allowed_mode(None).is_ok());
    assert!(CommandSource::require_allowed_mode(Some(&[AuthMode::ChatgptAuthTokens])).is_ok());
    for modes in [&[][..], &[AuthMode::Chatgpt][..], &[AuthMode::ApiKey][..]] {
        assert_eq!(
            CommandSource::require_allowed_mode(Some(modes))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}

#[cfg(unix)]
#[test]
fn command_source_accepts_only_its_selected_complete_principal() {
    let home = command_store::private_test_home().unwrap();
    let record = envelope(1);
    let source = session_with_state(home.path(), record.clone());
    let auth = record.auth().unwrap();
    assert!(source.accepts(Some(&auth), &Some(record.clone())));
    assert!(!source.accepts(None, &Some(record.clone())));
    assert!(!source.accepts(
        Some(&CodexAuth::from_api_key("synthetic")),
        &Some(record.clone())
    ));
    let mut foreign = record.clone();
    foreign.source = "foreign-source".into();
    assert!(!source.accepts(Some(&auth), &Some(foreign)));
    let mut foreign = record;
    foreign.principal = "foreign-principal".into();
    assert!(!source.accepts(Some(&auth), &Some(foreign)));
    assert!(!source.accepts(Some(&auth), &None));
}

#[cfg(unix)]
#[test]
fn cache_guard_retains_source_state_and_the_actual_native_writer_domain() {
    use super::super::storage::ManagedAuthStorageError;
    use super::super::storage::ManagedAuthStorageFailure;
    use super::super::storage::acquire_command_auth_source;
    let home = command_store::private_test_home().unwrap();
    let record = envelope(1);
    let auth = record.auth().unwrap();
    command_store::commit(home.path(), &record, &auth).unwrap();
    let source = session_with_state(home.path(), record);
    let guard = source.cache_guard(Some(&auth)).unwrap();
    assert!(matches!(
        source.state.try_lock(),
        Err(std::sync::TryLockError::WouldBlock)
    ));
    assert!(matches!(
        acquire_command_auth_source(home.path()),
        Err(ManagedAuthStorageError::ReadFailed(
            ManagedAuthStorageFailure::CoordinationContended
        ))
    ));
    guard.require_current_domain().unwrap();
    drop(guard);
    assert!(source.state.try_lock().is_ok());
    assert!(acquire_command_auth_source(home.path()).is_ok());
}

#[cfg(unix)]
#[test]
fn cache_guard_refuses_a_newer_durable_generation_before_cache_install() {
    let home = command_store::private_test_home().unwrap();
    let old = envelope(1);
    let auth = old.auth().unwrap();
    command_store::commit(home.path(), &old, &auth).unwrap();
    let source = session_with_state(home.path(), old);
    let newer = envelope(2);
    command_store::commit(home.path(), &newer, &newer.auth().unwrap()).unwrap();
    assert!(source.cache_guard(Some(&auth)).is_err());
    assert_eq!(source.state.lock().unwrap().as_ref().unwrap().generation, 1);
    assert_eq!(
        command_store::read(home.path())
            .unwrap()
            .unwrap()
            .generation,
        2
    );
}

#[cfg(unix)]
#[tokio::test]
async fn lost_live_ownership_is_not_cached_success_or_transient_fallback() {
    for remaining in [3600, 60] {
        let home = command_store::private_test_home().unwrap();
        let record = envelope_with_expiration(1, chrono::Utc::now().timestamp() + remaining);
        command_store::commit(home.path(), &record, &record.auth().unwrap()).unwrap();
        let source = session_with_state(home.path(), record);
        let backoff = source.retry_after.load(Ordering::Acquire);
        std::fs::remove_file(home.path().join("auth.json")).unwrap();
        std::fs::remove_file(home.path().join(".external-auth-owner.json")).unwrap();
        assert!(source.obtain(None).await.is_err());
        assert_eq!(source.retry_after.load(Ordering::Acquire), backoff);
        assert!(!home.path().join("auth.json").exists());
        assert!(!home.path().join(".external-auth-owner.json").exists());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn newer_expired_durable_ownership_is_imported_only_for_renewal() {
    use std::os::unix::fs::PermissionsExt;
    let home = command_store::private_test_home().unwrap();
    let old = envelope(1);
    command_store::commit(home.path(), &old, &old.auth().unwrap()).unwrap();
    let source = session_with_state(home.path(), old);
    let expired = envelope_with_expiration(2, chrono::Utc::now().timestamp() - 60);
    expired.validate().unwrap();
    assert!(expired.auth().is_err());
    // Simulate a once-valid generation already expired on disk. The production
    // writer correctly refuses new expired commits; do not weaken that writer.
    let auth =
        CodexAuth::from_external_chatgpt_tokens(&expired.access_token, &expired.account, None)
            .unwrap();
    let mut json = serde_json::to_value(auth.get_current_auth_json().unwrap()).unwrap();
    json["external_auth_owner"] = serde_json::to_value(&expired).unwrap();
    let bytes = serde_json::to_vec(&json).unwrap();
    let staged = home.path().join("expired-fixture.json");
    std::fs::write(&staged, &bytes).unwrap();
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o400)).unwrap();
    std::fs::rename(&staged, home.path().join("auth.json")).unwrap();
    assert!(
        source.obtain(None).await.is_err(),
        "deferred renewal cannot return expired auth"
    );
    // Envelope intentionally has no Debug implementation: never print tokens
    // just to report an equality failure.
    assert!(source.state.lock().unwrap().as_ref() == Some(&expired));
    assert!(!source.usable_auth(Some(&auth)));
    assert_eq!(std::fs::read(home.path().join("auth.json")).unwrap(), bytes);
}

#[cfg(unix)]
#[test]
fn cache_guard_refuses_absent_mismatched_rejected_or_unprotected_credentials() {
    use std::os::unix::fs::PermissionsExt;
    let home = command_store::private_test_home().unwrap();
    let record = envelope(1);
    let auth = record.auth().unwrap();
    command_store::commit(home.path(), &record, &auth).unwrap();
    let source = session_with_state(home.path(), record.clone());
    assert!(source.cache_guard(None).is_err());
    assert!(
        source
            .cache_guard(Some(&CodexAuth::from_api_key("synthetic")))
            .is_err()
    );
    source.rejected.lock().unwrap().insert(record.fingerprint);
    assert!(source.cache_guard(Some(&auth)).is_err());
    source.rejected.lock().unwrap().clear();
    std::fs::set_permissions(
        home.path().join("auth.json"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(source.cache_guard(Some(&auth)).is_err());
    std::fs::set_permissions(
        home.path().join("auth.json"),
        std::fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    assert!(source.cache_guard(Some(&auth)).is_ok());
}

#[cfg(unix)]
#[test]
fn poisoned_source_state_refuses_publication_without_repair() {
    let home = command_store::private_test_home().unwrap();
    let record = envelope(1);
    let auth = record.auth().unwrap();
    command_store::commit(home.path(), &record, &auth).unwrap();
    let source = Arc::new(session_with_state(home.path(), record));
    let poison = source.clone();
    assert!(
        std::thread::spawn(move || {
            let _guard = poison.state.lock().unwrap();
            panic!("synthetic command state poison");
        })
        .join()
        .is_err()
    );
    assert!(source.cache_guard(Some(&auth)).is_err());
    assert!(source.state.is_poisoned());
}

#[cfg(unix)]
#[test]
fn retained_cache_guard_detects_replaced_native_lock_inode() {
    use std::os::unix::fs::OpenOptionsExt;
    let home = command_store::private_test_home().unwrap();
    let record = envelope(1);
    let auth = record.auth().unwrap();
    command_store::commit(home.path(), &record, &auth).unwrap();
    let source = session_with_state(home.path(), record);
    let guard = source.cache_guard(Some(&auth)).unwrap();
    let path = home.path().join("auth.json.lock");
    assert!(path.is_file());
    std::fs::rename(&path, home.path().join("retired-lock")).unwrap();
    drop(
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap(),
    );
    assert!(guard.require_current_domain().is_err());
}

#[test]
fn expired_envelope_retains_valid_ownership_but_never_constructs_usable_auth() {
    let expired = envelope_with_expiration(2, chrono::Utc::now().timestamp() - 60);
    assert!(expired.validate().is_ok());
    assert!(expired.auth().is_err());
    let mut invalid = expired;
    invalid.principal = "different-principal".into();
    assert!(invalid.validate().is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn command_gate_timeout_refuses_without_invoking_the_provider() {
    let home = command_store::private_test_home().unwrap();
    let record = envelope(1);
    command_store::commit(home.path(), &record, &record.auth().unwrap()).unwrap();
    let before = std::fs::read(home.path().join("auth.json")).unwrap();
    let source = session_with_state(home.path(), record.clone());
    let backoff = source.retry_after.load(Ordering::Acquire);
    let _held = source.gate.acquire().await.unwrap();
    let error = source.obtain(None).await.err().expect("gate must time out");
    assert_eq!(error.to_string(), "command gate timeout");
    assert!(source.state.lock().unwrap().as_ref() == Some(&record));
    assert_eq!(source.retry_after.load(Ordering::Acquire), backoff);
    assert!(source.rejected.lock().unwrap().is_empty());
    assert_eq!(
        std::fs::read(home.path().join("auth.json")).unwrap(),
        before
    );
    assert!(!source.selection.command.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn provider_exchange_timeout_reaps_the_process_group_before_returning() {
    use std::os::unix::fs::PermissionsExt;

    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
    }
    // Keep a failed assertion from leaving the synthetic provider group alive.
    struct FixtureGroup(i32);
    impl Drop for FixtureGroup {
        fn drop(&mut self) {
            // SAFETY: the PID comes from this test's private provider fixture.
            if self.0 > 1 {
                unsafe { kill(-self.0, 9) };
            }
        }
    }

    let home = command_store::private_test_home().unwrap();
    let record = envelope(1);
    command_store::commit(home.path(), &record, &record.auth().unwrap()).unwrap();
    let before = std::fs::read(home.path().join("auth.json")).unwrap();
    let source = session_with_state(home.path(), record.clone());
    let backoff = source.retry_after.load(Ordering::Acquire);
    std::fs::write(
        &source.selection.command,
        "#!/bin/sh\ntrap '' TERM\nfixture_dir=${0%/*}\nprintf '%s\\n' \"$$\" > \"$fixture_dir/provider.pid\"\n/bin/sleep 60 &\nprintf '%s\\n' \"$!\" > \"$fixture_dir/child.pid\"\nexec /bin/sleep 60\n",
    )
    .unwrap();
    std::fs::set_permissions(
        &source.selection.command,
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    // invoke exposes the timeout; obtain may intentionally return cached auth.
    let error = source
        .invoke(None)
        .await
        .err()
        .expect("provider must time out");
    assert_eq!(error.to_string(), "provider timeout");
    let read_pid = |name| -> i32 {
        std::fs::read_to_string(home.path().join(name))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    let provider = read_pid("provider.pid");
    let child = read_pid("child.pid");
    assert!(provider > 1 && child > 1 && provider != child);
    let mut cleanup = FixtureGroup(provider);
    for pid in [provider, child] {
        let until = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            // SAFETY: signal zero only observes the synthetic fixture PID.
            let result = unsafe { kill(pid, 0) };
            if result == -1 {
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::ESRCH)
                );
                break;
            }
            assert!(
                std::time::Instant::now() < until,
                "provider process outlived timeout: {pid}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    cleanup.0 = 0;
    assert!(source.state.lock().unwrap().as_ref() == Some(&record));
    assert_eq!(source.retry_after.load(Ordering::Acquire), backoff);
    assert_eq!(
        std::fs::read(home.path().join("auth.json")).unwrap(),
        before
    );
}

/// Environment is confined to a child test process: selection must use the real
/// environment reader without racing unrelated authentication tests.
#[cfg(target_os = "linux")]
#[test]
fn linux_private_file_command_selection_accepts_the_owned_current_record() {
    const CHILD: &str = "KCF_TEST_LINUX_COMMAND_SELECTION_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "auth::command_source::tests::linux_private_file_command_selection_accepts_the_owned_current_record",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("CODEX_CHATGPT_AUTH_COMMAND", "/unused-synthetic-command")
            .env("CODEX_CHATGPT_AUTH_BINDING", "fixture#example")
            .env("CODEX_CHATGPT_AUTH_SOURCE", "source")
            .env("CODEX_CHATGPT_AUTH_ACCOUNT", "account")
            .env("CODEX_CHATGPT_AUTH_PRINCIPAL", "principal")
            .output()
            .expect("child test process");
        assert!(
            output.status.success(),
            "selection child failed: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }
    let home = command_store::private_test_home().expect("private home");
    let record = envelope(1);
    command_store::commit(
        home.path(),
        &record,
        &record.auth().expect("synthetic auth"),
    )
    .expect("protected seed");
    let config = AuthConfig {
        codex_home: home.path().to_path_buf(),
        auth_credentials_store_mode: AuthCredentialsStoreMode::File,
        keyring_backend_kind: codex_config::types::AuthKeyringBackendKind::Direct,
        forced_login_method: None,
        forced_chatgpt_workspace_id: None,
        managed_auth_policy: Default::default(),
        chatgpt_base_url: None,
        auth_route_config: crate::test_support::transport_default_auth_route_config(),
    };
    let selected = CommandSource::selected(&config, None)
        .expect("non-root protected Linux File selection")
        .expect("command source selected");
    assert!(selected.state.lock().expect("state").as_ref() == Some(&record));
}
