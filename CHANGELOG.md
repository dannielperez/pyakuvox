# Changelog

## Unreleased

### Fixed — X916 authenticated API preparation

- Recognize the reviewed X916 FCGI page that never echoes the API password.
  A missing password readout is reported as unknown. Unknown page shapes,
  competing accounts and incomplete status evidence still fail closed.
- Verify a single Digest change using configuration readback, device identity
  and the selected relay numbers. No output is actuated by provisioning.

### Added — guarded video plan application
- `video.apply_video_plan` writes a reviewed plan's exact codec / two-way changes once and verifies by readback. It refuses without sending when the hardware contract is unvalidated, the client retries, the panel is not idle, or identity, protected settings or any planned `before` value changed. No reboot, no automatic restore; unknown outcomes raise `AmbiguousMutationError`.
- Rollback is the same call with a `plan_video_rollback` result.
- `_WRITE_VALIDATED` is empty: no model/firmware is validated yet, so `application_supported` stays false and every apply is refused until a reviewed hardware validation adds a pair.

### Added — idle-only SIP flow recovery
- `sip_recovery.inspect_sip` returns allowlisted account, identity and call-state evidence.
- `renew_udp_flow` observes 60 seconds of idle, changes only one enabled UDP account’s fixed local port, and verifies registration. Requires a non-retrying client and an external device mutex.
- Unverified changes attempt an identity-checked restoration only while idle and the written ports remain owned; ambiguous results never trigger a write retry. TCP/TLS, unknown identity, active calls and exhausted port ranges refuse.


### Added — secret-free security evidence
- `AkuvoxDevice.security_snapshot(...)` returns a typed credential-risk verdict
  and complete user-account summaries without PIN, card, or password values.
- Generic weak-password policy is caller-injected; the wrapper owns only the
  Akuvox shipped-default credential fact.
- User rows missing both device identifiers receive a stable hash derived only
  from non-secret account metadata.

### Added — coordinated access/media credential rotation
- `AkuvoxDevice.rotate_access_media_credentials(...)` writes HTTP API Digest,
  RTSP Digest authorization, RTSP/MJPEG credentials, and ONVIF credentials in
  one non-retried config mutation. It resolves documented R29/newer RTSP key
  variants, never returns passwords, and reports every post-dispatch exception
  as `AmbiguousMutationError` so callers cannot blindly retry an unknown write.
- `CredentialRotationResult` and `CredentialRotationVerdict` provide a typed,
  secret-free planning/application result.

### Added — typed complete SIP-account provisioning
- `AkuvoxDevice.set_sip_account(...)`: resolves the multi-account versus E18C
  namespace, writes the canonical server/port/transport/username/auth/password
  fields, enables the account, and verifies every requested value by read-back.
  Results redact password values and report `set-did-not-stick` when firmware
  silently ignores a write.

### Added — consumer ergonomics for the typed setters
- `pyakuvox.SetResult` (`TypedDict`): shared typed result for `set_sip_account`, `set_sip_server`, and `set_reg_period`, preserving their plain-dict runtime API.
- `pyakuvox.SetVerdict` (`StrEnum`): the `set_sip_server` / `set_reg_period` /
  `set_sip_failover` verdict vocabulary (`would-change` / `already-set` /
  `set-verified` / `set-did-not-stick` / `account-disabled`) as importable members —
  consumers stop hand-copying literals. The result dicts now carry the members
  directly; they compare and JSON-serialize exactly like the historical strings,
  so `result["verdict"] == "set-verified"` keeps working unchanged.
- `AkuvoxDevice.from_client(client)`: wrap an already-configured, caller-managed
  `LocalClient` (custom auth_type/SSL/timeout) without an identify probe or
  `connect()`'s digest-only auth — derives the `DeviceIdentity` from the client's
  settings. The caller keeps client lifecycle ownership.

### Added — typed SIP failover configuration (field-validated recipe)
- `AkuvoxDevice.set_reg_period(account, seconds=30, apply=)`: typed setter for
  `Config.Account{n}.REG.Timeout`/`.Timeout2` — the registration period gates how fast the
  device fails over to its secondary SIP server (the 1800s default was the slow-failover root
  cause; 30s is the field-validated value). Dry-run plan by default, verify-after-apply.
- `AkuvoxDevice.set_sip_failover(account, primary, failover, reg_period_sec=30, apply=,
  reboot=True)`: one-shot resilient-calling recipe — primary server + failover server +
  registration period in a SINGLE config write, verify read, then reboot-after-apply
  (these devices can lose unsaved config on power loss). Same E18C apply refusal and
  dry-run default as `set_sip_server`.
- `AkuvoxDevice.account_sip()` now also returns `reg_timeout`/`reg_timeout2`.

## 0.2.0

### Added — multi-firmware "bridge engine"
- `pyakuvox.identify`: **unauthenticated** device identification. `identify(host)` /
  `identify_many(hosts)` return a `DeviceIdentity` with the `ApiDialect`
  (`DIGEST_API` / `WEB_API` / `LEGACY_WEB` / `FCGI_WEB`) plus model & firmware where
  the firmware leaks them without login. Implements the status-code decision tree
  validated against real hardware (`/api/system/info`: 401-realm→digest, 200→digest-open,
  30x→SPA, 403→E18C-or-whitelist-blocked). `dialect_for_model()` maps a model string.
- `pyakuvox.AkuvoxDevice`: high-level facade — `AkuvoxDevice.connect(host, user, pw)`
  auto-identifies, connects over the right transport, and exposes firmware-agnostic
  helpers: `account_sip(n)` and `make_vpn_only(n, apply=)` that resolve the
  `Config.Account{n}.*` (multi-account) vs `Config.Account.*` (E18C single-account)
  key-namespace difference automatically. Async context manager.

### Changed
- `discovery`: SPA (30x) and E18C/whitelist-blocked (403) panels are no longer dropped
  as "not Akuvox" — they're returned tagged with a `dialect`, so a follow-up `identify()`
  finishes the job. `DiscoveredDevice` gains a `dialect` field.
- `LocalClient` now raises `ApiAccessForbiddenError` (subclass of `AuthenticationError`,
  so existing handlers still catch it) on HTTP 403 with an actionable message — a 403 is
  a WhiteList/None auth-mode block (wrong dialect/mode), not a bad password.

### New exceptions
- `ApiAccessForbiddenError`, `UnsupportedDialectError`.

## 0.1.0

- Initial release: local HTTP API client, web UI configuration, network discovery
- Operator CLI with Typer (device info, relay control, users, schedules, logs, config, raw HTTP)
- Production-grade LocalClient with retry/backoff, response validation, and capability checks
- Pydantic v2 domain models for all device data
- Changed license from GPLv3 to MIT


## Unreleased — X916 homepage account verification

- Added `ensure_homepage_dial_account(LocalSettings, account, model="X916", apply=...)`.
  It reads the FCGI Key/Display account selector, changes only that selector when
  requested, and verifies the value without altering SIP credentials. Unsupported
  firmware and non-sticky writes remain explicit failures.
- `IntercomHomepageKey.show_name=None` preserves firmware visibility, allowing
  callers to configure required homepage/relay fields on older X916 firmware
  without requiring newer optional `NameDisplay` fields.
- Validation: 275 offline tests passed; targeted changed-file lint and type checks.
  Repository-wide lint retains pre-existing failures outside this change.

- `name_visibility_required=False` tolerates absent optional label-visibility fields while still enabling them when supported.

- Added bounded read-only identity authentication detection: rejected Basic can
  retry Digest with the same credentials, without changing device settings or
  falling back from explicitly configured Digest. Offline suite:277 passed.
