# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## 0.9.0 — 2026-12-30

### Changed

- Requires laravel-rust 0.7 and laravel-passkey 0.7 (`laravel-rust = "0.7"`, `laravel-passkey = "0.7"`), skipping 0.6. The crate needed no code changes. Applications on laravel-rust 0.5 keep using 0.8.x. Applications follow the [laravel-rust upgrade guide](https://github.com/laravel/rust-framework/blob/v0.7.0/docs/upgrade.md), through its 0.6 section.
- Login throttling: laravel-rust 0.6's `Auth::validate`, which the login uses to check the password, now allows five attempts a minute for each login and network itself. Without a `fortify.limiters.login` limiter it counts the same attempts as `LoginRateLimiter` and Fortify's lockout still answers first, so nothing changes. With a `login` limiter that allows more than five failures a minute for one username and network, Laravel's limit now stops the sixth with its own `429` on the username field. The README's "Differences from Fortify" says so.
- Password confirmation: laravel-rust 0.6 has its own `RequirePassword` middleware. It shares the session key `auth.password_confirmed_at` with Fortify's `RequirePassword`, but not its format, so neither sees a confirmation made through the other; Fortify's routes keep using Fortify's. The README says so.
- The test user and Fortify's two-factor columns (`two_factor_secret`, `two_factor_recovery_codes`, `two_factor_confirmed_at`) don't use laravel-rust 0.6's `two_factor` field, so `#[derive(Authenticatable)]` doesn't take them for its own two-factor authentication.
- Dependency updates in the lockfile, including tokio 1.55.1, reqwest 0.13.6 and thiserror 2.0.27.

## 0.8.0 — 2026-12-24

### Changed

- Requires laravel-rust 0.5 and laravel-passkey 0.6 (`laravel-rust = "0.5"`, `laravel-passkey = "0.6"`). Applications on laravel-rust 0.4 keep using 0.7.x. Applications follow the [laravel-rust upgrade guide](https://github.com/laravel/rust-framework/blob/v0.5.0/docs/upgrade.md).
- Login throttling counts an IPv6 client's `/64` network together, as laravel-rust 0.5's own login throttling and guest rate limits do: `LoginRateLimiter::throttle_key` uses `request.ip_network()` (an IPv4 address is unchanged), and so does the `passkeys` limiter in the service provider stub (a copy you published earlier keeps the exact address until you change it). PHP Fortify keys by the exact address. `LoginThrottled` and `Lockout` still carry the exact address.
- Dependency updates in the lockfile, including tokio 1.55.0 and libc 0.2.192.

## 0.7.0 — 2026-12-17

### Changed

- Events: Fortify now fires laravel-rust 0.4's authentication events from `laravel::auth::events`, where PHP Fortify fires Laravel's `Illuminate\Auth\Events`. Fortify's own copies are deprecated; they are still dispatched, right after the framework's event, so listeners keep working until they move. To move a listener, change its event type:

  | Listener for (deprecated) | Listen for instead | Payload changes |
  |---|---|---|
  | `laravel_fortify::events::Registered<U>` | `laravel::auth::events::Registered<U>` | none: `user` |
  | `laravel_fortify::events::PasswordReset<U>` | `laravel::auth::events::PasswordReset<U>` | none: `user` |
  | `laravel_fortify::events::Verified<U>` | `laravel::auth::events::EmailVerified<U>` | none: `user` |
  | `laravel_fortify::events::Failed<U>` | `laravel::auth::events::LoginFailed<U>` | `credentials.username` → `login` (a `String`, empty when the request had no username); `user` unchanged (`None` after a wrong password, as before); no `guard`, no `credentials.password` |
  | `laravel_fortify::events::Lockout` | `laravel::auth::events::LoginThrottled` | `username` → `login` (a `String`, empty when missing); `ip` unchanged; new `retry_after` (how long the client must wait) |

  For example, `events.listen(|event: Event<laravel_fortify::events::Failed<User>>| …)` becomes `events.listen(|event: Event<laravel::auth::events::LoginFailed<User>>| …)`, reading `event.login` instead of `event.credentials.username`. Tests that fake these events change the same way: `event::fake().only::<laravel::auth::events::Registered<User>>()`.
- Don't listen for both a deprecated event and its replacement: both are dispatched, so the listener would run twice.
- `EmailVerified` was already dispatched in 0.6.0, by laravel-rust's `EmailVerification::verify` (the 0.6.0 notes said it wasn't); Fortify doesn't dispatch it a second time. `Registered`, `PasswordReset`, `LoginFailed` and `LoginThrottled` are new: Fortify didn't fire them before.
- `laravel_fortify::events::Credentials` is deprecated with `Failed`.

## 0.6.0 — 2026-12-17

### Changed

- Requires laravel-rust 0.4 (`laravel-rust = "0.4"`) and laravel-passkey 0.5. Applications on laravel-rust 0.3 keep using 0.5.x. The `password` rule reads its input through `InputValue`'s accessors, as laravel-rust 0.4's input type needs. Thanks @MElkmeshi, #9.
- Remember me: Fortify still logs users in with `remember` through Laravel's session guard (the login form, the two-factor challenge and passkey login). In laravel-rust 0.4 that guard writes the cookie's expiry into the encrypted remember cookie and rejects expired ones, so remember cookies issued before the upgrade stop working and users who chose "remember me" sign in again once their session expires. The lifetime (400 days by default) is set with `AuthConfig::remember_for`. Resetting a password still gives the user a new remember token, which signs out their other remembered devices. See the [laravel-rust upgrade guide](https://github.com/laravel/rust-framework/blob/v0.4.0/docs/upgrade.md).
- Events: with laravel-rust 0.4, logging in and out through Fortify also fires the session guard's `laravel::auth::events::LoggedIn`, `UserAuthenticated`, `CredentialsValidated` and `LoggedOut`. Fortify's own `events::Registered`, `PasswordReset`, `Verified`, `Failed` and `Lockout` are unchanged; the framework's `Registered`, `PasswordReset`, `EmailVerified`, `LoginFailed` and `LoginThrottled` are not dispatched by this crate.
- A ULID `username` column shows in lowercase in the two-factor QR code's label, as laravel-rust 0.4 formats ULIDs.

## 0.5.0 — 2026-12-10

- Requires laravel-passkey 0.4: passkey users may have any integer key that fits `passkeys.user_id` (`u64`, `u32`…), and `PasskeysServiceProvider::throttle_middleware` sets the passkey routes' throttle. `PasskeyAuthenticatable`, re-exported here, no longer requires `i64` keys.

## 0.4.0 — 2026-12-09

### Changed

- Requires laravel-rust 0.3 (unified database API without sqlx; migrations take `laravel::db::Transaction`) and laravel-passkey 0.3. Applications on laravel-rust 0.2 keep using 0.3.x. Thanks @MElkmeshi, #8.
- With laravel-rust 0.3, a form posted with a missing or expired CSRF token gets `403` (`TokenMismatch`, header `X-CSRF-Error: token-mismatch`) instead of `419`; this comes from the framework's `PreventRequestForgery`, Fortify's routes are unchanged.

## 0.3.0 — 2026-12-04

### Changed

- Requires laravel-rust 0.2 (`laravel::db::migrations!` is now declared at module level) and laravel-passkey 0.2. Applications on laravel-rust 0.1 keep using 0.2.x. Thanks @MElkmeshi, #7.
- Dependencies: totp-rs 6 (#3), md-5 0.11 (#2), qrcode 0.15 (#1). Two-factor codes are unchanged: a new test checks the provider against RFC 6238's test vectors, and it passes on both totp-rs 5 and 6.

## 0.2.3 — 2026-12-03

- Security: two requests sending the same valid code at the same moment could both be accepted, because the default two-factor provider read the last used step and wrote the new one as separate cache operations. Each code and step is now claimed with the cache's atomic `add` first, so only one request wins on a shared store such as Redis (thanks @MElkmeshi, #6).

## 0.2.2 — 2026-12-02

- Security: the two-factor challenge (`POST /two-factor-challenge`) had no rate limit unless `fortify.limiters.two_factor` named one, and `fortify:install` registers the `two-factor` limiter without setting that entry, so codes could be guessed without limit once the password was known (also reported by @MElkmeshi in #4). Without a configured limiter the challenge now allows five attempts a minute for the user being challenged, the limit of the `two-factor` limiter in Fortify's published service provider. A configured limiter is used as before.
- Security: a valid code from the next 30-second step could be accepted twice within the window (also reported by @MElkmeshi in #5). The default two-factor provider now remembers the later of the current step and the code's step.

## 0.2.1 — 2026-12-02

- Security: with a user model that doesn't declare the `two_factor_secret`, `two_factor_recovery_codes`, and `two_factor_confirmed_at` fields, enabling two-factor authentication answered `200` and stored a secret, but Fortify read no secret back: the QR code was `[]` and the login never asked for a code. The provider now refuses to boot when two-factor authentication is enabled and the model lacks those fields, and the two-factor actions and the login's two-factor step fail instead of skipping the check. The README no longer says the fields are optional.

## 0.2.0 — 2026-12-02

- Passkeys: `FortifyServiceProvider::passkeys(PasskeysServiceProvider::new())` registers the passkey routes of Fortify 1.44 with laravel-passkey, under Fortify's paths, limiter and middleware; `PasskeyAuthenticatable` and `PasskeysServiceProvider` are re-exported.
- `fortify:install` writes the actions and the provider, and adds the provider to `src/app.rs`.
- `rules::Password` (`Laravel\Fortify\Rules\Password`) and `ensure_two_factor_state_is_valid` (`InteractsWithTwoFactorState`).

## 0.1.0 — 2026-12-02

First release.
