# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

- Supports laravel-rust 0.4: the requirement is now `>=0.3, <1`, and the `laravel-passkey` requirement is `>=0.4, <1`. Applications on laravel-rust 0.3 keep working.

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
