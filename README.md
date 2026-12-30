# Laravel Fortify for Laravel Rust

`laravel-fortify` is a port of [Laravel Fortify](https://github.com/laravel/fortify) to [Laravel Rust](https://crates.io/crates/laravel-rust). Fortify is a frontend agnostic authentication backend: it registers the routes and handlers for login, registration, password reset, email verification, password update and confirmation, and two-factor authentication, while your application supplies the views (or none, for a single-page application).

> [!NOTE]
> This is a community port maintained by [Rivervo](https://github.com/rivervo). It is not an official Laravel package. It follows Fortify **1.44.0**: the same routes and paths, the same `users` two-factor columns, the same configuration, JSON and redirect responses, and events, with Rust naming.

- [Installation](#installation)
- [Configuration](#configuration)
- [Actions](#actions)
- [Views and headless mode](#views-and-headless-mode)
- [Authentication](#authentication)
- [Two-factor authentication](#two-factor-authentication)
- [Registration, password reset, and email verification](#registration-password-reset-and-email-verification)
- [Password update and confirmation](#password-update-and-confirmation)
- [Responses](#responses)
- [Events](#events)
- [Passkeys](#passkeys)
- [Installing the scaffolding](#installing-the-scaffolding)
- [Differences from Fortify](#differences-from-fortify)

## Installation

```shell
cargo add laravel-fortify
```

Your `User` model implements `TwoFactorAuthenticatable` (PHP's `use TwoFactorAuthenticatable`) and converts into a mail `Address` (PHP's `Notifiable`), which password reset and verification emails need:

```rust
use laravel::mail::Address;
use laravel_fortify::TwoFactorAuthenticatable;

impl TwoFactorAuthenticatable for User {}

impl From<&User> for Address {
    fn from(user: &User) -> Self {
        Address::new(&user.email).with_name(&user.name)
    }
}
```

With two-factor authentication enabled, the model must declare `two_factor_secret: Option<String>`, `two_factor_recovery_codes: Option<String>` (both `#[serde(skip)]`), and `two_factor_confirmed_at: Option<Timestamp>`: the trait reads them from the model. Without them the provider refuses to boot (and the two-factor actions fail), since Fortify couldn't see the secret and would never ask for a code.

Register the provider in `src/app.rs`, with your [actions](#actions) and views, and mark Fortify's pages for Laravel's authentication (so `Authenticate` sends guests to Fortify's login page and reset emails link to Fortify's reset page):

```rust
use laravel::model;
use laravel_fortify::FortifyServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(
            FortifyServiceProvider::<User>::new()
                .create_users_using(CreateNewUser)
                .update_user_profile_information_using(UpdateUserProfileInformation)
                .update_user_passwords_using(UpdateUserPassword)
                .reset_user_passwords_using(ResetUserPassword)
                .must_verify_email() // when `User` derives `MustVerifyEmail`
                .view_prefix("auth."),
        );
    })
    .with_auth(|auth, config| {
        auth.session::<model::Users<User>>();
        laravel_fortify::pages::<User>(auth, config);
        laravel_fortify::verification_pages::<User>(auth, config); // with `must_verify_email()`
    })
```

The provider registers Fortify's migration, `2014_10_12_200000_add_two_factor_columns_to_users_table`, which adds the three nullable two-factor columns after `password`:

```shell
laravel migrate
```

Use `.ignore_migrations()` to add the columns yourself, and `.ignore_routes()` for `Fortify::ignoreRoutes()`.

## Configuration

`FortifyConfig` is `config/fortify.php`, with the package's defaults (every feature on, views on, `home` = `/home`). Change it in `with_config`:

```rust
use laravel_fortify::{Feature, FortifyConfig, TwoFactorOptions};

.with_config(|config, _| {
    let fortify = config.section_mut::<FortifyConfig>();
    fortify.lowercase_usernames = true;
    fortify.limiters.login = Some("login".to_owned());
    fortify.features = vec![
        Feature::Registration,
        Feature::ResetPasswords,
        Feature::EmailVerification,
        Feature::UpdateProfileInformation,
        Feature::UpdatePasswords,
        Feature::TwoFactorAuthentication(TwoFactorOptions::new().confirm(true).confirm_password(true)),
    ];
})
```

`username`, `email`, `home`, `prefix`, `domain`, `views`, `paths` (custom route paths), `redirects`, and `limiters` work as in PHP. `password_timeout` is Laravel's `auth.password_timeout` (`AUTH_PASSWORD_TIMEOUT`, 10800 seconds). `Features::enabled(Features::REGISTRATION)`, `Features::option_enabled(..)`, `Features::can_manage_two_factor_authentication()` and friends read it.

Named limiters (`RateLimiter::for` in the published provider) are registered on the provider:

```rust
use laravel::http::middleware::Throttle;
use laravel_fortify::LoginRateLimiter;

FortifyServiceProvider::<User>::new()
    .limiter("login", |request| Throttle::per_minute(5).by(LoginRateLimiter::throttle_key(request)))
```

A limiter may also be `"max,minutes"`, like `throttle:6,1` (the verification routes' default).

## Actions

The four contracts are traits your application implements, as the published `app/Actions/Fortify` classes. They receive the request and validate it with Laravel's validation, which redirects a browser back with errors or gives a JSON client a `422`:

```rust
use laravel::hash::Password;
use laravel::model::create;
use laravel::prelude::*;
use laravel_fortify::contracts::CreatesNewUsers;

#[laravel::input]
#[validate(anyone)]
struct NewUser {
    #[validate(required, max_length(255))]
    name: String,
    #[validate(required, email, max_length(255), unique(User::email))]
    email: String,
    #[validate(required, password, confirmed)]
    password: Password,
}

pub struct CreateNewUser;

impl CreatesNewUsers<User> for CreateNewUser {
    async fn create(&self, request: &Request) -> laravel::Result<User> {
        let input: NewUser = request.validate().await?;

        create!(User { name: &input.name, email: &input.email, password: &input.password }).await
    }
}
```

`UpdatesUserProfileInformation::update(&self, user, request)`, `UpdatesUserPasswords::update(&self, user, request)` and `ResetsUserPasswords::reset(&self, user, request)` follow the same pattern (`#[validate(form = "updatePassword")]` is `validateWithBag('updatePassword')`).

## Views and headless mode

Give each view a template name or a closure (`Fortify::loginView()` and friends): `login_view`, `register_view`, `request_password_reset_link_view`, `reset_password_view`, `verify_email_view`, `confirm_password_view`, `two_factor_challenge_view`, their `*_using(|request| ..)` closure variants (for Inertia), `view_prefix("auth.")` and `view_namespace("auth")`. Templates receive `request` with `path`, `url`, `full_url`, `query` and `route` (such as `request.route.token` and `request.query.email` on the reset page).

Set `views = false` for an SPA: the `GET` view routes aren't registered and your frontend talks JSON to the other routes.

## Authentication

| Method | Path | Handler |
| --- | --- | --- |
| `GET` | `/login` | `http::authenticated_session::create` |
| `POST` | `/login` | `http::authenticated_session::store::<User>` |
| `POST` | `/logout` | `http::authenticated_session::destroy::<User>` |

Customize the login with `authenticate_using(|request| ..)` (`Fortify::authenticateUsing`) or a whole pipeline with `authenticate_through(|request| vec![..])` (`Fortify::authenticateThrough`), built from `actions::{EnsureLoginIsNotThrottled, CanonicalizeUsername, RedirectIfTwoFactorAuthenticatable, AttemptToAuthenticate, PrepareAuthenticatedSession}` or your own `LoginStep`. `redirect_user_for_two_factor_authentication_using(step)` replaces the two-factor pipe. Without a `login` limiter, failed logins are throttled per username and IP (5 a minute) with a `429` lockout response. Without a `two_factor` limiter, the two-factor challenge allows 5 attempts a minute for the user being challenged (the session's `login.id`), as the `two-factor` limiter of the published provider does; PHP leaves it unthrottled when `fortify.limiters.two-factor` is unset.

## Two-factor authentication

| Method | Path | Handler |
| --- | --- | --- |
| `GET`/`POST` | `/two-factor-challenge` | `two_factor_authenticated_session::{create, store::<User>}` |
| `POST`/`DELETE` | `/user/two-factor-authentication` | `two_factor_authentication::{store, destroy}::<User>` |
| `POST` | `/user/confirmed-two-factor-authentication` | `confirmed_two_factor_authentication::store::<User>` |
| `GET` | `/user/two-factor-qr-code` | `two_factor_qr_code::show::<User>` |
| `GET` | `/user/two-factor-secret-key` | `two_factor_secret_key::show::<User>` |
| `GET`/`POST` | `/user/two-factor-recovery-codes` | `recovery_code::{index, store}::<User>` |

Codes are RFC 6238 TOTP (SHA-1, 6 digits, 30 seconds, `window` 1, 16-character secrets), computed with the [`totp-rs`](https://crates.io/crates/totp-rs) crate; each accepted code is remembered in the cache so it works once. The QR code is a 192-pixel SVG built from the [`qrcode`](https://crates.io/crates/qrcode) crate's matrix. The secret and recovery codes are encrypted (as PHP-serialized strings, so the columns are readable by a PHP Fortify app with the same `APP_KEY`). `confirmPassword` puts `RequirePassword` (Laravel's `password.confirm`) on the management routes.

`TwoFactorAuthenticatable` offers `has_enabled_two_factor_authentication`, `recovery_codes`, `replace_recovery_code`, `two_factor_qr_code_svg` and `two_factor_qr_code_url`; `actions::{enable_two_factor_authentication, confirm_two_factor_authentication, disable_two_factor_authentication, generate_new_recovery_codes}` are the invokable action classes. Also: `generate_recovery_codes_using`, `encrypt_using`, `two_factor_authentication_provider`.

## Registration, password reset, and email verification

`GET`/`POST /register`, `GET`/`POST /forgot-password`, `GET /reset-password/{token}`, `POST /reset-password`, `GET /email/verify`, `GET /email/verify/{id}/{hash}` and `POST /email/verification-notification`, with the same guards, throttles and responses as Fortify. Reset and verification emails use Laravel Rust's `ResetPasswordEmail` and `VerificationEmail`; new users get a verification link, as Laravel's `Registered` listener sends one.

## Password update and confirmation

`PUT /user/profile-information`, `PUT /user/password`, `GET`/`POST /user/confirm-password` and `GET /user/confirmed-password-status`. `confirm_passwords_using(|user, password| ..)` is `Fortify::confirmPasswordsUsing`.

## Responses

Every response contract can be replaced, as binding your own class in PHP:

```rust
use laravel_fortify::ResponseKind;

FortifyServiceProvider::<User>::new()
    .respond_with(ResponseKind::Login, |request, _| Ok(Redirect::to("/dashboard").into_response()))
```

## Events

Fortify's own events are in `laravel_fortify::events`: `TwoFactorAuthenticationChallenged`, `…Confirmed`, `…Disabled`, `…Enabled`, `…Failed`, `ValidTwoFactorAuthenticationCodeProvided`, `RecoveryCodesGenerated`, `RecoveryCodeReplaced` and `PasswordUpdatedViaController`. They're generic over the user: `Event<TwoFactorAuthenticationEnabled<User>>`.

Where PHP Fortify fires Laravel's authentication events, this crate fires Laravel Rust's, from `laravel::auth::events`:

| PHP Fortify fires | This crate fires | When | Payload |
|---|---|---|---|
| `Registered` | `Registered<U>` | `POST /register` created the user | `user` |
| `PasswordReset` | `PasswordReset<U>` | `POST /reset-password` reset the password | `user` |
| `Verified` | `EmailVerified<U>` | the verification link verified an unverified address (fired by Laravel Rust's `EmailVerification::verify`) | `user` |
| `Failed` | `LoginFailed<U>` | the login pipeline rejected the credentials | `user` (`None`, see below), `login` |
| `Lockout` | `LoginThrottled` | the login pipeline refused a throttled client | `login`, `ip`, `retry_after` |

```rust
use laravel::auth::events::{LoginFailed, Registered};
use laravel::event::{Event, listener};

#[listener]
pub async fn welcome(event: Event<Registered<User>>) {
    tracing::info!(email = %event.user.email, "registered");
}

#[listener]
pub async fn failed_login(event: Event<LoginFailed<User>>) {
    tracing::warn!(login = %event.login, "login failed");
}
```

Logging in and out through Fortify also fires the session guard's own `LoggedIn`, `UserAuthenticated`, `CredentialsValidated` and `LoggedOut`, as PHP's guard fires `Login`, `Authenticated`, `Validated` and `Logout`.

Fortify's former copies, `laravel_fortify::events::Registered`, `PasswordReset`, `Verified`, `Failed` and `Lockout`, are deprecated since 0.7.0 and still dispatched right after the framework's event, so existing listeners keep working; move them to the events above (see the [changelog](CHANGELOG.md#070--2026-12-17)).

Run this crate's tests with `cargo test` (SQLite, in memory).

## Passkeys

Fortify 1.44 integrates `laravel/passkeys`, which is [`laravel-passkey`](https://crates.io/crates/laravel-passkey) here. Your user implements `PasskeyAuthenticatable` (PHP's `use PasskeyAuthenticatable`), and you hand Fortify the passkeys provider, where `authorize_login_using` goes:

```rust
use laravel_fortify::{FortifyServiceProvider, PasskeyAuthenticatable, PasskeysServiceProvider};

impl PasskeyAuthenticatable for User {}

FortifyServiceProvider::<User>::new()
    .passkeys(PasskeysServiceProvider::new())
```

With `Feature::Passkeys` on (it is by default), Fortify registers the passkey routes under its prefix, `fortify.paths.passkey`, `fortify.limiters.passkeys` and the auth middleware, with `RequirePassword` on the management routes unless `PasskeyOptions { confirm_password: Some(false) }`. It configures the passkeys package from `fortify.passkeys`, `fortify.guard`, the login redirect and the passkeys limiter, and registers its `passkeys` migration.

## Installing the scaffolding

`fortify:install` writes the published actions (`src/actions/fortify`: `CreateNewUser`, `ResetUserPassword`, `UpdateUserPassword`, `UpdateUserProfileInformation`, `password_rules`) and provider (`src/providers/fortify.rs`, with the `login`, `two-factor` and `passkeys` rate limiters), skips files that exist, and adds the provider to `src/app.rs`. They're written for the `User` model of the authentication guide (`crate::models::User`).

## Other helpers

- `laravel_fortify::rules::Password` is `Laravel\Fortify\Rules\Password` (`length`, `require_uppercase`, `require_numeric`, `require_special_character`, `with_message`), deprecated in PHP in favour of Laravel's `password` rule.
- `ensure_two_factor_state_is_valid(&request, &mut user)` is `InteractsWithTwoFactorState::ensureStateIsValid()`, for pages that enable two-factor authentication.

## Differences from Fortify

- **User type.** The provider is generic over your user (`FortifyServiceProvider::<User>`), and handlers that need it take it as a type parameter. Routes are identified by handlers, not names (`route!(authenticated_session::store::<User>)` instead of `route('login.store')`).
- **Callbacks** (`Fortify::authenticateUsing()`, `loginView()`, `createUsersUsing()`, …) are provider methods, per application, not statics.
- **Pages.** Call `laravel_fortify::pages` (and `verification_pages`) in `with_auth`; Laravel Rust packages can't mark auth pages themselves.
- **Email verification** needs `.must_verify_email()` (PHP: `User implements MustVerifyEmail`); the provider refuses to boot with the feature on but without it.
- **Guard / broker.** Laravel Rust has one session guard and one password broker: `guard` must be `web`, `passwords` `users`, and `username` must be the model's login field (`#[auth(username)]`), checked at boot unless `authenticate_using` is set. `fortify.middleware` / `auth_middleware` are `.middleware(..)` / `.auth_middleware(..)` on the provider.
- **Rate limiting** uses Laravel Rust's token bucket: after 5 failures a client regains one attempt every 12 seconds, not all at the end of the minute. A named limiter's name is its bucket. Failed logins are counted per username and IP address, and an IPv6 client's whole `/64` network counts as one address (`LoginRateLimiter::throttle_key` uses `request.ip_network()`), as Laravel Rust 0.5's own login throttling does; PHP Fortify counts the exact address. `LoginThrottled` and `Lockout` still carry the exact address. The login checks the password with Laravel Rust's `Auth::validate`, which since 0.6 also allows five attempts a minute for each login and network itself. Without a `login` limiter both count the same attempts and Fortify's lockout answers first, as in PHP. With a `login` limiter that allows more than five failures a minute for one username and network, Laravel Rust's limit still stops the sixth with a `429` that puts "Too many login attempts. Please try again in :seconds seconds." on the username field.
- **Password reset.** Reset tokens are Laravel Rust's (cache-stored); Fortify deletes the token after a reset or a password update. With `views = false`, reset links go to your page marked `#[laravel::auth::page(reset_password)]` and a throttled request reports "sent".
- **Password update** logs the current session in again with the new hash, because Laravel Rust logs out sessions whose password changed.
- **`LoginFailed` event** (PHP: `Failed`) after a wrong password carries `user: None` (Laravel Rust's `Auth::validate` doesn't say whether the user existed), and holds the login but not the guard name or the password. **`LoginThrottled`** (PHP: `Lockout`) holds the login, the IP and the wait instead of the request.
- **`password.confirm`** is `laravel_fortify::RequirePassword`. Laravel Rust 0.6 added a `laravel::auth::RequirePassword` of its own, with its own password confirmation: both use the session's `auth.password_confirmed_at`, but Laravel's stores the time in another format, so neither sees a confirmation made through the other. Put Fortify's on routes whose password is confirmed at `/user/confirm-password` (or with a passkey), and import one of the two by its full path. Messages are Laravel's English strings (no localization).
- **QR SVG** has the same size and colours as bacon-qr-code's, but not byte-identical markup.
- **Passkeys** need `FortifyServiceProvider::passkeys(..)`, since the user type must implement `PasskeyAuthenticatable`; without it, `Feature::Passkeys` registers nothing. Fortify copies `fortify.passkeys` into laravel-passkey's `PasskeysConfig` when providers load their configuration, before `with_config` runs: change passkey settings on `laravel_passkey::PasskeysConfig` there (the boot fails when `fortify.passkeys` was changed afterwards, instead of silently using the old values).
- **`fortify:install`** writes Rust files instead of publishing PHP classes and `config/fortify.php` (the configuration is `FortifyConfig`). Declare `mod actions;` and `mod providers;` yourself. The published `UpdateUserProfileInformation` clears `email_verified_at` when the email changes, but can't send the verification email from the action as PHP's does (a Laravel Rust action gets the request, which can't build `EmailVerification`); the user asks for a link at `/email/verification-notification`.
- **`fortify.pipelines.login`** holds PHP class names; set the login pipeline with `authenticate_through` instead.

## License

Laravel Fortify for Laravel Rust is open-sourced software licensed under the [MIT license](LICENSE.md). Laravel Fortify is © Taylor Otwell.
