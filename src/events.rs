//! The events Fortify dispatches: `Laravel\Fortify\Events`.
//!
//! Listen for them as for any event. They carry the user, so name your user type:
//!
//! ```ignore
//! use laravel::event::{Event, listener};
//! use laravel_fortify::events::TwoFactorAuthenticationEnabled;
//!
//! #[listener]
//! pub async fn notify(event: Event<TwoFactorAuthenticationEnabled<User>>) {
//!     tracing::info!(user = event.user.id, "two-factor authentication enabled");
//! }
//! ```
//!
//! Where PHP Fortify fires Laravel's authentication events (`Illuminate\Auth\Events`), this crate
//! fires Laravel Rust's, from [`laravel::auth::events`]:
//!
//! | PHP Fortify fires | This crate fires | When |
//! |---|---|---|
//! | `Registered` | [`laravel::auth::events::Registered`] | `POST /register` created the user |
//! | `PasswordReset` | [`laravel::auth::events::PasswordReset`] | `POST /reset-password` reset the password |
//! | `Verified` | [`laravel::auth::events::EmailVerified`] | the verification link verified an unverified address |
//! | `Failed` | [`laravel::auth::events::LoginFailed`] | the login pipeline rejected the credentials |
//! | `Lockout` | [`laravel::auth::events::LoginThrottled`] | the login pipeline refused a throttled client |
//!
//! Fortify's own copies of these events, [`Registered`], [`PasswordReset`], [`Verified`],
//! [`Failed`] and [`Lockout`], are deprecated. They are still dispatched, right after the
//! framework's event, so existing listeners keep working until they move.

// The deprecated events are defined and dispatched here; the lint is for applications.
#![allow(deprecated)]

use std::net::IpAddr;

use laravel::event::Event;
use laravel::hash::Password;

macro_rules! user_events {
    ($($(#[$doc:meta])* $name:ident),* $(,)?) => {
        $(
            $(#[$doc])*
            #[derive(Debug, Clone, Event)]
            pub struct $name<U> {
                /// The user.
                pub user: U,
            }
        )*
    };
}

user_events! {
    /// The user updated their password through Fortify's route: `PasswordUpdatedViaController`.
    PasswordUpdatedViaController,
    /// New recovery codes were generated: `RecoveryCodesGenerated`.
    RecoveryCodesGenerated,
    /// A user with two-factor authentication logged in with their password, and must now give a
    /// code: `TwoFactorAuthenticationChallenged`.
    TwoFactorAuthenticationChallenged,
    /// The user confirmed two-factor authentication: `TwoFactorAuthenticationConfirmed`.
    TwoFactorAuthenticationConfirmed,
    /// The user disabled two-factor authentication: `TwoFactorAuthenticationDisabled`.
    TwoFactorAuthenticationDisabled,
    /// The user enabled two-factor authentication: `TwoFactorAuthenticationEnabled`.
    TwoFactorAuthenticationEnabled,
    /// A two-factor challenge got an invalid code: `TwoFactorAuthenticationFailed`.
    TwoFactorAuthenticationFailed,
    /// A two-factor challenge got a valid code or recovery code:
    /// `ValidTwoFactorAuthenticationCodeProvided`.
    ValidTwoFactorAuthenticationCodeProvided,
}

/// A user registered.
///
/// Deprecated: listen for [`laravel::auth::events::Registered`], which Fortify dispatches first
/// with the same `user`.
#[deprecated(
    since = "0.7.0",
    note = "listen for `laravel::auth::events::Registered<U>`: same `user` field"
)]
#[derive(Debug, Clone, Event)]
pub struct Registered<U> {
    /// The user.
    pub user: U,
}

/// A user reset their password.
///
/// Deprecated: listen for [`laravel::auth::events::PasswordReset`], which Fortify dispatches
/// first with the same `user`.
#[deprecated(
    since = "0.7.0",
    note = "listen for `laravel::auth::events::PasswordReset<U>`: same `user` field"
)]
#[derive(Debug, Clone, Event)]
pub struct PasswordReset<U> {
    /// The user.
    pub user: U,
}

/// A user verified their email address.
///
/// Deprecated: listen for [`laravel::auth::events::EmailVerified`], which Laravel Rust's
/// `EmailVerification::verify` dispatches first with the same `user`.
#[deprecated(
    since = "0.7.0",
    note = "listen for `laravel::auth::events::EmailVerified<U>`: same `user` field"
)]
#[derive(Debug, Clone, Event)]
pub struct Verified<U> {
    /// The user.
    pub user: U,
}

/// A recovery code was used and replaced: `RecoveryCodeReplaced`.
#[derive(Debug, Clone, Event)]
pub struct RecoveryCodeReplaced<U> {
    /// The user.
    pub user: U,
    /// The recovery code that was used.
    pub code: String,
}

/// A login failed.
///
/// Deprecated: listen for [`laravel::auth::events::LoginFailed`], which Fortify dispatches first.
/// Its `login` is this event's `credentials.username` (empty when the request gave none) and its
/// `user` is this event's `user`; it holds neither the guard nor the password.
#[deprecated(
    since = "0.7.0",
    note = "listen for `laravel::auth::events::LoginFailed<U>`: `login` instead of `credentials.username`, no guard or password"
)]
#[derive(Debug, Clone, Event)]
pub struct Failed<U> {
    /// The guard: `fortify.guard`.
    pub guard: String,
    /// The user whose password didn't match, or `None` when no user was found.
    pub user: Option<U>,
    /// The credentials given.
    pub credentials: Credentials,
}

/// The credentials of a failed login, in the deprecated [`Failed`] event.
#[deprecated(since = "0.7.0", note = "only used by the deprecated `Failed` event")]
#[derive(Debug, Clone)]
pub struct Credentials {
    /// The username field, as [`Fortify::username`](crate::Fortify::username) names it.
    pub field: String,
    /// The username given, if any.
    pub username: Option<String>,
    /// The password given.
    pub password: Password,
}

/// A client made too many login attempts.
///
/// Deprecated: listen for [`laravel::auth::events::LoginThrottled`], which Fortify dispatches
/// first. Its `login` is this event's `username` (empty when the request gave none), `ip` is the
/// same, and `retry_after` says how long the client must wait.
#[deprecated(
    since = "0.7.0",
    note = "listen for `laravel::auth::events::LoginThrottled`: `login` instead of `username`, plus `retry_after`"
)]
#[derive(Debug, Clone, Event)]
pub struct Lockout {
    /// The username given, if any.
    pub username: Option<String>,
    /// The client's IP address.
    pub ip: IpAddr,
}
