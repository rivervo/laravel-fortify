//! Fortify's actions: `Laravel\Fortify\Actions`.
//!
//! The login pipeline's pipes are structs that implement [`LoginStep`]. The other actions are
//! async functions, which PHP calls as invokable classes, such as
//! `app(EnableTwoFactorAuthentication::class)($user)`.

use std::sync::Arc;
use std::time::Duration;

use laravel::auth::Auth;
use laravel::auth::events::{LoginFailed, LoginThrottled};
use laravel::db::Values;
use laravel::hash::Password;
use laravel::http::{IntoResponse, Json, Redirect, Request, Response};
use laravel::model::Model;
use laravel::time::Timestamp;
use laravel::validation::InvalidInput;
use serde_json::json;

use crate::config;
use crate::contracts::BoxFuture;
#[allow(
    deprecated,
    reason = "Fortify still dispatches its deprecated copies of the framework's events"
)]
use crate::events::{Credentials, Failed, Lockout, PasswordReset};
use crate::events::{
    RecoveryCodesGenerated, TwoFactorAuthenticationChallenged, TwoFactorAuthenticationConfirmed,
    TwoFactorAuthenticationDisabled, TwoFactorAuthenticationEnabled,
};
use crate::fortify::Fortify;
use crate::hooks::{Hooks, LoginNext, LoginRequest, LoginStep};
use crate::input;
use crate::login_rate_limiter::LoginRateLimiter;
use crate::state::{ResponseContext, ResponseKind, State};
use crate::store;
use crate::two_factor::{RecoveryCode, TwoFactorAuthenticatable, ensure_two_factor_columns};

/// The message of a failed login: Laravel's `auth.failed`.
pub const FAILED: &str = "These credentials do not match our records.";

// --- The login pipeline ---------------------------------------------------------------------------

/// Stops the login when the client made too many failed attempts: `EnsureLoginIsNotThrottled`.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnsureLoginIsNotThrottled;

impl<U: TwoFactorAuthenticatable> LoginStep<U> for EnsureLoginIsNotThrottled {
    fn handle<'a>(
        &'a self,
        request: LoginRequest<U>,
        next: LoginNext<'a, U>,
    ) -> BoxFuture<'a, laravel::Result<Response>> {
        Box::pin(async move {
            if !LoginRateLimiter::too_many_attempts(&request.request).await? {
                return next.run(request).await;
            }

            let username = request.input(&config::current().username);
            let ip = request.request.ip();
            let seconds = LoginRateLimiter::available_in(&request.request).await?;

            laravel::event::dispatch(LoginThrottled {
                login: username.clone().unwrap_or_default(),
                ip,
                retry_after: Duration::from_secs(seconds).into(),
            })
            .await?;
            #[allow(deprecated, reason = "dispatched until applications move to `LoginThrottled`")]
            Lockout { username, ip }.dispatch().await?;

            crate::http::responses::respond(
                &request.state,
                ResponseKind::Lockout,
                &request.request,
                ResponseContext {
                    seconds: Some(seconds),
                    ..ResponseContext::default()
                },
            )
        })
    }
}

/// Lowercases the username before the login: `CanonicalizeUsername`.
#[derive(Debug, Clone, Copy, Default)]
pub struct CanonicalizeUsername;

impl<U: TwoFactorAuthenticatable> LoginStep<U> for CanonicalizeUsername {
    fn handle<'a>(
        &'a self,
        mut request: LoginRequest<U>,
        next: LoginNext<'a, U>,
    ) -> BoxFuture<'a, laravel::Result<Response>> {
        Box::pin(async move {
            let username = config::current().username;
            if input::has(&request.request, &username) {
                input::lowercase(&mut request.request, &username);
            }

            next.run(request).await
        })
    }
}

/// Checks the credentials and logs the user in: `AttemptToAuthenticate`.
#[derive(Debug, Clone, Copy, Default)]
pub struct AttemptToAuthenticate;

impl<U: TwoFactorAuthenticatable> LoginStep<U> for AttemptToAuthenticate {
    fn handle<'a>(
        &'a self,
        request: LoginRequest<U>,
        next: LoginNext<'a, U>,
    ) -> BoxFuture<'a, laravel::Result<Response>> {
        Box::pin(async move {
            let user = validate_credentials(&request).await?;

            request.auth.login(&user).remember(request.boolean("remember")).await?;

            next.run(request).await
        })
    }
}

/// Starts a new session for the logged-in user and clears their failed attempts:
/// `PrepareAuthenticatedSession`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PrepareAuthenticatedSession;

impl<U: TwoFactorAuthenticatable> LoginStep<U> for PrepareAuthenticatedSession {
    fn handle<'a>(
        &'a self,
        request: LoginRequest<U>,
        next: LoginNext<'a, U>,
    ) -> BoxFuture<'a, laravel::Result<Response>> {
        Box::pin(async move {
            if let Ok(session) = request.request.session() {
                session.regenerate()?;
            }

            LoginRateLimiter::clear(&request.request).await?;

            next.run(request).await
        })
    }
}

/// Sends a user with two-factor authentication to the two-factor challenge instead of logging
/// them in: `RedirectIfTwoFactorAuthenticatable`, the default `RedirectsIfTwoFactorAuthenticatable`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RedirectIfTwoFactorAuthenticatable;

impl<U: TwoFactorAuthenticatable> LoginStep<U> for RedirectIfTwoFactorAuthenticatable {
    fn handle<'a>(
        &'a self,
        request: LoginRequest<U>,
        next: LoginNext<'a, U>,
    ) -> BoxFuture<'a, laravel::Result<Response>> {
        Box::pin(async move {
            ensure_two_factor_columns::<U>()?;
            let user = validate_credentials(&request).await?;
            let has_secret = user.two_factor_secret().is_some();

            let challenge = if Fortify::confirms_two_factor_authentication() {
                has_secret && user.two_factor_confirmed()
            } else {
                has_secret
            };

            if challenge {
                return two_factor_challenge_response(&request, user).await;
            }

            next.run(request).await
        })
    }
}

/// The login pipeline for a request: the application's `authenticate_through` pipes, or else
/// Fortify's default pipes, as `AuthenticatedSessionController::loginPipeline()` builds them.
pub(crate) fn pipeline<U: TwoFactorAuthenticatable>(hooks: &Hooks<U>, request: &Request) -> Vec<Arc<dyn LoginStep<U>>> {
    if let Some(through) = &hooks.authenticate_through {
        return through(request);
    }

    let config = config::current();
    let mut steps: Vec<Arc<dyn LoginStep<U>>> = Vec::new();
    if config.limiters.login.is_none() {
        steps.push(Arc::new(EnsureLoginIsNotThrottled));
    }
    if config.lowercase_usernames {
        steps.push(Arc::new(CanonicalizeUsername));
    }
    if crate::Features::enabled_in(&config, crate::Features::TWO_FACTOR_AUTHENTICATION) {
        steps.push(Arc::clone(&hooks.redirect_if_two_factor_authenticatable));
    }
    steps.push(Arc::new(AttemptToAuthenticate));
    steps.push(Arc::new(PrepareAuthenticatedSession));

    steps
}

/// The user whose credentials the request gives, from the `authenticate_using` callback or the
/// session guard: `validateCredentials()`. A failure counts against the rate limiter, dispatches
/// [`LoginFailed`], and puts Laravel's `auth.failed` message on the username field.
async fn validate_credentials<U: TwoFactorAuthenticatable>(request: &LoginRequest<U>) -> laravel::Result<U> {
    let config = config::current();

    if let Some(authenticate) = &request.hooks.authenticate_using {
        return match authenticate(&request.request).await? {
            Some(user) => Ok(user),
            None => Err(failed(request, None).await),
        };
    }

    let username = request.input(&config.username).unwrap_or_default();
    let password = Password::from(request.input("password").unwrap_or_default());

    match request.auth.validate(&username, &password).await? {
        Some(user) => Ok(user),
        None => Err(failed(request, None).await),
    }
}

/// Counts the failed attempt, dispatches [`LoginFailed`] (Laravel's `Failed`) and the deprecated
/// [`Failed`], and returns the validation error: `fireFailedEvent()` and
/// `throwFailedAuthenticationException()`.
async fn failed<U: TwoFactorAuthenticatable>(request: &LoginRequest<U>, user: Option<U>) -> laravel::Error {
    let config = config::current();

    if let Err(error) = LoginRateLimiter::increment(&request.request).await {
        return error;
    }

    let username = request.input(&config.username);
    let event = LoginFailed {
        user: user.clone(),
        login: username.clone().unwrap_or_default(),
    };
    if let Err(error) = laravel::event::dispatch(event).await {
        return error;
    }

    #[allow(deprecated, reason = "dispatched until applications move to `LoginFailed`")]
    let event = Failed {
        guard: config.guard.clone(),
        user,
        credentials: Credentials {
            field: config.username.clone(),
            username,
            password: Password::from(request.input("password").unwrap_or_default()),
        },
    };
    if let Err(error) = event.dispatch().await {
        return error;
    }

    InvalidInput::new().with(config.username, FAILED).into()
}

/// Remembers the user for the two-factor challenge and sends them there: `twoFactorChallengeResponse()`.
async fn two_factor_challenge_response<U: TwoFactorAuthenticatable>(
    request: &LoginRequest<U>,
    user: U,
) -> laravel::Result<Response> {
    let session = request.request.session()?;
    session.put("login.id", <U as Model>::META.key.get(&user));
    session.put("login.remember", request.boolean("remember"));

    TwoFactorAuthenticationChallenged { user }.dispatch().await?;

    if request.request.wants_json() {
        return Ok(Json(json!({ "two_factor": true })).into_response());
    }

    Ok(Redirect::to(laravel::url::route(
        crate::http::two_factor_authenticated_session::create,
        (),
    )?)
    .into_response())
}

// --- Two-factor authentication ---------------------------------------------------------------------

/// Enables two-factor authentication for the user: a new secret and eight recovery codes, unless
/// the user already has a secret and `force` is `false`: `EnableTwoFactorAuthentication`.
///
/// # Errors
///
/// Fails when the values can't be encrypted or saved, or a listener fails.
pub async fn enable_two_factor_authentication<U: TwoFactorAuthenticatable>(
    user: &mut U,
    force: bool,
) -> laravel::Result<()> {
    ensure_two_factor_columns::<U>()?;

    if user.two_factor_secret().is_some_and(|secret| !secret.is_empty()) && !force {
        return Ok(());
    }

    let state = State::current().await?;
    let length = Fortify::two_factor_options().map_or(16, |options| options.secret_length);
    let secret = state.two_factor_provider.generate_secret_key(length);

    store::save(
        user,
        Values::new()
            .set("two_factor_secret", Fortify::encrypt(&secret).await?)
            .set(
                "two_factor_recovery_codes",
                Fortify::encrypt(&RecoveryCode::generate_json().await?).await?,
            ),
    )
    .await?;

    TwoFactorAuthenticationEnabled { user: user.clone() }.dispatch().await
}

/// Confirms two-factor authentication with a code from the user's authenticator:
/// `ConfirmTwoFactorAuthentication`.
///
/// # Errors
///
/// Fails with "The provided two factor authentication code was invalid." on `code`, in the
/// `confirmTwoFactorAuthentication` form, when the code is wrong.
pub async fn confirm_two_factor_authentication<U: TwoFactorAuthenticatable>(
    user: &mut U,
    code: Option<&str>,
) -> laravel::Result<()> {
    ensure_two_factor_columns::<U>()?;

    let invalid = || -> laravel::Error {
        InvalidInput::new()
            .with("code", "The provided two factor authentication code was invalid.")
            .for_form("confirmTwoFactorAuthentication")
            .into()
    };

    let (Some(secret), Some(code)) = (
        user.two_factor_secret().filter(|secret| !secret.is_empty()),
        code.filter(|code| !code.is_empty() && *code != "0"),
    ) else {
        return Err(invalid());
    };

    let state = State::current().await?;
    if !state
        .two_factor_provider
        .verify(&Fortify::decrypt(&secret).await?, code)
        .await?
    {
        return Err(invalid());
    }

    store::save(user, Values::new().set("two_factor_confirmed_at", now())).await?;

    TwoFactorAuthenticationConfirmed { user: user.clone() }.dispatch().await
}

/// Disables two-factor authentication for the user: `DisableTwoFactorAuthentication`.
///
/// # Errors
///
/// Fails when the user can't be saved, or a listener fails.
pub async fn disable_two_factor_authentication<U: TwoFactorAuthenticatable>(user: &mut U) -> laravel::Result<()> {
    ensure_two_factor_columns::<U>()?;

    let confirmed = user.two_factor_confirmed();
    if user.two_factor_secret().is_none() && user.two_factor_recovery_codes().is_none() && !confirmed {
        return Ok(());
    }

    let mut values = Values::new()
        .set("two_factor_secret", None::<String>)
        .set("two_factor_recovery_codes", None::<String>);
    if Fortify::confirms_two_factor_authentication() || confirmed {
        values = values.set("two_factor_confirmed_at", None::<Timestamp>);
    }

    store::save(user, values).await?;

    TwoFactorAuthenticationDisabled { user: user.clone() }.dispatch().await
}

/// Replaces the user's recovery codes with eight new ones: `GenerateNewRecoveryCodes`.
///
/// # Errors
///
/// Fails when the codes can't be encrypted or saved, or a listener fails.
pub async fn generate_new_recovery_codes<U: TwoFactorAuthenticatable>(user: &mut U) -> laravel::Result<()> {
    ensure_two_factor_columns::<U>()?;

    store::save(
        user,
        Values::new().set(
            "two_factor_recovery_codes",
            Fortify::encrypt(&RecoveryCode::generate_json().await?).await?,
        ),
    )
    .await?;

    RecoveryCodesGenerated { user: user.clone() }.dispatch().await
}

// --- Passwords ------------------------------------------------------------------------------------

/// Whether `password` is the logged-in user's password, or what the `confirm_passwords_using`
/// callback decides: `ConfirmPassword`.
///
/// # Errors
///
/// Fails when the user can't be loaded or the callback fails.
pub(crate) async fn confirm_password<U: TwoFactorAuthenticatable>(
    hooks: &Hooks<U>,
    auth: &Auth<U>,
    user: U,
    password: Option<String>,
) -> laravel::Result<bool> {
    if let Some(confirm) = &hooks.confirm_passwords_using {
        return confirm(user, password.map(Password::from)).await;
    }

    match password {
        Some(password) => auth.check_password(&Password::from(password)).await,
        None => Ok(false),
    }
}

/// Gives the user a new remember token and dispatches [`laravel::auth::events::PasswordReset`]
/// (and the deprecated [`PasswordReset`]): `CompletePasswordReset`.
///
/// # Errors
///
/// Fails when the user can't be saved, or a listener fails.
pub async fn complete_password_reset<U: TwoFactorAuthenticatable>(user: &mut U) -> laravel::Result<()> {
    store::save(user, Values::new().set("remember_token", laravel::str::random(60))).await?;

    laravel::event::dispatch(laravel::auth::events::PasswordReset { user: user.clone() }).await?;
    #[allow(
        deprecated,
        reason = "dispatched until applications move to the framework's `PasswordReset`"
    )]
    PasswordReset { user: user.clone() }.dispatch().await
}

/// The current time, in whole seconds, as Laravel's `timestamp` columns store it.
fn now() -> Timestamp {
    let now = laravel::now().timestamp();
    Timestamp::from_second(now.as_second()).unwrap_or(now)
}
