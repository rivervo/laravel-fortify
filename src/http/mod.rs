//! Fortify's routes' handlers: `Laravel\Fortify\Http\Controllers`, one module per controller.
//!
//! The handlers are public so your application can link to Fortify's routes with
//! `laravel::url::route`, as PHP links to them by name. Handlers that need your user type take it
//! as a type parameter, as in `route!(authenticated_session::store::<User>)`.

pub mod responses;
pub(crate) mod views;

use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::{Request, Response};

use crate::state::{ResponseContext, ResponseKind, State};

pub use self::responses::{PasswordStatus, intended, redirect_as_intended};
pub use self::views::request_data;

/// Renders the response for `kind` with no context.
fn respond(state: &State, kind: ResponseKind, request: &Request) -> laravel::Result<Response> {
    responses::respond(state, kind, request, ResponseContext::default())
}

fn arc<T>(inject: Inject<T>) -> Arc<T> {
    Arc::from(inject)
}

/// `AuthenticatedSessionController`: the login view, logging in, and logging out.
pub mod authenticated_session {
    use laravel::auth::Auth;
    use laravel::container::Inject;
    use laravel::http::{Request, Response};

    use super::{arc, respond};
    use crate::actions::pipeline;
    use crate::config;
    use crate::hooks::{Hooks, LoginNext, LoginRequest};
    use crate::input::Rules;
    use crate::state::{ResponseKind, State, ViewKind};
    use crate::two_factor::TwoFactorAuthenticatable;

    /// `GET /login`: the login view (`create`). The `login` route.
    ///
    /// # Errors
    ///
    /// Fails when the application gave no login view.
    pub async fn create(state: Inject<State>, request: Request) -> laravel::Result<Response> {
        super::views::render(&state, ViewKind::Login, &request)
    }

    /// `POST /login`: validates the login request and sends it through the login pipeline
    /// (`store`). The `login.store` route.
    ///
    /// # Errors
    ///
    /// Fails with a validation error for missing credentials or a failed login.
    pub async fn store<U: TwoFactorAuthenticatable>(
        auth: Auth<U>,
        hooks: Inject<Hooks<U>>,
        state: Inject<State>,
        request: Request,
    ) -> laravel::Result<Response> {
        Rules::new()
            .required_string(&request, &config::current().username)
            .required_string(&request, "password")
            .check()?;

        let steps = pipeline(&hooks, &request);
        let login = LoginRequest {
            request,
            auth,
            hooks: arc(hooks),
            state: arc(state),
        };

        LoginNext { steps: &steps }.run(login).await
    }

    /// `POST /logout`: logs the user out and invalidates the session (`destroy`). The `logout`
    /// route.
    ///
    /// # Errors
    ///
    /// Fails when the session can't be invalidated.
    pub async fn destroy<U: TwoFactorAuthenticatable>(
        auth: Auth<U>,
        state: Inject<State>,
        request: Request,
    ) -> laravel::Result<Response> {
        auth.logout().await?;

        respond(&state, ResponseKind::Logout, &request)
    }
}

/// `ConfirmablePasswordController`: the password confirmation view and confirming a password.
pub mod confirmable_password {
    use laravel::auth::{Auth, Authenticated};
    use laravel::container::Inject;
    use laravel::http::{Request, Response};

    use super::respond;
    use crate::actions::confirm_password;
    use crate::hooks::Hooks;
    use crate::input::{self, Rules};
    use crate::state::{ResponseKind, State, ViewKind};
    use crate::two_factor::TwoFactorAuthenticatable;

    /// `GET /user/confirm-password`: the password confirmation view (`show`). The
    /// `password.confirm` route.
    ///
    /// # Errors
    ///
    /// Fails when the application gave no password confirmation view.
    pub async fn show(state: Inject<State>, request: Request) -> laravel::Result<Response> {
        super::views::render(&state, ViewKind::ConfirmPassword, &request)
    }

    /// `POST /user/confirm-password`: confirms the user's password and remembers when (`store`).
    /// The `password.confirm.store` route.
    ///
    /// # Errors
    ///
    /// Fails with a validation error for a wrong password.
    pub async fn store<U: TwoFactorAuthenticatable>(
        Authenticated(user): Authenticated<U>,
        auth: Auth<U>,
        hooks: Inject<Hooks<U>>,
        state: Inject<State>,
        request: Request,
    ) -> laravel::Result<Response> {
        Rules::new().nullable_string(&request, "password").check()?;

        let confirmed = confirm_password(&hooks, &auth, user, input::string(&request, "password")).await?;

        if confirmed {
            request
                .session()?
                .put("auth.password_confirmed_at", laravel::now().timestamp().as_second());

            return respond(&state, ResponseKind::PasswordConfirmed, &request);
        }

        respond(&state, ResponseKind::FailedPasswordConfirmation, &request)
    }
}

/// `ConfirmedPasswordStatusController`: whether the user confirmed their password recently.
pub mod confirmed_password_status {
    use laravel::http::{IntoResponse, Json, Request, Response};
    use serde_json::json;

    use crate::config;
    use crate::input;

    /// `GET /user/confirmed-password-status`: `{"confirmed": bool}`, with an `X-Retry-After`
    /// header of the seconds since the confirmation when it's recent (`show`). The
    /// `password.confirmation` route.
    ///
    /// # Errors
    ///
    /// Fails when the request has no session.
    pub async fn show(request: Request) -> laravel::Result<Response> {
        let last_confirmation = request
            .session()?
            .get::<i64>("auth.password_confirmed_at")
            .unwrap_or_default();
        let last_confirmed = laravel::now().timestamp().as_second() - last_confirmation;
        let seconds = input::string(&request, "seconds")
            .and_then(|seconds| seconds.parse::<i64>().ok())
            .unwrap_or_else(|| i64::try_from(config::current().password_timeout).unwrap_or(i64::MAX));
        let confirmed = last_confirmed < seconds;

        let response = Json(json!({ "confirmed": confirmed })).into_response();

        Ok(if confirmed {
            response.with_header("x-retry-after", last_confirmed.to_string())
        } else {
            response
        })
    }
}

/// `ConfirmedTwoFactorAuthenticationController`: confirming two-factor authentication.
pub mod confirmed_two_factor_authentication {
    use laravel::auth::Authenticated;
    use laravel::container::Inject;
    use laravel::http::{Request, Response};

    use super::respond;
    use crate::actions::confirm_two_factor_authentication;
    use crate::input;
    use crate::state::{ResponseKind, State};
    use crate::two_factor::TwoFactorAuthenticatable;

    /// `POST /user/confirmed-two-factor-authentication`: confirms two-factor authentication with
    /// the `code` field (`store`). The `two-factor.confirm` route.
    ///
    /// # Errors
    ///
    /// Fails with a validation error for a wrong code.
    pub async fn store<U: TwoFactorAuthenticatable>(
        Authenticated(mut user): Authenticated<U>,
        state: Inject<State>,
        request: Request,
    ) -> laravel::Result<Response> {
        confirm_two_factor_authentication(&mut user, input::string(&request, "code").as_deref()).await?;

        respond(&state, ResponseKind::TwoFactorConfirmed, &request)
    }
}

/// `NewPasswordController`: the reset password view and resetting a password.
pub mod new_password {
    use laravel::auth::Passwords;
    use laravel::container::Inject;
    use laravel::db::col;
    use laravel::http::{Request, Response};

    use super::responses::{PasswordStatus, respond};
    use crate::actions::complete_password_reset;
    use crate::config;
    use crate::errors::fail;
    use crate::hooks::Hooks;
    use crate::input::{self, Rules};
    use crate::state::{ResponseContext, ResponseKind, State, ViewKind};
    use crate::two_factor::TwoFactorAuthenticatable;

    /// `GET /reset-password/{token}`: the reset password view (`create`). The `password.reset`
    /// route.
    ///
    /// # Errors
    ///
    /// Fails when the application gave no reset password view.
    pub async fn create(state: Inject<State>, request: Request) -> laravel::Result<Response> {
        super::views::render(&state, ViewKind::ResetPassword, &request)
    }

    /// `POST /reset-password`: resets the password with the token from the reset link (`store`).
    /// The `password.update` route.
    ///
    /// # Errors
    ///
    /// Fails with a validation error for invalid input, or the reset action's error.
    pub async fn store<U: TwoFactorAuthenticatable>(
        passwords: Passwords<U>,
        hooks: Inject<Hooks<U>>,
        state: Inject<State>,
        mut request: Request,
    ) -> laravel::Result<Response> {
        let config = config::current();
        if config.lowercase_usernames && input::has(&request, &config.email) {
            input::lowercase(&mut request, &config.email);
        }

        Rules::new()
            .required(&request, "token")
            .required_email(&request, &config.email)
            .required(&request, "password")
            .check()?;

        let email = input::string(&request, &config.email).unwrap_or_default();
        let token = input::string(&request, "token").unwrap_or_default();

        let status = reset(&passwords, &hooks, &request, &email, &token).await?;
        let kind = if status == PasswordStatus::PASSWORD_RESET {
            ResponseKind::PasswordReset
        } else {
            ResponseKind::FailedPasswordReset
        };

        respond(
            &state,
            kind,
            &request,
            ResponseContext {
                status: Some(status.to_owned()),
                ..ResponseContext::default()
            },
        )
    }

    /// The password broker's `reset()`: finds the user by the email field, checks the token, runs
    /// the application's reset action and `CompletePasswordReset`, then deletes the token.
    async fn reset<U: TwoFactorAuthenticatable>(
        passwords: &Passwords<U>,
        hooks: &crate::hooks::Hooks<U>,
        request: &Request,
        email: &str,
        token: &str,
    ) -> laravel::Result<&'static str> {
        if find_by_email::<U>(email).await?.is_none() {
            return Ok(PasswordStatus::INVALID_USER);
        }
        let Some(mut user) = passwords.validate(email, token).await? else {
            return Ok(PasswordStatus::INVALID_TOKEN);
        };

        let resets = hooks.resets_user_passwords.clone().ok_or_else(|| {
            fail("Fortify needs a `ResetsUserPasswords` action: call `FortifyServiceProvider::reset_user_passwords_using`")
        })?;
        resets.run(&user, request).await?;
        user = crate::store::find::<U>(<U as laravel::model::Model>::META.key.get(&user).clone()).await?;

        complete_password_reset(&mut user).await?;
        crate::broker::delete_token(&user).await?;

        Ok(PasswordStatus::PASSWORD_RESET)
    }

    /// The user whose email field is `email`: the broker's `getUser()`.
    pub(crate) async fn find_by_email<U: TwoFactorAuthenticatable>(email: &str) -> laravel::Result<Option<U>> {
        laravel::model::__query::<U>()
            .filter(col(config::current().email).eq(email))
            .first()
            .await
    }
}

/// `PasswordController`: updating the user's password.
pub mod password {
    use laravel::auth::{Auth, Authenticated};
    use laravel::container::Inject;
    use laravel::http::{Request, Response};
    use laravel::model::Model;

    use super::respond;
    use crate::errors::fail;
    use crate::events::PasswordUpdatedViaController;
    use crate::hooks::Hooks;
    use crate::state::{ResponseKind, State};
    use crate::two_factor::TwoFactorAuthenticatable;

    /// `PUT /user/password`: updates the user's password with the application's action
    /// (`update`). The `user-password.update` route.
    ///
    /// # Errors
    ///
    /// Fails with the action's error, such as a validation error.
    pub async fn update<U: TwoFactorAuthenticatable>(
        Authenticated(user): Authenticated<U>,
        auth: Auth<U>,
        hooks: Inject<Hooks<U>>,
        state: Inject<State>,
        request: Request,
    ) -> laravel::Result<Response> {
        let updater = hooks.updates_user_passwords.clone().ok_or_else(|| {
            fail("Fortify needs an `UpdatesUserPasswords` action: call `FortifyServiceProvider::update_user_passwords_using`")
        })?;
        updater.run(&user, &request).await?;

        let updated = crate::store::find::<U>(<U as Model>::META.key.get(&user).clone()).await?;
        crate::broker::delete_token(&updated).await?;

        // Laravel Rust logs out sessions whose password hash changed; log this one in again with
        // the new hash, as Laravel keeps the current session after a password change...
        if updated.auth_password().map(|hash| hash.as_str()) != user.auth_password().map(|hash| hash.as_str()) {
            auth.login(&updated).await?;
        }

        PasswordUpdatedViaController { user: updated }.dispatch().await?;

        respond(&state, ResponseKind::PasswordUpdate, &request)
    }
}

/// `PasswordResetLinkController`: the forgot password view and sending reset links.
pub mod password_reset_link {
    use laravel::auth::{Passwords, ResetPasswordEmail};
    use laravel::container::Inject;
    use laravel::http::{Request, Response};
    use laravel::mail::{self, Address};

    use super::new_password::find_by_email;
    use super::responses::{PasswordStatus, respond};
    use crate::config;
    use crate::input::{self, Rules};
    use crate::state::{ResponseContext, ResponseKind, State, ViewKind};
    use crate::two_factor::TwoFactorAuthenticatable;

    /// `GET /forgot-password`: the forgot password view (`create`). The `password.request` route.
    ///
    /// # Errors
    ///
    /// Fails when the application gave no forgot password view.
    pub async fn create(state: Inject<State>, request: Request) -> laravel::Result<Response> {
        super::views::render(&state, ViewKind::RequestPasswordResetLink, &request)
    }

    /// `POST /forgot-password`: emails the user a password reset link (`store`). The
    /// `password.email` route.
    ///
    /// # Errors
    ///
    /// Fails with a validation error for an invalid email address.
    pub async fn store<U>(
        passwords: Passwords<U>,
        state: Inject<State>,
        mut request: Request,
    ) -> laravel::Result<Response>
    where
        U: TwoFactorAuthenticatable,
        for<'a> &'a U: Into<Address>,
    {
        let config = config::current();
        if config.lowercase_usernames && input::has(&request, &config.email) {
            input::lowercase(&mut request, &config.email);
        }

        Rules::new().required_email(&request, &config.email).check()?;
        let email = input::string(&request, &config.email).unwrap_or_default();

        let status = if find_by_email::<U>(&email).await?.is_none() {
            PasswordStatus::INVALID_USER
        } else if config.views {
            let mut sent = false;
            passwords
                .send_reset_link_with(&email, |user, token| {
                    sent = true;
                    let url = laravel::url::route(
                        super::new_password::create,
                        [("token", token.as_str()), ("email", email.as_str())],
                    );

                    async move { mail::to(&user).queue(ResetPasswordEmail { url: url?, token }).await }
                })
                .await?;

            if sent {
                PasswordStatus::RESET_LINK_SENT
            } else {
                PasswordStatus::RESET_THROTTLED
            }
        } else {
            passwords.send_reset_link(&email).await?;
            PasswordStatus::RESET_LINK_SENT
        };

        let kind = if status == PasswordStatus::RESET_LINK_SENT {
            ResponseKind::SuccessfulPasswordResetLinkRequest
        } else {
            ResponseKind::FailedPasswordResetLinkRequest
        };

        respond(
            &state,
            kind,
            &request,
            ResponseContext {
                status: Some(status.to_owned()),
                ..ResponseContext::default()
            },
        )
    }
}

/// `ProfileInformationController`: updating the user's profile information.
pub mod profile_information {
    use laravel::auth::Authenticated;
    use laravel::container::Inject;
    use laravel::http::{Request, Response};

    use super::respond;
    use crate::config;
    use crate::errors::fail;
    use crate::hooks::Hooks;
    use crate::input;
    use crate::state::{ResponseKind, State};
    use crate::two_factor::TwoFactorAuthenticatable;

    /// `PUT /user/profile-information`: updates the user's profile information with the
    /// application's action (`update`). The `user-profile-information.update` route.
    ///
    /// # Errors
    ///
    /// Fails with the action's error, such as a validation error.
    pub async fn update<U: TwoFactorAuthenticatable>(
        Authenticated(user): Authenticated<U>,
        hooks: Inject<Hooks<U>>,
        state: Inject<State>,
        mut request: Request,
    ) -> laravel::Result<Response> {
        let config = config::current();
        if config.lowercase_usernames && input::has(&request, &config.username) {
            input::lowercase(&mut request, &config.username);
        }

        let updater = hooks.updates_user_profile_information.clone().ok_or_else(|| {
            fail(
                "Fortify needs an `UpdatesUserProfileInformation` action: call \
                 `FortifyServiceProvider::update_user_profile_information_using`",
            )
        })?;
        updater.run(&user, &request).await?;

        respond(&state, ResponseKind::ProfileInformationUpdated, &request)
    }
}

/// `RecoveryCodeController`: the user's recovery codes.
pub mod recovery_code {
    use laravel::auth::Authenticated;
    use laravel::container::Inject;
    use laravel::http::{IntoResponse, Json, Request, Response};
    use serde_json::Value;

    use super::respond;
    use crate::actions::generate_new_recovery_codes;
    use crate::fortify::Fortify;
    use crate::state::{ResponseKind, State};
    use crate::two_factor::TwoFactorAuthenticatable;

    /// `GET /user/two-factor-recovery-codes`: the recovery codes, or `[]` without two-factor
    /// authentication (`index`). The `two-factor.recovery-codes` route.
    ///
    /// # Errors
    ///
    /// Fails when the codes can't be decrypted.
    pub async fn index<U: TwoFactorAuthenticatable>(
        Authenticated(user): Authenticated<U>,
    ) -> laravel::Result<Response> {
        let (Some(_), Some(codes)) = (
            user.two_factor_secret().filter(|secret| !secret.is_empty()),
            user.two_factor_recovery_codes().filter(|codes| !codes.is_empty()),
        ) else {
            return Ok(Json(Value::Array(Vec::new())).into_response());
        };

        let codes: Value = serde_json::from_str(&Fortify::decrypt(&codes).await?)?;

        Ok(Json(codes).into_response())
    }

    /// `POST /user/two-factor-recovery-codes`: generates new recovery codes (`store`). The
    /// `two-factor.regenerate-recovery-codes` route.
    ///
    /// # Errors
    ///
    /// Fails when the codes can't be saved.
    pub async fn store<U: TwoFactorAuthenticatable>(
        Authenticated(mut user): Authenticated<U>,
        state: Inject<State>,
        request: Request,
    ) -> laravel::Result<Response> {
        generate_new_recovery_codes(&mut user).await?;

        respond(&state, ResponseKind::RecoveryCodesGenerated, &request)
    }
}

/// `RegisteredUserController`: the registration view and registering.
pub mod registered_user {
    use laravel::auth::Auth;
    use laravel::container::Inject;
    use laravel::http::{Request, Response};

    use super::respond;
    use crate::config;
    use crate::errors::fail;
    #[allow(
        deprecated,
        reason = "dispatched until applications move to the framework's `Registered`"
    )]
    use crate::events::Registered;
    use crate::hooks::{Hooks, VerificationSender};
    use crate::input;
    use crate::state::{ResponseKind, State, ViewKind};
    use crate::two_factor::TwoFactorAuthenticatable;

    /// `GET /register`: the registration view (`create`). The `register` route.
    ///
    /// # Errors
    ///
    /// Fails when the application gave no registration view.
    pub async fn create(state: Inject<State>, request: Request) -> laravel::Result<Response> {
        super::views::render(&state, ViewKind::Register, &request)
    }

    /// `POST /register`: creates the user with the application's action, dispatches
    /// [`laravel::auth::events::Registered`] (and the deprecated [`Registered`]), and logs the user in (`store`). The `register.store` route.
    ///
    /// When the user type verifies emails, the new user is sent a verification link, as Laravel's
    /// `SendEmailVerificationNotification` listener does for `Registered`.
    ///
    /// # Errors
    ///
    /// Fails with the action's error, such as a validation error.
    #[expect(private_interfaces, reason = "`VerificationSender` is an extractor of Fortify's own")]
    pub async fn store<U: TwoFactorAuthenticatable>(
        auth: Auth<U>,
        hooks: Inject<Hooks<U>>,
        state: Inject<State>,
        verification: VerificationSender<U>,
        mut request: Request,
    ) -> laravel::Result<Response> {
        let config = config::current();
        if config.lowercase_usernames && input::has(&request, &config.username) {
            input::lowercase(&mut request, &config.username);
        }

        let creator = hooks.creates_new_users.clone().ok_or_else(|| {
            fail("Fortify needs a `CreatesNewUsers` action: call `FortifyServiceProvider::create_users_using`")
        })?;
        let user = creator.create(&request).await?;

        laravel::event::dispatch(laravel::auth::events::Registered { user: user.clone() }).await?;
        #[allow(
            deprecated,
            reason = "dispatched until applications move to the framework's `Registered`"
        )]
        Registered { user: user.clone() }.dispatch().await?;
        if let Some(send) = verification.0 {
            send(user.clone()).await?;
        }

        auth.login(&user).remember(input::boolean(&request, "remember")).await?;
        if let Ok(session) = request.session() {
            session.regenerate()?;
        }

        respond(&state, ResponseKind::Register, &request)
    }
}

/// `TwoFactorAuthenticatedSessionController`: the two-factor challenge.
pub mod two_factor_authenticated_session {
    use laravel::auth::Auth;
    use laravel::container::Inject;
    use laravel::http::{IntoResponse, Redirect, Request, Response};
    use laravel::model::Model;
    use subtle::ConstantTimeEq;

    use super::respond;
    use crate::contracts::BoxFuture;
    use crate::events::{TwoFactorAuthenticationFailed, ValidTwoFactorAuthenticationCodeProvided};
    use crate::fortify::Fortify;
    use crate::input::{self, Rules};
    use crate::state::{ResponseKind, State, ViewKind};
    use crate::two_factor::TwoFactorAuthenticatable;

    /// `GET /two-factor-challenge`: the two-factor challenge view, or a redirect to the login
    /// page when no user is being challenged (`create`). The `two-factor.login` route.
    ///
    /// # Errors
    ///
    /// Fails when the application gave no two-factor challenge view.
    pub async fn create(state: Inject<State>, request: Request) -> laravel::Result<Response> {
        let challenged = match state.has_challenged_user {
            Some(has_challenged_user) => has_challenged_user(&request).await?,
            None => false,
        };

        if !challenged {
            return Ok(Redirect::to(laravel::url::route(super::authenticated_session::create, ())?).into_response());
        }

        super::views::render(&state, ViewKind::TwoFactorChallenge, &request)
    }

    /// `POST /two-factor-challenge`: logs the challenged user in with a code from their
    /// authenticator or a recovery code (`store`). The `two-factor.login.store` route.
    ///
    /// # Errors
    ///
    /// Fails with a validation error for a wrong code, or when no user is being challenged.
    pub async fn store<U: TwoFactorAuthenticatable>(
        auth: Auth<U>,
        state: Inject<State>,
        request: Request,
    ) -> laravel::Result<Response> {
        Rules::new()
            .nullable_string(&request, "code")
            .nullable_string(&request, "recovery_code")
            .check()?;

        let Some(mut user) = challenged_user::<U>(&request).await? else {
            return respond(&state, ResponseKind::FailedTwoFactorLogin, &request);
        };
        let session = request.session()?;

        if let Some(code) = valid_recovery_code(&request, &user).await? {
            session.forget("login.id");
            user.replace_recovery_code(&code).await?;
        } else if !has_valid_code(&state, &request, &user).await? {
            TwoFactorAuthenticationFailed { user }.dispatch().await?;

            return respond(&state, ResponseKind::FailedTwoFactorLogin, &request);
        } else {
            session.forget("login.id");
        }

        ValidTwoFactorAuthenticationCodeProvided { user: user.clone() }
            .dispatch()
            .await?;

        let remember = session.pull::<bool>("login.remember").unwrap_or_default();
        auth.login(&user).remember(remember).await?;
        session.regenerate()?;

        respond(&state, ResponseKind::TwoFactorLogin, &request)
    }

    /// The user being challenged, whose key the session holds: `challengedUser()`.
    pub(crate) async fn challenged_user<U: TwoFactorAuthenticatable>(request: &Request) -> laravel::Result<Option<U>> {
        let Some(key) = request
            .session()
            .ok()
            .and_then(|session| session.get::<<U as Model>::Key>("login.id"))
        else {
            return Ok(None);
        };

        laravel::model::__query::<U>().find(key).await
    }

    /// Whether the session holds a user to challenge: `hasChallengedUser()`.
    pub(crate) fn has_challenged_user<U: TwoFactorAuthenticatable>(
        request: &Request,
    ) -> BoxFuture<'_, laravel::Result<bool>> {
        Box::pin(async move { Ok(challenged_user::<U>(request).await?.is_some()) })
    }

    /// The `code` field, when it's a valid code: `hasValidCode()`.
    async fn has_valid_code<U: TwoFactorAuthenticatable>(
        state: &State,
        request: &Request,
        user: &U,
    ) -> laravel::Result<bool> {
        let Some(code) = input::string(request, "code").filter(|code| !code.is_empty() && code != "0") else {
            return Ok(false);
        };

        let secret = Fortify::decrypt(&user.two_factor_secret().unwrap_or_default()).await?;

        state.two_factor_provider.verify(&secret, &code).await
    }

    /// The `recovery_code` field, when it's one of the user's recovery codes: `validRecoveryCode()`.
    async fn valid_recovery_code<U: TwoFactorAuthenticatable>(
        request: &Request,
        user: &U,
    ) -> laravel::Result<Option<String>> {
        let Some(given) = input::string(request, "recovery_code").filter(|code| !code.is_empty() && code != "0") else {
            return Ok(None);
        };

        Ok(user
            .recovery_codes()
            .await?
            .into_iter()
            .find(|code| bool::from(code.as_bytes().ct_eq(given.as_bytes()))))
    }
}

/// `TwoFactorAuthenticationController`: enabling and disabling two-factor authentication.
pub mod two_factor_authentication {
    use laravel::auth::Authenticated;
    use laravel::container::Inject;
    use laravel::http::{Request, Response};

    use super::respond;
    use crate::actions::{disable_two_factor_authentication, enable_two_factor_authentication};
    use crate::fortify::Fortify;
    use crate::input;
    use crate::state::{ResponseKind, State};
    use crate::two_factor::TwoFactorAuthenticatable;

    /// `POST /user/two-factor-authentication`: enables two-factor authentication, again when the
    /// `force` field is truthy (`store`). The `two-factor.enable` route.
    ///
    /// # Errors
    ///
    /// Fails when the user can't be saved.
    pub async fn store<U: TwoFactorAuthenticatable>(
        Authenticated(mut user): Authenticated<U>,
        state: Inject<State>,
        request: Request,
    ) -> laravel::Result<Response> {
        enable_two_factor_authentication(&mut user, input::boolean(&request, "force")).await?;

        if Fortify::confirms_two_factor_authentication()
            && user.two_factor_secret().is_some()
            && !user.two_factor_confirmed()
        {
            request.session()?.forget("two_factor_confirming_at");
        }

        respond(&state, ResponseKind::TwoFactorEnabled, &request)
    }

    /// `DELETE /user/two-factor-authentication`: disables two-factor authentication (`destroy`).
    /// The `two-factor.disable` route.
    ///
    /// # Errors
    ///
    /// Fails when the user can't be saved.
    pub async fn destroy<U: TwoFactorAuthenticatable>(
        Authenticated(mut user): Authenticated<U>,
        state: Inject<State>,
        request: Request,
    ) -> laravel::Result<Response> {
        disable_two_factor_authentication(&mut user).await?;

        respond(&state, ResponseKind::TwoFactorDisabled, &request)
    }
}

/// `TwoFactorQrCodeController`: the QR code of the user's secret.
pub mod two_factor_qr_code {
    use laravel::auth::Authenticated;
    use laravel::http::{IntoResponse, Json, Response};
    use serde_json::{Value, json};

    use crate::two_factor::TwoFactorAuthenticatable;

    /// `GET /user/two-factor-qr-code`: `{"svg": .., "url": ..}`, or `[]` without a secret
    /// (`show`). The `two-factor.qr-code` route.
    ///
    /// # Errors
    ///
    /// Fails when the secret can't be decrypted.
    pub async fn show<U: TwoFactorAuthenticatable>(Authenticated(user): Authenticated<U>) -> laravel::Result<Response> {
        if user.two_factor_secret().is_none() {
            return Ok(Json(Value::Array(Vec::new())).into_response());
        }

        Ok(Json(json!({
            "svg": user.two_factor_qr_code_svg().await?,
            "url": user.two_factor_qr_code_url().await?,
        }))
        .into_response())
    }
}

/// `TwoFactorSecretKeyController`: the user's secret key.
pub mod two_factor_secret_key {
    use laravel::auth::Authenticated;
    use laravel::http::{IntoResponse, Json, Response};
    use serde_json::json;

    use crate::fortify::Fortify;
    use crate::two_factor::TwoFactorAuthenticatable;

    /// `GET /user/two-factor-secret-key`: `{"secretKey": ..}`, or a `404` without a secret
    /// (`show`). The `two-factor.secret-key` route.
    ///
    /// # Errors
    ///
    /// Fails with a `404` without two-factor authentication.
    pub async fn show<U: TwoFactorAuthenticatable>(Authenticated(user): Authenticated<U>) -> laravel::Result<Response> {
        let Some(secret) = user.two_factor_secret() else {
            return Err(laravel::abort_with(
                404,
                "Two factor authentication has not been enabled.",
            ));
        };

        Ok(Json(json!({ "secretKey": Fortify::decrypt(&secret).await? })).into_response())
    }
}

/// `EmailVerificationPromptController`, `EmailVerificationNotificationController`, and
/// `VerifyEmailController`: email verification, for user types that derive `MustVerifyEmail`.
pub mod verification {
    use laravel::auth::{Authenticated, EmailVerification, MustVerifyEmail};
    use laravel::container::Inject;
    use laravel::http::{Request, Response, StatusCode};
    use laravel::mail::Address;

    use super::respond;
    use super::responses::{empty, redirect_as_intended};
    #[allow(
        deprecated,
        reason = "dispatched until applications move to the framework's `EmailVerified`"
    )]
    use crate::events::Verified;
    use crate::state::{ResponseKind, State, ViewKind};
    use crate::two_factor::TwoFactorAuthenticatable;

    /// `GET /email/verify`: the email verification prompt, or a redirect for a verified user
    /// (`EmailVerificationPromptController`). The `verification.notice` route.
    ///
    /// # Errors
    ///
    /// Fails when the application gave no email verification view.
    pub async fn notice<U: TwoFactorAuthenticatable + MustVerifyEmail>(
        Authenticated(user): Authenticated<U>,
        state: Inject<State>,
        request: Request,
    ) -> laravel::Result<Response> {
        if user.has_verified_email() {
            return Ok(redirect_as_intended(&request, "email-verification"));
        }

        super::views::render(&state, ViewKind::VerifyEmail, &request)
    }

    /// `GET /email/verify/{id}/{hash}`: verifies the email address from the signed link
    /// (`VerifyEmailController`). The `verification.verify` route.
    ///
    /// # Errors
    ///
    /// Fails with a `403` for an expired or tampered link, or one sent to another user or address.
    pub async fn verify<U: TwoFactorAuthenticatable + MustVerifyEmail>(
        Authenticated(user): Authenticated<U>,
        verification: EmailVerification<U>,
        state: Inject<State>,
        request: Request,
    ) -> laravel::Result<Response> {
        let was_verified = user.has_verified_email();
        // Laravel Rust's `verify` dispatches `laravel::auth::events::EmailVerified` when it marks
        // the address verified, as PHP Fortify fires `Verified`.
        let user = verification.verify().await?;

        if !was_verified {
            #[allow(deprecated, reason = "dispatched until applications move to `EmailVerified`")]
            Verified { user }.dispatch().await?;
        }

        respond(&state, ResponseKind::VerifyEmail, &request)
    }

    /// `POST /email/verification-notification`: sends a new verification link
    /// (`EmailVerificationNotificationController::store`). The `verification.send` route.
    ///
    /// # Errors
    ///
    /// Fails when the email can't be queued.
    pub async fn send<U>(
        Authenticated(user): Authenticated<U>,
        verification: EmailVerification<U>,
        state: Inject<State>,
        request: Request,
    ) -> laravel::Result<Response>
    where
        U: TwoFactorAuthenticatable + MustVerifyEmail,
        for<'a> &'a U: Into<Address>,
    {
        if user.has_verified_email() {
            return Ok(if request.wants_json() {
                empty(StatusCode::NO_CONTENT)
            } else {
                redirect_as_intended(&request, "email-verification")
            });
        }

        verification.send_link(&user).await?;

        respond(&state, ResponseKind::EmailVerificationNotificationSent, &request)
    }
}
