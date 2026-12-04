//! Fortify's service provider: `FortifyServiceProvider`, and the `Fortify::*Using()` hooks.

use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use laravel::auth::{EmailVerification, MustVerifyEmail};
use laravel::axum::extract::FromRequestParts;
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::crypt::Encrypter;
use laravel::foundation::ServiceProvider;
use laravel::hash::Password;
use laravel::http::middleware::Throttle;
use laravel::http::{IntoMiddleware, MiddlewareGroup, Request, Response};
use laravel::mail::Address;
use laravel::routing::Router;

use crate::config::FortifyConfig;
use crate::contracts::{
    self, CreatesNewUsers, PasswordAction, ProfileAction, ResetAction, ResetsUserPasswords, UpdatesUserPasswords,
    UpdatesUserProfileInformation,
};
use crate::features::Features;
use crate::hooks::{Hooks, LoginStep, SendLink, Verification};
use crate::routes::{self, RouteSetup};
use crate::state::{ResponseContext, ResponseKind, State, ViewKind, ViewSpec};
use crate::two_factor::TwoFactorAuthenticatable;

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers Fortify's configuration, migration, and routes, and holds the application's
/// customizations: PHP's `FortifyServiceProvider` and the `Fortify::*()` calls of the published
/// `App\Providers\FortifyServiceProvider`.
///
/// ```ignore
/// use laravel_fortify::FortifyServiceProvider;
///
/// Application::configure()
///     .with_providers(|providers| {
///         providers.add(
///             FortifyServiceProvider::<User>::new()
///                 .create_users_using(CreateNewUser)
///                 .update_user_profile_information_using(UpdateUserProfileInformation)
///                 .update_user_passwords_using(UpdateUserPassword)
///                 .reset_user_passwords_using(ResetUserPassword)
///                 .login_view("auth.login")
///                 .register_view("auth.register"),
///         );
///     })
/// ```
pub struct FortifyServiceProvider<U: TwoFactorAuthenticatable> {
    state: State,
    hooks: Hooks<U>,
    registers_routes: bool,
    registers_migrations: bool,
    middleware: MiddlewareGroup,
    auth_middleware: MiddlewareGroup,
    passkeys: Option<crate::passkeys::PasskeySetup>,
    user: PhantomData<fn() -> U>,
}

impl<U: TwoFactorAuthenticatable> fmt::Debug for FortifyServiceProvider<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FortifyServiceProvider")
            .field("state", &self.state)
            .field("hooks", &self.hooks)
            .field("registers_routes", &self.registers_routes)
            .finish_non_exhaustive()
    }
}

impl<U> Default for FortifyServiceProvider<U>
where
    U: TwoFactorAuthenticatable,
    for<'a> &'a U: Into<Address>,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<U> FortifyServiceProvider<U>
where
    U: TwoFactorAuthenticatable,
    for<'a> &'a U: Into<Address>,
{
    /// The provider for the user type `U`, which the application's session guard logs in.
    pub fn new() -> Self {
        let mut state = State::new();
        state.has_challenged_user = Some(crate::http::two_factor_authenticated_session::has_challenged_user::<U>);

        Self {
            state,
            hooks: Hooks::new(),
            registers_routes: true,
            registers_migrations: true,
            middleware: MiddlewareGroup::new(),
            auth_middleware: MiddlewareGroup::new().with(laravel::auth::Authenticate),
            passkeys: None,
            user: PhantomData,
        }
    }

    // --- Views ------------------------------------------------------------------------------------

    fn view(mut self, kind: ViewKind, view: ViewSpec) -> Self {
        self.state.views.insert(kind, view);
        self
    }

    fn view_using<F>(self, kind: ViewKind, render: F) -> Self
    where
        F: Fn(&Request) -> laravel::Result<Response> + Send + Sync + 'static,
    {
        self.view(kind, ViewSpec::Using(Arc::new(render)))
    }

    /// The login view: `Fortify::loginView('auth.login')`.
    #[must_use]
    pub fn login_view(self, view: impl Into<String>) -> Self {
        self.view(ViewKind::Login, ViewSpec::Name(view.into()))
    }

    /// Renders the login page with a closure: `Fortify::loginView(fn ($request) => ..)`.
    #[must_use]
    pub fn login_view_using<F>(self, render: F) -> Self
    where
        F: Fn(&Request) -> laravel::Result<Response> + Send + Sync + 'static,
    {
        self.view_using(ViewKind::Login, render)
    }

    /// The two-factor challenge view: `Fortify::twoFactorChallengeView()`.
    #[must_use]
    pub fn two_factor_challenge_view(self, view: impl Into<String>) -> Self {
        self.view(ViewKind::TwoFactorChallenge, ViewSpec::Name(view.into()))
    }

    /// Renders the two-factor challenge with a closure.
    #[must_use]
    pub fn two_factor_challenge_view_using<F>(self, render: F) -> Self
    where
        F: Fn(&Request) -> laravel::Result<Response> + Send + Sync + 'static,
    {
        self.view_using(ViewKind::TwoFactorChallenge, render)
    }

    /// The registration view: `Fortify::registerView()`.
    #[must_use]
    pub fn register_view(self, view: impl Into<String>) -> Self {
        self.view(ViewKind::Register, ViewSpec::Name(view.into()))
    }

    /// Renders the registration page with a closure.
    #[must_use]
    pub fn register_view_using<F>(self, render: F) -> Self
    where
        F: Fn(&Request) -> laravel::Result<Response> + Send + Sync + 'static,
    {
        self.view_using(ViewKind::Register, render)
    }

    /// The forgot password view: `Fortify::requestPasswordResetLinkView()`.
    #[must_use]
    pub fn request_password_reset_link_view(self, view: impl Into<String>) -> Self {
        self.view(ViewKind::RequestPasswordResetLink, ViewSpec::Name(view.into()))
    }

    /// Renders the forgot password page with a closure.
    #[must_use]
    pub fn request_password_reset_link_view_using<F>(self, render: F) -> Self
    where
        F: Fn(&Request) -> laravel::Result<Response> + Send + Sync + 'static,
    {
        self.view_using(ViewKind::RequestPasswordResetLink, render)
    }

    /// The reset password view: `Fortify::resetPasswordView()`.
    #[must_use]
    pub fn reset_password_view(self, view: impl Into<String>) -> Self {
        self.view(ViewKind::ResetPassword, ViewSpec::Name(view.into()))
    }

    /// Renders the reset password page with a closure.
    #[must_use]
    pub fn reset_password_view_using<F>(self, render: F) -> Self
    where
        F: Fn(&Request) -> laravel::Result<Response> + Send + Sync + 'static,
    {
        self.view_using(ViewKind::ResetPassword, render)
    }

    /// The email verification prompt: `Fortify::verifyEmailView()`.
    #[must_use]
    pub fn verify_email_view(self, view: impl Into<String>) -> Self {
        self.view(ViewKind::VerifyEmail, ViewSpec::Name(view.into()))
    }

    /// Renders the email verification prompt with a closure.
    #[must_use]
    pub fn verify_email_view_using<F>(self, render: F) -> Self
    where
        F: Fn(&Request) -> laravel::Result<Response> + Send + Sync + 'static,
    {
        self.view_using(ViewKind::VerifyEmail, render)
    }

    /// The password confirmation view: `Fortify::confirmPasswordView()`.
    #[must_use]
    pub fn confirm_password_view(self, view: impl Into<String>) -> Self {
        self.view(ViewKind::ConfirmPassword, ViewSpec::Name(view.into()))
    }

    /// Renders the password confirmation page with a closure.
    #[must_use]
    pub fn confirm_password_view_using<F>(self, render: F) -> Self
    where
        F: Fn(&Request) -> laravel::Result<Response> + Send + Sync + 'static,
    {
        self.view_using(ViewKind::ConfirmPassword, render)
    }

    /// Every view, by its conventional name under `prefix`: `Fortify::viewPrefix()`, such as
    /// `auth.` for `auth.login`, `auth.register`, and so on.
    #[must_use]
    pub fn view_prefix(self, prefix: &str) -> Self {
        self.login_view(format!("{prefix}login"))
            .two_factor_challenge_view(format!("{prefix}two-factor-challenge"))
            .register_view(format!("{prefix}register"))
            .request_password_reset_link_view(format!("{prefix}forgot-password"))
            .reset_password_view(format!("{prefix}reset-password"))
            .verify_email_view(format!("{prefix}verify-email"))
            .confirm_password_view(format!("{prefix}confirm-password"))
    }

    /// Every view, under a view namespace: `Fortify::viewNamespace()`.
    #[must_use]
    pub fn view_namespace(self, namespace: &str) -> Self {
        self.view_prefix(&format!("{namespace}::"))
    }

    // --- Actions ----------------------------------------------------------------------------------

    /// The action that creates new users: `Fortify::createUsersUsing()`.
    #[must_use]
    pub fn create_users_using(mut self, action: impl CreatesNewUsers<U>) -> Self {
        self.hooks.creates_new_users = Some(Arc::new(action));
        self
    }

    /// The action that updates profile information: `Fortify::updateUserProfileInformationUsing()`.
    #[must_use]
    pub fn update_user_profile_information_using(mut self, action: impl UpdatesUserProfileInformation<U>) -> Self {
        self.hooks.updates_user_profile_information = Some(Arc::new(ProfileAction(action)));
        self
    }

    /// The action that updates passwords: `Fortify::updateUserPasswordsUsing()`.
    #[must_use]
    pub fn update_user_passwords_using(mut self, action: impl UpdatesUserPasswords<U>) -> Self {
        self.hooks.updates_user_passwords = Some(Arc::new(PasswordAction(action)));
        self
    }

    /// The action that resets forgotten passwords: `Fortify::resetUserPasswordsUsing()`.
    #[must_use]
    pub fn reset_user_passwords_using(mut self, action: impl ResetsUserPasswords<U>) -> Self {
        self.hooks.resets_user_passwords = Some(Arc::new(ResetAction(action)));
        self
    }

    // --- Authentication -----------------------------------------------------------------------------

    /// Validates login credentials with `authenticate`, which returns the user or `None`:
    /// `Fortify::authenticateUsing()`. Read the input before the future, which can't borrow the
    /// request:
    ///
    /// ```ignore
    /// .authenticate_using(|request| {
    ///     let email = laravel_fortify::input::string(request, "email").unwrap_or_default();
    ///     let password = Password::from(laravel_fortify::input::string(request, "password").unwrap_or_default());
    ///     async move {
    ///         let Some(user) = User::first_where(User::email.eq(email)).await? else { return Ok(None) };
    ///         Ok(laravel::hash::check(&password, &user.password).await.then_some(user))
    ///     }
    /// })
    /// ```
    #[must_use]
    pub fn authenticate_using<F, Fut>(mut self, authenticate: F) -> Self
    where
        F: Fn(&Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<Option<U>>> + Send + 'static,
    {
        self.hooks.authenticate_using = Some(Arc::new(move |request| Box::pin(authenticate(request))));
        self
    }

    /// Builds the login pipeline for each request: `Fortify::authenticateThrough()`.
    #[must_use]
    pub fn authenticate_through<F>(mut self, through: F) -> Self
    where
        F: Fn(&Request) -> Vec<Arc<dyn LoginStep<U>>> + Send + Sync + 'static,
    {
        self.hooks.authenticate_through = Some(Arc::new(through));
        self
    }

    /// The same as [`authenticate_through`](Self::authenticate_through): `Fortify::loginThrough()`.
    #[must_use]
    pub fn login_through<F>(self, through: F) -> Self
    where
        F: Fn(&Request) -> Vec<Arc<dyn LoginStep<U>>> + Send + Sync + 'static,
    {
        self.authenticate_through(through)
    }

    /// The pipe that sends users with two-factor authentication to the challenge:
    /// `Fortify::redirectUserForTwoFactorAuthenticationUsing()`.
    #[must_use]
    pub fn redirect_user_for_two_factor_authentication_using(mut self, step: impl LoginStep<U>) -> Self {
        self.hooks.redirect_if_two_factor_authenticatable = Arc::new(step);
        self
    }

    /// Confirms passwords with `confirm`, which receives the user and the password given:
    /// `Fortify::confirmPasswordsUsing()`.
    #[must_use]
    pub fn confirm_passwords_using<F, Fut>(mut self, confirm: F) -> Self
    where
        F: Fn(U, Option<Password>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<bool>> + Send + 'static,
    {
        self.hooks.confirm_passwords_using = Some(Arc::new(move |user, password| Box::pin(confirm(user, password))));
        self
    }

    /// Enables email verification for `U`, which derives `MustVerifyEmail`: the equivalent of the
    /// PHP model implementing `MustVerifyEmail`. It registers the email verification routes (when
    /// the feature is enabled) and sends new users a verification link, as Laravel does on
    /// `Registered`.
    #[must_use]
    pub fn must_verify_email(mut self) -> Self
    where
        U: MustVerifyEmail,
    {
        self.hooks.verification = Some(Verification {
            routes: routes::verification_routes::<U>,
            sender: verification_sender::<U>,
        });
        self
    }

    // --- Two-factor authentication ------------------------------------------------------------------

    /// Generates recovery codes with `generate`: `Fortify::generateRecoveryCodesUsing()`.
    #[must_use]
    pub fn generate_recovery_codes_using(mut self, generate: impl Fn() -> String + Send + Sync + 'static) -> Self {
        self.state.recovery_code_generator = Some(Arc::new(generate));
        self
    }

    /// Encrypts the two-factor columns with `encrypter` instead of the application's:
    /// `Fortify::encryptUsing()`.
    #[must_use]
    pub fn encrypt_using(mut self, encrypter: Encrypter) -> Self {
        self.state.encrypter = Some(encrypter);
        self
    }

    /// Replaces the TOTP provider: binding `Contracts\TwoFactorAuthenticationProvider`.
    #[must_use]
    pub fn two_factor_authentication_provider(
        mut self,
        provider: impl contracts::TwoFactorAuthenticationProvider,
    ) -> Self {
        self.state.two_factor_provider = Arc::new(provider);
        self
    }

    // --- Responses, limiters, and routes ------------------------------------------------------------

    /// Replaces one of Fortify's responses, as binding your own class to a response contract does.
    #[must_use]
    pub fn respond_with<F>(mut self, kind: ResponseKind, respond: F) -> Self
    where
        F: Fn(&Request, &ResponseContext) -> laravel::Result<Response> + Send + Sync + 'static,
    {
        self.state.responses.insert(kind, Arc::new(respond));
        self
    }

    /// Registers a named rate limiter that `fortify.limiters` can name:
    /// `RateLimiter::for($name, fn ($request) => Limit::perMinute(5)->by(..))`.
    ///
    /// ```ignore
    /// .limiter("login", |request| {
    ///     Throttle::per_minute(5).by(LoginRateLimiter::throttle_key(request))
    /// })
    /// ```
    #[must_use]
    pub fn limiter<F>(mut self, name: impl Into<String>, limiter: F) -> Self
    where
        F: Fn(&Request) -> Throttle + Send + Sync + 'static,
    {
        self.state.limiters.insert(name.into(), Arc::new(limiter));
        self
    }

    /// Adds middleware to every Fortify route: the entries of `fortify.middleware` after `web`.
    #[must_use]
    pub fn middleware(mut self, middleware: impl IntoMiddleware) -> Self {
        self.middleware.append(middleware);
        self
    }

    /// Replaces the middleware of the routes for logged-in users: `fortify.auth_middleware`,
    /// `Authenticate` by default.
    #[must_use]
    pub fn auth_middleware(mut self, middleware: impl IntoMiddleware) -> Self {
        self.auth_middleware = middleware.into_group();
        self
    }

    /// Turns on passkeys for the user type, with its passkeys provider (where
    /// `authorize_login_using` goes): Fortify's integration of `laravel/passkeys`. Fortify
    /// registers the passkey routes when [`Feature::Passkeys`](crate::Feature::Passkeys) is on,
    /// the passkeys migration and services, and configures the passkeys package from
    /// `fortify.passkeys`, `fortify.guard`, the login redirect and `fortify.limiters.passkeys`.
    ///
    /// ```ignore
    /// FortifyServiceProvider::<User>::new().passkeys(laravel_passkey::PasskeysServiceProvider::new())
    /// ```
    #[must_use]
    pub fn passkeys(mut self, passkeys: laravel_passkey::PasskeysServiceProvider<U>) -> Self
    where
        U: laravel_passkey::PasskeyAuthenticatable,
    {
        self.passkeys = Some(crate::passkeys::PasskeySetup::new(passkeys));
        self
    }

    /// Doesn't register Fortify's routes: `Fortify::ignoreRoutes()`.
    #[must_use]
    pub const fn ignore_routes(mut self) -> Self {
        self.registers_routes = false;
        self
    }

    /// Doesn't register Fortify's migration, for an application that adds the two-factor columns
    /// in a migration of its own.
    #[must_use]
    pub const fn ignore_migrations(mut self) -> Self {
        self.registers_migrations = false;
        self
    }
}

/// Prepares to send a verification link: builds `EmailVerification<U>` from the request.
fn verification_sender<U>(
    parts: &mut laravel::axum::http::request::Parts,
) -> contracts::BoxFuture<'_, laravel::Result<SendLink<U>>>
where
    U: TwoFactorAuthenticatable + MustVerifyEmail,
    for<'a> &'a U: Into<Address>,
{
    Box::pin(async move {
        let verification = EmailVerification::<U>::from_request_parts(parts, &()).await?;
        let send: SendLink<U> = Box::new(move |user: U| Box::pin(async move { verification.send_link(&user).await }));

        Ok(send)
    })
}

impl<U> ServiceProvider for FortifyServiceProvider<U>
where
    U: TwoFactorAuthenticatable,
    for<'a> &'a U: Into<Address>,
{
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
        if let Some(passkeys) = &self.passkeys {
            (passkeys.config)(config, env);
        }
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(self.state.clone());
        app.instance(self.hooks.clone());
        if let Some(passkeys) = &self.passkeys {
            (passkeys.register)(app);
        }

        if self.registers_migrations {
            app.migrations().add(migrations());
        }

        if !self.registers_routes {
            return;
        }

        let config = app.config().section::<FortifyConfig>().clone();
        let setup = RouteSetup {
            config: config.clone(),
            auth: self.auth_middleware.clone(),
            limiters: self.state.limiters.clone(),
        };
        let middleware = self.middleware.clone();
        let verification_routes = self.hooks.verification.map(|verification| verification.routes);
        let passkey_routes = self.passkeys.as_ref().map(|passkeys| passkeys.routes);

        app.routing().web(move |route: &mut Router| {
            let prefix = format!("/{}", config.prefix.trim_matches('/'));
            let mut group = route.middleware(middleware);
            if prefix != "/" {
                group = group.prefix(&prefix);
            }
            if let Some(domain) = &config.domain {
                group = group.domain(domain);
            }
            group.group(|route| routes::register::<U>(route, &setup, verification_routes, passkey_routes));
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<FortifyConfig>().clone();

        if config.guard != "web" {
            return Err(crate::errors::fail(format!(
                "fortify.guard is `{}`, but Laravel Rust has one session guard, `web`",
                config.guard
            )));
        }
        if config.passwords != "users" {
            return Err(crate::errors::fail(format!(
                "fortify.passwords is `{}`, but Laravel Rust has one password broker, `users`",
                config.passwords
            )));
        }
        if config.username != U::LOGIN_FIELD && self.hooks.authenticate_using.is_none() {
            return Err(crate::errors::fail(format!(
                "fortify.username is `{}`, but `{}` logs in by `{}`: mark that field `#[auth(username)]`",
                config.username,
                std::any::type_name::<U>(),
                U::LOGIN_FIELD
            )));
        }
        if Features::enabled_in(&config, Features::EMAIL_VERIFICATION) && self.hooks.verification.is_none() {
            return Err(crate::errors::fail(
                "the email-verification feature needs a user type that derives `MustVerifyEmail`: call \
                 `FortifyServiceProvider::must_verify_email()`, or remove `Feature::EmailVerification`",
            ));
        }

        if Features::enabled_in(&config, Features::TWO_FACTOR_AUTHENTICATION) {
            crate::two_factor::ensure_two_factor_columns::<U>()?;
        }

        if Features::enabled_in(&config, Features::PASSKEYS)
            && self.passkeys.is_some()
            && !crate::passkeys::in_sync(app.config())
        {
            return Err(crate::errors::fail(
                "fortify.passkeys was changed after Fortify configured the passkeys package: change \
                 `laravel_passkey::PasskeysConfig` in `with_config` instead (the same fields)",
            ));
        }

        let setup = RouteSetup {
            config: config.clone(),
            auth: self.auth_middleware.clone(),
            limiters: self.state.limiters.clone(),
        };
        let limiters = &config.limiters;
        for limiter in [
            &limiters.login,
            &limiters.two_factor,
            &limiters.verification,
            &limiters.passkeys,
        ]
        .into_iter()
        .flatten()
        {
            setup.throttle(limiter)?;
        }

        Ok(())
    }
}

/// Marks Fortify's pages for Laravel's authentication: the login page (where `Authenticate` sends
/// guests) and the reset password page (which reset emails link to), when Fortify registers their
/// views. Call it in `with_auth`, as PHP's `route('login')` and `route('password.reset')` find
/// Fortify's routes by name.
///
/// ```ignore
/// .with_auth(|auth, config| {
///     auth.session::<model::Users<User>>();
///     laravel_fortify::pages::<User>(auth, config);
/// })
/// ```
pub fn pages<U: TwoFactorAuthenticatable>(auth: &mut laravel::auth::AuthConfig, config: &Config) {
    let fortify = config.section::<FortifyConfig>();

    if !fortify.views {
        return;
    }

    auth.__page(
        laravel::auth::__PageKind::Login,
        crate::http::authenticated_session::create,
        concat!(file!(), ":", line!()),
    );
    if Features::enabled_in(fortify, Features::RESET_PASSWORDS) {
        auth.__page(
            laravel::auth::__PageKind::ResetPassword,
            crate::http::new_password::create,
            concat!(file!(), ":", line!()),
        );
    }
}

/// Marks Fortify's email verification pages: the verification notice (where
/// `RequireVerifiedEmail` sends unverified users) and the route that verification emails link to.
/// Call it in `with_auth` with [`pages`] when `U` derives `MustVerifyEmail`.
pub fn verification_pages<U>(auth: &mut laravel::auth::AuthConfig, config: &Config)
where
    U: TwoFactorAuthenticatable + MustVerifyEmail,
    for<'a> &'a U: Into<Address>,
{
    let fortify = config.section::<FortifyConfig>();

    if !Features::enabled_in(fortify, Features::EMAIL_VERIFICATION) {
        return;
    }

    if fortify.views {
        auth.__page(
            laravel::auth::__PageKind::VerificationNotice,
            crate::http::verification::notice::<U>,
            concat!(file!(), ":", line!()),
        );
    }
    auth.__page(
        laravel::auth::__PageKind::VerifyEmail,
        crate::http::verification::verify::<U>,
        concat!(file!(), ":", line!()),
    );
}
