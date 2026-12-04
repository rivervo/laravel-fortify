#![allow(dead_code)]

use laravel::auth::{Authenticatable, MustVerifyEmail, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::{Password, PasswordHash};
use laravel::http::IntoResponse;
use laravel::mail::Address;
use laravel::model::{self, create, model, update};
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel_fortify::contracts::{
    CreatesNewUsers, ResetsUserPasswords, UpdatesUserPasswords, UpdatesUserProfileInformation,
};
use laravel_fortify::{Fortify, FortifyServiceProvider, TwoFactorAuthenticatable, TwoFactorAuthenticationProvider};

laravel::db::migrations!(pub(crate) fn test_migrations = "tests/database/migrations");

#[model]
#[derive(Authenticatable, MustVerifyEmail)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub email_verified_at: Option<Timestamp>,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    #[serde(skip)]
    pub two_factor_secret: Option<String>,
    #[serde(skip)]
    pub two_factor_recovery_codes: Option<String>,
    pub two_factor_confirmed_at: Option<Timestamp>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl TwoFactorAuthenticatable for User {}

impl laravel_fortify::PasskeyAuthenticatable for User {}

impl From<&User> for Address {
    fn from(user: &User) -> Self {
        Address::new(&user.email).with_name(&user.name)
    }
}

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

        create!(User {
            name: &input.name,
            email: &input.email,
            password: &input.password
        })
        .await
    }
}

#[laravel::input]
#[validate(authenticated, form = "updatePassword")]
struct UpdatePassword {
    #[validate(required, current_password)]
    current_password: Password,
    #[validate(required, password, confirmed)]
    password: Password,
}

pub struct UpdateUserPassword;

impl UpdatesUserPasswords<User> for UpdateUserPassword {
    async fn update(&self, user: &User, request: &Request) -> laravel::Result<()> {
        let input: UpdatePassword = request.validate().await?;
        let mut user = user.clone();

        update!(user {
            password: &input.password
        })
        .await
    }
}

#[laravel::input]
#[validate(anyone)]
struct ResetPassword {
    #[validate(required, password, confirmed)]
    password: Password,
}

pub struct ResetUserPassword;

impl ResetsUserPasswords<User> for ResetUserPassword {
    async fn reset(&self, user: &User, request: &Request) -> laravel::Result<()> {
        let input: ResetPassword = request.validate().await?;
        let mut user = user.clone();

        update!(user {
            password: &input.password
        })
        .await
    }
}

#[laravel::input]
#[validate(authenticated)]
struct ProfileInformation {
    #[validate(required, max_length(255))]
    name: String,
}

pub struct UpdateUserProfileInformation;

impl UpdatesUserProfileInformation<User> for UpdateUserProfileInformation {
    async fn update(&self, user: &User, request: &Request) -> laravel::Result<()> {
        let input: ProfileInformation = request.validate().await?;
        let mut user = user.clone();

        update!(user { name: &input.name }).await
    }
}

pub fn provider() -> FortifyServiceProvider<User> {
    FortifyServiceProvider::<User>::new()
        .create_users_using(CreateNewUser)
        .update_user_passwords_using(UpdateUserPassword)
        .reset_user_passwords_using(ResetUserPassword)
        .update_user_profile_information_using(UpdateUserProfileInformation)
        .must_verify_email()
        .login_view_using(|_| Ok("login page".into_response()))
        .register_view_using(|_| Ok("register page".into_response()))
        .request_password_reset_link_view_using(|_| Ok("forgot password page".into_response()))
        .reset_password_view_using(|request| {
            Ok(format!("reset password page {}", request.route("token").unwrap_or_default()).into_response())
        })
        .verify_email_view_using(|_| Ok("verify email page".into_response()))
        .confirm_password_view_using(|_| Ok("confirm password page".into_response()))
        .two_factor_challenge_view_using(|_| Ok("two factor challenge page".into_response()))
}

pub fn configure_with(provider: FortifyServiceProvider<User>) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DATABASE_URL", "sqlite::memory:"),
            ("APP_URL", "http://localhost"),
            ("APP_NAME", "Laravel"),
        ])
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_auth(|auth, config| {
            auth.session::<model::Users<User>>();
            laravel_fortify::pages::<User>(auth, config);
            laravel_fortify::verification_pages::<User>(auth, config);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/home", async || "home");
                route
                    .get("/me", async |user: Authenticated<User>| user.email.clone())
                    .middleware(laravel::auth::Authenticate);
            });
        })
        .with_migrations(test_migrations())
        .refresh_database()
}

pub fn configure() -> ApplicationBuilder {
    configure_with(provider())
}

pub fn create() -> Application {
    configure().create()
}

pub async fn create_user(email: &str) -> laravel::Result<User> {
    create!(User {
        name: "Taylor Otwell",
        email: email,
        password: "secret",
        email_verified_at: Some(laravel::now().timestamp()),
    })
    .await
}

pub async fn find(id: i64) -> laravel::Result<User> {
    Ok(User::find(id).await?.expect("the user"))
}

/// The current code of the user's secret.
pub async fn current_code(user: &User) -> laravel::Result<String> {
    let secret = Fortify::decrypt(user.two_factor_secret.as_deref().expect("a secret")).await?;

    Ok(
        TwoFactorAuthenticationProvider::code_at(&secret, TwoFactorAuthenticationProvider::timestamp())
            .expect("a code"),
    )
}
