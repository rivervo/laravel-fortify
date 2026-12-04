//! A user model without the two-factor fields: Fortify can't read the secret, so it must refuse
//! loudly instead of reporting two-factor authentication as enabled without asking for codes.

use laravel::auth::{Authenticatable, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::http::IntoResponse;
use laravel::mail::Address;
use laravel::model::{self, create, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_fortify::{Feature, FortifyConfig, FortifyServiceProvider, TwoFactorAuthenticatable, actions};

laravel::db::migrations!(fn test_migrations = "tests/database/migrations");

/// A user like the README's before 0.2.1: no `two_factor_*` fields.
#[model(table = "users")]
#[derive(Authenticatable)]
pub struct PlainUser {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub email_verified_at: Option<Timestamp>,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl TwoFactorAuthenticatable for PlainUser {}

impl From<&PlainUser> for Address {
    fn from(user: &PlainUser) -> Self {
        Address::new(&user.email).with_name(&user.name)
    }
}

fn configure(features: Vec<Feature>) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DATABASE_URL", "sqlite::memory:"),
            ("APP_URL", "http://localhost"),
            ("APP_NAME", "Laravel"),
        ])
        .with_providers(|providers| {
            providers.add(
                FortifyServiceProvider::<PlainUser>::new()
                    .login_view_using(|_| Ok("login page".into_response()))
                    .two_factor_challenge_view_using(|_| Ok("two factor challenge page".into_response())),
            );
        })
        .with_config(move |config, _| {
            config.section_mut::<FortifyConfig>().features = features.clone();
        })
        .with_auth(|auth, config| {
            auth.session::<model::Users<PlainUser>>();
            laravel_fortify::pages::<PlainUser>(auth, config);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/home", async || "home");
            });
        })
        .with_migrations(test_migrations())
        .refresh_database()
}

fn without_two_factor() -> Application {
    configure(vec![Feature::Registration]).create()
}

#[laravel::test]
async fn the_provider_refuses_to_boot_when_the_model_has_no_two_factor_fields() {
    let error = configure(vec![Feature::TwoFactorAuthentication(Default::default())])
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string();

    assert!(error.contains("PlainUser"), "{error}");
    assert!(
        error.contains("`two_factor_secret`, `two_factor_recovery_codes`, `two_factor_confirmed_at`"),
        "{error}"
    );
    assert!(error.contains("Feature::TwoFactorAuthentication"), "{error}");
}

#[laravel::test]
async fn the_default_features_refuse_a_model_without_two_factor_fields() {
    // (Without email verification, which needs `MustVerifyEmail` and is checked first...)
    let features = Feature::defaults()
        .into_iter()
        .filter(|feature| !matches!(feature, Feature::EmailVerification))
        .collect();
    let error = configure(features)
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string();

    assert!(error.contains("two-factor authentication needs"), "{error}");
}

#[laravel::test(app = without_two_factor)]
async fn without_the_feature_the_model_needs_no_two_factor_fields(app: Application) -> laravel::Result<()> {
    let mut user = create!(PlainUser {
        name: "Taylor Otwell",
        email: "taylor@laravel.com",
        password: "secret",
    })
    .await?;

    app.post("/login")
        .json(serde_json::json!({"email": "taylor@laravel.com", "password": "secret"}))
        .await
        .assert_ok()
        .assert_json_path("two_factor", false);

    // Calling the actions directly fails instead of writing a secret nobody reads...
    let error = actions::enable_two_factor_authentication(&mut user, false)
        .await
        .expect_err("enabling should fail")
        .to_string();
    assert!(error.contains("two-factor authentication needs"), "{error}");

    let secret: Option<String> = laravel::db::table("users").value("two_factor_secret").await?;
    assert_eq!(secret, None);

    Ok(())
}
