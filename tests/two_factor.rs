mod common;

use common::{create_user, current_code, find};
use laravel::testing::prelude::*;
use laravel_fortify::events::{
    RecoveryCodeReplaced, TwoFactorAuthenticationChallenged, TwoFactorAuthenticationDisabled,
    TwoFactorAuthenticationEnabled,
};
use laravel_fortify::{Feature, FortifyConfig, TwoFactorAuthenticatable, TwoFactorOptions};

#[laravel::test(app = common::create)]
async fn two_factor_authentication_can_be_enabled_and_disabled(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake()
        .only::<TwoFactorAuthenticationEnabled<common::User>>()
        .only::<TwoFactorAuthenticationDisabled<common::User>>();
    let user = create_user("taylor@laravel.com").await?;

    app.get("/user/two-factor-qr-code")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_exact_json(serde_json::json!([]));

    app.post("/user/two-factor-authentication")
        .acting_as(&user)
        .json(serde_json::json!({}))
        .await
        .assert_ok();

    let user = find(user.id).await?;
    assert!(user.two_factor_secret.is_some());
    assert!(user.has_enabled_two_factor_authentication());
    assert_eq!(user.recovery_codes().await?.len(), 8);
    events.assert_dispatched::<TwoFactorAuthenticationEnabled<common::User>>();

    let qr = app.get("/user/two-factor-qr-code").acting_as(&user).await;
    qr.assert_ok();
    assert!(qr.json()["svg"].as_str().unwrap_or_default().starts_with("<svg"));
    assert!(
        qr.json()["url"]
            .as_str()
            .unwrap_or_default()
            .starts_with("otpauth://totp/Laravel:taylor%40laravel.com?secret=")
    );

    let secret = app.get("/user/two-factor-secret-key").acting_as(&user).await;
    secret.assert_ok();
    assert_eq!(secret.json()["secretKey"].as_str().map(str::len), Some(16));

    let codes = app.get("/user/two-factor-recovery-codes").acting_as(&user).await;
    codes.assert_ok();
    assert_eq!(codes.json().as_array().map(Vec::len), Some(8));

    app.post("/user/two-factor-recovery-codes")
        .acting_as(&user)
        .json(serde_json::json!({}))
        .await
        .assert_ok();
    assert_ne!(
        find(user.id).await?.recovery_codes().await?,
        user.recovery_codes().await?
    );

    app.delete("/user/two-factor-authentication")
        .acting_as(&user)
        .json(serde_json::json!({}))
        .await
        .assert_ok();
    let user = find(user.id).await?;
    assert!(user.two_factor_secret.is_none());
    assert!(user.two_factor_recovery_codes.is_none());
    events.assert_dispatched::<TwoFactorAuthenticationDisabled<common::User>>();

    app.get("/user/two-factor-secret-key")
        .acting_as(&user)
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_with_two_factor_are_challenged(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake().only::<TwoFactorAuthenticationChallenged<common::User>>();
    let mut user = create_user("taylor@laravel.com").await?;
    laravel_fortify::actions::enable_two_factor_authentication(&mut user, false).await?;

    let login = app
        .post("/login")
        .form([
            ("email", "taylor@laravel.com"),
            ("password", "secret"),
            ("remember", "on"),
        ])
        .await;
    login.assert_redirect_to("/two-factor-challenge").assert_guest();
    events.assert_dispatched::<TwoFactorAuthenticationChallenged<common::User>>();

    app.get("/two-factor-challenge")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_see("two factor challenge page");

    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .json(serde_json::json!({ "code": "000000x" }))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors.code.0",
            "The provided two factor authentication code was invalid.",
        );

    let response = app
        .post("/two-factor-challenge")
        .with_cookies_from(&login)
        .form([("code", current_code(&user).await?)])
        .await;
    response.assert_redirect_to("/home").assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_challenge_redirects_to_login_without_a_challenged_user(app: Application) {
    app.get("/two-factor-challenge")
        .await
        .assert_redirect_to("http://localhost/login");
}

#[laravel::test(app = common::create)]
async fn recovery_codes_log_users_in_once(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake().only::<RecoveryCodeReplaced<common::User>>();
    let mut user = create_user("taylor@laravel.com").await?;
    laravel_fortify::actions::enable_two_factor_authentication(&mut user, false).await?;
    let code = user.recovery_codes().await?[0].clone();

    let login = app
        .post("/login")
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
        .await;
    login.assert_ok().assert_json_path("two_factor", true);

    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .json(serde_json::json!({ "recovery_code": "missing-code" }))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors.recovery_code.0",
            "The provided two factor recovery code was invalid.",
        );

    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .json(serde_json::json!({ "recovery_code": code }))
        .await
        .assert_no_content()
        .assert_authenticated_as(&user);

    let codes = find(user.id).await?.recovery_codes().await?;
    assert!(!codes.contains(&code));
    assert_eq!(codes.len(), 8);
    events.assert_dispatched::<RecoveryCodeReplaced<common::User>>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn codes_cannot_be_reused(app: Application) -> laravel::Result<()> {
    let mut user = create_user("taylor@laravel.com").await?;
    laravel_fortify::actions::enable_two_factor_authentication(&mut user, false).await?;
    let code = current_code(&user).await?;

    for expected in [204, 422] {
        let login = app
            .post("/login")
            .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
            .await;
        app.post("/two-factor-challenge")
            .with_cookies_from(&login)
            .json(serde_json::json!({ "code": code }))
            .await
            .assert_status(expected);
    }

    Ok(())
}

fn confirming() -> Application {
    common::configure()
        .with_config(|config, _| {
            config.section_mut::<FortifyConfig>().features = vec![
                Feature::Registration,
                Feature::EmailVerification,
                Feature::TwoFactorAuthentication(TwoFactorOptions::new().confirm(true).confirm_password(true)),
            ];
        })
        .create()
}

#[laravel::test(app = confirming)]
async fn two_factor_must_be_confirmed_when_configured(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    // The management routes require a recent password confirmation...
    app.post("/user/two-factor-authentication")
        .acting_as(&user)
        .json(serde_json::json!({}))
        .await
        .assert_status(423);

    let confirmed = app
        .post("/user/confirm-password")
        .acting_as(&user)
        .json(serde_json::json!({ "password": "secret" }))
        .await;
    confirmed.assert_status(201);

    let enabled = app
        .post("/user/two-factor-authentication")
        .acting_as(&user)
        .with_cookies_from(&confirmed)
        .json(serde_json::json!({}))
        .await;
    enabled.assert_ok();
    let user = find(user.id).await?;
    assert!(!user.has_enabled_two_factor_authentication());

    // Unconfirmed two-factor authentication doesn't challenge the login...
    app.post("/login")
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
        .await
        .assert_ok()
        .assert_json_path("two_factor", false);

    app.post("/user/confirmed-two-factor-authentication")
        .acting_as(&user)
        .with_cookies_from(&enabled)
        .json(serde_json::json!({ "code": "123456x" }))
        .await
        .assert_status(422);

    app.post("/user/confirmed-two-factor-authentication")
        .acting_as(&user)
        .with_cookies_from(&enabled)
        .json(serde_json::json!({ "code": current_code(&user).await? }))
        .await
        .assert_ok();
    assert!(find(user.id).await?.has_enabled_two_factor_authentication());

    app.post("/login")
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
        .await
        .assert_ok()
        .assert_json_path("two_factor", true);

    Ok(())
}

fn confirming_with_state_route() -> Application {
    common::configure()
        .with_config(|config, _| {
            config.section_mut::<FortifyConfig>().features = vec![
                Feature::EmailVerification,
                Feature::TwoFactorAuthentication(TwoFactorOptions::new().confirm(true)),
            ];
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .get(
                        "/two-factor-state",
                        async |user: Authenticated<common::User>, request: Request| {
                            let mut user: common::User = (*user).clone();
                            laravel_fortify::ensure_two_factor_state_is_valid(&request, &mut user).await?;
                            laravel::Result::<&str>::Ok(if user.two_factor_secret().is_some() {
                                "kept"
                            } else {
                                "disabled"
                            })
                        },
                    )
                    .middleware(laravel::auth::Authenticate);
            });
        })
        .create()
}

#[laravel::test(app = confirming_with_state_route)]
async fn an_unconfirmed_setup_is_disabled_when_the_user_comes_back(app: Application) -> laravel::Result<()> {
    let mut user = create_user("taylor@laravel.com").await?;
    laravel_fortify::actions::enable_two_factor_authentication(&mut user, false).await?;
    let user = find(user.id).await?;

    // The setup began earlier and the user didn't confirm it: it is disabled...
    app.get("/two-factor-state")
        .acting_as(&user)
        .with_session(serde_json::json!({ "two_factor_empty_at": 1, "two_factor_confirming_at": 1 }))
        .await
        .assert_ok()
        .assert_see("disabled");
    assert!(find(user.id).await?.two_factor_secret().is_none());

    // ...but a failed confirmation (the old `code` input) keeps it.
    let mut user = find(user.id).await?;
    laravel_fortify::actions::enable_two_factor_authentication(&mut user, false).await?;
    let user = find(user.id).await?;
    app.get("/two-factor-state")
        .acting_as(&user)
        .with_session(serde_json::json!({
            "two_factor_empty_at": 1,
            "two_factor_confirming_at": 1,
            "_old_input": { "code": "123456" },
        }))
        .await
        .assert_ok()
        .assert_see("kept");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_challenge_is_throttled_without_a_two_factor_limiter(app: Application) -> laravel::Result<()> {
    let mut user = create_user("taylor@laravel.com").await?;
    laravel_fortify::actions::enable_two_factor_authentication(&mut user, false).await?;

    let login = app
        .post("/login")
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
        .await;
    login.assert_ok().assert_json_path("two_factor", true);

    for _ in 0..5 {
        app.post("/two-factor-challenge")
            .with_cookies_from(&login)
            .json(serde_json::json!({ "code": "000000" }))
            .await
            .assert_status(422);
    }

    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .json(serde_json::json!({ "code": current_code(&user).await? }))
        .await
        .assert_status(429);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_of_the_next_step_works_once(_app: Application) -> laravel::Result<()> {
    use laravel_fortify::contracts::TwoFactorAuthenticationProvider as _;

    let secret = laravel_fortify::TwoFactorAuthenticationProvider::new().generate_secret_key(16);
    let next = laravel_fortify::TwoFactorAuthenticationProvider::code_at(
        &secret,
        laravel_fortify::TwoFactorAuthenticationProvider::timestamp() + 1,
    )
    .expect("a code");
    let provider = laravel_fortify::TwoFactorAuthenticationProvider::new();

    assert!(provider.verify(&secret, &next).await?);
    assert!(!provider.verify(&secret, &next).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_sent_by_two_requests_at_once_works_once(app: Application) -> laravel::Result<()> {
    use laravel_fortify::contracts::TwoFactorAuthenticationProvider as _;

    let cache = app.resolve::<laravel::cache::CacheManager>().await;
    cache.add_store(cache.default_store_name().to_owned(), RoundTripStore::default());

    let secret = laravel_fortify::TwoFactorAuthenticationProvider::new().generate_secret_key(16);
    let code = laravel_fortify::TwoFactorAuthenticationProvider::code_at(
        &secret,
        laravel_fortify::TwoFactorAuthenticationProvider::timestamp(),
    )
    .expect("a code");
    let provider = laravel_fortify::TwoFactorAuthenticationProvider::new();

    let (first, second) = laravel::task::join!(provider.verify(&secret, &code), provider.verify(&secret, &code));

    assert_eq!([first?, second?].into_iter().filter(|accepted| *accepted).count(), 1);

    Ok(())
}

/// A memory store that waits a turn before each operation, as a store across the network does, so
/// two requests can interleave between reading and writing a key.
#[derive(Debug, Clone, Default)]
struct RoundTripStore(laravel::cache::MemoryStore);

impl laravel::cache::Store for RoundTripStore {
    async fn get(&self, key: &str) -> laravel::Result<Option<String>> {
        round_trip().await;
        self.0.get(key).await
    }

    async fn put(&self, key: &str, value: String, ttl: std::time::Duration) -> laravel::Result<()> {
        round_trip().await;
        self.0.put(key, value, ttl).await
    }

    async fn add(&self, key: &str, value: String, ttl: std::time::Duration) -> laravel::Result<bool> {
        round_trip().await;
        self.0.add(key, value, ttl).await
    }

    async fn increment(&self, key: &str, by: i64) -> laravel::Result<Option<i64>> {
        round_trip().await;
        self.0.increment(key, by).await
    }

    async fn forget(&self, key: &str) -> laravel::Result<bool> {
        round_trip().await;
        self.0.forget(key).await
    }

    async fn flush(&self) -> laravel::Result<()> {
        round_trip().await;
        self.0.flush().await
    }
}

async fn round_trip() {
    let mut waited = false;
    std::future::poll_fn(|context| {
        if waited {
            std::task::Poll::Ready(())
        } else {
            waited = true;
            context.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}

/// The provider's codes are RFC 6238's SHA-1 codes (the RFC's test vectors, cut to six digits),
/// for Base32 secrets as Google Authenticator and `pragmarx/google2fa` read them.
#[test]
fn codes_follow_rfc_6238() {
    use laravel_fortify::TwoFactorAuthenticationProvider as Provider;

    // "12345678901234567890", the RFC's SHA-1 key.
    let rfc = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    for (time, code) in [
        (59, "287082"),
        (1_111_111_109, "081804"),
        (1_111_111_111, "050471"),
        (1_234_567_890, "005924"),
        (2_000_000_000, "279037"),
        (20_000_000_000, "353130"),
    ] {
        assert_eq!(Provider::code_at(rfc, time / 30).as_deref(), Some(code), "at {time}");
    }

    // A 16-character secret, as Fortify generates them, shorter than RFC 4226's 128 bits.
    assert_eq!(Provider::code_at("JBSWY3DPEHPK3PXP", 0).as_deref(), Some("282760"));
    assert_eq!(
        Provider::code_at("JBSWY3DPEHPK3PXP", 58_854_922).as_deref(),
        Some("789478")
    );
    // Lowercase and padded secrets read the same.
    assert_eq!(Provider::code_at("jbswy3dpehpk3pxp", 0).as_deref(), Some("282760"));
    assert_eq!(
        Provider::code_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ====", 1).as_deref(),
        Some("287082")
    );
    // A secret outside the Base32 alphabet has no codes.
    assert_eq!(Provider::code_at("JBSWY3DPEHPK3PX1", 0), None);
}
