mod common;

use common::create_user;
use laravel::auth::events::{LoginFailed, LoginThrottled};
use laravel::testing::prelude::*;

#[laravel::test(app = common::create)]
async fn the_login_view_is_returned(app: Application) {
    app.get("/login").await.assert_ok().assert_see("login page");
}

#[laravel::test(app = common::create)]
async fn guests_are_redirected_to_fortifys_login_page(app: Application) {
    app.get("/me").await.assert_redirect_to("/login");
}

#[laravel::test(app = common::create)]
async fn the_user_can_authenticate(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    let response = app
        .post("/login")
        .form([("email", "taylor@laravel.com"), ("password", "secret")])
        .await;
    response.assert_redirect_to("/home").assert_authenticated_as(&user);

    app.get("/me")
        .with_cookies_from(&response)
        .await
        .assert_ok()
        .assert_see("taylor@laravel.com");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn json_logins_say_whether_two_factor_is_needed(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;

    app.post("/login")
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
        .await
        .assert_ok()
        .assert_json_path("two_factor", false);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn validation_exception_returned_on_failure(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let events = laravel::event::fake().only::<LoginFailed<common::User>>();

    app.post("/login")
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "wrong" }))
        .await
        .assert_status(422)
        .assert_json_path("errors.email.0", "These credentials do not match our records.");

    events.assert_dispatched_times::<LoginFailed<common::User>>(1);
    events.assert_dispatched_where::<LoginFailed<common::User>>(|event| {
        event.login == "taylor@laravel.com" && event.user.is_none()
    });

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_login_fields_are_required(app: Application) {
    app.post("/login")
        .json(serde_json::json!({}))
        .await
        .assert_status(422)
        .assert_json_path("errors.email.0", "The email field is required.")
        .assert_json_path("errors.password.0", "The password field is required.");
}

#[laravel::test(app = common::create)]
async fn login_attempts_from_one_ipv6_network_are_throttled_together(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;

    for host in 1..=5_u16 {
        app.post("/login")
            .with_ip(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host))
            .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "wrong" }))
            .await
            .assert_status(422);
    }

    app.post("/login")
        .with_ip(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0xffff, 0, 0, 6))
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
        .await
        .assert_status(429);
    app.post("/login")
        .with_ip(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1))
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
        .await
        .assert_ok()
        .assert_json_path("two_factor", false);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn login_attempts_are_throttled(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let events = laravel::event::fake().only::<LoginThrottled>();

    for _ in 0..5 {
        app.post("/login")
            .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "wrong" }))
            .await
            .assert_status(422);
    }

    let response = app
        .post("/login")
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
        .await;
    response.assert_status(429);
    assert!(
        response.json()["errors"]["email"][0]
            .as_str()
            .is_some_and(|message| message.starts_with("Too many login attempts."))
    );

    events.assert_dispatched_times::<LoginThrottled>(1);
    events.assert_dispatched_where::<LoginThrottled>(|event| {
        event.login == "taylor@laravel.com"
            && event.retry_after > std::time::Duration::ZERO
            && event.retry_after <= std::time::Duration::from_secs(60)
    });

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_user_can_logout(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let login = app
        .post("/login")
        .form([("email", "taylor@laravel.com"), ("password", "secret")])
        .await;

    let response = app.post("/logout").with_cookies_from(&login).await;
    response.assert_redirect_to("/").assert_guest();

    app.post("/logout")
        .with_cookies_from(&login)
        .header("accept", "application/json")
        .await
        .assert_status(401);

    Ok(())
}

fn lowercase() -> Application {
    common::configure()
        .with_config(|config, _| {
            config
                .section_mut::<laravel_fortify::FortifyConfig>()
                .lowercase_usernames = true;
        })
        .create()
}

#[laravel::test(app = lowercase)]
async fn usernames_are_lowercased_when_configured(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    app.post("/login")
        .form([("email", "TAYLOR@laravel.com"), ("password", "secret")])
        .await
        .assert_redirect_to("/home")
        .assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test(app = common::create)]
#[allow(
    deprecated,
    reason = "Fortify's own copies are still dispatched until they are removed"
)]
async fn the_deprecated_login_events_are_still_dispatched(app: Application) -> laravel::Result<()> {
    use laravel_fortify::events::{Failed, Lockout};

    create_user("taylor@laravel.com").await?;
    let events = laravel::event::fake().only::<Failed<common::User>>().only::<Lockout>();

    for _ in 0..6 {
        app.post("/login")
            .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "wrong" }))
            .await;
    }

    events.assert_dispatched_times::<Failed<common::User>>(5);
    events.assert_dispatched_where::<Failed<common::User>>(|event| {
        event.credentials.username.as_deref() == Some("taylor@laravel.com")
    });
    events.assert_dispatched_times::<Lockout>(1);

    Ok(())
}
