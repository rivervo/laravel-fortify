mod common;

use common::{create_user, find};
use laravel::auth::events::{EmailVerified, PasswordReset, Registered};
use laravel::auth::{ResetPasswordEmail, VerificationEmail};
use laravel::hash;
use laravel::mail;
use laravel::testing::prelude::*;
use laravel_fortify::events::PasswordUpdatedViaController;

#[laravel::test(app = common::create)]
async fn users_can_register(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    let events = laravel::event::fake().only::<Registered<common::User>>();

    app.get("/register").await.assert_ok().assert_see("register page");

    let response = app
        .post("/register")
        .form([
            ("name", "Taylor Otwell"),
            ("email", "taylor@laravel.com"),
            ("password", "password"),
            ("password_confirmation", "password"),
        ])
        .await;
    response.assert_redirect_to("/home").assert_authenticated();

    events.assert_dispatched_times::<Registered<common::User>>(1);
    events.assert_dispatched_where::<Registered<common::User>>(|event| event.user.email == "taylor@laravel.com");
    assert_eq!(mail.queued::<VerificationEmail>().len(), 1);

    app.post("/register")
        .json(serde_json::json!({ "name": "Taylor", "email": "taylor@laravel.com", "password": "password", "password_confirmation": "password" }))
        .await
        .assert_status(422);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn reset_links_are_sent_and_passwords_reset(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    let events = laravel::event::fake().only::<PasswordReset<common::User>>();
    let user = create_user("taylor@laravel.com").await?;

    app.get("/forgot-password")
        .await
        .assert_ok()
        .assert_see("forgot password page");

    app.post("/forgot-password")
        .json(serde_json::json!({ "email": "taylor@laravel.com" }))
        .await
        .assert_ok()
        .assert_json_path("message", "We have emailed your password reset link.");

    app.post("/forgot-password")
        .json(serde_json::json!({ "email": "taylor@laravel.com" }))
        .await
        .assert_status(422)
        .assert_json_path("errors.email.0", "Please wait before retrying.");

    app.post("/forgot-password")
        .json(serde_json::json!({ "email": "nobody@laravel.com" }))
        .await
        .assert_status(422)
        .assert_json_path("errors.email.0", "We can't find a user with that email address.");

    let emails = mail.queued::<ResetPasswordEmail>();
    let email = emails[0].mailable();
    assert!(email.url.contains("/reset-password/"));
    let token = email.token.clone();

    app.get(format!("/reset-password/{token}"))
        .await
        .assert_ok()
        .assert_see(&token);

    app.post("/reset-password")
        .json(serde_json::json!({ "token": "wrong", "email": "taylor@laravel.com", "password": "new-password", "password_confirmation": "new-password" }))
        .await
        .assert_status(422)
        .assert_json_path("errors.email.0", "This password reset token is invalid.");

    app.post("/reset-password")
        .form([
            ("token", token.as_str()),
            ("email", "taylor@laravel.com"),
            ("password", "new-password"),
            ("password_confirmation", "new-password"),
        ])
        .await
        .assert_redirect_to("http://localhost/login")
        .assert_session_has("status", "Your password has been reset.");

    let updated = find(user.id).await?;
    assert!(hash::check(&hash::Password::from("new-password"), &updated.password).await);
    assert_ne!(
        updated.remember_token.as_ref().map(|token| token.as_str().to_owned()),
        None
    );
    events.assert_dispatched_times::<PasswordReset<common::User>>(1);
    events.assert_dispatched_where::<PasswordReset<common::User>>(|event| event.user.id == user.id);

    // The token works once...
    app.post("/reset-password")
        .json(serde_json::json!({ "token": token, "email": "taylor@laravel.com", "password": "other-password", "password_confirmation": "other-password" }))
        .await
        .assert_status(422);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn passwords_can_be_updated(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake().only::<PasswordUpdatedViaController<common::User>>();
    let user = create_user("taylor@laravel.com").await?;

    app.put("/user/password")
        .acting_as(&user)
        .json(serde_json::json!({ "current_password": "wrong", "password": "new-password", "password_confirmation": "new-password" }))
        .await
        .assert_status(422);

    let login = app
        .post("/login")
        .form([("email", "taylor@laravel.com"), ("password", "secret")])
        .await;
    let response = app
        .put("/user/password")
        .with_cookies_from(&login)
        .json(serde_json::json!({ "current_password": "secret", "password": "new-password", "password_confirmation": "new-password" }))
        .await;
    response.assert_ok();

    assert!(hash::check(&hash::Password::from("new-password"), &find(user.id).await?.password).await);
    events.assert_dispatched::<PasswordUpdatedViaController<common::User>>();

    // The current session stays logged in...
    app.get("/me").with_cookies_from(&response).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn profile_information_can_be_updated(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    app.put("/user/profile-information")
        .acting_as(&user)
        .json(serde_json::json!({ "name": "Abigail" }))
        .await
        .assert_ok();

    assert_eq!(find(user.id).await?.name, "Abigail");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn passwords_can_be_confirmed(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    app.get("/user/confirm-password")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("confirm password page");

    app.get("/user/confirmed-password-status")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_json_path("confirmed", false);

    app.post("/user/confirm-password")
        .acting_as(&user)
        .json(serde_json::json!({ "password": "wrong" }))
        .await
        .assert_status(422)
        .assert_json_path("errors.password.0", "The provided password was incorrect.");

    let response = app
        .post("/user/confirm-password")
        .acting_as(&user)
        .json(serde_json::json!({ "password": "secret" }))
        .await;
    response.assert_status(201);

    app.get("/user/confirmed-password-status")
        .acting_as(&user)
        .with_cookies_from(&response)
        .await
        .assert_ok()
        .assert_json_path("confirmed", true);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn emails_can_be_verified(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();
    let events = laravel::event::fake().only::<EmailVerified<common::User>>();
    let mut user = create_user("taylor@laravel.com").await?;
    laravel::model::update!(user {
        email_verified_at: None
    })
    .await?;

    app.get("/email/verify")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("verify email page");

    app.post("/email/verification-notification")
        .acting_as(&user)
        .json(serde_json::json!({}))
        .await
        .assert_status(202);

    let emails = mail.queued::<VerificationEmail>();
    let url = emails[0].mailable().url.clone();

    app.get(url.as_str())
        .acting_as(&user)
        .await
        .assert_redirect_to("/home?verified=1");

    assert!(find(user.id).await?.email_verified_at.is_some());
    events.assert_dispatched_times::<EmailVerified<common::User>>(1);
    events.assert_dispatched_where::<EmailVerified<common::User>>(|event| {
        event.user.id == user.id && event.user.email_verified_at.is_some()
    });

    let verified = find(user.id).await?;
    app.get("/email/verify")
        .acting_as(&verified)
        .await
        .assert_redirect_to("/home");
    app.post("/email/verification-notification")
        .acting_as(&verified)
        .json(serde_json::json!({}))
        .await
        .assert_status(204);

    Ok(())
}

#[laravel::test(app = common::create)]
#[allow(
    deprecated,
    reason = "Fortify's own copies are still dispatched until they are removed"
)]
async fn the_deprecated_registration_events_are_still_dispatched(app: Application) -> laravel::Result<()> {
    use laravel_fortify::events::{Registered as FortifyRegistered, Verified};

    let mail = mail::fake();
    let events = laravel::event::fake()
        .only::<FortifyRegistered<common::User>>()
        .only::<Verified<common::User>>();

    app.post("/register")
        .form([
            ("name", "Taylor Otwell"),
            ("email", "taylor@laravel.com"),
            ("password", "password"),
            ("password_confirmation", "password"),
        ])
        .await
        .assert_redirect_to("/home");
    events.assert_dispatched_times::<FortifyRegistered<common::User>>(1);

    let mut user = create_user("dries@laravel.com").await?;
    laravel::model::update!(user {
        email_verified_at: None
    })
    .await?;
    app.post("/email/verification-notification")
        .acting_as(&user)
        .json(serde_json::json!({}))
        .await
        .assert_status(202);
    let url = mail
        .queued::<VerificationEmail>()
        .into_iter()
        .map(|email| email.mailable().url.clone())
        .find(|url| url.contains(&format!("/email/verify/{}/", user.id)))
        .expect("a verification link for the second user");
    app.get(url.as_str())
        .acting_as(&user)
        .await
        .assert_redirect_to("/home?verified=1");
    events.assert_dispatched_times::<Verified<common::User>>(1);

    Ok(())
}
