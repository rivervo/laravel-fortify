//! The application's Fortify provider: `App\Providers\FortifyServiceProvider`.

use laravel::http::middleware::Throttle;
use laravel_fortify::{FortifyServiceProvider, LoginRateLimiter};

use crate::actions::fortify::{CreateNewUser, ResetUserPassword, UpdateUserPassword, UpdateUserProfileInformation};
use crate::models::User;

/// Fortify with the application's actions and rate limiters. Add it in `src/app.rs`:
/// `providers.add(crate::providers::fortify::provider());`
pub fn provider() -> FortifyServiceProvider<User> {
    FortifyServiceProvider::<User>::new()
        .create_users_using(CreateNewUser)
        .update_user_profile_information_using(UpdateUserProfileInformation)
        .update_user_passwords_using(UpdateUserPassword)
        .reset_user_passwords_using(ResetUserPassword)
        .limiter("login", |request| {
            Throttle::per_minute(5).by(LoginRateLimiter::throttle_key(request))
        })
        .limiter("two-factor", |request| {
            let id = request
                .session()
                .ok()
                .and_then(|session| session.get::<serde_json::Value>("login.id"))
                .map(|id| id.to_string())
                .unwrap_or_default();
            Throttle::per_minute(5).by(id)
        })
        .limiter("passkeys", |request| {
            let credential = laravel_fortify::input::string(request, "credential.id");
            let session = request
                .session()
                .ok()
                .map(|session| session.id().to_owned())
                .unwrap_or_default();
            let network = request.ip_network();
            Throttle::per_minute(10).by(format!("{}|{network}", credential.unwrap_or(session)))
        })
}
