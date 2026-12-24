//! `Laravel\Fortify\LoginRateLimiter`.

use laravel::http::Request;
use laravel::rate_limit::{self, Limit};
use laravel::str::Str;

use crate::config;
use crate::input;

/// Throttles failed logins: five a minute for each username and IP address (an IPv6 client's `/64`
/// network, as laravel-rust's own login throttling counts it): `Laravel\Fortify\LoginRateLimiter`.
///
/// Laravel Rust's rate limiter is a token bucket, so after the fifth failure the client regains one
/// attempt every twelve seconds instead of all five at the end of the minute.
#[derive(Debug, Clone, Copy, Default)]
pub struct LoginRateLimiter;

impl LoginRateLimiter {
    /// The limit: five attempts a minute.
    pub fn limit() -> Limit {
        Limit::per_minute(5)
    }

    /// The number of attempts the key has used: `attempts()`.
    ///
    /// # Errors
    ///
    /// Fails when the cache fails.
    pub async fn attempts(request: &Request) -> laravel::Result<u32> {
        Ok(
            match rate_limit::check(&Self::throttle_key(request), Self::limit()).await? {
                Ok(quota) => quota.limit().saturating_sub(quota.remaining()),
                Err(too_many_attempts) => too_many_attempts.limit(),
            },
        )
    }

    /// Whether the user has made too many failed attempts: `tooManyAttempts()`.
    ///
    /// # Errors
    ///
    /// Fails when the cache fails.
    pub async fn too_many_attempts(request: &Request) -> laravel::Result<bool> {
        Ok(rate_limit::check(&Self::throttle_key(request), Self::limit())
            .await?
            .is_err())
    }

    /// Counts a failed attempt: `increment()`.
    ///
    /// # Errors
    ///
    /// Fails when the cache fails.
    pub async fn increment(request: &Request) -> laravel::Result<()> {
        rate_limit::hit(&Self::throttle_key(request), Self::limit()).await
    }

    /// The seconds until the user may try again: `availableIn()`.
    ///
    /// # Errors
    ///
    /// Fails when the cache fails.
    pub async fn available_in(request: &Request) -> laravel::Result<u64> {
        Ok(
            match rate_limit::check(&Self::throttle_key(request), Self::limit()).await? {
                Ok(_) => 0,
                Err(too_many) => too_many.retry_after().as_secs().max(1),
            },
        )
    }

    /// Forgets the failed attempts: `clear()`.
    ///
    /// # Errors
    ///
    /// Fails when the cache fails.
    pub async fn clear(request: &Request) -> laravel::Result<()> {
        rate_limit::clear(&Self::throttle_key(request)).await
    }

    /// The key of the request's attempts: its lowercased, transliterated username, a `|`, and its
    /// IP address, or an IPv6 client's `/64` network: `throttleKey()`. Use it for a `login` rate
    /// limiter of your own, as Fortify's published service provider does.
    pub fn throttle_key(request: &Request) -> String {
        let username = input::string(request, &config::current().username).unwrap_or_default();

        format!("{}|{}", username.to_lowercase(), request.ip_network()).ascii()
    }
}
