//! Two-factor authentication: the `TwoFactorAuthenticatable` trait, the TOTP provider, recovery
//! codes, and the QR code.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::future::Future;
use std::time::Duration;

use laravel::db::Value;
use laravel::model::Model;
use md5::{Digest, Md5};
use qrcode::{EcLevel, QrCode};
use subtle::ConstantTimeEq;
use totp_rs::{Algorithm, Builder, Secret};

use crate::config;
use crate::contracts::{self, BoxFuture};
use crate::events::RecoveryCodeReplaced;
use crate::fortify::Fortify;
use crate::state::State;
use crate::store;

/// A user who can enable two-factor authentication: the `TwoFactorAuthenticatable` trait.
///
/// Implement it with an empty block, as a PHP model `use`s the trait:
///
/// ```ignore
/// use laravel_fortify::TwoFactorAuthenticatable;
///
/// impl TwoFactorAuthenticatable for User {}
/// ```
///
/// The trait reads and writes the `two_factor_secret`, `two_factor_recovery_codes`, and
/// `two_factor_confirmed_at` columns that Fortify's migration adds to `users`. The model must
/// declare them, as `Option<String>`, `Option<String>`, and `Option<Timestamp>` (and
/// `#[serde(skip)]` the first two): the trait reads the model's fields, and writes the columns with
/// an update by the model's key. Without the fields Fortify can't see a secret, so it refuses to
/// boot when two-factor authentication is enabled, and the two-factor actions and the login's
/// two-factor step fail, rather than report two-factor authentication as enabled without asking
/// for codes. Like Fortify, the secret and the recovery codes stay encrypted in those columns.
pub trait TwoFactorAuthenticatable: Model + laravel::auth::Authenticatable {
    /// The encrypted two-factor secret: the `two_factor_secret` attribute.
    fn two_factor_secret(&self) -> Option<String> {
        column_text(self, "two_factor_secret")
    }

    /// The encrypted recovery codes: the `two_factor_recovery_codes` attribute.
    fn two_factor_recovery_codes(&self) -> Option<String> {
        column_text(self, "two_factor_recovery_codes")
    }

    /// Whether the user confirmed two-factor authentication: a `two_factor_confirmed_at` that
    /// isn't null.
    fn two_factor_confirmed(&self) -> bool {
        column_value(self, "two_factor_confirmed_at").is_some_and(|value| !is_null(&value))
    }

    /// Whether two-factor authentication is enabled for the user:
    /// `hasEnabledTwoFactorAuthentication()`.
    fn has_enabled_two_factor_authentication(&self) -> bool {
        if Fortify::confirms_two_factor_authentication() {
            return self.two_factor_secret().is_some() && self.two_factor_confirmed();
        }

        self.two_factor_secret().is_some()
    }

    /// Whether the user has recovery codes: `hasRecoveryCodes()`.
    fn has_recovery_codes(&self) -> bool {
        self.two_factor_recovery_codes().is_some()
    }

    /// The user's recovery codes: `recoveryCodes()`.
    ///
    /// # Errors
    ///
    /// Fails when the codes can't be decrypted or decoded.
    fn recovery_codes(&self) -> impl Future<Output = laravel::Result<Vec<String>>> + Send {
        let codes = self.two_factor_recovery_codes();

        async move {
            let Some(codes) = codes else {
                return Ok(Vec::new());
            };

            Ok(serde_json::from_str(&Fortify::decrypt(&codes).await?)?)
        }
    }

    /// Replaces a used recovery code with a new one, and dispatches [`RecoveryCodeReplaced`]:
    /// `replaceRecoveryCode()`.
    ///
    /// # Errors
    ///
    /// Fails when the codes can't be decrypted or saved.
    fn replace_recovery_code(&mut self, code: &str) -> impl Future<Output = laravel::Result<()>> + Send {
        let codes = self.two_factor_recovery_codes();
        let code = code.to_owned();

        async move {
            let decrypted = Fortify::decrypt(&codes.unwrap_or_default()).await?;
            let replaced = decrypted.replace(&code, &RecoveryCode::generate().await?);

            store::save(
                self,
                laravel::db::Values::new().set("two_factor_recovery_codes", Fortify::encrypt(&replaced).await?),
            )
            .await?;

            RecoveryCodeReplaced {
                user: self.clone(),
                code,
            }
            .dispatch()
            .await
        }
    }

    /// The SVG of the QR code that authenticator apps scan: `twoFactorQrCodeSvg()`.
    ///
    /// # Errors
    ///
    /// Fails as [`two_factor_qr_code_url`](Self::two_factor_qr_code_url) does.
    fn two_factor_qr_code_svg(&self) -> impl Future<Output = laravel::Result<String>> + Send {
        let url = self.two_factor_qr_code_url();

        async move { qr_code_svg(&url.await?) }
    }

    /// The `otpauth://` URL of the user's secret: `twoFactorQrCodeUrl()`. Its label is the
    /// application's name and the user's [`Fortify::username`] attribute.
    ///
    /// # Errors
    ///
    /// Fails when the user has no secret, or it can't be decrypted.
    fn two_factor_qr_code_url(&self) -> impl Future<Output = laravel::Result<String>> + Send {
        let secret = self.two_factor_secret();
        let holder = column_text(self, &config::current().username).unwrap_or_default();

        async move {
            let secret = Fortify::decrypt(&secret.unwrap_or_default()).await?;
            let state = State::current().await?;

            Ok(state
                .two_factor_provider
                .qr_code_url(&laravel::config().app.name, &holder, &secret))
        }
    }
}

/// Generates recovery codes: `Laravel\Fortify\RecoveryCode`.
#[derive(Debug, Clone, Copy)]
pub struct RecoveryCode;

impl RecoveryCode {
    /// A new recovery code: ten random letters and digits, a dash, and ten more, unless
    /// [`generate_recovery_codes_using`](crate::FortifyServiceProvider::generate_recovery_codes_using)
    /// set a generator: `RecoveryCode::generate()`.
    ///
    /// # Errors
    ///
    /// Fails when the application doesn't register Fortify.
    pub async fn generate() -> laravel::Result<String> {
        if let Some(generator) = State::current().await?.recovery_code_generator.clone() {
            return Ok(generator());
        }

        Ok(format!("{}-{}", laravel::str::random(10), laravel::str::random(10)))
    }

    /// Eight new codes, as JSON, as Fortify stores them.
    pub(crate) async fn generate_json() -> laravel::Result<String> {
        let mut codes = Vec::with_capacity(8);
        for _ in 0..8 {
            codes.push(Self::generate().await?);
        }

        Ok(serde_json::to_string(&codes)?)
    }
}

/// The default two-factor provider: time-based one-time passwords (RFC 6238) with SHA-1, six
/// digits, and 30-second steps, as Google Authenticator and PHP's `pragmarx/google2fa` use them:
/// `Laravel\Fortify\TwoFactorAuthenticationProvider`.
///
/// `verify` remembers each accepted code in the cache, so a code works once.
#[derive(Debug, Clone, Copy, Default)]
pub struct TwoFactorAuthenticationProvider;

/// The Base32 alphabet of secret keys.
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// The length of a step, in seconds.
const STEP: u64 = 30;

impl TwoFactorAuthenticationProvider {
    /// The provider.
    pub const fn new() -> Self {
        Self
    }

    /// The code for `secret` at the 30-second step `counter`, or `None` for an invalid secret.
    pub fn code_at(secret: &str, counter: u64) -> Option<String> {
        let secret = Secret::try_from_base32(secret.trim_end_matches('=').to_ascii_uppercase()).ok()?;

        // `build_noncompliant` accepts secrets under RFC 4226's 128 bits, such as Fortify's
        // 16-character ones, as `new_unchecked` did in totp-rs 5.
        let totp = Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(STEP)
            .with_secret(secret)
            .build_noncompliant();

        Some(totp.generate(counter * STEP).to_string())
    }

    /// The current 30-second step: `Google2FA::getTimestamp()`.
    pub fn timestamp() -> u64 {
        u64::try_from(laravel::now().timestamp().as_second()).unwrap_or_default() / STEP
    }

    /// The step of the code, from `timestamp - window` (or after `old`) to `timestamp + window`:
    /// `Google2FA::verifyKeyNewer()`.
    fn find(secret: &str, code: &str, window: u64, old: Option<u64>, timestamp: u64) -> Option<u64> {
        let start = match old {
            Some(old) => timestamp.saturating_sub(window).max(old + 1),
            None => timestamp.saturating_sub(window),
        };

        (start..=timestamp + window).find(|&counter| {
            Self::code_at(secret, counter)
                .is_some_and(|expected| bool::from(expected.as_bytes().ct_eq(code.as_bytes())))
        })
    }
}

impl contracts::TwoFactorAuthenticationProvider for TwoFactorAuthenticationProvider {
    fn generate_secret_key(&self, length: usize) -> String {
        // `str::random` draws letters and digits uniformly from the operating system's generator,
        // so the ones in the Base32 alphabet are uniform over it...
        let mut secret = String::with_capacity(length);
        while secret.len() < length {
            secret.extend(
                laravel::str::random(length * 2)
                    .chars()
                    .filter(|character| u8::try_from(*character).is_ok_and(|byte| BASE32.contains(&byte)))
                    .take(length - secret.len()),
            );
        }

        secret
    }

    fn qr_code_url(&self, company_name: &str, company_email: &str, secret: &str) -> String {
        format!(
            "otpauth://totp/{company}:{holder}?secret={secret}&issuer={company}&algorithm=SHA1&digits=6&period=30",
            company = raw_url_encode(company_name),
            holder = raw_url_encode(company_email),
        )
    }

    fn verify<'a>(&'a self, secret: &'a str, code: &'a str) -> BoxFuture<'a, laravel::Result<bool>> {
        Box::pin(async move {
            let window = Fortify::two_factor_options()
                .and_then(|options| options.window)
                .map_or(1, u64::from);
            let key = format!("fortify.2fa_codes.{}", hex::encode(Md5::digest(code.as_bytes())));
            let old = laravel::cache::get::<u64>(&key).await?;
            let timestamp = Self::timestamp();

            let Some(counter) = Self::find(secret, code, window, old, timestamp) else {
                return Ok(false);
            };

            let ttl = Duration::from_secs(window.max(1) * 60);
            if !laravel::cache::add(&format!("{key}.{counter}"), true, ttl).await? {
                return Ok(false);
            }

            // Google2FA returns `true` without an old step and Fortify then remembers the current
            // step, but a code of the next step (inside the window) would then pass again; the
            // later of the two keeps it from being replayed.
            let remembered = if old.is_none() { timestamp.max(counter) } else { counter };
            laravel::cache::put(&key, remembered, ttl).await?;

            Ok(true)
        })
    }
}

/// PHP's `rawurlencode()`.
fn raw_url_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

/// The QR code of `url` as a 192-pixel SVG, white with `#2d3748` modules and no margin, as Fortify
/// renders it with `bacon/bacon-qr-code`, without the XML declaration.
pub(crate) fn qr_code_svg(url: &str) -> laravel::Result<String> {
    let code = QrCode::with_error_correction_level(url.as_bytes(), EcLevel::L)
        .map_err(|error| crate::errors::fail(format!("the QR code can't be created: {error}")))?;
    let width = code.width();
    let modules = code.to_colors();

    let mut path = String::new();
    for y in 0..width {
        for x in 0..width {
            if modules[y * width + x] == qrcode::Color::Dark {
                let _ = write!(path, "M{x} {y}h1v1h-1Z");
            }
        }
    }

    #[expect(clippy::cast_precision_loss, reason = "a QR code is at most 177 modules wide")]
    let scale = 192.0 / width as f64;

    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" width=\"192\" height=\"192\" viewBox=\"0 0 192 192\">\
         <rect x=\"0\" y=\"0\" width=\"192\" height=\"192\" fill=\"#ffffff\"/>\
         <g transform=\"scale({scale})\"><g transform=\"translate(0,0)\">\
         <path fill-rule=\"evenodd\" d=\"{path}\" fill=\"#2d3748\"/></g></g></svg>"
    ))
}

/// The columns that two-factor authentication reads from the user's model.
pub(crate) const TWO_FACTOR_COLUMNS: [&str; 3] = [
    "two_factor_secret",
    "two_factor_recovery_codes",
    "two_factor_confirmed_at",
];

/// Fails unless `M` declares the [`TWO_FACTOR_COLUMNS`]: without them the trait can't read the
/// secret, so two-factor authentication would look disabled however often it's enabled.
///
/// # Errors
///
/// Fails, naming the missing fields, when the model doesn't declare them all.
pub(crate) fn ensure_two_factor_columns<M: Model>() -> laravel::Result<()> {
    let missing: Vec<&str> = TWO_FACTOR_COLUMNS
        .into_iter()
        .filter(|name| !M::META.columns.iter().any(|field| field.name == *name))
        .collect();

    if missing.is_empty() {
        return Ok(());
    }

    Err(crate::errors::fail(format!(
        "two-factor authentication needs `{}` to declare the `{}` field(s) (`two_factor_secret: \
         Option<String>`, `two_factor_recovery_codes: Option<String>`, `two_factor_confirmed_at: \
         Option<Timestamp>`): without them Fortify can't read the secret and never asks for a code. \
         Declare them, or remove `Feature::TwoFactorAuthentication`",
        std::any::type_name::<M>(),
        missing.join("`, `"),
    )))
}

/// The model's value of the column `name`, if the model has the column.
pub(crate) fn column_value<'a, M: Model>(model: &'a M, name: &str) -> Option<Value<'a>> {
    M::META
        .columns
        .iter()
        .find(|field| field.name == name)
        .map(|field| (field.value)(model))
}

/// The model's value of the column `name` as text, or `None` when it's null or missing.
pub(crate) fn column_text<M: Model>(model: &M, name: &str) -> Option<String> {
    match column_value(model, name)? {
        Value::Text(Some(text)) => Some(Cow::into_owned(text)),
        Value::SmallInteger(Some(number)) => Some(number.to_string()),
        Value::Integer(Some(number)) => Some(number.to_string()),
        Value::BigInteger(Some(number)) => Some(number.to_string()),
        Value::UnsignedInteger(Some(number)) => Some(number.to_string()),
        Value::Uuid(Some(uuid)) => Some(uuid.to_string()),
        Value::Ulid(Some(ulid)) => Some(ulid.to_string()),
        _ => None,
    }
}

/// Whether a value is SQL `NULL`.
pub(crate) const fn is_null(value: &Value<'_>) -> bool {
    matches!(
        value,
        Value::Boolean(None)
            | Value::SmallInteger(None)
            | Value::Integer(None)
            | Value::BigInteger(None)
            | Value::UnsignedInteger(None)
            | Value::Real(None)
            | Value::Double(None)
            | Value::Text(None)
            | Value::Binary(None)
            | Value::Date(None)
            | Value::Time(None)
            | Value::DateTime(None)
            | Value::Timestamp(None)
            | Value::Decimal(None)
            | Value::Json(None)
            | Value::Uuid(None)
            | Value::Ulid(None)
            | Value::Vector(None)
    )
}

#[cfg(test)]
mod tests {
    use super::{TwoFactorAuthenticationProvider, raw_url_encode};

    #[test]
    fn codes_match_the_rfc_6238_test_vectors() {
        // The RFC's SHA-1 secret, "12345678901234567890", in Base32...
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

        assert_eq!(
            TwoFactorAuthenticationProvider::code_at(secret, 59 / 30).as_deref(),
            Some("287082")
        );
        assert_eq!(
            TwoFactorAuthenticationProvider::code_at(secret, 1_111_111_109 / 30).as_deref(),
            Some("081804")
        );
    }

    #[test]
    fn values_are_raw_url_encoded() {
        assert_eq!(raw_url_encode("Laravel App"), "Laravel%20App");
        assert_eq!(raw_url_encode("taylor@laravel.com"), "taylor%40laravel.com");
    }
}
