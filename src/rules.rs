//! `Laravel\Fortify\Rules\Password`: Fortify's own password rule, deprecated in PHP in favour of
//! Laravel's `Password` rule (`laravel::validation::Rule::password`), and kept for parity.

use laravel::validation::{Field, RuleError, ValidationRule};

/// Fortify's password rule: a minimum length (8), and optionally an uppercase character, a
/// number, and a special character.
///
/// ```ignore
/// #[validate(required, laravel_fortify::rules::Password::new().length(10).require_numeric())]
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Password {
    length: usize,
    require_uppercase: bool,
    require_numeric: bool,
    require_special_character: bool,
    message: Option<String>,
}

impl Default for Password {
    fn default() -> Self {
        Self {
            length: 8,
            require_uppercase: false,
            require_numeric: false,
            require_special_character: false,
            message: None,
        }
    }
}

impl Password {
    /// The rule with its defaults: at least 8 characters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The minimum length: `length()`.
    #[must_use]
    pub const fn length(mut self, length: usize) -> Self {
        self.length = length;
        self
    }

    /// At least one uppercase character: `requireUppercase()`.
    #[must_use]
    pub const fn require_uppercase(mut self) -> Self {
        self.require_uppercase = true;
        self
    }

    /// At least one number: `requireNumeric()`.
    #[must_use]
    pub const fn require_numeric(mut self) -> Self {
        self.require_numeric = true;
        self
    }

    /// At least one special character: `requireSpecialCharacter()`.
    #[must_use]
    pub const fn require_special_character(mut self) -> Self {
        self.require_special_character = true;
        self
    }

    /// The message instead of the default: `withMessage()`.
    #[must_use]
    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }

    /// `passes()`.
    #[must_use]
    pub fn passes(&self, value: &str) -> bool {
        if self.require_uppercase && value.to_lowercase() == value {
            return false;
        }
        if self.require_numeric && !value.chars().any(|c| c.is_ascii_digit()) {
            return false;
        }
        // PHP's `[\W_]`: anything but an ASCII letter or digit.
        if self.require_special_character && !value.chars().any(|c| !c.is_ascii_alphanumeric()) {
            return false;
        }
        value.chars().count() >= self.length
    }

    /// `message()`: the message template, with `:attribute` and `:length`.
    #[must_use]
    pub fn message(&self) -> String {
        if let Some(message) = &self.message {
            return message.clone();
        }
        let message = match (
            self.require_uppercase,
            self.require_numeric,
            self.require_special_character,
        ) {
            (true, false, false) => {
                "The :attribute must be at least :length characters and contain at least one uppercase character."
            }
            (false, true, false) => {
                "The :attribute must be at least :length characters and contain at least one number."
            }
            (false, false, true) => {
                "The :attribute must be at least :length characters and contain at least one special character."
            }
            (true, true, false) => {
                "The :attribute must be at least :length characters and contain at least one uppercase character and one number."
            }
            (true, false, true) => {
                "The :attribute must be at least :length characters and contain at least one uppercase character and one special character."
            }
            (true, true, true) => {
                "The :attribute must be at least :length characters and contain at least one uppercase character, one number, and one special character."
            }
            (false, true, true) => {
                "The :attribute must be at least :length characters and contain at least one special character and one number."
            }
            (false, false, false) => "The :attribute must be at least :length characters.",
        };
        message.replace(":length", &self.length.to_string())
    }
}

impl ValidationRule for Password {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        // PHP's `is_scalar($value) ? (string) $value : ''`.
        let value = field.value.map_or_else(String::new, |value| {
            if let Some(text) = value.as_str() {
                text.to_owned()
            } else if let Some(number) = value.as_number() {
                number.to_string()
            } else if value.as_bool() == Some(true) {
                "1".to_owned()
            } else {
                String::new()
            }
        });
        if self.passes(&value) {
            Ok(())
        } else {
            Err(field.reject(self.message()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_like_fortify() {
        assert!(Password::new().passes("password"));
        assert!(!Password::new().passes("short"));
        assert!(!Password::new().require_uppercase().passes("password"));
        assert!(Password::new().require_uppercase().passes("Password"));
        assert!(!Password::new().require_numeric().passes("Password"));
        assert!(Password::new().require_numeric().passes("Passw0rd"));
        assert!(!Password::new().require_special_character().passes("Passw0rd"));
        assert!(Password::new().require_special_character().passes("Pass_w0rd"));
        assert_eq!(
            Password::new().length(10).require_numeric().message(),
            "The :attribute must be at least 10 characters and contain at least one number."
        );
    }
}
