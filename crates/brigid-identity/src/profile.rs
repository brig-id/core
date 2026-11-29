//! Display fields of an **identity**: labels for the person, never sent to a
//! relying party.
//!
//! An identity belongs to a private account and is identified by its UUID
//! (spec `protocol.md` §2): renaming it never changes the VSID derived from that id.

use crate::{Error, Result};

/// Longest display name, in characters.
pub const NAME_MAX_CHARS: usize = 64;
/// Longest description, in characters.
pub const DESCRIPTION_MAX_CHARS: usize = 500;

fn invalid<T>(msg: &str) -> Result<T> {
    Err(Error::InvalidProfile(msg.to_string()))
}

/// Validates a display name: trimmed, 1 to [`NAME_MAX_CHARS`] characters, no
/// control characters. Returns the trimmed name.
///
/// A display name is not a login name and is not unique.
pub fn validate_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        return invalid("name is required");
    }
    if name.chars().count() > NAME_MAX_CHARS {
        return invalid("name is too long");
    }
    if name.chars().any(char::is_control) {
        return invalid("name contains control characters");
    }
    Ok(name.to_string())
}

/// Validates an optional description: trimmed, empty means none, at most
/// [`DESCRIPTION_MAX_CHARS`] characters, newlines allowed, other control
/// characters rejected.
pub fn validate_description(description: &str) -> Result<Option<String>> {
    let description = description.trim();
    if description.is_empty() {
        return Ok(None);
    }
    if description.chars().count() > DESCRIPTION_MAX_CHARS {
        return invalid("description is too long");
    }
    if description.chars().any(|c| c.is_control() && c != '\n') {
        return invalid("description contains control characters");
    }
    Ok(Some(description.to_string()))
}

fn is_slug(s: &str, max: usize) -> bool {
    s.len() <= max && helpers4::validate::is_slug(s)
}

/// Validates a logo reference: `icon:ph:<name>`, an icon of the Phosphor set
/// (e.g. `icon:ph:briefcase`). The library itself lives in the app; the server
/// checks the shape only. Any other set, and `upload:<id>`, are refused.
pub fn validate_logo(logo: &str) -> Result<()> {
    match logo.strip_prefix("icon:ph:") {
        Some(name) if is_slug(name, 64) => Ok(()),
        _ => invalid("logo must be an icon reference (icon:ph:<name>)"),
    }
}

/// The colours an identity is drawn in (spec `model.md` §2): the six that
/// white light splits into in the interface, in their order there.
pub const COLORS: [&str; 6] = ["amber", "coral", "rose", "violet", "cyan", "green"];

/// The colour an identity gets when none is given: the next one after the
/// `count` identities the account already has, as the interface used to
/// draw them from their position.
pub fn default_color(count: usize) -> &'static str {
    COLORS[count % COLORS.len()]
}

/// Validates a colour: one of [`COLORS`].
pub fn validate_color(color: &str) -> Result<()> {
    if COLORS.contains(&color) {
        Ok(())
    } else {
        invalid("color must be one of amber, coral, rose, violet, cyan, green")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_is_one_of_six() {
        for color in COLORS {
            assert!(validate_color(color).is_ok());
        }
        for bad in ["", "Amber", "red", "#ff0000", "amber "] {
            assert!(validate_color(bad).is_err(), "{bad} must be rejected");
        }
        assert_eq!(default_color(0), "amber");
        assert_eq!(default_color(5), "green");
        assert_eq!(default_color(6), "amber");
    }

    #[test]
    fn name_is_trimmed_and_required() {
        assert_eq!(validate_name("  Pro  ").unwrap(), "Pro");
        assert!(validate_name("   ").is_err());
        assert!(validate_name("a\nb").is_err());
        assert!(validate_name(&"x".repeat(NAME_MAX_CHARS)).is_ok());
        assert!(validate_name(&"x".repeat(NAME_MAX_CHARS + 1)).is_err());
        // Counted in characters, not bytes.
        assert!(validate_name(&"é".repeat(NAME_MAX_CHARS)).is_ok());
    }

    #[test]
    fn description_is_optional() {
        assert_eq!(validate_description("  ").unwrap(), None);
        assert_eq!(
            validate_description("line 1\nline 2").unwrap(),
            Some("line 1\nline 2".to_string())
        );
        assert!(validate_description("bad\u{7}").is_err());
        assert!(validate_description(&"x".repeat(DESCRIPTION_MAX_CHARS + 1)).is_err());
    }

    #[test]
    fn logo_accepts_only_phosphor_references() {
        assert!(validate_logo("icon:ph:rocket-launch").is_ok());
        assert!(validate_logo("icon:ph:github-logo").is_ok());
        for bad in [
            "",
            "icon:",
            "icon:ph",
            "icon:ph:",
            "icon:solid:user",
            "icon:brands:github",
            "icon:PH:name",
            "icon:ph:na me",
            "icon:ph:a:b",
            "upload:123",
            "https://example.com/logo.png",
        ] {
            assert!(validate_logo(bad).is_err(), "{bad} must be rejected");
        }
    }
}
