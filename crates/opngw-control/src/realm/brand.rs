//! Look of the sign-in pages: settings only, never custom code or style sheets of a tenant.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Languages texts can be given in.
pub const LANGUAGES: [&str; 2] = ["de", "en"];

/// Look of the sign-in pages; what is not set comes from the realm or is neutral.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Branding {
    /// Name shown instead of the realm's or application's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Color of buttons and links, `#rrggbb`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary: Option<String>,
    /// The same in dark mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_dark: Option<String>,
    /// Color of the page behind the card, `#rrggbb`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub background: Option<String>,
    /// The same in dark mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub background_dark: Option<String>,
    /// Corner radius in pixels (0–32).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub radius: Option<u8>,
    /// Where the card is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layout: Option<Layout>,
    /// Light, dark or as the device is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub theme: Option<Theme>,
    /// Texts per language.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub texts: std::collections::BTreeMap<String, Texts>,
    /// Links below the card.
    #[serde(skip_serializing_if = "Links::is_empty")]
    pub links: Links,
}

/// Where the sign-in card is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Layout {
    /// In the middle of the page.
    Center,
    /// On the left, the background picture on the right.
    Left,
    /// On the right, the background picture on the left.
    Right,
}

/// Color scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    /// As the device is set.
    System,
    /// Always light.
    Light,
    /// Always dark.
    Dark,
}

/// Texts in one language.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Texts {
    /// Heading of the sign-in page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heading: Option<String>,
    /// Text below the heading.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// Links below the card (https).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Links {
    /// Imprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imprint: Option<String>,
    /// Privacy policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privacy: Option<String>,
    /// Terms of use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terms: Option<String>,
    /// Support.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub support: Option<String>,
}

impl Links {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// An optional text: trimmed, empty = not set, limited, no control characters.
fn text(value: &mut Option<String>, name: &str, max: usize) -> Result<(), String> {
    *value = value
        .take()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    match value {
        Some(v) if v.chars().count() > max || v.chars().any(char::is_control) => {
            Err(format!("{name} has at most {max} characters"))
        }
        _ => Ok(()),
    }
}

fn color(value: &mut Option<String>, name: &str) -> Result<(), String> {
    text(value, name, 7)?;
    if let Some(v) = value {
        let valid =
            v.len() == 7 && v.starts_with('#') && v.bytes().skip(1).all(|b| b.is_ascii_hexdigit());
        if !valid {
            return Err(format!("{name} must be a color like #1a73e8"));
        }
        v.make_ascii_lowercase();
    }
    Ok(())
}

impl Branding {
    /// Checks and normalizes the settings.
    ///
    /// # Errors
    ///
    /// Returns a message for the first invalid setting.
    pub fn check(&mut self) -> Result<(), String> {
        text(&mut self.title, "title", 60)?;
        color(&mut self.primary, "primary")?;
        color(&mut self.primary_dark, "primary_dark")?;
        color(&mut self.background, "background")?;
        color(&mut self.background_dark, "background_dark")?;
        if self.radius.is_some_and(|r| r > 32) {
            return Err("radius is 0 to 32".into());
        }
        for (language, texts) in &mut self.texts {
            if !LANGUAGES.contains(&language.as_str()) {
                return Err(format!("texts: languages are {}", LANGUAGES.join(", ")));
            }
            text(&mut texts.heading, "heading", 80)?;
            text(&mut texts.text, "text", 300)?;
        }
        self.texts.retain(|_, t| *t != Texts::default());
        for (name, link) in [
            ("imprint", &mut self.links.imprint),
            ("privacy", &mut self.links.privacy),
            ("terms", &mut self.links.terms),
            ("support", &mut self.links.support),
        ] {
            text(link, name, 500)?;
            let valid = link.as_deref().is_none_or(|l| {
                url::Url::parse(l).is_ok_and(|u| {
                    (u.scheme() == "https" && u.host_str().is_some())
                        || (name == "support" && u.scheme() == "mailto")
                })
            });
            if !valid {
                return Err(format!("{name} must be an https address"));
            }
        }
        Ok(())
    }

    /// These settings, completed with those of `base`.
    #[must_use]
    pub fn over(self, base: &Self) -> Self {
        let mut texts = base.texts.clone();
        for (language, own) in self.texts {
            let merged = texts.entry(language).or_default();
            merged.heading = own.heading.or_else(|| merged.heading.take());
            merged.text = own.text.or_else(|| merged.text.take());
        }
        Self {
            title: self.title.or_else(|| base.title.clone()),
            primary: self.primary.or_else(|| base.primary.clone()),
            primary_dark: self.primary_dark.or_else(|| base.primary_dark.clone()),
            background: self.background.or_else(|| base.background.clone()),
            background_dark: self
                .background_dark
                .or_else(|| base.background_dark.clone()),
            radius: self.radius.or(base.radius),
            layout: self.layout.or(base.layout),
            theme: self.theme.or(base.theme),
            texts,
            links: Links {
                imprint: self.links.imprint.or_else(|| base.links.imprint.clone()),
                privacy: self.links.privacy.or_else(|| base.links.privacy.clone()),
                terms: self.links.terms.or_else(|| base.links.terms.clone()),
                support: self.links.support.or_else(|| base.links.support.clone()),
            },
        }
    }
}

/// Largest picture.
pub const MAX_ASSET: usize = 512 * 1024;
/// Kinds of pictures.
pub const ASSETS: [&str; 4] = ["logo", "logo_dark", "background", "favicon"];

/// Type of a picture by its first bytes. SVG is not accepted: it can carry scripts.
#[must_use]
pub fn image_type(bytes: &[u8]) -> Option<&'static str> {
    match bytes {
        [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, ..] => Some("image/png"),
        [0xFF, 0xD8, 0xFF, ..] => Some("image/jpeg"),
        [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'W',
            b'E',
            b'B',
            b'P',
            ..,
        ] => Some("image/webp"),
        [0, 0, 1, 0, ..] => Some("image/x-icon"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_checked_and_merged() {
        let mut b: Branding = serde_json::from_value(serde_json::json!({
            "title": " Manduo ", "primary": "#1A73E8", "radius": 8, "layout": "left",
            "texts": { "de": { "heading": "Willkommen" }, "en": { "heading": " " } },
            "links": { "privacy": "https://manduo.app/privacy", "support": "mailto:help@manduo.app" } }))
        .unwrap();
        b.check().unwrap();
        assert_eq!(b.title.as_deref(), Some("Manduo"));
        assert_eq!(b.primary.as_deref(), Some("#1a73e8"));
        assert_eq!(b.texts.len(), 1);
        let own = Branding {
            primary: Some("#000000".into()),
            ..Branding::default()
        };
        let merged = own.over(&b);
        assert_eq!(merged.primary.as_deref(), Some("#000000"));
        assert_eq!(merged.title.as_deref(), Some("Manduo"));
        assert_eq!(merged.texts["de"].heading.as_deref(), Some("Willkommen"));
        for bad in [
            serde_json::json!({ "primary": "red" }),
            serde_json::json!({ "primary": "#12345g" }),
            serde_json::json!({ "radius": 33 }),
            serde_json::json!({ "texts": { "xx": {} } }),
            serde_json::json!({ "links": { "imprint": "javascript:alert(1)" } }),
            serde_json::json!({ "links": { "privacy": "mailto:a@b.c" } }),
            serde_json::json!({ "title": "x".repeat(61) }),
        ] {
            let mut b: Branding = serde_json::from_value(bad.clone()).unwrap();
            assert!(b.check().is_err(), "{bad}");
        }
        assert!(serde_json::from_value::<Branding>(serde_json::json!({ "css": "x" })).is_err());
    }

    #[test]
    fn only_pictures_without_scripts() {
        assert_eq!(image_type(b"\x89PNG\r\n\x1a\n...."), Some("image/png"));
        assert_eq!(image_type(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(image_type(b"<svg xmlns='x'/>"), None);
        assert_eq!(image_type(b"<!doctype html>"), None);
    }
}
