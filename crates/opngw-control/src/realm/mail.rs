//! Mails to people of a realm: plain text and simple HTML in the colors of the brand, in German or
//! English, without pictures and without anything that tracks.

use super::brand::Branding;
use crate::mail::Message;

/// Language of pages and mails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Language {
    /// English.
    #[default]
    En,
    /// German.
    De,
}

impl Language {
    /// From a tag (`de`, `de-AT`) or an `Accept-Language` header; English if unknown.
    #[must_use]
    pub fn of(tag: &str) -> Self {
        let first = tag.split([',', ';']).next().unwrap_or_default().trim();
        let primary = first.split('-').next().unwrap_or_default();
        if primary.eq_ignore_ascii_case("de") {
            Self::De
        } else {
            Self::En
        }
    }
}

/// What a mail is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Invitation.
    Invite,
    /// Invitation into an organization.
    Join,
    /// Link to create an account.
    SignUp,
    /// Somebody wanted to create an account for an address that has one.
    Exists,
    /// Link to set a new password or passkey.
    Reset,
    /// Confirm a new address.
    Email,
    /// The address was changed (to the old address).
    EmailChanged,
    /// The password was changed.
    PasswordChanged,
    /// A passkey was added.
    PasskeyAdded,
    /// A passkey was removed.
    PasskeyRemoved,
    /// The account was deleted.
    Deleted,
    /// The second factor was switched on.
    TotpOn,
    /// The second factor was switched off.
    TotpOff,
}

impl Kind {
    /// Name for the log.
    const fn name(self) -> &'static str {
        match self {
            Self::Invite => "invite",
            Self::Join => "join",
            Self::SignUp => "sign_up",
            Self::Exists => "exists",
            Self::Reset => "reset",
            Self::Email => "email",
            Self::EmailChanged => "email_changed",
            Self::PasswordChanged => "password_changed",
            Self::PasskeyAdded => "passkey_added",
            Self::PasskeyRemoved => "passkey_removed",
            Self::Deleted => "deleted",
            Self::TotpOn => "totp_on",
            Self::TotpOff => "totp_off",
        }
    }

    /// Subject, text, label of the button.
    const fn texts(self, language: Language) -> (&'static str, &'static str, &'static str) {
        match language {
            Language::En => self.texts_en(),
            Language::De => self.texts_de(),
        }
    }

    const fn texts_en(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Invite => (
                "Your invitation to {name}",
                "You are invited to {name}. Create your account with the link below. It is valid until {until}.",
                "Accept invitation",
            ),
            Self::Join => (
                "Invitation to {org} on {name}",
                "{by} invites you to {org} on {name}. Accept with the link below. It is valid until {until}.",
                "Accept invitation",
            ),
            Self::SignUp => (
                "Create your account for {name}",
                "Create your account with the link below. It is valid until {until}. If you did not ask for this, ignore this mail.",
                "Create account",
            ),
            Self::Exists => (
                "You already have an account for {name}",
                "Somebody tried to create an account with this address, but there already is one. Sign in instead. If this was not you, nothing needs to be done.",
                "Sign in",
            ),
            Self::Reset => (
                "Regain access to {name}",
                "Set a new password or passkey with the link below. It is valid until {until}. If you did not ask for this, ignore this mail: nothing changes.",
                "Regain access",
            ),
            Self::Email => (
                "Confirm your new address for {name}",
                "Confirm that this is your new address. The link is valid until {until}. If you did not ask for this, ignore this mail.",
                "Confirm address",
            ),
            Self::EmailChanged => (
                "Your address for {name} was changed",
                "The address of your account was changed; you no longer sign in with this one. If this was not you, contact the support at once.",
                "",
            ),
            Self::PasswordChanged => (
                "Your password for {name} was changed",
                "The password of your account was changed and all other sessions ended. If this was not you, regain access at once and check your account.",
                "Check account",
            ),
            Self::PasskeyAdded => (
                "New passkey for {name}",
                "A passkey was added to your account. If this was not you, remove it and change how you sign in.",
                "Check account",
            ),
            Self::PasskeyRemoved => (
                "Passkey for {name} removed",
                "A passkey was removed from your account. If this was not you, check your account.",
                "Check account",
            ),
            Self::Deleted => (
                "Your account for {name} was deleted",
                "Your account and everything stored with it was deleted. If this was not you, contact the support.",
                "",
            ),
            Self::TotpOn => (
                "Second factor for {name} switched on",
                "Signing in with your password now also needs a code of your authenticator app. If this was not you, check your account.",
                "Check account",
            ),
            Self::TotpOff => (
                "Second factor for {name} switched off",
                "Signing in with your password no longer needs a code. If this was not you, check your account.",
                "Check account",
            ),
        }
    }

    const fn texts_de(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Invite => (
                "Deine Einladung zu {name}",
                "Du bist zu {name} eingeladen. Erstelle dein Konto über den Link unten. Er gilt bis {until}.",
                "Einladung annehmen",
            ),
            Self::Join => (
                "Einladung zu {org} bei {name}",
                "{by} lädt dich zu {org} bei {name} ein. Nimm die Einladung über den Link unten an. Er gilt bis {until}.",
                "Einladung annehmen",
            ),
            Self::SignUp => (
                "Dein Konto für {name} erstellen",
                "Erstelle dein Konto über den Link unten. Er gilt bis {until}. Wenn du das nicht angefordert hast, ignoriere diese Mail.",
                "Konto erstellen",
            ),
            Self::Exists => (
                "Du hast schon ein Konto für {name}",
                "Jemand wollte mit dieser Adresse ein Konto erstellen, es gibt aber schon eines. Melde dich stattdessen an. Wenn du das nicht warst, musst du nichts tun.",
                "Anmelden",
            ),
            Self::Reset => (
                "Wieder Zugang zu {name}",
                "Lege über den Link unten ein neues Passwort oder einen neuen Passkey fest. Er gilt bis {until}. Wenn du das nicht angefordert hast, ignoriere diese Mail: Es ändert sich nichts.",
                "Zugang wiederherstellen",
            ),
            Self::Email => (
                "Neue Adresse für {name} bestätigen",
                "Bestätige, dass dies deine neue Adresse ist. Der Link gilt bis {until}. Wenn du das nicht angefordert hast, ignoriere diese Mail.",
                "Adresse bestätigen",
            ),
            Self::EmailChanged => (
                "Deine Adresse für {name} wurde geändert",
                "Die Adresse deines Kontos wurde geändert; mit dieser meldest du dich nicht mehr an. Wenn du das nicht warst, wende dich sofort an den Support.",
                "",
            ),
            Self::PasswordChanged => (
                "Dein Passwort für {name} wurde geändert",
                "Das Passwort deines Kontos wurde geändert, alle anderen Sitzungen sind beendet. Wenn du das nicht warst, stelle sofort deinen Zugang wieder her und prüfe dein Konto.",
                "Konto prüfen",
            ),
            Self::PasskeyAdded => (
                "Neuer Passkey für {name}",
                "Zu deinem Konto wurde ein Passkey hinzugefügt. Wenn du das nicht warst, entferne ihn und ändere deine Anmeldung.",
                "Konto prüfen",
            ),
            Self::PasskeyRemoved => (
                "Passkey für {name} entfernt",
                "Aus deinem Konto wurde ein Passkey entfernt. Wenn du das nicht warst, prüfe dein Konto.",
                "Konto prüfen",
            ),
            Self::Deleted => (
                "Dein Konto für {name} wurde gelöscht",
                "Dein Konto und alles, was dazu gespeichert war, wurde gelöscht. Wenn du das nicht warst, wende dich an den Support.",
                "",
            ),
            Self::TotpOn => (
                "Zweiter Faktor für {name} eingeschaltet",
                "Die Anmeldung mit deinem Passwort braucht jetzt zusätzlich einen Code deiner Authenticator-App. Wenn du das nicht warst, prüfe dein Konto.",
                "Konto prüfen",
            ),
            Self::TotpOff => (
                "Zweiter Faktor für {name} ausgeschaltet",
                "Die Anmeldung mit deinem Passwort braucht keinen Code mehr. Wenn du das nicht warst, prüfe dein Konto.",
                "Konto prüfen",
            ),
        }
    }
}

/// What goes into a mail.
#[derive(Debug)]
pub struct Content<'a> {
    /// Recipient.
    pub to: &'a str,
    /// Kind.
    pub kind: Kind,
    /// Language.
    pub language: Language,
    /// Name of the realm or application.
    pub name: &'a str,
    /// Organization (invitations into one).
    pub organization: Option<&'a str>,
    /// Who invites; the realm or application if not set.
    pub by: Option<&'a str>,
    /// Look.
    pub branding: &'a Branding,
    /// Where the button goes.
    pub link: &'a str,
    /// Until when the link is valid.
    pub until: Option<time::OffsetDateTime>,
}

fn escape(text: &str) -> String {
    text.chars().fold(String::new(), |mut out, c| {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
        out
    })
}

/// Black or white, whichever is easier to read on `#rrggbb` (WCAG relative luminance).
fn readable_on(color: &str) -> &'static str {
    let channel = |at: usize| {
        let value = color
            .get(at..at + 2)
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            .map_or(0.0, |v| f64::from(v) / 255.0);
        if value <= 0.040_45 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    };
    let luminance = 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
    if (luminance + 0.05) / 0.05 >= 1.05 / (luminance + 0.05) {
        "#000000"
    } else {
        "#ffffff"
    }
}

fn format_until(until: time::OffsetDateTime, language: Language) -> String {
    let until = until.to_offset(time::UtcOffset::UTC);
    let (day, month, year) = (until.day(), u8::from(until.month()), until.year());
    let (hour, minute) = (until.hour(), until.minute());
    match language {
        Language::De => format!("{day:02}.{month:02}.{year}, {hour:02}:{minute:02} Uhr (UTC)"),
        Language::En => format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02} UTC"),
    }
}

/// The mail.
#[must_use]
pub fn compose(content: &Content<'_>) -> Message {
    let (subject, text, button) = content.kind.texts(content.language);
    let until = content
        .until
        .map_or_else(String::new, |u| format_until(u, content.language));
    let fill = |template: &str| {
        template
            .replace("{until}", &until)
            .replace("{org}", content.organization.unwrap_or_default())
            .replace("{by}", content.by.unwrap_or(content.name))
            .replace("{name}", content.name)
    };
    let subject = fill(subject);
    let body = fill(text);
    let mut plain = format!("{body}\n");
    let mut action = String::new();
    if !button.is_empty() {
        plain = format!("{plain}\n{button}:\n{}\n", content.link);
        let color = content.branding.primary.as_deref().unwrap_or("#171717");
        let link = escape(content.link);
        action = format!(
            "<p style=\"margin:24px 0\"><a href=\"{link}\" style=\"display:inline-block;padding:10px 20px;\
             border-radius:8px;background:{color};color:{};text-decoration:none\">{button}</a></p>\
             <p style=\"font-size:12px;color:#666666;word-break:break-all\">{link}</p>",
            readable_on(color)
        );
    }
    let mut links = String::new();
    for (label, link) in [
        (
            match content.language {
                Language::De => "Impressum",
                Language::En => "Imprint",
            },
            &content.branding.links.imprint,
        ),
        (
            match content.language {
                Language::De => "Datenschutz",
                Language::En => "Privacy",
            },
            &content.branding.links.privacy,
        ),
        ("Support", &content.branding.links.support),
    ] {
        if let Some(link) = link {
            plain = format!("{plain}\n{label}: {link}");
            links = format!(
                "{links}<a href=\"{}\" style=\"color:#666666;margin-right:12px\">{label}</a>",
                escape(link)
            );
        }
    }
    let html = format!(
        "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"></head>\
         <body style=\"margin:0;padding:24px;background:#f4f4f5;font-family:sans-serif;color:#171717\">\
         <div style=\"max-width:480px;margin:0 auto;padding:24px;background:#ffffff;border-radius:12px\">\
         <p style=\"margin:0 0 16px;font-weight:600\">{}</p><p style=\"line-height:1.5\">{}</p>{action}\
         <p style=\"font-size:12px\">{links}</p></div></body></html>",
        match content.language {
            Language::De => "de",
            Language::En => "en",
        },
        escape(content.name),
        escape(&body),
    );
    Message {
        kind: content.kind.name(),
        to: content.to.to_owned(),
        from_name: content.name.to_owned(),
        subject,
        text: plain,
        html,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mails_are_complete_and_escaped() {
        let branding = Branding {
            primary: Some("#7c3aed".into()),
            ..Branding::default()
        };
        for language in [Language::En, Language::De] {
            for kind in [
                Kind::Invite,
                Kind::Join,
                Kind::SignUp,
                Kind::Exists,
                Kind::Reset,
                Kind::Email,
                Kind::EmailChanged,
                Kind::PasswordChanged,
                Kind::PasskeyAdded,
                Kind::PasskeyRemoved,
                Kind::Deleted,
                Kind::TotpOn,
                Kind::TotpOff,
            ] {
                let mail = compose(&Content {
                    to: "ada@example.com",
                    kind,
                    language,
                    name: "<Manduo> & Co",
                    organization: Some("Muster GmbH"),
                    by: None,
                    branding: &branding,
                    link: "https://id.example.com/reset?token=a&x=\"",
                    until: Some(time::OffsetDateTime::UNIX_EPOCH),
                });
                for part in [&mail.subject, &mail.text, &mail.html] {
                    assert!(!part.contains(['{', '}']), "{part}");
                }
                assert!(mail.subject.contains("<Manduo> & Co"));
                assert!(mail.html.contains("&lt;Manduo&gt; &amp; Co"));
                assert!(!mail.html.contains("<Manduo>"));
                assert!(!mail.html.contains("<img"));
                let with_link = !matches!(kind, Kind::EmailChanged | Kind::Deleted);
                assert_eq!(mail.text.contains("token=a&x="), with_link);
                assert_eq!(mail.html.contains("token=a&amp;x=&quot;"), with_link);
            }
        }
    }

    #[test]
    fn languages_of_headers() {
        assert_eq!(Language::of("de-AT,de;q=0.9,en;q=0.8"), Language::De);
        assert_eq!(Language::of("DE"), Language::De);
        assert_eq!(Language::of("en-US,de;q=0.5"), Language::En);
        assert_eq!(Language::of("den"), Language::En);
        assert_eq!(Language::of(""), Language::En);
    }

    #[test]
    fn text_on_the_button_is_readable() {
        assert_eq!(readable_on("#ffffff"), "#000000");
        assert_eq!(readable_on("#7c3aed"), "#ffffff");
        assert_eq!(readable_on("#facc15"), "#000000");
    }
}
