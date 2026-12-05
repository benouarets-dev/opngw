//! Raw messages (ADR-0108 §9): an application's whole MIME message, as the email binding, the
//! send API and SMTP submission take it. opngw keeps the message as it is except for what it must
//! own: `Bcc`, `Return-Path` and earlier `DKIM-Signature` fields are removed, `Message-ID` and
//! `Date` added when missing, line ends normalized to CRLF; the `From` header must be exactly the
//! envelope sender.

use lettre::message::Mailbox;
use time::format_description::well_known::Rfc2822;
use uuid::Uuid;

/// Longest header line (RFC 5322 §2.1.1).
const MAX_LINE: usize = 998;

/// Header fields opngw removes from an application's message.
const REMOVED: [&str; 3] = ["bcc", "return-path", "dkim-signature"];

/// `raw` with CRLF line ends (lone LF become CRLF, lone CR stay).
#[must_use]
pub fn crlf(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + raw.len() / 32);
    let mut previous = 0u8;
    for &b in raw {
        if b == b'\n' && previous != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        previous = b;
    }
    out
}

/// The header fields of a CRLF message (each with its folded continuation lines and CRLF) and
/// the body after the empty line.
fn fields(raw: &[u8]) -> Result<(Vec<&[u8]>, &[u8]), String> {
    let mut fields: Vec<&[u8]> = Vec::new();
    let mut at = 0;
    let mut start: Option<usize> = None;
    loop {
        let Some(end) = raw[at..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|p| at + p + 2)
        else {
            return Err("the message has no empty line after its header".into());
        };
        let line = &raw[at..end];
        if line.len() - 2 > MAX_LINE {
            return Err(format!(
                "a header line is longer than {MAX_LINE} characters"
            ));
        }
        if line == b"\r\n" {
            if let Some(s) = start {
                fields.push(&raw[s..at]);
            }
            return Ok((fields, &raw[end..]));
        }
        if line[0] == b' ' || line[0] == b'\t' {
            if start.is_none() {
                return Err("the message starts with a continuation line".into());
            }
        } else {
            if !line.contains(&b':') || !line.is_ascii() {
                return Err("the header has a line that is not an ASCII field".into());
            }
            if let Some(s) = start {
                fields.push(&raw[s..at]);
            }
            start = Some(at);
        }
        at = end;
    }
}

/// The lowercase name and the unfolded value of a field.
fn split_field(field: &[u8]) -> (String, String) {
    let text = String::from_utf8_lossy(field);
    let (name, value) = text.split_once(':').unwrap_or((&text, ""));
    let value = value.replace("\r\n", "");
    (name.trim().to_ascii_lowercase(), value.trim().to_owned())
}

/// Checks and completes an application's raw message for `from` (the envelope sender, lowercase)
/// as message `id`.
///
/// # Errors
///
/// Returns what is wrong with the message, for the caller.
pub fn prepare(raw: &[u8], from: &str, id: Uuid) -> Result<Vec<u8>, String> {
    let raw = crlf(raw);
    let (list, body) = fields(&raw)?;
    let mut out: Vec<u8> = Vec::with_capacity(raw.len() + 256);
    let mut from_fields = 0;
    let mut has_id = false;
    let mut has_date = false;
    for field in list {
        let (name, value) = split_field(field);
        if REMOVED.contains(&name.as_str()) {
            continue;
        }
        match name.as_str() {
            "from" => {
                from_fields += 1;
                let mailbox = value
                    .parse::<Mailbox>()
                    .map_err(|_| "the From header is not one mailbox".to_owned())?;
                if !mailbox.email.to_string().eq_ignore_ascii_case(from) {
                    return Err(format!(
                        "the From header ({}) differs from the sender {from}",
                        mailbox.email
                    ));
                }
            }
            "message-id" => has_id = true,
            "date" => has_date = true,
            _ => {}
        }
        out.extend_from_slice(field);
    }
    if from_fields != 1 {
        return Err("the message needs exactly one From header".into());
    }
    if !has_id {
        let domain = from.rsplit_once('@').map_or("localhost", |(_, d)| d);
        out.extend_from_slice(format!("Message-ID: <{}@{domain}>\r\n", id.simple()).as_bytes());
    }
    if !has_date {
        let now = crate::clock::now()
            .format(&Rfc2822)
            .map_err(|e| e.to_string())?;
        out.extend_from_slice(format!("Date: {now}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    Ok(out)
}

/// The value of the first header field `name` (lowercase) of a CRLF message.
#[must_use]
pub fn header(raw: &[u8], name: &str) -> Option<String> {
    let (list, _) = fields(raw).ok()?;
    list.into_iter()
        .map(split_field)
        .find(|(n, _)| n == name)
        .map(|(_, v)| v)
}

/// Adds header fields (already valid `Name: value` lines without CRLF) in front of a message.
#[must_use]
pub fn with_headers(raw: &[u8], lines: &[String]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 256);
    for line in lines {
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(raw);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_messages_are_checked_and_completed() {
        let id = Uuid::now_v7();
        let raw = b"From: Shop <NoReply@example.com>\nTo: a@example.org\nBcc: hidden@example.org\nDKIM-Signature: v=1; old\nSubject: Hi\n  there\n\nBody\n";
        let out = String::from_utf8(prepare(raw, "noreply@example.com", id).unwrap()).unwrap();
        assert!(out.contains("Subject: Hi\r\n  there\r\n"), "{out}");
        assert!(!out.to_ascii_lowercase().contains("bcc:"));
        assert!(!out.contains("DKIM-Signature"));
        assert!(out.contains(&format!("Message-ID: <{}@example.com>", id.simple())));
        assert!(out.contains("\r\nDate: "));
        assert!(out.ends_with("\r\n\r\nBody\r\n"));
        assert_eq!(
            header(out.as_bytes(), "subject").as_deref(),
            Some("Hi  there")
        );

        for (bad, why) in [
            (&b"From: other@example.com\r\n\r\nx"[..], "differs"),
            (b"To: a@example.org\r\n\r\nx", "exactly one From"),
            (
                b"From: a@example.com\r\nFrom: a@example.com\r\n\r\nx",
                "exactly one From",
            ),
            (
                b"From: a@example.com\r\nno colon\r\n\r\nx",
                "not an ASCII field",
            ),
            (b"From: a@example.com\r\nSubject: x", "no empty line"),
            (b" folded\r\nFrom: a@example.com\r\n\r\nx", "continuation"),
        ] {
            let error = prepare(bad, "a@example.com", id).unwrap_err();
            assert!(error.contains(why), "{error}");
        }
        let kept = prepare(
            b"From: a@example.com\r\nMessage-ID: <x@y>\r\nDate: Thu, 1 Jan 2026 00:00:00 +0000\r\n\r\nx",
            "a@example.com",
            id,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(kept).unwrap(),
            "From: a@example.com\r\nMessage-ID: <x@y>\r\nDate: Thu, 1 Jan 2026 00:00:00 +0000\r\n\r\nx"
        );
    }
}
