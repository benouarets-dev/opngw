//! Normalization before detection: attackers encode payloads so that naive matching misses them.
//! Every function is linear in the input and allocates at most once.

use std::borrow::Cow;

/// Percent-decoding, applied twice (double encoding); `+` becomes a space in form values.
#[must_use]
pub fn url_decode(text: &str, plus: bool) -> Cow<'_, str> {
    let once = percent(text, plus);
    if once.contains('%') {
        Cow::Owned(percent(&once, false).into_owned())
    } else {
        once
    }
}

fn percent(text: &str, plus: bool) -> Cow<'_, str> {
    if !(text.contains('%') || plus && text.contains('+')) {
        return Cow::Borrowed(text);
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = |b: u8| (b as char).to_digit(16);
                if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    out.push(u8::try_from(h * 16 + l).unwrap_or(0));
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            b'+' if plus => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

/// HTML entities: named ones attackers use, decimal and hex references.
#[must_use]
pub fn html_decode(text: &str) -> Cow<'_, str> {
    if !text.contains('&') {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = rest.bytes().take(12).position(|b| b == b';');
        let decoded = end.and_then(|end| {
            let entity = &rest[1..end];
            let c = match entity.to_ascii_lowercase().as_str() {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "amp" => Some('&'),
                "colon" => Some(':'),
                "tab" => Some('\t'),
                "newline" => Some('\n'),
                "lpar" => Some('('),
                "rpar" => Some(')'),
                "sol" => Some('/'),
                e if e.starts_with("#x") => u32::from_str_radix(&e[2..], 16)
                    .ok()
                    .and_then(char::from_u32),
                e if e.starts_with('#') => e[1..].parse().ok().and_then(char::from_u32),
                _ => None,
            }?;
            Some((c, end + 1))
        });
        if let Some((c, len)) = decoded {
            out.push(c);
            rest = &rest[len..];
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// Lower case, backslashes as slashes, NUL removed – the common form for path checks.
#[must_use]
pub fn path_form(text: &str) -> String {
    text.chars()
        .filter(|c| *c != '\0')
        .map(|c| {
            if c == '\\' {
                '/'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

/// Lower case without whitespace and control characters (`java\tscript:` → `javascript:`).
#[must_use]
pub fn compact(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_layers() {
        assert_eq!(url_decode("%253Cscript%253E", false), "<script>");
        assert_eq!(url_decode("a+b%20c", true), "a b c");
        assert_eq!(url_decode("100%", false), "100%");
        assert_eq!(url_decode("%zz%4", false), "%zz%4");
        assert_eq!(
            html_decode("&lt;img&#x20;src&#61;x&gt;&amp;&unknown;"),
            "<img src=x>&&unknown;"
        );
        assert_eq!(path_form("..\\WINDOWS\0\\win.ini"), "../windows/win.ini");
        assert_eq!(compact("Java\tScript :"), "javascript:");
    }
}
