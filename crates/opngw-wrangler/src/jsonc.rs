//! JSONC as Wrangler reads it: `//` and `/* */` comments and trailing commas.

/// The JSON text of JSONC: comments become spaces (positions stay), trailing commas are dropped.
#[must_use]
pub fn strip(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            // A string: copied as it is, escapes included.
            out.push(b);
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                out.push(c);
                i += 1;
                if c == b'\\' && i < bytes.len() {
                    out.push(bytes[i]);
                    i += 1;
                } else if c == b'"' {
                    break;
                }
            }
        } else if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
        } else if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            out.extend_from_slice(b"  ");
            i += 2;
            while i < bytes.len() && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            if i < bytes.len() {
                out.extend_from_slice(b"  ");
                i += 2;
            }
        } else if b == b',' {
            // A comma followed only by whitespace (and comments, already gone) up to `}` or `]`.
            let mut j = i + 1;
            let mut rest = Vec::new();
            loop {
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'/') && bytes.get(j + 1) == Some(&b'/') {
                    while j < bytes.len() && bytes[j] != b'\n' {
                        j += 1;
                    }
                    continue;
                }
                if bytes.get(j) == Some(&b'/') && bytes.get(j + 1) == Some(&b'*') {
                    j += 2;
                    while j < bytes.len() && !(bytes[j] == b'*' && bytes.get(j + 1) == Some(&b'/'))
                    {
                        j += 1;
                    }
                    j += 2;
                    continue;
                }
                break;
            }
            rest.push(bytes.get(j).copied());
            if matches!(rest[0], Some(b'}' | b']')) {
                out.push(b' ');
            } else {
                out.push(b',');
            }
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::strip;

    #[test]
    fn comments_and_trailing_commas_go() {
        let text = "{\n  // a comment\n  \"a\": \"x // not a comment\", /* block */\n  \"b\": [1, 2,],\n}\n";
        let value: serde_json::Value = serde_json::from_str(&strip(text)).unwrap();
        assert_eq!(value["a"], "x // not a comment");
        assert_eq!(value["b"], serde_json::json!([1, 2]));
    }

    #[test]
    fn escaped_quotes_stay_in_strings() {
        let text = r#"{"a": "say \"hi\" /* no */",}"#;
        let value: serde_json::Value = serde_json::from_str(&strip(text)).unwrap();
        assert_eq!(value["a"], "say \"hi\" /* no */");
    }
}
