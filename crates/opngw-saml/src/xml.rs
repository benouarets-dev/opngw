//! A strict XML parser for signed documents. It accepts the small subset identity providers use and
//! rejects everything that has been used to attack signature checks: document types, entities,
//! processing instructions, comments (in signed documents), CDATA and duplicate attributes. Names keep
//! their prefixes, because canonicalization needs them.

/// Largest document.
pub const MAX_BYTES: usize = 512 * 1024;
/// Deepest nesting.
const MAX_DEPTH: usize = 64;
/// Most nodes.
const MAX_NODES: usize = 20_000;
/// Most attributes and namespace declarations of an element.
const MAX_ATTRIBUTES: usize = 64;

/// Namespace of the prefix `xml`.
pub const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
/// Namespace of `xmlns` declarations.
const XMLNS_NS: &str = "http://www.w3.org/2000/xmlns/";

/// Why a document is not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{reason} at byte {position}")]
pub struct XmlError {
    /// What is wrong.
    pub reason: &'static str,
    /// Where.
    pub position: usize,
}

/// What to do with comments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comments {
    /// Reject the document.
    Reject,
    /// Leave them out (metadata, which is read by its administrator, not verified).
    Skip,
}

/// An attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    /// Prefix, empty if none.
    pub prefix: String,
    /// Local name.
    pub local: String,
    /// Namespace, empty if none.
    pub namespace: String,
    /// Value, normalized.
    pub value: String,
}

/// A namespace declaration: prefix (empty = default) and URI (empty = none).
pub type Declaration = (String, String);

/// A child of an element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// Text.
    Text(String),
    /// An element.
    Element(Element),
}

/// An element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    /// Prefix, empty if none.
    pub prefix: String,
    /// Local name.
    pub local: String,
    /// Namespace, empty if none.
    pub namespace: String,
    /// Attributes without namespace declarations.
    pub attributes: Vec<Attribute>,
    /// Namespace declarations.
    pub declarations: Vec<Declaration>,
    /// Children.
    pub children: Vec<Node>,
}

impl Element {
    /// Whether the element has this namespace and name.
    #[must_use]
    pub fn is(&self, namespace: &str, local: &str) -> bool {
        self.namespace == namespace && self.local == local
    }

    /// An attribute without namespace.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|a| a.namespace.is_empty() && a.local == name)
            .map(|a| a.value.as_str())
    }

    /// Child elements.
    pub fn elements(&self) -> impl Iterator<Item = &Self> {
        self.children.iter().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    /// Child elements with this name.
    pub fn all<'a>(
        &'a self,
        namespace: &'a str,
        local: &'a str,
    ) -> impl Iterator<Item = &'a Self> + 'a {
        self.elements().filter(move |e| e.is(namespace, local))
    }

    /// The only child element with this name; `None` if there is none or more than one.
    #[must_use]
    pub fn only(&self, namespace: &str, local: &str) -> Option<&Self> {
        let mut found = self.elements().filter(|e| e.is(namespace, local));
        let first = found.next()?;
        found.next().is_none().then_some(first)
    }

    /// The text of an element that has text only, without surrounding white space.
    #[must_use]
    pub fn text(&self) -> Option<String> {
        let mut text = String::new();
        for child in &self.children {
            match child {
                Node::Text(t) => text.push_str(t),
                Node::Element(_) => return None,
            }
        }
        Some(text.trim_matches([' ', '\t', '\r', '\n']).to_owned())
    }

    /// Calls `visit` for the element and everything below.
    pub fn walk<'a>(&'a self, visit: &mut dyn FnMut(&'a Self)) {
        visit(self);
        for child in self.elements() {
            child.walk(visit);
        }
    }
}

/// Parses a document.
///
/// # Errors
///
/// Returns the first thing that is not accepted.
pub fn parse(text: &str, comments: Comments) -> Result<Element, XmlError> {
    let mut parser = Parser {
        text,
        at: 0,
        comments,
        nodes: 0,
        scope: vec![("xml".to_owned(), XML_NS.to_owned())],
    };
    if text.len() > MAX_BYTES {
        return parser.fail("the document is too large");
    }
    parser.declaration()?;
    parser.misc()?;
    let root = parser.element(0)?;
    parser.misc()?;
    if parser.at != text.len() {
        return parser.fail("content after the document element");
    }
    Ok(root)
}

struct Parser<'a> {
    text: &'a str,
    at: usize,
    comments: Comments,
    nodes: usize,
    /// Namespace declarations in scope, innermost last.
    scope: Vec<Declaration>,
}

const fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Characters XML 1.0 allows.
const fn is_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..)
}

impl<'a> Parser<'a> {
    fn fail<T>(&self, reason: &'static str) -> Result<T, XmlError> {
        Err(XmlError {
            reason,
            position: self.at,
        })
    }

    fn rest(&self) -> &'a str {
        self.text.get(self.at..).unwrap_or_default()
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn eat(&mut self, token: &str) -> bool {
        let found = self.rest().starts_with(token);
        if found {
            self.at += token.len();
        }
        found
    }

    fn expect(&mut self, token: &str, reason: &'static str) -> Result<(), XmlError> {
        if self.eat(token) {
            Ok(())
        } else {
            self.fail(reason)
        }
    }

    /// Skips white space; tells whether there was some.
    fn space(&mut self) -> bool {
        let start = self.at;
        while self.peek().is_some_and(is_space) {
            self.at += 1;
        }
        self.at > start
    }

    /// `<?xml version="1.0" encoding="UTF-8"?>`
    fn declaration(&mut self) -> Result<(), XmlError> {
        if !self.rest().starts_with("<?xml") {
            return Ok(());
        }
        let Some(end) = self.rest().find("?>") else {
            return self.fail("unfinished XML declaration");
        };
        let declaration = &self.rest()["<?xml".len()..end];
        let lower = declaration.to_ascii_lowercase();
        let encoding_ok =
            !lower.contains("encoding") || lower.contains("\"utf-8\"") || lower.contains("'utf-8'");
        if !declaration.starts_with(|c: char| c.is_ascii_whitespace())
            || !lower.contains("1.0")
            || !encoding_ok
        {
            return self.fail("only XML 1.0 in UTF-8 is accepted");
        }
        self.at += end + 2;
        Ok(())
    }

    /// White space and (if allowed) comments around the document element.
    fn misc(&mut self) -> Result<(), XmlError> {
        loop {
            self.space();
            if !self.rest().starts_with("<!--") {
                return Ok(());
            }
            self.comment()?;
        }
    }

    fn comment(&mut self) -> Result<(), XmlError> {
        if self.comments == Comments::Reject {
            return self.fail("comments are not accepted");
        }
        self.expect("<!--", "comment expected")?;
        let Some(end) = self.rest().find("--") else {
            return self.fail("unfinished comment");
        };
        self.at += end;
        self.expect("-->", "-- in a comment")
    }

    /// A name without colon (`NCName`); ASCII only, which is all the protocols use.
    fn ncname(&mut self) -> Result<String, XmlError> {
        let bytes = self.rest().as_bytes();
        let first_ok = bytes
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_');
        if !first_ok {
            return self.fail("name expected");
        }
        let len = bytes
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            .count();
        let name = self.rest()[..len].to_owned();
        self.at += len;
        Ok(name)
    }

    /// Prefix (or empty) and local name.
    fn qname(&mut self) -> Result<(String, String), XmlError> {
        let first = self.ncname()?;
        if self.eat(":") {
            Ok((first, self.ncname()?))
        } else {
            Ok((String::new(), first))
        }
    }

    /// A reference after `&`: a predefined entity or a character.
    fn reference(&mut self) -> Result<char, XmlError> {
        let Some(end) = self.rest().find(';').filter(|end| *end <= 10) else {
            return self.fail("unfinished reference");
        };
        let name = &self.rest()[1..end];
        let c = match name {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => {
                let code = match name.strip_prefix("#x") {
                    Some(hex) if hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
                        u32::from_str_radix(hex, 16).ok()
                    }
                    Some(_) => None,
                    None => name
                        .strip_prefix('#')
                        .filter(|d| d.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|d| d.parse().ok()),
                };
                code.and_then(char::from_u32).filter(|c| is_char(*c))
            }
        };
        match c {
            Some(c) => {
                self.at += end + 1;
                Ok(c)
            }
            None => self.fail("unknown reference"),
        }
    }

    fn value(&mut self) -> Result<String, XmlError> {
        let quote = match self.peek() {
            Some(q @ (b'"' | b'\'')) => char::from(q),
            _ => return self.fail("quoted value expected"),
        };
        self.at += 1;
        let mut value = String::new();
        loop {
            match self.rest().chars().next() {
                None | Some('<') => return self.fail("unfinished value"),
                Some('&') => value.push(self.reference()?),
                Some(c) if c == quote => {
                    self.at += 1;
                    return Ok(value);
                }
                // Attribute value normalization: literal white space becomes a space (a line end
                // counts once).
                Some('\r') => {
                    self.at += 1;
                    self.eat("\n");
                    value.push(' ');
                }
                Some('\n' | '\t') => {
                    self.at += 1;
                    value.push(' ');
                }
                Some(c) if is_char(c) => {
                    self.at += c.len_utf8();
                    value.push(c);
                }
                Some(_) => return self.fail("character not allowed"),
            }
        }
    }

    fn resolve(&self, prefix: &str) -> Option<&str> {
        self.scope
            .iter()
            .rev()
            .find(|(p, _)| p == prefix)
            .map(|(_, uri)| uri.as_str())
    }

    fn element(&mut self, depth: usize) -> Result<Element, XmlError> {
        if depth >= MAX_DEPTH {
            return self.fail("nested too deeply");
        }
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return self.fail("too many nodes");
        }
        if !self.rest().starts_with('<')
            || self.rest().starts_with("<!")
            || self.rest().starts_with("<?")
        {
            return self.fail("element expected");
        }
        self.at += 1;
        let (prefix, local) = self.qname()?;
        let mut raw: Vec<(String, String, String)> = Vec::new();
        let mut declarations: Vec<Declaration> = Vec::new();
        let empty = loop {
            let spaced = self.space();
            if self.eat("/>") {
                break true;
            }
            if self.eat(">") {
                break false;
            }
            if !spaced {
                return self.fail("white space expected");
            }
            if raw.len() + declarations.len() >= MAX_ATTRIBUTES {
                return self.fail("too many attributes");
            }
            let (p, l) = self.qname()?;
            self.space();
            self.expect("=", "= expected")?;
            self.space();
            let value = self.value()?;
            let declared = match (p.as_str(), l.as_str()) {
                ("", "xmlns") => Some(String::new()),
                ("xmlns", _) => Some(l.clone()),
                _ => None,
            };
            match declared {
                None => raw.push((p, l, value)),
                Some(name) => {
                    let reserved = matches!(name.as_str(), "xml" | "xmlns")
                        || value == XML_NS
                        || value == XMLNS_NS;
                    // Namespaces in XML 1.0: a prefix cannot be undeclared.
                    if reserved || (value.is_empty() && !name.is_empty()) {
                        return self.fail("namespace declaration not allowed");
                    }
                    if declarations.iter().any(|(n, _)| *n == name) {
                        return self.fail("namespace declared twice");
                    }
                    declarations.push((name, value));
                }
            }
        };
        let outer = self.scope.len();
        self.scope.extend(declarations.iter().cloned());
        let element = self.finish(prefix, local, raw, declarations, empty, depth);
        self.scope.truncate(outer);
        element
    }

    /// Resolves names and reads the content up to the end tag.
    fn finish(
        &mut self,
        prefix: String,
        local: String,
        raw: Vec<(String, String, String)>,
        declarations: Vec<Declaration>,
        empty: bool,
        depth: usize,
    ) -> Result<Element, XmlError> {
        let namespace = match self.resolve(&prefix) {
            Some(uri) => uri.to_owned(),
            None if prefix.is_empty() => String::new(),
            None => return self.fail("undeclared prefix"),
        };
        let mut attributes: Vec<Attribute> = Vec::with_capacity(raw.len());
        for (p, l, value) in raw {
            let uri = match (p.as_str(), self.resolve(&p)) {
                ("", _) => String::new(),
                (_, Some(uri)) => uri.to_owned(),
                (_, None) => return self.fail("undeclared prefix"),
            };
            if attributes
                .iter()
                .any(|a| a.namespace == uri && a.local == l)
            {
                return self.fail("attribute given twice");
            }
            attributes.push(Attribute {
                prefix: p,
                local: l,
                namespace: uri,
                value,
            });
        }
        let children = if empty {
            Vec::new()
        } else {
            self.content(&prefix, &local, depth)?
        };
        Ok(Element {
            prefix,
            local,
            namespace,
            attributes,
            declarations,
            children,
        })
    }

    fn content(&mut self, prefix: &str, local: &str, depth: usize) -> Result<Vec<Node>, XmlError> {
        let mut children = Vec::new();
        let mut text = String::new();
        loop {
            let rest = self.rest();
            if rest.starts_with("</") {
                self.at += 2;
                let (p, l) = self.qname()?;
                self.space();
                self.expect(">", "> expected")?;
                if p != prefix || l != local {
                    return self.fail("end tag does not match");
                }
                if !text.is_empty() {
                    children.push(Node::Text(text));
                }
                return Ok(children);
            }
            if rest.starts_with("<!--") {
                self.comment()?;
                continue;
            }
            match rest.chars().next() {
                None => return self.fail("unfinished element"),
                Some('<') => {
                    if !text.is_empty() {
                        children.push(Node::Text(std::mem::take(&mut text)));
                    }
                    children.push(Node::Element(self.element(depth + 1)?));
                }
                Some('&') => text.push(self.reference()?),
                // Line ends are normalized to one line feed.
                Some('\r') => {
                    self.at += 1;
                    self.eat("\n");
                    text.push('\n');
                }
                Some(c) if is_char(c) => {
                    if rest.starts_with("]]>") {
                        return self.fail("]]> in text");
                    }
                    self.at += c.len_utf8();
                    text.push(c);
                }
                Some(_) => return self.fail("character not allowed"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reject(text: &str) -> &'static str {
        parse(text, Comments::Reject).unwrap_err().reason
    }

    #[test]
    fn reads_the_accepted_subset() {
        let e = parse(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<a:x xmlns:a='u' xmlns='d' k=\"1 &lt;&#x41;\n2\" a:k='3'><y/>t&amp;\r\nu</a:x> ",
            Comments::Reject,
        )
        .unwrap();
        assert!(e.is("u", "x"));
        assert_eq!(e.attribute("k"), Some("1 <A 2"));
        assert!(e.only("d", "y").is_some());
        assert_eq!(e.children[1], Node::Text("t&\nu".into()));
        let e = parse("<!-- c --><x><!-- d -->a<!-- e -->b</x>", Comments::Skip).unwrap();
        assert_eq!(e.text().as_deref(), Some("ab"));
    }

    #[test]
    fn rejects_everything_else() {
        assert_eq!(reject("<!DOCTYPE x><x/>"), "element expected");
        assert_eq!(reject("<x><![CDATA[a]]></x>"), "element expected");
        assert_eq!(reject("<x><?pi?></x>"), "element expected");
        assert_eq!(reject("<?pi?><x/>"), "element expected");
        assert_eq!(reject("<x>a<!-- c -->b</x>"), "comments are not accepted");
        assert_eq!(reject("<x>&e;</x>"), "unknown reference");
        assert_eq!(reject("<x>&#0;</x>"), "unknown reference");
        assert_eq!(reject("<x>&#+65;</x>"), "unknown reference");
        assert_eq!(reject("<x a='1' a='2'/>"), "attribute given twice");
        assert_eq!(
            reject("<x xmlns:a='u' xmlns:b='u' a:k='1' b:k='2'/>"),
            "attribute given twice"
        );
        assert_eq!(reject("<a:x/>"), "undeclared prefix");
        assert_eq!(
            reject("<x xmlns:a=''/>"),
            "namespace declaration not allowed"
        );
        assert_eq!(
            reject("<x xmlns:xml='u'/>"),
            "namespace declaration not allowed"
        );
        assert_eq!(reject("<x/><y/>"), "content after the document element");
        assert_eq!(reject("<x></y>"), "end tag does not match");
        assert_eq!(reject("<x>"), "unfinished element");
        assert_eq!(reject("<x a='1'b='2'/>"), "white space expected");
        assert_eq!(reject("<x>]]></x>"), "]]> in text");
        assert_eq!(reject("<x>\u{1}</x>"), "character not allowed");
        assert_eq!(
            reject("<?xml version='1.0' encoding='utf-16'?><x/>"),
            "only XML 1.0 in UTF-8 is accepted"
        );
        assert_eq!(reject(&"<x>".repeat(100)), "nested too deeply");
        assert_eq!(
            reject(&format!("<x>{}</x>", "<y/>".repeat(MAX_NODES))),
            "too many nodes"
        );
    }
}
