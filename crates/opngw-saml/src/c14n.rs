//! Exclusive XML Canonicalization 1.0 without comments (the only one that is accepted).

use crate::xml::{Attribute, Declaration, Element, Node};

/// Identifier of the algorithm.
pub const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

/// Canonical form of `element`. `skip` leaves out one child of it (the enveloped signature, by
/// identity); `inherited` are the namespace declarations in scope around the element, outermost
/// first; `inclusive` are prefixes treated inclusively (`InclusiveNamespaces`, `#default` for the
/// default namespace).
#[must_use]
pub fn canonicalize(
    element: &Element,
    inherited: &[Declaration],
    inclusive: &[String],
    skip: Option<&Element>,
) -> String {
    let mut writer = Writer {
        out: String::new(),
        inclusive,
        skip: skip.map(std::ptr::from_ref),
    };
    let mut scope: Vec<Declaration> = inherited.to_vec();
    writer.element(element, &mut scope, &mut Vec::new());
    writer.out
}

struct Writer<'a> {
    out: String,
    inclusive: &'a [String],
    skip: Option<*const Element>,
}

/// Innermost declaration of a prefix.
fn lookup<'s>(scope: &'s [Declaration], prefix: &str) -> Option<&'s str> {
    scope
        .iter()
        .rev()
        .find(|(p, _)| p == prefix)
        .map(|(_, uri)| uri.as_str())
}

impl Writer<'_> {
    fn element(
        &mut self,
        element: &Element,
        scope: &mut Vec<Declaration>,
        rendered: &mut Vec<Declaration>,
    ) {
        let (outer_scope, outer_rendered) = (scope.len(), rendered.len());
        scope.extend(element.declarations.iter().cloned());

        // Prefixes the element uses, and those treated inclusively.
        let mut prefixes: Vec<&str> = vec![element.prefix.as_str()];
        prefixes.extend(
            element
                .attributes
                .iter()
                .map(|a| a.prefix.as_str())
                .filter(|p| !p.is_empty()),
        );
        for prefix in self.inclusive {
            let prefix = if prefix == "#default" {
                ""
            } else {
                prefix.as_str()
            };
            if lookup(scope, prefix).is_some() {
                prefixes.push(prefix);
            }
        }
        prefixes.sort_unstable();
        prefixes.dedup();
        let mut declare: Vec<Declaration> = Vec::new();
        for prefix in prefixes.into_iter().filter(|p| *p != "xml") {
            let uri = lookup(scope, prefix).unwrap_or_default();
            let known = lookup(rendered, prefix);
            // `xmlns=""` is only written where a default namespace was written above.
            let needed = match known {
                Some(known) => known != uri,
                None => !uri.is_empty(),
            };
            if needed {
                declare.push((prefix.to_owned(), uri.to_owned()));
            }
        }

        self.out.push('<');
        self.name(&element.prefix, &element.local);
        for (prefix, uri) in &declare {
            self.out.push_str(" xmlns");
            if !prefix.is_empty() {
                self.out.push(':');
                self.out.push_str(prefix);
            }
            self.out.push_str("=\"");
            self.value(uri);
            self.out.push('"');
        }
        let mut attributes: Vec<&Attribute> = element.attributes.iter().collect();
        attributes.sort_by(|a, b| (&a.namespace, &a.local).cmp(&(&b.namespace, &b.local)));
        for attribute in attributes {
            self.out.push(' ');
            self.name(&attribute.prefix, &attribute.local);
            self.out.push_str("=\"");
            self.value(&attribute.value);
            self.out.push('"');
        }
        self.out.push('>');
        rendered.extend(declare);
        for child in &element.children {
            match child {
                Node::Text(text) => self.text(text),
                Node::Element(child) if self.skip == Some(std::ptr::from_ref(child)) => {}
                Node::Element(child) => self.element(child, scope, rendered),
            }
        }
        self.out.push_str("</");
        self.name(&element.prefix, &element.local);
        self.out.push('>');
        scope.truncate(outer_scope);
        rendered.truncate(outer_rendered);
    }

    fn name(&mut self, prefix: &str, local: &str) {
        if !prefix.is_empty() {
            self.out.push_str(prefix);
            self.out.push(':');
        }
        self.out.push_str(local);
    }

    fn value(&mut self, value: &str) {
        for c in value.chars() {
            match c {
                '&' => self.out.push_str("&amp;"),
                '<' => self.out.push_str("&lt;"),
                '"' => self.out.push_str("&quot;"),
                '\t' => self.out.push_str("&#x9;"),
                '\n' => self.out.push_str("&#xA;"),
                '\r' => self.out.push_str("&#xD;"),
                c => self.out.push(c),
            }
        }
    }

    fn text(&mut self, text: &str) {
        for c in text.chars() {
            match c {
                '&' => self.out.push_str("&amp;"),
                '<' => self.out.push_str("&lt;"),
                '>' => self.out.push_str("&gt;"),
                '\r' => self.out.push_str("&#xD;"),
                c => self.out.push(c),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::{Comments, parse};

    fn c14n(text: &str, inclusive: &[&str]) -> String {
        let inclusive: Vec<String> = inclusive.iter().map(|p| (*p).to_owned()).collect();
        canonicalize(
            &parse(text, Comments::Reject).unwrap(),
            &[],
            &inclusive,
            None,
        )
    }

    #[test]
    fn writes_only_used_namespaces_in_order() {
        assert_eq!(
            c14n(
                "<n0:a  xmlns:n0='u0' xmlns:n1='u1' xmlns='d' z='1' n1:b='2' a=\"'&#9;\" ><n0:c/><d xmlns=''/></n0:a>",
                &[]
            ),
            "<n0:a xmlns:n0=\"u0\" xmlns:n1=\"u1\" a=\"'&#x9;\" z=\"1\" n1:b=\"2\"><n0:c></n0:c><d></d></n0:a>"
        );
        assert_eq!(
            c14n("<a xmlns='d'><b xmlns=''><c xmlns='d'/></b></a>", &[]),
            "<a xmlns=\"d\"><b xmlns=\"\"><c xmlns=\"d\"></c></b></a>"
        );
        assert_eq!(
            c14n("<a xmlns:x='u' xmlns:y='v'><b/></a>", &["x"]),
            "<a xmlns:x=\"u\"><b></b></a>"
        );
        assert_eq!(
            c14n("<a>&lt;&gt;&amp;&quot;&#13;</a>", &[]),
            "<a>&lt;&gt;&amp;\"&#xD;</a>"
        );
    }
}
