//! `postgres_changes` bindings and their filters (ADR-0170 §1): which events of which table a
//! subscriber asked for, and Supabase's filter grammar `column=op.value`. Filters only narrow
//! what the checks (§2) let through; they are evaluated on the row as delivered, never on the
//! logged payload.

use serde_json::{Map, Value};

use super::MAX_IN_VALUES;
use crate::changes::ChangeType;

/// The event a binding asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    /// `*`: inserts, updates and deletes.
    All,
    Insert,
    Update,
    Delete,
}

impl EventKind {
    /// `*`, `INSERT`, `UPDATE` or `DELETE` (case-insensitive, as supabase-js sends them).
    ///
    /// # Errors
    ///
    /// Anything else.
    pub fn parse(text: &str) -> Result<Self, String> {
        match text.to_ascii_uppercase().as_str() {
            "*" => Ok(Self::All),
            "INSERT" => Ok(Self::Insert),
            "UPDATE" => Ok(Self::Update),
            "DELETE" => Ok(Self::Delete),
            _ => Err(format!(
                "unknown event {text:?}: INSERT, UPDATE, DELETE or *"
            )),
        }
    }

    /// Whether an event of type `kind` is one of these; `TRUNCATE` never is.
    #[must_use]
    pub const fn accepts(self, kind: ChangeType) -> bool {
        matches!(
            (self, kind),
            (
                Self::All,
                ChangeType::Insert | ChangeType::Update | ChangeType::Delete
            ) | (Self::Insert, ChangeType::Insert)
                | (Self::Update, ChangeType::Update)
                | (Self::Delete, ChangeType::Delete)
        )
    }
}

/// A filter's operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Op {
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
    In,
}

/// One filter of a binding: `column=op.value`, `in` with `(a,b,…)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Filter {
    pub column: String,
    pub op: Op,
    /// One value; `in`: up to [`MAX_IN_VALUES`].
    pub values: Vec<String>,
}

/// The values of `in.(a,"b,c",d)`: separated by commas, optionally in double quotes (a quote
/// inside doubled or backslash-escaped).
fn in_values(text: &str) -> Result<Vec<String>, String> {
    let inner = text
        .strip_prefix('(')
        .and_then(|t| t.strip_suffix(')'))
        .ok_or("an in filter lists its values in parentheses: in.(a,b)")?;
    let mut values = Vec::new();
    let mut chars = inner.chars().peekable();
    loop {
        let mut value = String::new();
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next() {
                    Some('"') if chars.peek() == Some(&'"') => {
                        chars.next();
                        value.push('"');
                    }
                    Some('\\') => value.push(chars.next().ok_or("an unterminated quote")?),
                    Some('"') => break,
                    Some(c) => value.push(c),
                    None => return Err("an unterminated quote".into()),
                }
            }
            match chars.next() {
                None | Some(',') => {}
                Some(_) => return Err("a quoted value is followed by more than a comma".into()),
            }
            values.push(value);
        } else {
            for c in chars.by_ref() {
                if c == ',' {
                    break;
                }
                value.push(c);
            }
            values.push(value.trim().to_owned());
        }
        if chars.peek().is_none() {
            break;
        }
    }
    if inner.ends_with(',') {
        values.push(String::new());
    }
    if values.len() > MAX_IN_VALUES {
        return Err(format!(
            "an in filter has at most {MAX_IN_VALUES} values, not {}",
            values.len()
        ));
    }
    Ok(values)
}

impl Filter {
    /// Parses Supabase's `column=op.value`.
    ///
    /// # Errors
    ///
    /// No column, an unknown operator, `in` without `(…)` or with more than
    /// [`MAX_IN_VALUES`] values.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (column, rest) = text.split_once('=').ok_or("a filter is column=op.value")?;
        let column = column.trim();
        if column.is_empty() {
            return Err("a filter names a column".into());
        }
        let (op, value) = rest.split_once('.').ok_or("a filter is column=op.value")?;
        let op = match op {
            "eq" => Op::Eq,
            "neq" => Op::Neq,
            "lt" => Op::Lt,
            "lte" => Op::Lte,
            "gt" => Op::Gt,
            "gte" => Op::Gte,
            "in" => Op::In,
            other => {
                return Err(format!(
                    "unknown filter operator {other:?}: eq, neq, lt, lte, gt, gte or in"
                ));
            }
        };
        let values = if op == Op::In {
            in_values(value)?
        } else {
            vec![value.to_owned()]
        };
        Ok(Self {
            column: column.to_owned(),
            op,
            values,
        })
    }

    /// Whether `row` passes. A column the row does not have (not selectable for the subscriber,
    /// or not in a delete's key) and a null value pass no operator, `neq` included: what cannot
    /// be compared is not sent.
    #[must_use]
    pub fn matches(&self, row: &Map<String, Value>) -> bool {
        let Some(value) = row.get(&self.column) else {
            return false;
        };
        let text = match value {
            Value::Null => return false,
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let number = |s: &str| s.trim().parse::<f64>().ok().filter(|f| f.is_finite());
        let order = |wanted: &str| match (number(&text), number(wanted)) {
            (Some(a), Some(b)) => a.partial_cmp(&b),
            _ => Some(text.as_str().cmp(wanted)),
        };
        let equal = |wanted: &String| {
            text == *wanted
                || matches!((number(&text), number(wanted)), (Some(a), Some(b)) if (a - b).abs() <= f64::EPSILON * a.abs().max(1.0))
        };
        let first = self.values.first().map_or("", String::as_str);
        match self.op {
            Op::Eq => equal(&first.to_owned()),
            Op::Neq => !equal(&first.to_owned()),
            Op::In => self.values.iter().any(equal),
            Op::Lt => order(first).is_some_and(std::cmp::Ordering::is_lt),
            Op::Lte => order(first).is_some_and(std::cmp::Ordering::is_le),
            Op::Gt => order(first).is_some_and(std::cmp::Ordering::is_gt),
            Op::Gte => order(first).is_some_and(std::cmp::Ordering::is_ge),
        }
    }
}

/// One `postgres_changes` binding of a channel: its id (echoed in `ids` of every event it
/// matches), the event, the table and an optional filter.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Binding {
    pub id: u32,
    pub event: EventKind,
    pub schema: String,
    /// None: every realtime table of the schema.
    pub table: Option<String>,
    pub filter: Option<Filter>,
}

impl Binding {
    /// A binding from the join's `{event, schema, table, filter}`; `table` `*` or empty is every
    /// table of the schema.
    ///
    /// # Errors
    ///
    /// An unknown event or a bad filter.
    pub fn new(
        id: u32,
        (event, schema, table): (&str, &str, Option<&str>),
        filter: Option<&str>,
    ) -> Result<Self, String> {
        Ok(Self {
            id,
            event: EventKind::parse(event)?,
            schema: schema.to_owned(),
            table: table
                .filter(|t| !t.is_empty() && *t != "*")
                .map(str::to_owned),
            filter: filter
                .filter(|f| !f.is_empty())
                .map(Filter::parse)
                .transpose()?,
        })
    }

    /// Whether the binding asks for this table and event type at all (before its filter).
    #[must_use]
    pub fn wants(&self, kind: ChangeType, schema: &str, table: &str) -> bool {
        self.event.accepts(kind)
            && self.schema == schema
            && self.table.as_deref().is_none_or(|t| t == table)
    }

    /// Whether an event passes the filter: on `record` for inserts and updates, on `old_record`
    /// for deletes (only when the column is in it, else a filtered binding gets no delete).
    #[must_use]
    pub fn passes(&self, record: Option<&Map<String, Value>>) -> bool {
        match (&self.filter, record) {
            (None, _) => true,
            (Some(filter), Some(row)) => filter.matches(row),
            (Some(_), None) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[allow(clippy::needless_pass_by_value)] // called with json! literals
    fn row(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn filters_follow_supabase_grammar() {
        let f = Filter::parse("owner_id=eq.42").unwrap();
        assert_eq!(
            (f.column.as_str(), f.op, f.values.as_slice()),
            ("owner_id", Op::Eq, &["42".to_owned()][..])
        );
        let f = Filter::parse("title=eq.a.b=c").unwrap();
        assert_eq!(
            f.values,
            ["a.b=c"],
            "the value is everything after the first dot"
        );
        let f = Filter::parse(r#"status=in.(open, "a,b",closed,"say ""hi""")"#).unwrap();
        assert_eq!(f.values, ["open", "a,b", "closed", "say \"hi\""]);
        for bad in [
            "",
            "=eq.1",
            "id",
            "id=1",
            "id=like.%a%",
            "id=in.1,2",
            r#"id=in.("a)"#,
        ] {
            assert!(Filter::parse(bad).is_err(), "{bad}");
        }
        let many = (0..=MAX_IN_VALUES)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(Filter::parse(&format!("id=in.({many})")).is_err());
        let enough = (0..MAX_IN_VALUES)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            Filter::parse(&format!("id=in.({enough})"))
                .unwrap()
                .values
                .len(),
            MAX_IN_VALUES
        );
    }

    #[test]
    fn filters_compare_numbers_text_and_never_missing_or_null() {
        let r = row(
            json!({ "n": 10, "big": "9007199254740993", "s": "b", "flag": true, "none": null }),
        );
        let pass = |f: &str| Filter::parse(f).unwrap().matches(&r);
        assert!(pass("n=eq.10") && pass("n=eq.10.0") && !pass("n=eq.9"));
        assert!(pass("n=gt.9") && !pass("n=lt.9") && pass("n=gte.10") && pass("n=lte.10"));
        assert!(pass("big=eq.9007199254740993") && pass("big=gt.2"));
        assert!(pass("s=gt.a") && pass("s=neq.c") && pass("s=in.(a,b)") && !pass("s=in.(a,c)"));
        assert!(pass("flag=eq.true") && !pass("flag=eq.false"));
        // What cannot be compared is not sent, neq included.
        assert!(!pass("none=eq.null") && !pass("none=neq.x"));
        assert!(!pass("hidden=neq.x") && !pass("hidden=eq.x"));
    }

    #[test]
    fn bindings_match_events_tables_and_filters() {
        let all = Binding::new(1, ("*", "public", Some("*")), None).unwrap();
        assert!(all.wants(ChangeType::Delete, "public", "todos"));
        assert!(!all.wants(ChangeType::Truncate, "public", "todos"));
        assert!(!all.wants(ChangeType::Insert, "other", "todos"));
        let inserts =
            Binding::new(2, ("insert", "public", Some("todos")), Some("id=eq.1")).unwrap();
        assert!(inserts.wants(ChangeType::Insert, "public", "todos"));
        assert!(!inserts.wants(ChangeType::Update, "public", "todos"));
        assert!(!inserts.wants(ChangeType::Insert, "public", "notes"));
        assert!(inserts.passes(Some(&row(json!({ "id": 1 })))));
        assert!(!inserts.passes(Some(&row(json!({ "id": 2 })))));
        assert!(!inserts.passes(None));
        assert!(Binding::new(3, ("upsert", "public", None), None).is_err());
        assert!(Binding::new(3, ("*", "public", None), Some("bad")).is_err());
    }
}
