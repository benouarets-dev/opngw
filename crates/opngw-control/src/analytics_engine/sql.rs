//! Cloudflare Analytics Engine's SQL (ADR-0140 §4): a parser of its documented `ClickHouse` subset
//! and a translator into SQLite SQL over the tenant's `data_points` table.
//!
//! Safety: user text never reaches the generated SQL. Identifiers are only the fixed column names
//! and function names of the tables below; every literal is bound as a parameter. What is not in
//! the subset is refused with a message naming it and its position.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::Value;

/// Most rows one answer carries.
pub const MAX_ROWS: u64 = 10_000;
/// Longest query text.
pub const MAX_SQL: usize = 64 * 1024;
/// Deepest expression nesting.
const MAX_DEPTH: usize = 64;

/// A query the API refuses, with the position (in characters) it refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlError {
    pub message: String,
}

impl SqlError {
    fn at(message: impl Into<String>, position: usize) -> Self {
        Self {
            message: format!("{} at position {}", message.into(), position + 1),
        }
    }

    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for SqlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

type Result<T> = std::result::Result<T, SqlError>;

// --------------------------------------------------------------------------------------- lexer

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    /// A quoted identifier (`"x"` or `` `x` ``): never a keyword.
    Quoted(String),
    Str(String),
    Int(i128),
    Float(f64),
    Sym(&'static str),
    End,
}

#[derive(Debug, Clone)]
struct Token {
    tok: Tok,
    /// Byte offset in the text.
    at: usize,
}

const SYMBOLS: [&str; 18] = [
    "!=", "<>", "<=", ">=", "==", "(", ")", ",", "*", "+", "-", "/", "%", "=", "<", ">", ".", ";",
];

#[allow(clippy::too_many_lines)]
fn lex(text: &str) -> Result<Vec<Token>> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Comments: `-- …` to the end of the line and `/* … */`.
        if text[i..].starts_with("--") {
            i = text[i..].find('\n').map_or(bytes.len(), |n| i + n);
            continue;
        }
        if text[i..].starts_with("/*") {
            i = text[i + 2..]
                .find("*/")
                .map(|n| i + 2 + n + 2)
                .ok_or_else(|| SqlError::at("unterminated comment", i))?;
            continue;
        }
        let start = i;
        if c == b'\'' {
            let mut value = String::new();
            i += 1;
            loop {
                let Some(ch) = text[i..].chars().next() else {
                    return Err(SqlError::at("unterminated string", start));
                };
                i += ch.len_utf8();
                match ch {
                    '\'' if text[i..].starts_with('\'') => {
                        value.push('\'');
                        i += 1;
                    }
                    '\'' => break,
                    '\\' => {
                        let Some(next) = text[i..].chars().next() else {
                            return Err(SqlError::at("unterminated string", start));
                        };
                        i += next.len_utf8();
                        value.push(match next {
                            'n' => '\n',
                            't' => '\t',
                            'r' => '\r',
                            '0' => '\0',
                            other => other,
                        });
                    }
                    other => value.push(other),
                }
            }
            out.push(Token {
                tok: Tok::Str(value),
                at: start,
            });
            continue;
        }
        if c == b'"' || c == b'`' {
            let close = text[i + 1..]
                .find(c as char)
                .ok_or_else(|| SqlError::at("unterminated identifier", start))?;
            out.push(Token {
                tok: Tok::Quoted(text[i + 1..i + 1 + close].to_owned()),
                at: start,
            });
            i += close + 2;
            continue;
        }
        if c.is_ascii_digit() || (c == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
                let mut j = i + 1;
                if j < bytes.len() && (bytes[j] == b'+' || bytes[j] == b'-') {
                    j += 1;
                }
                if j < bytes.len() && bytes[j].is_ascii_digit() {
                    i = j;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
            }
            let literal = &text[start..i];
            let tok = if literal.contains(['.', 'e', 'E']) {
                Tok::Float(
                    literal
                        .parse()
                        .map_err(|_| SqlError::at(format!("invalid number {literal}"), start))?,
                )
            } else {
                Tok::Int(
                    literal
                        .parse()
                        .map_err(|_| SqlError::at(format!("invalid number {literal}"), start))?,
                )
            };
            out.push(Token { tok, at: start });
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(Token {
                tok: Tok::Ident(text[start..i].to_owned()),
                at: start,
            });
            continue;
        }
        let Some(sym) = SYMBOLS.iter().find(|s| text[i..].starts_with(**s)) else {
            let ch = text[i..].chars().next().unwrap_or('?');
            return Err(SqlError::at(format!("unexpected character {ch:?}"), start));
        };
        out.push(Token {
            tok: Tok::Sym(sym),
            at: start,
        });
        i += sym.len();
    }
    out.push(Token {
        tok: Tok::End,
        at: text.len(),
    });
    Ok(out)
}

// ----------------------------------------------------------------------------------------- AST

/// A literal value.
#[derive(Debug, Clone, PartialEq)]
enum Lit {
    Str(String),
    Int(i128),
    Float(f64),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    Second,
    Minute,
    Hour,
    Day,
    Week,
    Month,
    Quarter,
    Year,
}

impl Unit {
    fn parse(word: &str) -> Option<Self> {
        Some(match word.to_ascii_uppercase().trim_end_matches('S') {
            "SECOND" => Self::Second,
            "MINUTE" => Self::Minute,
            "HOUR" => Self::Hour,
            "DAY" => Self::Day,
            "WEEK" => Self::Week,
            "MONTH" => Self::Month,
            "QUARTER" => Self::Quarter,
            "YEAR" => Self::Year,
            _ => return None,
        })
    }

    /// Seconds of one unit, for the units of fixed length.
    const fn seconds(self) -> Option<i64> {
        match self {
            Self::Second => Some(1),
            Self::Minute => Some(60),
            Self::Hour => Some(3600),
            Self::Day => Some(86_400),
            Self::Week => Some(7 * 86_400),
            Self::Month | Self::Quarter | Self::Year => None,
        }
    }

    /// Months of one unit, for the calendar units.
    const fn months(self) -> Option<i64> {
        match self {
            Self::Month => Some(1),
            Self::Quarter => Some(3),
            Self::Year => Some(12),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Expr {
    Ident(String, usize),
    Lit(Lit, usize),
    Interval(i64, Unit, usize),
    Star(usize),
    Neg(Box<Expr>, usize),
    Not(Box<Expr>, usize),
    Binary(&'static str, Box<Expr>, Box<Expr>, usize),
    Call {
        name: String,
        params: Vec<Expr>,
        args: Vec<Expr>,
        distinct: bool,
        at: usize,
    },
    In(Box<Expr>, Vec<Expr>, bool, usize),
    Like(Box<Expr>, Box<Expr>, bool, bool, usize),
    IsNull(Box<Expr>, bool, usize),
}

impl Expr {
    const fn at(&self) -> usize {
        match self {
            Self::Ident(_, at)
            | Self::Lit(_, at)
            | Self::Interval(_, _, at)
            | Self::Star(at)
            | Self::Neg(_, at)
            | Self::Not(_, at)
            | Self::Binary(_, _, _, at)
            | Self::Call { at, .. }
            | Self::In(_, _, _, at)
            | Self::Like(_, _, _, _, at)
            | Self::IsNull(_, _, at) => *at,
        }
    }
}

/// Output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    JsonEachRow,
    TabSeparated,
}

impl Format {
    fn parse(word: &str) -> Option<Self> {
        match word.to_ascii_lowercase().as_str() {
            "json" => Some(Self::Json),
            "jsoneachrow" => Some(Self::JsonEachRow),
            "tabseparated" | "tsv" => Some(Self::TabSeparated),
            _ => None,
        }
    }

    /// The answer's content type.
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::JsonEachRow => "application/x-ndjson",
            Self::TabSeparated => "text/tab-separated-values; charset=utf-8",
        }
    }
}

#[derive(Debug, Clone)]
struct Item {
    expr: Expr,
    alias: Option<String>,
    /// The expression's text, the column's name without an alias.
    text: String,
}

#[derive(Debug, Clone)]
struct Select {
    distinct: bool,
    items: Vec<Item>,
    from: Option<(String, usize)>,
    filter: Option<Expr>,
    group_by: Vec<Expr>,
    having: Option<Expr>,
    /// Key, descending, and the key's text.
    order_by: Vec<(Expr, bool, String)>,
    limit: Option<u64>,
    offset: Option<u64>,
}

/// What a statement is.
#[derive(Debug, Clone)]
enum Statement {
    Select(Box<Select>),
    ShowTables,
    ShowTimezones,
    ShowTimezone,
}

// -------------------------------------------------------------------------------------- parser

struct Parser<'a> {
    text: &'a str,
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

/// Words that end an expression or an alias-less item.
const RESERVED: [&str; 22] = [
    "SELECT", "FROM", "WHERE", "GROUP", "BY", "HAVING", "ORDER", "LIMIT", "OFFSET", "FORMAT",
    "AND", "OR", "NOT", "AS", "ASC", "DESC", "IN", "LIKE", "ILIKE", "IS", "UNION", "JOIN",
];

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Result<Self> {
        Ok(Self {
            text,
            tokens: lex(text)?,
            pos: 0,
            depth: 0,
        })
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.pos]
    }

    fn next(&mut self) -> Token {
        let token = self.tokens[self.pos].clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        token
    }

    fn keyword(&self, word: &str) -> bool {
        matches!(&self.peek().tok, Tok::Ident(w) if w.eq_ignore_ascii_case(word))
    }

    fn eat_keyword(&mut self, word: &str) -> bool {
        if self.keyword(word) {
            self.next();
            true
        } else {
            false
        }
    }

    fn expect_keyword(&mut self, word: &str) -> Result<()> {
        if self.eat_keyword(word) {
            Ok(())
        } else {
            Err(self.unexpected(&format!("expected {word}")))
        }
    }

    fn sym(&self, s: &str) -> bool {
        matches!(&self.peek().tok, Tok::Sym(x) if *x == s)
    }

    fn eat_sym(&mut self, s: &str) -> bool {
        if self.sym(s) {
            self.next();
            true
        } else {
            false
        }
    }

    fn expect_sym(&mut self, s: &str) -> Result<()> {
        if self.eat_sym(s) {
            Ok(())
        } else {
            Err(self.unexpected(&format!("expected {s}")))
        }
    }

    fn unexpected(&self, what: &str) -> SqlError {
        let token = self.peek();
        let found = if token.tok == Tok::End {
            "the end of the query".to_owned()
        } else {
            let end = self.tokens[self.pos + 1..]
                .first()
                .map_or(self.text.len(), |t| t.at);
            format!("'{}'", self.text[token.at..end].trim())
        };
        SqlError::at(format!("{what}, found {found}"), token.at)
    }

    fn statement(&mut self) -> Result<(Statement, Format)> {
        let statement = if self.eat_keyword("SHOW") {
            if self.eat_keyword("TABLES") {
                Statement::ShowTables
            } else if self.eat_keyword("TIMEZONES") {
                Statement::ShowTimezones
            } else if self.eat_keyword("TIMEZONE") {
                Statement::ShowTimezone
            } else {
                return Err(self.unexpected("expected TABLES, TIMEZONES or TIMEZONE"));
            }
        } else if self.keyword("SELECT") {
            Statement::Select(Box::new(self.select()?))
        } else {
            return Err(self.unexpected("only SELECT and SHOW statements are supported"));
        };
        let mut format = Format::Json;
        if self.eat_keyword("FORMAT") {
            let token = self.next();
            let word = match &token.tok {
                Tok::Ident(w) | Tok::Quoted(w) => w.clone(),
                _ => String::new(),
            };
            format = Format::parse(&word).ok_or_else(|| {
                SqlError::at(
                    format!("unknown format {word:?}; use JSON, JSONEachRow or TabSeparated"),
                    token.at,
                )
            })?;
        }
        self.eat_sym(";");
        if !matches!(self.peek().tok, Tok::End) {
            return Err(self.unexpected("expected the end of the query"));
        }
        Ok((statement, format))
    }

    /// The selected expressions, each with its alias (`AS x`, or a bare name that is not a
    /// keyword) and its source text.
    fn items(&mut self) -> Result<Vec<Item>> {
        let mut items = Vec::new();
        loop {
            let start = self.peek().at;
            let expr = self.expr()?;
            let end = self.peek().at;
            let text = self.text[start..end].trim().to_owned();
            let bare = matches!(&self.peek().tok, Tok::Ident(w) if !RESERVED.iter().any(|r| w.eq_ignore_ascii_case(r)))
                || matches!(self.peek().tok, Tok::Quoted(_));
            let alias = if self.eat_keyword("AS") || bare {
                Some(self.name("an alias")?)
            } else {
                None
            };
            items.push(Item { expr, alias, text });
            if !self.eat_sym(",") {
                return Ok(items);
            }
        }
    }

    fn select(&mut self) -> Result<Select> {
        self.expect_keyword("SELECT")?;
        let distinct = self.eat_keyword("DISTINCT");
        let items = self.items()?;
        let from = if self.eat_keyword("FROM") {
            if self.sym("(") {
                return Err(self.unexpected("subqueries are not supported"));
            }
            let at = self.peek().at;
            Some((self.name("a table name")?, at))
        } else {
            None
        };
        for word in [
            "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "CROSS", "ARRAY", "UNION", "SAMPLE",
        ] {
            if self.keyword(word) {
                return Err(self.unexpected(&format!("{word} is not supported")));
            }
        }
        let filter = if self.eat_keyword("WHERE") {
            Some(self.expr()?)
        } else {
            None
        };
        let mut group_by = Vec::new();
        if self.eat_keyword("GROUP") {
            self.expect_keyword("BY")?;
            loop {
                group_by.push(self.expr()?);
                if !self.eat_sym(",") {
                    break;
                }
            }
        }
        let having = if self.eat_keyword("HAVING") {
            Some(self.expr()?)
        } else {
            None
        };
        let mut order_by = Vec::new();
        if self.eat_keyword("ORDER") {
            self.expect_keyword("BY")?;
            loop {
                let start = self.peek().at;
                let expr = self.expr()?;
                let key_text = self.text[start..self.peek().at].trim().to_owned();
                let desc = if self.eat_keyword("DESC") {
                    true
                } else {
                    self.eat_keyword("ASC");
                    false
                };
                order_by.push((expr, desc, key_text));
                if !self.eat_sym(",") {
                    break;
                }
            }
        }
        let mut limit = None;
        let mut offset = None;
        if self.eat_keyword("LIMIT") {
            if !self.eat_keyword("ALL") {
                let first = self.count("LIMIT")?;
                if self.eat_sym(",") {
                    offset = Some(first);
                    limit = Some(self.count("LIMIT")?);
                } else {
                    limit = Some(first);
                }
            }
            if self.keyword("BY") {
                return Err(self.unexpected("LIMIT BY is not supported"));
            }
        }
        if self.eat_keyword("OFFSET") {
            offset = Some(self.count("OFFSET")?);
        }
        Ok(Select {
            distinct,
            items,
            from,
            filter,
            group_by,
            having,
            order_by,
            limit,
            offset,
        })
    }

    fn count(&mut self, what: &str) -> Result<u64> {
        let token = self.next();
        match token.tok {
            Tok::Int(n) if n >= 0 => {
                u64::try_from(n).map_err(|_| SqlError::at(format!("{what} is too large"), token.at))
            }
            _ => Err(SqlError::at(
                format!("{what} takes a non-negative integer"),
                token.at,
            )),
        }
    }

    fn name(&mut self, what: &str) -> Result<String> {
        let token = self.next();
        match token.tok {
            Tok::Ident(w) | Tok::Quoted(w) => Ok(w),
            _ => {
                self.pos -= 1;
                Err(self.unexpected(&format!("expected {what}")))
            }
        }
    }

    fn expr(&mut self) -> Result<Expr> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(SqlError::at(
                "the expression is nested too deeply",
                self.peek().at,
            ));
        }
        let result = self.or();
        self.depth -= 1;
        result
    }

    fn or(&mut self) -> Result<Expr> {
        let mut left = self.and()?;
        while self.keyword("OR") {
            let at = self.next().at;
            let right = self.and()?;
            left = Expr::Binary("OR", Box::new(left), Box::new(right), at);
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr> {
        let mut left = self.not()?;
        while self.keyword("AND") {
            let at = self.next().at;
            let right = self.not()?;
            left = Expr::Binary("AND", Box::new(left), Box::new(right), at);
        }
        Ok(left)
    }

    fn not(&mut self) -> Result<Expr> {
        if self.keyword("NOT") {
            let at = self.next().at;
            let inner = self.not()?;
            return Ok(Expr::Not(Box::new(inner), at));
        }
        self.comparison()
    }

    fn comparison(&mut self) -> Result<Expr> {
        let left = self.additive()?;
        let at = self.peek().at;
        for op in ["=", "==", "!=", "<>", "<", "<=", ">", ">="] {
            if self.eat_sym(op) {
                let right = self.additive()?;
                let op = match op {
                    "==" => "=",
                    "<>" => "!=",
                    other => SYMBOLS
                        .iter()
                        .find(|s| **s == other)
                        .copied()
                        .unwrap_or("="),
                };
                return Ok(Expr::Binary(op, Box::new(left), Box::new(right), at));
            }
        }
        let negated = self.keyword("NOT")
            && matches!(&self.tokens[self.pos + 1].tok, Tok::Ident(w)
                if ["IN", "LIKE", "ILIKE"].iter().any(|k| w.eq_ignore_ascii_case(k)));
        if negated {
            self.next();
        }
        if self.eat_keyword("IN") {
            self.expect_sym("(")?;
            if self.keyword("SELECT") {
                return Err(self.unexpected("subqueries are not supported"));
            }
            let mut list = Vec::new();
            loop {
                list.push(self.additive()?);
                if !self.eat_sym(",") {
                    break;
                }
            }
            self.expect_sym(")")?;
            return Ok(Expr::In(Box::new(left), list, negated, at));
        }
        for (word, insensitive) in [("LIKE", false), ("ILIKE", true)] {
            if self.eat_keyword(word) {
                let pattern = self.additive()?;
                return Ok(Expr::Like(
                    Box::new(left),
                    Box::new(pattern),
                    negated,
                    insensitive,
                    at,
                ));
            }
        }
        if negated {
            return Err(self.unexpected("expected IN or LIKE after NOT"));
        }
        if self.eat_keyword("IS") {
            let not = self.eat_keyword("NOT");
            self.expect_keyword("NULL")?;
            return Ok(Expr::IsNull(Box::new(left), not, at));
        }
        Ok(left)
    }

    fn additive(&mut self) -> Result<Expr> {
        let mut left = self.multiplicative()?;
        loop {
            let at = self.peek().at;
            let op = if self.eat_sym("+") {
                "+"
            } else if self.eat_sym("-") {
                "-"
            } else {
                return Ok(left);
            };
            let right = self.multiplicative()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right), at);
        }
    }

    fn multiplicative(&mut self) -> Result<Expr> {
        let mut left = self.unary()?;
        loop {
            let at = self.peek().at;
            let op = if self.eat_sym("*") {
                "*"
            } else if self.eat_sym("/") {
                "/"
            } else if self.eat_sym("%") {
                "%"
            } else {
                return Ok(left);
            };
            let right = self.unary()?;
            left = Expr::Binary(op, Box::new(left), Box::new(right), at);
        }
    }

    fn unary(&mut self) -> Result<Expr> {
        if self.sym("-") {
            let at = self.next().at;
            let inner = self.unary()?;
            return Ok(match inner {
                Expr::Lit(Lit::Int(n), _) => Expr::Lit(Lit::Int(-n), at),
                Expr::Lit(Lit::Float(f), _) => Expr::Lit(Lit::Float(-f), at),
                other => Expr::Neg(Box::new(other), at),
            });
        }
        if self.eat_sym("+") {
            return self.unary();
        }
        self.primary()
    }

    #[allow(clippy::too_many_lines)]
    fn primary(&mut self) -> Result<Expr> {
        let token = self.next();
        let at = token.at;
        match token.tok {
            Tok::Str(s) => Ok(Expr::Lit(Lit::Str(s), at)),
            Tok::Int(n) => Ok(Expr::Lit(Lit::Int(n), at)),
            Tok::Float(f) => Ok(Expr::Lit(Lit::Float(f), at)),
            Tok::Sym("*") => Ok(Expr::Star(at)),
            Tok::Sym("(") => {
                let inner = self.expr()?;
                self.expect_sym(")")?;
                Ok(inner)
            }
            Tok::Quoted(name) => Ok(Expr::Ident(name, at)),
            Tok::Ident(word) => {
                let upper = word.to_ascii_uppercase();
                match upper.as_str() {
                    "NULL" => return Ok(Expr::Lit(Lit::Null, at)),
                    "TRUE" => return Ok(Expr::Lit(Lit::Bool(true), at)),
                    "FALSE" => return Ok(Expr::Lit(Lit::Bool(false), at)),
                    "INTERVAL" => {
                        let amount = self.next();
                        let n = match amount.tok {
                            Tok::Int(n) => i64::try_from(n).ok(),
                            Tok::Str(s) => s.trim().parse::<i64>().ok(),
                            _ => None,
                        }
                        .filter(|n| *n > 0)
                        .ok_or_else(|| {
                            SqlError::at("INTERVAL takes a positive whole number", amount.at)
                        })?;
                        let unit_at = self.peek().at;
                        let unit = self.name("an interval unit")?;
                        let unit = Unit::parse(&unit).ok_or_else(|| {
                            SqlError::at(format!("unknown interval unit {unit}"), unit_at)
                        })?;
                        return Ok(Expr::Interval(n, unit, at));
                    }
                    "CASE" | "CAST" | "EXTRACT" => {
                        return Err(SqlError::at(format!("{upper} is not supported"), at));
                    }
                    _ => {}
                }
                if RESERVED.contains(&upper.as_str()) {
                    self.pos -= 1;
                    return Err(self.unexpected("expected an expression"));
                }
                if !self.sym("(") {
                    return Ok(Expr::Ident(word, at));
                }
                self.next();
                let distinct = self.eat_keyword("DISTINCT");
                let first = self.arguments()?;
                // Parametric aggregates: `quantile(0.5)(x)`.
                if self.eat_sym("(") {
                    let args = self.arguments()?;
                    return Ok(Expr::Call {
                        name: word,
                        params: first,
                        args,
                        distinct,
                        at,
                    });
                }
                Ok(Expr::Call {
                    name: word,
                    params: Vec::new(),
                    args: first,
                    distinct,
                    at,
                })
            }
            Tok::End => {
                self.pos = self.tokens.len() - 1;
                Err(SqlError::at(
                    "expected an expression, found the end of the query",
                    at,
                ))
            }
            Tok::Sym(_) => {
                self.pos -= 1;
                Err(self.unexpected("expected an expression"))
            }
        }
    }

    /// The arguments after `(` up to and including `)`.
    fn arguments(&mut self) -> Result<Vec<Expr>> {
        let mut args = Vec::new();
        if self.eat_sym(")") {
            return Ok(args);
        }
        loop {
            args.push(self.expr()?);
            if !self.eat_sym(",") {
                break;
            }
        }
        self.expect_sym(")")?;
        Ok(args)
    }
}

// ---------------------------------------------------------------------------------- translator

/// The type of a value as `ClickHouse` names it in `meta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
    String,
    Float64,
    UInt8,
    UInt16,
    UInt32,
    UInt64,
    Int64,
    DateTime,
    Date,
    /// An interval: only valid next to a `DateTime`.
    Interval,
    Null,
}

impl Type {
    /// The name in `meta`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::Float64 => "Float64",
            Self::UInt8 => "UInt8",
            Self::UInt16 => "UInt16",
            Self::UInt32 => "UInt32",
            Self::UInt64 => "UInt64",
            Self::Int64 => "Int64",
            Self::DateTime => "DateTime",
            Self::Date => "Date",
            Self::Interval => "IntervalSecond",
            Self::Null => "Nullable(Nothing)",
        }
    }

    const fn integer(self) -> bool {
        matches!(
            self,
            Self::UInt8 | Self::UInt16 | Self::UInt32 | Self::UInt64 | Self::Int64
        )
    }

    const fn time(self) -> bool {
        matches!(self, Self::DateTime | Self::Date)
    }

    /// Whether `ClickHouse` quotes the value in JSON formats (64-bit integers).
    #[must_use]
    pub const fn quoted(self) -> bool {
        matches!(self, Self::UInt64 | Self::Int64)
    }
}

/// An aggregate the control plane computes from a group's collected values (no SQLite
/// aggregate exists for it).
#[derive(Debug, Clone, PartialEq)]
pub enum Post {
    /// `quantileExactWeighted(q)(x, w)`, `quantileWeighted(q, x, w)` and `quantile(q)(x)` (weight
    /// 1): the collected `[x, w]` pairs.
    Quantile(f64),
    /// `argMax(a, v)` / `argMin(a, v)`: the collected `[v, a]` pairs; `true` for the maximum.
    Arg(bool),
}

/// Where an output column's value comes from.
#[derive(Debug, Clone, PartialEq)]
pub enum Source {
    /// Column `i` of the SQL result.
    Column(usize),
    /// Computed from column `i` (a JSON array of pairs).
    Post(Post, usize),
}

/// One column of the answer.
#[derive(Debug, Clone, PartialEq)]
pub struct OutColumn {
    pub name: String,
    pub kind: Type,
    pub source: Source,
}

/// The ordering the control plane applies itself (when a key is a computed aggregate): output
/// column and descending.
pub type RustOrder = Vec<(usize, bool)>;

/// A translated query.
#[derive(Debug, Clone, PartialEq)]
pub enum Plan {
    /// SQL to run on the tenant's analytics database.
    Query {
        sql: String,
        params: Vec<Value>,
        columns: Vec<OutColumn>,
        /// The SQL result column with the number of rows before LIMIT, if computed.
        total: Option<usize>,
        /// Ordering, OFFSET and LIMIT the control plane applies (computed aggregates).
        rust_order: Option<(RustOrder, u64, u64)>,
        format: Format,
    },
    /// `SHOW TABLES`: the tenant's datasets.
    ShowTables(Format),
    /// A fixed answer: columns and rows.
    Fixed {
        columns: Vec<(String, Type)>,
        rows: Vec<Vec<Value>>,
        format: Format,
    },
}

/// One translated expression: SQL text (with `?` placeholders) and its type.
#[derive(Debug, Clone)]
struct Sql {
    text: String,
    kind: Type,
    aggregate: bool,
}

struct Translator<'a> {
    params: Vec<Value>,
    /// Aliases of the select list → item index.
    aliases: BTreeMap<String, usize>,
    items: &'a [Item],
    /// Alias references being expanded (a cycle is an error).
    expanding: Vec<usize>,
    dataset: Option<&'a str>,
    /// The time "now" as Unix seconds.
    now: i64,
}

/// The stored columns and their types.
fn column(name: &str) -> Option<(String, Type)> {
    let lower = name.to_ascii_lowercase();
    let numbered = |prefix: &str| {
        lower
            .strip_prefix(prefix)
            .and_then(|n| n.parse::<u8>().ok())
            .filter(|n| (1..=20).contains(n) && !lower[prefix.len()..].starts_with('0'))
    };
    if let Some(n) = numbered("blob") {
        return Some((format!("blob{n}"), Type::String));
    }
    if let Some(n) = numbered("double") {
        return Some((format!("double{n}"), Type::Float64));
    }
    match lower.as_str() {
        // Stored as Unix milliseconds; DateTime is whole seconds.
        "timestamp" => Some(("(timestamp / 1000)".into(), Type::DateTime)),
        "index1" => Some(("index1".into(), Type::String)),
        "dataset" => Some(("dataset".into(), Type::String)),
        "_sample_interval" => Some(("1".into(), Type::UInt32)),
        _ => None,
    }
}

/// Parses `YYYY-MM-DD[ hh:mm:ss]` (also with `T` and a trailing `Z`) as Unix seconds (UTC).
fn parse_time(text: &str) -> Option<i64> {
    let text = text.trim().trim_end_matches('Z');
    let (date, time) = text
        .split_once([' ', 'T'])
        .map_or((text, "00:00:00"), |(d, t)| (d, t));
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u8 = d.next()?.parse().ok()?;
    let day: u8 = d.next()?.parse().ok()?;
    if d.next().is_some() {
        return None;
    }
    let mut t = time.split(':');
    let hour: u8 = t.next()?.parse().ok()?;
    let minute: u8 = t.next().unwrap_or("0").parse().ok()?;
    let second: f64 = t.next().unwrap_or("0").parse().ok()?;
    let date = time::Date::from_calendar_date(
        i32::try_from(year).ok()?,
        time::Month::try_from(month).ok()?,
        day,
    )
    .ok()?;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let time = time::Time::from_hms(hour, minute, second as u8).ok()?;
    Some(
        time::PrimitiveDateTime::new(date, time)
            .assume_utc()
            .unix_timestamp(),
    )
}

/// Formats Unix seconds as `ClickHouse` prints a `DateTime` (or a `Date`).
#[must_use]
pub fn format_time(seconds: i64, date_only: bool) -> String {
    let Ok(t) = time::OffsetDateTime::from_unix_timestamp(seconds) else {
        return String::new();
    };
    if date_only {
        format!("{:04}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day())
    } else {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        )
    }
}

fn int_type(n: i128) -> Type {
    if n < 0 {
        Type::Int64
    } else if n < 256 {
        Type::UInt8
    } else if n < 65_536 {
        Type::UInt16
    } else if n < 1 << 32 {
        Type::UInt32
    } else {
        Type::UInt64
    }
}

/// `LIKE` patterns as `GLOB` patterns, so matching is case-sensitive as in `ClickHouse`.
fn glob(pattern: &str) -> String {
    let mut out = String::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('*') => out.push_str("[*]"),
                Some('?') => out.push_str("[?]"),
                Some('[') => out.push_str("[[]"),
                Some(other) => out.push(other),
                None => out.push('\\'),
            },
            '%' => out.push('*'),
            '_' => out.push('?'),
            '*' => out.push_str("[*]"),
            '?' => out.push_str("[?]"),
            '[' => out.push_str("[[]"),
            other => out.push(other),
        }
    }
    out
}

impl Translator<'_> {
    fn bind(&mut self, value: Value) -> String {
        self.params.push(value);
        "?".to_owned()
    }

    fn plain(text: impl Into<String>, kind: Type) -> Sql {
        Sql {
            text: text.into(),
            kind,
            aggregate: false,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn expr(&mut self, e: &Expr) -> Result<Sql> {
        match e {
            Expr::Ident(name, at) => {
                if let Some((sql, kind)) = column(name) {
                    if self.dataset.is_none() {
                        return Err(SqlError::at(
                            format!("column {name} needs a FROM clause"),
                            *at,
                        ));
                    }
                    return Ok(Self::plain(sql, kind));
                }
                if let Some(&i) = self.aliases.get(name) {
                    if self.expanding.contains(&i) {
                        return Err(SqlError::at(format!("alias {name} refers to itself"), *at));
                    }
                    self.expanding.push(i);
                    let expr = self.items[i].expr.clone();
                    let out = self.expr(&expr);
                    self.expanding.pop();
                    return out;
                }
                Err(SqlError::at(format!("unknown column {name}"), *at))
            }
            Expr::Lit(lit, _) => Ok(match lit {
                Lit::Str(s) => {
                    let p = self.bind(Value::String(s.clone()));
                    Self::plain(p, Type::String)
                }
                Lit::Int(n) => {
                    let value = i64::try_from(*n)
                        .map(Value::from)
                        .or_else(|_| u64::try_from(*n).map(Value::from))
                        .map_err(|_| SqlError::at("the number is too large", e.at()))?;
                    let p = self.bind(value);
                    Self::plain(p, int_type(*n))
                }
                Lit::Float(f) => {
                    let value = serde_json::Number::from_f64(*f)
                        .map(Value::Number)
                        .ok_or_else(|| SqlError::at("invalid number", e.at()))?;
                    let p = self.bind(value);
                    Self::plain(p, Type::Float64)
                }
                Lit::Bool(b) => Self::plain(if *b { "1" } else { "0" }, Type::UInt8),
                Lit::Null => Self::plain("NULL", Type::Null),
            }),
            Expr::Interval(n, unit, at) => {
                // Fixed-length intervals are seconds; calendar ones only work with + and -
                // next to a DateTime (handled there).
                let seconds = unit.seconds().ok_or_else(|| {
                    SqlError::at("intervals of months, quarters or years only add to or subtract from a time", *at)
                })?;
                let p = self.bind(Value::from(n * seconds));
                Ok(Self::plain(p, Type::Interval))
            }
            Expr::Star(at) => Err(SqlError::at("* is only supported in count(*)", *at)),
            Expr::Neg(inner, at) => {
                let inner = self.expr(inner)?;
                if !(inner.kind.integer() || inner.kind == Type::Float64) {
                    return Err(SqlError::at("- needs a number", *at));
                }
                let kind = if inner.kind == Type::Float64 {
                    Type::Float64
                } else {
                    Type::Int64
                };
                Ok(Sql {
                    text: format!("(-{})", inner.text),
                    kind,
                    aggregate: inner.aggregate,
                })
            }
            Expr::Not(inner, _) => {
                let inner = self.expr(inner)?;
                Ok(Sql {
                    text: format!("(NOT {})", inner.text),
                    kind: Type::UInt8,
                    aggregate: inner.aggregate,
                })
            }
            Expr::Binary(op, l, r, at) => self.binary(op, l, r, *at),
            Expr::In(left, list, negated, _) => {
                let left = self.expr(left)?;
                let mut aggregate = left.aggregate;
                let mut parts = Vec::new();
                for item in list {
                    let item = if left.kind.time() {
                        self.time_operand(item)?
                    } else {
                        self.expr(item)?
                    };
                    aggregate |= item.aggregate;
                    parts.push(item.text);
                }
                Ok(Sql {
                    text: format!(
                        "({} {}IN ({}))",
                        left.text,
                        if *negated { "NOT " } else { "" },
                        parts.join(", ")
                    ),
                    kind: Type::UInt8,
                    aggregate,
                })
            }
            Expr::Like(left, pattern, negated, insensitive, at) => {
                let left = self.expr(left)?;
                let Expr::Lit(Lit::Str(p), _) = pattern.as_ref() else {
                    return Err(SqlError::at("LIKE takes a string pattern", *at));
                };
                let (op, value) = if *insensitive {
                    ("LIKE", p.clone())
                } else {
                    ("GLOB", glob(p))
                };
                let param = self.bind(Value::String(value));
                Ok(Sql {
                    text: format!(
                        "({} {}{op} {param})",
                        left.text,
                        if *negated { "NOT " } else { "" }
                    ),
                    kind: Type::UInt8,
                    aggregate: left.aggregate,
                })
            }
            Expr::IsNull(inner, not, _) => {
                let inner = self.expr(inner)?;
                Ok(Sql {
                    text: format!("({} IS {}NULL)", inner.text, if *not { "NOT " } else { "" }),
                    kind: Type::UInt8,
                    aggregate: inner.aggregate,
                })
            }
            Expr::Call {
                name,
                params,
                args,
                distinct,
                at,
            } => self.call(name, params, args, *distinct, *at),
        }
    }

    /// An operand compared with a time: string literals are read as times.
    fn time_operand(&mut self, e: &Expr) -> Result<Sql> {
        if let Expr::Lit(Lit::Str(s), at) = e {
            let seconds = parse_time(s)
                .ok_or_else(|| SqlError::at(format!("cannot read {s:?} as a time"), *at))?;
            let p = self.bind(Value::from(seconds));
            return Ok(Self::plain(p, Type::DateTime));
        }
        self.expr(e)
    }

    /// `t ± INTERVAL n MONTH|QUARTER|YEAR`.
    fn calendar_shift(&mut self, time: &Sql, months: i64, minus: bool) -> Sql {
        let modifier = self.bind(Value::String(format!(
            "{}{months} months",
            if minus { "-" } else { "+" }
        )));
        Sql {
            text: format!(
                "CAST(strftime('%s', {}, 'unixepoch', {modifier}) AS INTEGER)",
                time.text
            ),
            kind: time.kind,
            aggregate: time.aggregate,
        }
    }

    fn binary(&mut self, op: &'static str, l: &Expr, r: &Expr, at: usize) -> Result<Sql> {
        // Calendar intervals next to a time.
        if matches!(op, "+" | "-")
            && let Expr::Interval(n, unit, _) = r
            && let Some(months) = unit.months()
        {
            let left = self.time_operand(l)?;
            if !left.kind.time() {
                return Err(SqlError::at("an interval is added to a time", at));
            }
            return Ok(self.calendar_shift(&left, n * months, op == "-"));
        }
        // A string literal next to a time is read as a time, on either side.
        let comparison = matches!(op, "=" | "!=" | "<" | "<=" | ">" | ">=");
        let (mut left, mut left_params) = self.isolated(|t| t.expr(l))?;
        let (right, right_params) = if left.kind.time() && comparison {
            self.isolated(|t| t.time_operand(r))?
        } else {
            self.isolated(|t| t.expr(r))?
        };
        if comparison && right.kind.time() && matches!(l, Expr::Lit(Lit::Str(_), _)) {
            (left, left_params) = self.isolated(|t| t.time_operand(l))?;
        }
        self.params.extend(left_params);
        self.params.extend(right_params);
        let aggregate = left.aggregate || right.aggregate;
        let (text, kind) = match op {
            "AND" | "OR" => (format!("({} {op} {})", left.text, right.text), Type::UInt8),
            "=" | "!=" | "<" | "<=" | ">" | ">=" => {
                (format!("({} {op} {})", left.text, right.text), Type::UInt8)
            }
            "+" | "-" => {
                if left.kind.time() && right.kind == Type::Interval {
                    (
                        format!("({} {op} {})", left.text, right.text),
                        Type::DateTime,
                    )
                } else if op == "+" && right.kind.time() && left.kind == Type::Interval {
                    (format!("({} + {})", left.text, right.text), Type::DateTime)
                } else if op == "-" && left.kind.time() && right.kind.time() {
                    (format!("({} - {})", left.text, right.text), Type::Int64)
                } else {
                    numeric(&left, &right, at)?;
                    let kind = if left.kind == Type::Float64 || right.kind == Type::Float64 {
                        Type::Float64
                    } else {
                        Type::Int64
                    };
                    (format!("({} {op} {})", left.text, right.text), kind)
                }
            }
            "*" => {
                numeric(&left, &right, at)?;
                let kind = if left.kind == Type::Float64 || right.kind == Type::Float64 {
                    Type::Float64
                } else {
                    Type::Int64
                };
                (format!("({} * {})", left.text, right.text), kind)
            }
            // ClickHouse's `/` always divides as floats.
            "/" => {
                numeric(&left, &right, at)?;
                (
                    format!("(CAST({} AS REAL) / {})", left.text, right.text),
                    Type::Float64,
                )
            }
            "%" => {
                numeric(&left, &right, at)?;
                (
                    format!(
                        "(CAST({} AS INTEGER) % CAST({} AS INTEGER))",
                        left.text, right.text
                    ),
                    Type::Int64,
                )
            }
            _ => return Err(SqlError::at(format!("unsupported operator {op}"), at)),
        };
        Ok(Sql {
            text,
            kind,
            aggregate,
        })
    }

    /// Translates with a parameter list of its own: the expression and its parameters.
    fn isolated(&mut self, f: impl FnOnce(&mut Self) -> Result<Sql>) -> Result<(Sql, Vec<Value>)> {
        let saved = std::mem::take(&mut self.params);
        let out = f(self);
        let own = std::mem::replace(&mut self.params, saved);
        Ok((out?, own))
    }

    fn arg_count(
        name: &str,
        args: &[Expr],
        n: std::ops::RangeInclusive<usize>,
        at: usize,
    ) -> Result<()> {
        if n.contains(&args.len()) {
            Ok(())
        } else if n.start() == n.end() {
            Err(SqlError::at(
                format!("{name} takes {} argument(s)", n.start()),
                at,
            ))
        } else {
            Err(SqlError::at(
                format!("{name} takes {} to {} arguments", n.start(), n.end()),
                at,
            ))
        }
    }

    fn no_aggregate(inner: &Sql, name: &str, at: usize) -> Result<()> {
        if inner.aggregate {
            Err(SqlError::at(
                format!("{name} cannot contain another aggregate"),
                at,
            ))
        } else {
            Ok(())
        }
    }

    #[allow(clippy::too_many_lines)]
    fn call(
        &mut self,
        name: &str,
        params: &[Expr],
        args: &[Expr],
        distinct: bool,
        at: usize,
    ) -> Result<Sql> {
        let lower = name.to_ascii_lowercase();
        if distinct && !matches!(lower.as_str(), "count" | "sum" | "avg") {
            return Err(SqlError::at(
                format!("{name}(DISTINCT …) is not supported"),
                at,
            ));
        }
        if !params.is_empty() || is_post(&lower) {
            return Err(SqlError::at(
                format!(
                    "{name} is only supported as a whole column of the select list or ORDER BY"
                ),
                at,
            ));
        }
        let distinct_kw = if distinct { "DISTINCT " } else { "" };
        let aggregate = |text: String, kind: Type| Sql {
            text,
            kind,
            aggregate: true,
        };
        match lower.as_str() {
            "count" => {
                if args.is_empty() || matches!(args, [Expr::Star(_)]) {
                    if distinct {
                        return Err(SqlError::at("count(DISTINCT) needs a column", at));
                    }
                    return Ok(aggregate("COUNT(*)".into(), Type::UInt64));
                }
                Self::arg_count(name, args, 1..=1, at)?;
                let inner = self.expr(&args[0])?;
                Self::no_aggregate(&inner, name, at)?;
                Ok(aggregate(
                    format!("COUNT({distinct_kw}{})", inner.text),
                    Type::UInt64,
                ))
            }
            "sum" | "avg" | "min" | "max" => {
                Self::arg_count(name, args, 1..=1, at)?;
                let inner = self.expr(&args[0])?;
                Self::no_aggregate(&inner, name, at)?;
                Ok(match lower.as_str() {
                    "sum" if inner.kind == Type::Float64 => {
                        aggregate(format!("TOTAL({distinct_kw}{})", inner.text), Type::Float64)
                    }
                    "sum" if inner.kind.integer() => aggregate(
                        format!("COALESCE(SUM({distinct_kw}{}), 0)", inner.text),
                        if inner.kind == Type::Int64 {
                            Type::Int64
                        } else {
                            Type::UInt64
                        },
                    ),
                    "sum" => return Err(SqlError::at("sum needs a number", at)),
                    "avg" => {
                        if !(inner.kind.integer() || inner.kind == Type::Float64) {
                            return Err(SqlError::at("avg needs a number", at));
                        }
                        aggregate(format!("AVG({distinct_kw}{})", inner.text), Type::Float64)
                    }
                    "min" => aggregate(format!("MIN({})", inner.text), inner.kind),
                    _ => aggregate(format!("MAX({})", inner.text), inner.kind),
                })
            }
            "countif" => {
                Self::arg_count(name, args, 1..=1, at)?;
                let cond = self.expr(&args[0])?;
                Self::no_aggregate(&cond, name, at)?;
                Ok(aggregate(
                    format!("COUNT(CASE WHEN {} THEN 1 END)", cond.text),
                    Type::UInt64,
                ))
            }
            "sumif" | "avgif" => {
                Self::arg_count(name, args, 2..=2, at)?;
                let value = self.expr(&args[0])?;
                let cond = self.expr(&args[1])?;
                Self::no_aggregate(&value, name, at)?;
                Self::no_aggregate(&cond, name, at)?;
                if !(value.kind.integer() || value.kind == Type::Float64) {
                    return Err(SqlError::at(format!("{name} needs a number"), at));
                }
                let case = format!("CASE WHEN {} THEN {} END", cond.text, value.text);
                Ok(if lower == "avgif" {
                    aggregate(format!("AVG({case})"), Type::Float64)
                } else if value.kind == Type::Float64 {
                    aggregate(format!("TOTAL({case})"), Type::Float64)
                } else {
                    aggregate(format!("COALESCE(SUM({case}), 0)"), Type::Int64)
                })
            }
            "now" => {
                Self::arg_count(name, args, 0..=0, at)?;
                let p = self.bind(Value::from(self.now));
                Ok(Self::plain(p, Type::DateTime))
            }
            "today" => {
                Self::arg_count(name, args, 0..=0, at)?;
                let p = self.bind(Value::from(self.now - self.now.rem_euclid(86_400)));
                Ok(Self::plain(p, Type::Date))
            }
            "todatetime" => {
                Self::arg_count(name, args, 1..=2, at)?;
                Self::utc_only(args.get(1))?;
                if let Expr::Lit(Lit::Str(_), _) = &args[0] {
                    return self.time_operand(&args[0]);
                }
                let inner = self.expr(&args[0])?;
                Ok(match inner.kind {
                    Type::DateTime | Type::Date => Sql {
                        kind: Type::DateTime,
                        ..inner
                    },
                    Type::String => Sql {
                        text: format!("CAST(strftime('%s', {}) AS INTEGER)", inner.text),
                        kind: Type::DateTime,
                        aggregate: inner.aggregate,
                    },
                    _ => Sql {
                        text: format!("CAST({} AS INTEGER)", inner.text),
                        kind: Type::DateTime,
                        aggregate: inner.aggregate,
                    },
                })
            }
            "tounixtimestamp" => {
                let t = self.time_arg(name, args, at)?;
                Ok(Sql {
                    kind: Type::UInt32,
                    ..t
                })
            }
            "tostartofinterval" => {
                Self::arg_count(name, args, 2..=3, at)?;
                Self::utc_only(args.get(2))?;
                let Expr::Interval(n, unit, _) = &args[1] else {
                    return Err(SqlError::at(
                        "toStartOfInterval takes INTERVAL '<n>' <unit> as its second argument",
                        args[1].at(),
                    ));
                };
                let (t, t_params) = self.isolated(|s| s.time_operand(&args[0]))?;
                if !t.kind.time() {
                    return Err(SqlError::at("toStartOfInterval needs a time", at));
                }
                Ok(self.start_of(&t, t_params, *n, *unit))
            }
            "tostartofminute"
            | "tostartoffiveminutes"
            | "tostartoftenminutes"
            | "tostartoffifteenminutes"
            | "tostartofhour"
            | "tostartofday"
            | "tostartofweek"
            | "tostartofmonth"
            | "tostartofquarter"
            | "tostartofyear" => {
                let (t, t_params) = self.isolated(|s| s.time_arg(name, args, at))?;
                let (n, unit) = match lower.as_str() {
                    "tostartofminute" => (1, Unit::Minute),
                    "tostartoffiveminutes" => (5, Unit::Minute),
                    "tostartoftenminutes" => (10, Unit::Minute),
                    "tostartoffifteenminutes" => (15, Unit::Minute),
                    "tostartofhour" => (1, Unit::Hour),
                    "tostartofday" => (1, Unit::Day),
                    "tostartofweek" => (1, Unit::Week),
                    "tostartofmonth" => (1, Unit::Month),
                    "tostartofquarter" => (1, Unit::Quarter),
                    _ => (1, Unit::Year),
                };
                let mut out = self.start_of(&t, t_params, n, unit);
                if matches!(unit, Unit::Week | Unit::Month | Unit::Quarter | Unit::Year) {
                    out.kind = Type::Date;
                }
                Ok(out)
            }
            "toyear" | "tomonth" | "todayofmonth" | "todayofweek" | "tohour" | "tominute"
            | "tosecond" | "toyyyymm" => {
                let t = self.time_arg(name, args, at)?;
                let part =
                    |f: &str| format!("CAST(strftime('{f}', {}, 'unixepoch') AS INTEGER)", t.text);
                let (text, kind) = match lower.as_str() {
                    "toyear" => (part("%Y"), Type::UInt16),
                    "tomonth" => (part("%m"), Type::UInt8),
                    "todayofmonth" => (part("%d"), Type::UInt8),
                    "todayofweek" => (format!("(({} + 6) % 7 + 1)", part("%w")), Type::UInt8),
                    "tohour" => (part("%H"), Type::UInt8),
                    "tominute" => (part("%M"), Type::UInt8),
                    "tosecond" => (part("%S"), Type::UInt8),
                    _ => (
                        format!("({} * 100 + {})", part("%Y"), part("%m")),
                        Type::UInt32,
                    ),
                };
                Ok(Sql {
                    text,
                    kind,
                    aggregate: t.aggregate,
                })
            }
            "intdiv" => {
                Self::arg_count(name, args, 2..=2, at)?;
                let a = self.expr(&args[0])?;
                let b = self.expr(&args[1])?;
                numeric(&a, &b, at)?;
                Ok(Sql {
                    text: format!("CAST(CAST({} AS REAL) / {} AS INTEGER)", a.text, b.text),
                    kind: Type::Int64,
                    aggregate: a.aggregate || b.aggregate,
                })
            }
            "abs" => {
                Self::arg_count(name, args, 1..=1, at)?;
                let a = self.expr(&args[0])?;
                Ok(Sql {
                    text: format!("abs({})", a.text),
                    ..a
                })
            }
            "round" => {
                Self::arg_count(name, args, 1..=2, at)?;
                let a = self.expr(&args[0])?;
                let digits = match args.get(1) {
                    None => 0,
                    Some(Expr::Lit(Lit::Int(n), _)) if (0..=15).contains(n) => *n,
                    Some(other) => {
                        return Err(SqlError::at("round takes 0 to 15 digits", other.at()));
                    }
                };
                let p = self.bind(Value::from(i64::try_from(digits).unwrap_or(0)));
                Ok(Sql {
                    text: format!("round({}, {p})", a.text),
                    kind: Type::Float64,
                    aggregate: a.aggregate,
                })
            }
            "floor" | "ceil" | "ceiling" => {
                Self::arg_count(name, args, 1..=1, at)?;
                let a = self.expr(&args[0])?;
                let text = if lower == "floor" {
                    format!(
                        "(CAST({0} AS INTEGER) - (CAST({0} AS REAL) < CAST({0} AS INTEGER)))",
                        a.text
                    )
                } else {
                    format!(
                        "(CAST({0} AS INTEGER) + (CAST({0} AS REAL) > CAST({0} AS INTEGER)))",
                        a.text
                    )
                };
                Ok(Sql {
                    text,
                    kind: Type::Float64,
                    aggregate: a.aggregate,
                })
            }
            "lower" | "upper" => {
                Self::arg_count(name, args, 1..=1, at)?;
                let a = self.expr(&args[0])?;
                Ok(Sql {
                    text: format!("{lower}({})", a.text),
                    kind: Type::String,
                    aggregate: a.aggregate,
                })
            }
            "length" => {
                Self::arg_count(name, args, 1..=1, at)?;
                let a = self.expr(&args[0])?;
                Ok(Sql {
                    text: format!("length(CAST({} AS BLOB))", a.text),
                    kind: Type::UInt64,
                    aggregate: a.aggregate,
                })
            }
            "concat" => {
                if args.is_empty() {
                    return Err(SqlError::at("concat takes at least one argument", at));
                }
                let mut parts = Vec::new();
                let mut agg = false;
                for a in args {
                    let a = self.expr(a)?;
                    agg |= a.aggregate;
                    parts.push(format!("COALESCE(CAST({} AS TEXT), '')", a.text));
                }
                Ok(Sql {
                    text: format!("({})", parts.join(" || ")),
                    kind: Type::String,
                    aggregate: agg,
                })
            }
            "tostring" => {
                Self::arg_count(name, args, 1..=1, at)?;
                let a = self.expr(&args[0])?;
                if a.kind.time() {
                    let f = if a.kind == Type::Date {
                        "%Y-%m-%d"
                    } else {
                        "%Y-%m-%d %H:%M:%S"
                    };
                    return Ok(Sql {
                        text: format!("strftime('{f}', {}, 'unixepoch')", a.text),
                        kind: Type::String,
                        aggregate: a.aggregate,
                    });
                }
                Ok(Sql {
                    text: format!("CAST({} AS TEXT)", a.text),
                    kind: Type::String,
                    aggregate: a.aggregate,
                })
            }
            "tofloat64" | "toint64" | "touint64" | "toint32" | "touint32" => {
                Self::arg_count(name, args, 1..=1, at)?;
                let a = self.expr(&args[0])?;
                let (cast, kind) = match lower.as_str() {
                    "tofloat64" => ("REAL", Type::Float64),
                    "touint64" => ("INTEGER", Type::UInt64),
                    "touint32" => ("INTEGER", Type::UInt32),
                    _ => ("INTEGER", Type::Int64),
                };
                Ok(Sql {
                    text: format!("CAST({} AS {cast})", a.text),
                    kind,
                    aggregate: a.aggregate,
                })
            }
            "if" => {
                Self::arg_count(name, args, 3..=3, at)?;
                let c = self.expr(&args[0])?;
                let a = self.expr(&args[1])?;
                let b = self.expr(&args[2])?;
                let kind = if a.kind == Type::Null { b.kind } else { a.kind };
                Ok(Sql {
                    text: format!("(CASE WHEN {} THEN {} ELSE {} END)", c.text, a.text, b.text),
                    kind,
                    aggregate: c.aggregate || a.aggregate || b.aggregate,
                })
            }
            _ => Err(SqlError::at(
                format!("unknown or unsupported function {name}"),
                at,
            )),
        }
    }

    /// The one time argument of a function.
    fn time_arg(&mut self, name: &str, args: &[Expr], at: usize) -> Result<Sql> {
        Self::arg_count(name, args, 1..=2, at)?;
        Self::utc_only(args.get(1))?;
        let t = self.time_operand(&args[0])?;
        if !t.kind.time() {
            return Err(SqlError::at(format!("{name} needs a time"), at));
        }
        Ok(t)
    }

    /// Refuses time zones other than UTC.
    fn utc_only(zone: Option<&Expr>) -> Result<()> {
        match zone {
            None => Ok(()),
            Some(Expr::Lit(Lit::Str(z), _))
                if ["utc", "etc/utc", "gmt", "etc/gmt", "z"]
                    .contains(&z.to_ascii_lowercase().as_str()) =>
            {
                Ok(())
            }
            Some(other) => Err(SqlError::at(
                "only the time zone UTC is supported",
                other.at(),
            )),
        }
    }

    /// The start of the `n`-unit interval containing `t` (`ClickHouse`'s `toStartOfInterval`:
    /// intervals counted from the Unix epoch; weeks start on Monday, months from January 1970).
    /// `t_params` are the parameters of `t`'s text, bound again for each time the text repeats;
    /// the interval is a literal (an integer from the parser), so placeholders stay in order.
    fn start_of(&mut self, t: &Sql, t_params: Vec<Value>, n: i64, unit: Unit) -> Sql {
        let text = if let Some(months) = unit.months() {
            let k = n * months;
            self.params.extend(t_params.iter().cloned());
            self.params.extend(t_params);
            format!(
                "CAST(strftime('%s', '1970-01-01', '+' || ((((CAST(strftime('%Y', {t}, 'unixepoch') AS INTEGER) - 1970) * 12 + CAST(strftime('%m', {t}, 'unixepoch') AS INTEGER) - 1) / {k}) * {k}) || ' months') AS INTEGER)",
                t = t.text
            )
        } else if unit == Unit::Week {
            // 1970-01-01 was a Thursday: day d is (d + 3) % 7 days after a Monday.
            self.params.extend(t_params);
            format!(
                "((((CAST({t} AS INTEGER) / 86400 + 3) / 7 / {n}) * {n}) * 7 - 3) * 86400",
                t = t.text
            )
        } else {
            let k = n * unit.seconds().unwrap_or(1);
            self.params.extend(t_params);
            format!("((CAST({t} AS INTEGER) / {k}) * {k})", t = t.text)
        };
        Sql {
            text,
            kind: Type::DateTime,
            aggregate: t.aggregate,
        }
    }
}

fn numeric(a: &Sql, b: &Sql, at: usize) -> Result<()> {
    let ok = |s: &Sql| s.kind.integer() || matches!(s.kind, Type::Float64 | Type::Null);
    if ok(a) && ok(b) {
        Ok(())
    } else {
        Err(SqlError::at("arithmetic needs numbers", at))
    }
}

fn is_post(lower: &str) -> bool {
    matches!(
        lower,
        "quantile"
            | "quantileexact"
            | "quantileexactweighted"
            | "quantileweighted"
            | "argmax"
            | "argmin"
    )
}

/// A select item that is one computed aggregate: the aggregate, the SQL collecting the pairs, and
/// the output type.
#[allow(clippy::too_many_lines, clippy::many_single_char_names)]
fn post_item(t: &mut Translator<'_>, e: &Expr) -> Result<Option<(Post, String, Type)>> {
    let Expr::Call {
        name,
        params,
        args,
        distinct,
        at,
    } = e
    else {
        return Ok(None);
    };
    let lower = name.to_ascii_lowercase();
    if !is_post(&lower) {
        return Ok(None);
    }
    if *distinct {
        return Err(SqlError::at(
            format!("{name}(DISTINCT …) is not supported"),
            *at,
        ));
    }
    let level = |p: Option<&Expr>| -> Result<f64> {
        let q = match p {
            Some(Expr::Lit(Lit::Float(f), _)) => *f,
            #[allow(clippy::cast_precision_loss)]
            Some(Expr::Lit(Lit::Int(n), _)) => *n as f64,
            None => 0.5,
            Some(other) => return Err(SqlError::at("a quantile level is a number", other.at())),
        };
        if (0.0..=1.0).contains(&q) {
            Ok(q)
        } else {
            Err(SqlError::at("a quantile level is between 0 and 1", *at))
        }
    };
    let mut pair = |a: &Expr, b: Option<&Expr>| -> Result<(Sql, String)> {
        let first = t.expr(a)?;
        let second = match b {
            Some(b) => t.expr(b)?.text,
            None => "1".into(),
        };
        if first.aggregate {
            return Err(SqlError::at(
                format!("{name} cannot contain another aggregate"),
                *at,
            ));
        }
        Ok((first, second))
    };
    match lower.as_str() {
        "quantile" | "quantileexact" | "quantileexactweighted" => {
            let weighted = lower == "quantileexactweighted";
            if params.len() > 1 {
                return Err(SqlError::at(format!("{name} takes one level"), *at));
            }
            let q = level(params.first())?;
            let want = if weighted { 2 } else { 1 };
            if args.len() != want {
                return Err(SqlError::at(
                    format!("{name} takes {want} argument(s)"),
                    *at,
                ));
            }
            let (x, w) = pair(&args[0], args.get(1))?;
            if !(x.kind.integer() || x.kind == Type::Float64 || x.kind.time()) {
                return Err(SqlError::at(format!("{name} needs a number"), *at));
            }
            Ok(Some((
                Post::Quantile(q),
                format!("json_group_array(json_array({}, {w}))", x.text),
                if x.kind.time() { x.kind } else { Type::Float64 },
            )))
        }
        "quantileweighted" => {
            // `quantileWeighted(q, x, w)` (Cloudflare's older form) or `quantileWeighted(q)(x, w)`.
            let (q, x, w) = match (params.len(), args.len()) {
                (0, 3) => (level(args.first())?, &args[1], &args[2]),
                (1, 2) => (level(params.first())?, &args[0], &args[1]),
                _ => {
                    return Err(SqlError::at(
                        "quantileWeighted takes (level, value, weight)",
                        *at,
                    ));
                }
            };
            let (x, w) = pair(x, Some(w))?;
            Ok(Some((
                Post::Quantile(q),
                format!("json_group_array(json_array({}, {w}))", x.text),
                Type::Float64,
            )))
        }
        _ => {
            if !params.is_empty() || args.len() != 2 {
                return Err(SqlError::at(format!("{name} takes (value, by)"), *at));
            }
            let (value, by) = pair(&args[0], Some(&args[1]))?;
            Ok(Some((
                Post::Arg(lower == "argmax"),
                format!("json_group_array(json_array({by}, {}))", value.text),
                value.kind,
            )))
        }
    }
}

/// Parses and translates one statement. `now` is the current time as Unix seconds; `page`
/// (`page`, `per_page`) applies when the query has neither LIMIT nor OFFSET; `known` checks a
/// table name (the tenant's datasets).
///
/// # Errors
///
/// The query is not in the supported subset; the message names what and where.
#[allow(clippy::too_many_lines)]
pub fn translate(
    text: &str,
    now: i64,
    page: Option<(u64, u64)>,
    known: &dyn Fn(&str) -> bool,
) -> Result<Plan> {
    if text.trim().is_empty() {
        return Err(SqlError::new("the query is empty"));
    }
    if text.len() > MAX_SQL {
        return Err(SqlError::new(format!(
            "the query is longer than {MAX_SQL} bytes"
        )));
    }
    let mut parser = Parser::new(text)?;
    let (statement, format) = parser.statement()?;
    let select = match statement {
        Statement::ShowTables => return Ok(Plan::ShowTables(format)),
        Statement::ShowTimezones => {
            return Ok(Plan::Fixed {
                columns: vec![("name".into(), Type::String)],
                rows: vec![vec![Value::from("Etc/UTC")], vec![Value::from("UTC")]],
                format,
            });
        }
        Statement::ShowTimezone => {
            return Ok(Plan::Fixed {
                columns: vec![("timezone".into(), Type::String)],
                rows: vec![vec![Value::from("Etc/UTC")]],
                format,
            });
        }
        Statement::Select(select) => *select,
    };
    if let Some((name, at)) = &select.from
        && !known(name)
    {
        return Err(SqlError::at(format!("unknown table {name}"), *at));
    }
    let mut aliases = BTreeMap::new();
    for (i, item) in select.items.iter().enumerate() {
        if let Some(alias) = &item.alias
            && aliases.insert(alias.clone(), i).is_some()
        {
            return Err(SqlError::new(format!("alias {alias} is used twice")));
        }
    }
    let mut t = Translator {
        params: Vec::new(),
        aliases,
        items: &select.items,
        expanding: Vec::new(),
        dataset: select.from.as_ref().map(|(n, _)| n.as_str()),
        now,
    };
    // Select list.
    let mut sql_columns: Vec<String> = Vec::new();
    let mut columns: Vec<OutColumn> = Vec::new();
    for item in &select.items {
        if matches!(item.expr, Expr::Star(_)) {
            return Err(SqlError::at(
                "SELECT * is not supported; name the columns",
                item.expr.at(),
            ));
        }
        let name = item.alias.clone().unwrap_or_else(|| item.text.clone());
        let index = sql_columns.len();
        if let Some((post, collect, kind)) = post_item(&mut t, &item.expr)? {
            sql_columns.push(format!("{collect} AS c{index}"));
            columns.push(OutColumn {
                name,
                kind,
                source: Source::Post(post, index),
            });
            continue;
        }
        let sql = t.expr(&item.expr)?;
        if sql.kind == Type::Interval {
            return Err(SqlError::at("an interval is not a value", item.expr.at()));
        }
        sql_columns.push(format!("{} AS c{index}", sql.text));
        columns.push(OutColumn {
            name,
            kind: sql.kind,
            source: Source::Column(index),
        });
    }
    // ORDER BY keys naming a computed aggregate make the control plane sort every row.
    let mut rust_keys: RustOrder = Vec::new();
    for (key, desc, key_text) in &select.order_by {
        let i = output_of(key, key_text, &select.items, columns.len())?;
        rust_keys.push((i.unwrap_or(usize::MAX), *desc));
    }
    let rust_order = rust_keys
        .iter()
        .any(|(i, _)| *i != usize::MAX && matches!(columns[*i].source, Source::Post(..)));
    if rust_order && rust_keys.iter().any(|(i, _)| *i == usize::MAX) {
        return Err(SqlError::new(
            "ORDER BY with a quantile or argMax/argMin needs every key in the select list",
        ));
    }
    // The number of rows before LIMIT, as a window over the result.
    let total_column = (!rust_order && !select.distinct).then(|| {
        sql_columns.push(format!("COUNT(*) OVER () AS c{}", columns.len()));
        columns.len()
    });
    let mut sql = String::from("SELECT ");
    if select.distinct {
        sql.push_str("DISTINCT ");
    }
    sql.push_str(&sql_columns.join(", "));
    // Parameters of the select list come first; the rest follow in clause order.
    let mut params = std::mem::take(&mut t.params);
    if let Some((dataset, _)) = &select.from {
        sql.push_str(" FROM data_points WHERE dataset = ?");
        params.push(Value::String(dataset.clone()));
        if let Some(filter) = &select.filter {
            let f = t.expr(filter)?;
            if f.aggregate {
                return Err(SqlError::at(
                    "aggregates are not allowed in WHERE; use HAVING",
                    filter.at(),
                ));
            }
            let _ = write!(sql, " AND ({})", f.text);
        }
    } else if let Some(filter) = &select.filter {
        let f = t.expr(filter)?;
        let _ = write!(sql, " WHERE {}", f.text);
    }
    if !select.group_by.is_empty() {
        let mut keys = Vec::new();
        for key in &select.group_by {
            // `GROUP BY 1`: the first column.
            if let Expr::Lit(Lit::Int(n), at) = key {
                let n = usize::try_from(*n)
                    .ok()
                    .filter(|n| (1..=columns.len()).contains(n));
                let n = n.ok_or_else(|| SqlError::at("GROUP BY position out of range", *at))?;
                keys.push(format!("c{}", n - 1));
                continue;
            }
            let k = t.expr(key)?;
            if k.aggregate {
                return Err(SqlError::at(
                    "aggregates are not allowed in GROUP BY",
                    key.at(),
                ));
            }
            keys.push(k.text);
        }
        let _ = write!(sql, " GROUP BY {}", keys.join(", "));
    }
    if let Some(having) = &select.having {
        let h = t.expr(having)?;
        let _ = write!(sql, " HAVING {}", h.text);
    }
    let (limit, offset) = match (select.limit, select.offset, page) {
        (None, None, Some((page, per_page))) => (per_page, (page - 1).saturating_mul(per_page)),
        (limit, offset, _) => (limit.unwrap_or(MAX_ROWS), offset.unwrap_or(0)),
    };
    let limit = limit.min(MAX_ROWS);
    if rust_order {
        // Every row up to the cap; the control plane sorts and cuts.
        let _ = write!(sql, " LIMIT {}", MAX_ROWS + 1);
    } else {
        let mut keys = Vec::new();
        for ((key, desc, _), (i, _)) in select.order_by.iter().zip(&rust_keys) {
            let k = if *i == usize::MAX {
                t.expr(key)?.text
            } else {
                format!("c{i}")
            };
            keys.push(format!("{k}{}", if *desc { " DESC" } else { "" }));
        }
        if !keys.is_empty() {
            let _ = write!(sql, " ORDER BY {}", keys.join(", "));
        }
        sql.push_str(" LIMIT ? OFFSET ?");
    }
    params.extend(t.params);
    if !rust_order {
        params.push(Value::from(limit));
        params.push(Value::from(offset));
    }
    Ok(Plan::Query {
        sql,
        params,
        columns,
        total: total_column,
        rust_order: rust_order.then_some((rust_keys, offset, limit)),
        format,
    })
}

/// The output column an ORDER BY key names: an alias, a position (`ORDER BY 2`), or the same
/// text as a select item.
fn output_of(key: &Expr, key_text: &str, items: &[Item], count: usize) -> Result<Option<usize>> {
    if let Expr::Lit(Lit::Int(n), at) = key {
        let n = usize::try_from(*n).ok().filter(|n| (1..=count).contains(n));
        return n
            .map(|n| Some(n - 1))
            .ok_or_else(|| SqlError::at("ORDER BY position out of range", *at));
    }
    if let Expr::Ident(name, _) = key
        && column(name).is_none()
        && let Some(i) = items
            .iter()
            .position(|it| it.alias.as_deref() == Some(name))
    {
        return Ok(Some(i));
    }
    let squash = |t: &str| -> String {
        t.chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase()
    };
    let key = squash(key_text);
    Ok(items.iter().position(|it| squash(&it.text) == key))
}

// ----------------------------------------------------------------------------------- answers

/// The answer of a query from the SQL result's rows: computed aggregates, the control plane's
/// ordering, and the rendered body with its row count and the rows before LIMIT.
///
/// # Errors
///
/// Ordering by a computed aggregate over more than [`MAX_ROWS`] groups.
pub fn finish(
    columns: &[OutColumn],
    total: Option<usize>,
    rust_order: Option<(RustOrder, u64, u64)>,
    format: Format,
    raw_rows: Vec<Vec<Value>>,
) -> Result<(String, usize, u64)> {
    let mut before_limit = total
        .and_then(|i| raw_rows.first().and_then(|r| r.get(i)))
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(raw_rows.len() as u64);
    let mut rows: Vec<Vec<Value>> = raw_rows
        .into_iter()
        .map(|row| {
            columns
                .iter()
                .map(|c| match &c.source {
                    Source::Column(i) => row.get(*i).cloned().unwrap_or(Value::Null),
                    Source::Post(post, i) => compute(post, row.get(*i).unwrap_or(&Value::Null)),
                })
                .collect()
        })
        .collect();
    if let Some((keys, offset, limit)) = rust_order {
        if rows.len() as u64 > MAX_ROWS {
            return Err(SqlError::new(format!(
                "ordering by a quantile or argMax/argMin works on at most {MAX_ROWS} groups"
            )));
        }
        rows.sort_by(|a, b| {
            for (i, desc) in &keys {
                let o = compare(&a[*i], &b[*i]);
                let o = if *desc { o.reverse() } else { o };
                if o != std::cmp::Ordering::Equal {
                    return o;
                }
            }
            std::cmp::Ordering::Equal
        });
        before_limit = rows.len() as u64;
        rows = rows
            .into_iter()
            .skip(usize::try_from(offset).unwrap_or(usize::MAX))
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .collect();
    }
    let out: Vec<(String, Type)> = columns.iter().map(|c| (c.name.clone(), c.kind)).collect();
    Ok((
        render(format, &out, &rows, before_limit),
        rows.len(),
        before_limit,
    ))
}

/// Computes a post aggregate from its collected pairs (a JSON array of `[a, b]`).
#[must_use]
pub fn compute(post: &Post, collected: &Value) -> Value {
    let pairs: Vec<(Value, Value)> = match collected {
        Value::String(s) => serde_json::from_str::<Vec<(Value, Value)>>(s).unwrap_or_default(),
        Value::Array(_) => serde_json::from_value(collected.clone()).unwrap_or_default(),
        _ => Vec::new(),
    };
    match post {
        Post::Quantile(q) => {
            let mut values: Vec<(f64, f64)> = pairs
                .iter()
                .filter_map(|(x, w)| Some((x.as_f64()?, w.as_f64().unwrap_or(1.0))))
                .filter(|(_, w)| *w > 0.0)
                .collect();
            if values.is_empty() {
                return Value::Null;
            }
            values.sort_by(|a, b| a.0.total_cmp(&b.0));
            // ClickHouse's quantileExact(Weighted): the first value whose cumulative weight
            // reaches q of the total.
            let total: f64 = values.iter().map(|(_, w)| w).sum();
            let threshold = q * total;
            let mut sum = 0.0;
            for (x, w) in &values {
                sum += w;
                if sum >= threshold {
                    return number(*x);
                }
            }
            number(values[values.len() - 1].0)
        }
        Post::Arg(max) => {
            let mut best: Option<&(Value, Value)> = None;
            for pair in &pairs {
                let better = best.is_none_or(|b| {
                    let o = compare(&pair.0, &b.0);
                    if *max {
                        o == std::cmp::Ordering::Greater
                    } else {
                        o == std::cmp::Ordering::Less
                    }
                });
                if better {
                    best = Some(pair);
                }
            }
            best.map_or(Value::Null, |(_, a)| a.clone())
        }
    }
}

fn number(f: f64) -> Value {
    serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number)
}

/// Orders two result values: null first, numbers by value, strings that both parse as numbers by
/// value, other strings by bytes.
#[must_use]
pub fn compare(a: &Value, b: &Value) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Less,
        (_, Value::Null) => Ordering::Greater,
        (Value::Number(left), Value::Number(right)) => left
            .as_f64()
            .unwrap_or(0.0)
            .total_cmp(&right.as_f64().unwrap_or(0.0)),
        (Value::String(left), Value::String(right)) => {
            match (left.parse::<f64>(), right.parse::<f64>()) {
                (Ok(l), Ok(r)) => l.total_cmp(&r),
                _ => left.as_bytes().cmp(right.as_bytes()),
            }
        }
        (Value::Number(_), _) => Ordering::Less,
        (_, Value::Number(_)) => Ordering::Greater,
        _ => a.to_string().cmp(&b.to_string()),
    }
}

/// One output value as its type prints in JSON formats.
#[must_use]
pub fn json_value(kind: Type, value: &Value) -> Value {
    match (kind, value) {
        (_, Value::Null) => match kind {
            Type::String => Value::String(String::new()),
            _ => Value::Null,
        },
        (Type::DateTime | Type::Date, v) => {
            let seconds = v
                .as_i64()
                // Saturating: a time far outside i64 seconds prints as the nearest one.
                .or_else(|| {
                    #[allow(clippy::cast_possible_truncation)]
                    v.as_f64().map(|f| f.floor() as i64)
                })
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()));
            seconds.map_or(Value::Null, |s| {
                Value::String(format_time(s, kind == Type::Date))
            })
        }
        (Type::UInt64 | Type::Int64, v) => {
            let text = match v {
                Value::Number(n) => n
                    .as_i64()
                    .map(|i| i.to_string())
                    .or_else(|| n.as_u64().map(|u| u.to_string()))
                    .unwrap_or_else(|| format!("{}", n.as_f64().unwrap_or(0.0).trunc())),
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            Value::String(text)
        }
        (Type::Float64, Value::Number(n)) => {
            let f = n.as_f64().unwrap_or(0.0);
            if f.fract() == 0.0 && f.abs() < 1e15 {
                #[allow(clippy::cast_possible_truncation)]
                Value::from(f as i64)
            } else {
                value.clone()
            }
        }
        (Type::String, Value::Number(n)) => Value::String(n.to_string()),
        _ => value.clone(),
    }
}

/// One output value as `TabSeparated` prints it.
#[must_use]
pub fn tsv_value(kind: Type, value: &Value) -> String {
    match json_value(kind, value) {
        Value::Null => "\\N".to_owned(),
        Value::String(s) => s
            .replace('\\', "\\\\")
            .replace('\t', "\\t")
            .replace('\n', "\\n"),
        other => other.to_string(),
    }
}

/// Renders an answer.
#[must_use]
pub fn render(
    format: Format,
    columns: &[(String, Type)],
    rows: &[Vec<Value>],
    before_limit: u64,
) -> String {
    match format {
        Format::Json => {
            let meta: Vec<Value> = columns
                .iter()
                .map(|(name, kind)| serde_json::json!({ "name": name, "type": kind.name() }))
                .collect();
            let data: Vec<String> = rows.iter().map(|row| object(columns, row)).collect();
            // In ClickHouse's order (serde_json's maps sort their keys).
            format!(
                "{{\"meta\":{},\"data\":[{}],\"rows\":{},\"rows_before_limit_at_least\":{before_limit}}}",
                Value::Array(meta),
                data.join(","),
                rows.len(),
            )
        }
        Format::JsonEachRow => {
            let mut out = String::new();
            for row in rows {
                out.push_str(&object(columns, row));
                out.push('\n');
            }
            out
        }
        Format::TabSeparated => {
            let mut out = String::new();
            for row in rows {
                let line: Vec<String> = columns
                    .iter()
                    .zip(row)
                    .map(|((_, kind), v)| tsv_value(*kind, v))
                    .collect();
                out.push_str(&line.join("\t"));
                out.push('\n');
            }
            out
        }
    }
}

/// One row as a JSON object with its columns in the query's order (a `serde_json::Map` would sort
/// them).
fn object(columns: &[(String, Type)], row: &[Value]) -> String {
    let fields: Vec<String> = columns
        .iter()
        .zip(row)
        .map(|((name, kind), value)| {
            format!(
                "{}:{}",
                Value::String(name.clone()),
                json_value(*kind, value)
            )
        })
        .collect();
    format!("{{{}}}", fields.join(","))
}

#[cfg(test)]
mod tests;
