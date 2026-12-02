//! Typed rule expressions (ADR-0019): `http.path starts_with "/admin" and not ip.src in $office`.

mod parse;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use http::HeaderMap;
use regex::{Regex, RegexBuilder};

use self::parse::{Kind, Node, Op, Set};

/// Upper bound of the source text.
pub const MAX_SOURCE: usize = 4096;
/// Upper bound of syntax nodes.
pub const MAX_NODES: usize = 256;
/// Upper bound of nesting.
pub const MAX_DEPTH: usize = 32;
/// Upper bound of regexes per expression.
pub const MAX_REGEXES: usize = 16;
/// Upper bound of one regex pattern.
pub const MAX_PATTERN: usize = 1024;
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Why an expression does not compile; `pos` is a byte offset in the source.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("at {pos}: {message}")]
pub struct CompileError {
    /// Byte offset.
    pub pos: usize,
    /// Explanation.
    pub message: String,
}

fn err(pos: usize, message: impl Into<String>) -> CompileError {
    CompileError {
        pos,
        message: message.into(),
    }
}

/// Named lists (`$name`) an expression may use, e.g. IP lists of the tenant.
pub type Lists = HashMap<String, Vec<String>>;

/// What an expression sees of a request.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// Client address.
    pub ip: IpAddr,
    /// Method.
    pub method: &'a str,
    /// Host (without port).
    pub host: &'a str,
    /// Path (raw), without the segment that selects an API version (`/v2`).
    pub path: &'a str,
    /// API version of the route, empty if unversioned.
    pub version: &'a str,
    /// Query string without `?` (raw, may be empty).
    pub query: &'a str,
    /// Request headers.
    pub headers: &'a HeaderMap,
    /// Authenticated caller, if any.
    pub auth: Option<Auth<'a>>,
    /// Location and network of the client address (empty without a country database or when the
    /// expression does not read `ip.country`, `ip.asn` or `ip.as_org`).
    pub geo: Geo<'a>,
    /// Bot signals (neutral when the expression does not read `bot.*`).
    pub bot: Bot<'a>,
    /// JA4 fingerprint of the TLS connection, empty if unknown.
    pub ja4: &'a str,
}

/// Bot signals of a request.
#[derive(Debug, Clone, Copy)]
pub struct Bot<'a> {
    /// 1 (automated) to 99 (person), see [`crate::bot::score`].
    pub score: u8,
    /// Name of the verified crawler (`googlebot`), empty if none.
    pub verified: &'a str,
}

impl Default for Bot<'_> {
    fn default() -> Self {
        Self {
            score: 99,
            verified: "",
        }
    }
}

/// Country and autonomous system of a client address.
#[derive(Debug, Clone, Copy, Default)]
pub struct Geo<'a> {
    /// ISO 3166-1 alpha-2 country code in upper case (`DE`), empty if unknown.
    pub country: &'a str,
    /// Autonomous system number, 0 if unknown.
    pub asn: u32,
    /// Name of the autonomous system's organization, empty if unknown.
    pub as_org: &'a str,
}

/// Authenticated caller of a request.
#[derive(Debug, Clone, Copy, Default)]
pub struct Auth<'a> {
    /// `api_key` or `oauth`.
    pub method: &'a str,
    /// Subject.
    pub subject: &'a str,
    /// OAuth client id.
    pub client_id: &'a str,
    /// API key id.
    pub key_id: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Type {
    Str,
    Int,
    Ip,
    Bool,
}

impl Type {
    const fn name(self) -> &'static str {
        match self {
            Self::Str => "string",
            Self::Int => "int",
            Self::Ip => "ip",
            Self::Bool => "bool",
        }
    }
}

#[derive(Debug, Clone)]
enum Str {
    Lit(String),
    Method,
    Host,
    Path,
    Query,
    Uri,
    Header(http::HeaderName),
    Cookie(String),
    Arg(String),
    AuthMethod,
    ApiVersion,
    AuthSubject,
    AuthClient,
    AuthKey,
    Country,
    AsOrg,
    BotName,
    Ja4,
    Lower(Box<Str>),
    UrlDecode(Box<Str>),
}

#[derive(Debug, Clone)]
enum Int {
    Lit(i64),
    ContentLength,
    Asn,
    BotScore,
    Len(Box<Str>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StrOp {
    Eq,
    Ne,
    Contains,
    StartsWith,
    EndsWith,
}

#[derive(Debug, Clone, Copy)]
struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl Net {
    fn parse(text: &str) -> Option<Self> {
        let (addr, prefix) = if let Some((a, p)) = text.split_once('/') {
            (a.parse::<IpAddr>().ok()?, p.parse::<u8>().ok()?)
        } else {
            let a = text.parse::<IpAddr>().ok()?;
            (a, if a.is_ipv4() { 32 } else { 128 })
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (prefix <= max).then_some(Self { addr, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        // IPv4-mapped IPv6 clients match IPv4 networks.
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            IpAddr::V4(_) => ip,
        };
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
enum Bool {
    Const(bool),
    And(Vec<Bool>),
    Or(Vec<Bool>),
    Not(Box<Bool>),
    Str(Str, StrOp, Str),
    Regex(Str, Regex),
    StrIn(Str, HashSet<String>),
    Int(Int, Op, Int),
    IntIn(Int, HashSet<i64>),
    IpIn(Vec<Net>),
    Verified,
}

/// A compiled expression.
#[derive(Debug, Clone)]
pub struct Expression {
    root: Bool,
    uses_auth: bool,
    uses_geo: bool,
    uses_bot: bool,
}

enum Typed {
    Str(Str),
    Int(Int),
    Ip,
    Bool(Bool),
}

impl Typed {
    const fn ty(&self) -> Type {
        match self {
            Self::Str(_) => Type::Str,
            Self::Int(_) => Type::Int,
            Self::Ip => Type::Ip,
            Self::Bool(_) => Type::Bool,
        }
    }
}

struct Compiler<'a> {
    lists: &'a Lists,
    regexes: usize,
    uses_auth: bool,
    uses_geo: bool,
    uses_bot: bool,
}

impl Expression {
    /// Parses and type-checks `source`; `lists` resolves `$name` references.
    ///
    /// # Errors
    ///
    /// Returns the first syntax or type error with its position.
    pub fn compile(source: &str, lists: &Lists) -> Result<Self, CompileError> {
        let node = parse::parse(source)?;
        let mut compiler = Compiler {
            lists,
            regexes: 0,
            uses_auth: false,
            uses_geo: false,
            uses_bot: false,
        };
        match compiler.typed(&node)? {
            Typed::Bool(root) => Ok(Self {
                root,
                uses_auth: compiler.uses_auth,
                uses_geo: compiler.uses_geo,
                uses_bot: compiler.uses_bot,
            }),
            other => Err(err(
                node.pos,
                format!(
                    "the expression must be a condition, not a {}",
                    other.ty().name()
                ),
            )),
        }
    }

    /// Whether the expression reads `auth.*` fields (it can only run after authentication).
    #[must_use]
    pub const fn uses_auth(&self) -> bool {
        self.uses_auth
    }

    /// Whether the expression reads `ip.country`, `ip.asn` or `ip.as_org` (the caller only looks
    /// the address up when needed).
    #[must_use]
    pub const fn uses_geo(&self) -> bool {
        self.uses_geo
    }

    /// Whether the expression reads `bot.*` (the caller only scores the request when needed).
    #[must_use]
    pub const fn uses_bot(&self) -> bool {
        self.uses_bot
    }

    /// Evaluates the expression for a request.
    #[must_use]
    pub fn matches(&self, request: &Request<'_>) -> bool {
        eval(&self.root, request)
    }
}

/// A value expression (e.g. a rate limiting key such as `ip.src` or `http.header["x-user"]`):
/// any string, int or ip field or function, rendered as text.
#[derive(Debug, Clone)]
pub struct ValueExpression {
    value: Value,
    uses_auth: bool,
    uses_geo: bool,
    uses_bot: bool,
}

#[derive(Debug, Clone)]
enum Value {
    Str(Str),
    Int(Int),
    Ip,
}

impl ValueExpression {
    /// Parses and type-checks a value expression.
    ///
    /// # Errors
    ///
    /// Returns the error with its position; conditions (bool) are not values.
    pub fn compile(source: &str) -> Result<Self, CompileError> {
        let node = parse::parse(source)?;
        let empty = Lists::new();
        let mut compiler = Compiler {
            lists: &empty,
            regexes: 0,
            uses_auth: false,
            uses_geo: false,
            uses_bot: false,
        };
        let value = match compiler.typed(&node)? {
            Typed::Str(s) => Value::Str(s),
            Typed::Int(i) => Value::Int(i),
            Typed::Ip => Value::Ip,
            Typed::Bool(_) => {
                return Err(err(
                    node.pos,
                    "a key must be a value (string, int or ip), not a condition",
                ));
            }
        };
        Ok(Self {
            value,
            uses_auth: compiler.uses_auth,
            uses_geo: compiler.uses_geo,
            uses_bot: compiler.uses_bot,
        })
    }

    /// Whether the value reads `auth.*` fields.
    #[must_use]
    pub const fn uses_auth(&self) -> bool {
        self.uses_auth
    }

    /// Whether the value reads `ip.country`, `ip.asn` or `ip.as_org`.
    #[must_use]
    pub const fn uses_geo(&self) -> bool {
        self.uses_geo
    }

    /// Whether the value reads `bot.*`.
    #[must_use]
    pub const fn uses_bot(&self) -> bool {
        self.uses_bot
    }

    /// The value for a request, as text.
    #[must_use]
    pub fn render(&self, request: &Request<'_>) -> String {
        match &self.value {
            Value::Str(s) => string(s, request).into_owned(),
            Value::Int(i) => int(i, request).to_string(),
            Value::Ip => request.ip.to_string(),
        }
    }
}

impl Compiler<'_> {
    fn field(name: &str, key: Option<&str>, pos: usize) -> Result<Typed, CompileError> {
        let keyed = |make: fn(String) -> Str| {
            key.map(|k| Typed::Str(make(k.to_owned())))
                .ok_or_else(|| err(pos, format!("{name} needs a key, e.g. {name}[\"name\"]")))
        };
        let plain = |t: Typed| {
            if key.is_some() {
                Err(err(pos, format!("{name} takes no key")))
            } else {
                Ok(t)
            }
        };
        match name {
            "ip.src" => plain(Typed::Ip),
            "ip.country" => plain(Typed::Str(Str::Country)),
            "ip.asn" => plain(Typed::Int(Int::Asn)),
            "ip.as_org" => plain(Typed::Str(Str::AsOrg)),
            "bot.score" => plain(Typed::Int(Int::BotScore)),
            "bot.verified" => plain(Typed::Bool(Bool::Verified)),
            "bot.name" => plain(Typed::Str(Str::BotName)),
            "tls.ja4" => plain(Typed::Str(Str::Ja4)),
            "http.method" => plain(Typed::Str(Str::Method)),
            "http.host" => plain(Typed::Str(Str::Host)),
            "http.path" => plain(Typed::Str(Str::Path)),
            "http.query" => plain(Typed::Str(Str::Query)),
            "http.uri" => plain(Typed::Str(Str::Uri)),
            "http.user_agent" => plain(Typed::Str(Str::Header(http::header::USER_AGENT))),
            "http.content_length" => plain(Typed::Int(Int::ContentLength)),
            "http.header" => {
                let key = key.ok_or_else(|| {
                    err(
                        pos,
                        "http.header needs a key, e.g. http.header[\"x-api-version\"]",
                    )
                })?;
                let header = http::HeaderName::from_bytes(key.to_ascii_lowercase().as_bytes())
                    .map_err(|_| err(pos, format!("invalid header name {key:?}")))?;
                Ok(Typed::Str(Str::Header(header)))
            }
            "http.cookie" => keyed(Str::Cookie),
            "http.arg" => keyed(Str::Arg),
            "api.version" => plain(Typed::Str(Str::ApiVersion)),
            "auth.method" => plain(Typed::Str(Str::AuthMethod)),
            "auth.subject" => plain(Typed::Str(Str::AuthSubject)),
            "auth.client_id" => plain(Typed::Str(Str::AuthClient)),
            "auth.key_id" => plain(Typed::Str(Str::AuthKey)),
            _ => Err(err(pos, format!("unknown field {name}"))),
        }
    }

    fn typed(&mut self, node: &Node) -> Result<Typed, CompileError> {
        let pos = node.pos;
        Ok(match &node.kind {
            Kind::Str(s) => Typed::Str(Str::Lit(s.clone())),
            Kind::Int(i) => Typed::Int(Int::Lit(*i)),
            Kind::Bool(b) => Typed::Bool(Bool::Const(*b)),
            Kind::Field(name, key) => {
                self.uses_auth |= name.starts_with("auth.");
                self.uses_geo |= matches!(name.as_str(), "ip.country" | "ip.asn" | "ip.as_org");
                self.uses_bot |= name.starts_with("bot.");
                Self::field(name, key.as_deref(), pos)?
            }
            Kind::Call(func, arg) => {
                let arg = self.typed(arg)?;
                match (func.as_str(), arg) {
                    ("lower", Typed::Str(s)) => Typed::Str(Str::Lower(Box::new(s))),
                    ("url_decode", Typed::Str(s)) => Typed::Str(Str::UrlDecode(Box::new(s))),
                    ("len", Typed::Str(s)) => Typed::Int(Int::Len(Box::new(s))),
                    ("lower" | "url_decode" | "len", other) => {
                        return Err(err(
                            pos,
                            format!("{func}() takes a string, not a {}", other.ty().name()),
                        ));
                    }
                    _ => return Err(err(pos, format!("unknown function {func}()"))),
                }
            }
            Kind::Not(inner) => Typed::Bool(Bool::Not(Box::new(self.condition(inner)?))),
            Kind::And(items) => Typed::Bool(Bool::And(
                items
                    .iter()
                    .map(|i| self.condition(i))
                    .collect::<Result<_, _>>()?,
            )),
            Kind::Or(items) => Typed::Bool(Bool::Or(
                items
                    .iter()
                    .map(|i| self.condition(i))
                    .collect::<Result<_, _>>()?,
            )),
            Kind::Cmp(left, op, right) => Typed::Bool(self.comparison(left, *op, right, pos)?),
            Kind::In(left, set) => Typed::Bool(self.membership(left, set, pos)?),
        })
    }

    fn condition(&mut self, node: &Node) -> Result<Bool, CompileError> {
        match self.typed(node)? {
            Typed::Bool(b) => Ok(b),
            other => Err(err(
                node.pos,
                format!("expected a condition, found a {}", other.ty().name()),
            )),
        }
    }

    fn comparison(
        &mut self,
        left: &Node,
        op: Op,
        right: &Node,
        pos: usize,
    ) -> Result<Bool, CompileError> {
        let (l, r) = (self.typed(left)?, self.typed(right)?);
        let mismatch = |l: &Typed, r: &Typed| {
            err(
                pos,
                format!(
                    "cannot apply {} to {} and {}",
                    op.as_str(),
                    l.ty().name(),
                    r.ty().name()
                ),
            )
        };
        match (l, r) {
            (Typed::Str(l), Typed::Str(r)) => {
                let str_op = match op {
                    Op::Eq => StrOp::Eq,
                    Op::Ne => StrOp::Ne,
                    Op::Contains => StrOp::Contains,
                    Op::StartsWith => StrOp::StartsWith,
                    Op::EndsWith => StrOp::EndsWith,
                    Op::Matches => {
                        let Str::Lit(pattern) = r else {
                            return Err(err(right.pos, "matches needs a string literal pattern"));
                        };
                        return Ok(Bool::Regex(l, self.regex(&pattern, right.pos)?));
                    }
                    Op::Lt | Op::Le | Op::Gt | Op::Ge => {
                        return Err(mismatch(&Typed::Str(l), &Typed::Str(r)));
                    }
                };
                Ok(Bool::Str(l, str_op, r))
            }
            (Typed::Int(l), Typed::Int(r))
                if matches!(op, Op::Eq | Op::Ne | Op::Lt | Op::Le | Op::Gt | Op::Ge) =>
            {
                Ok(Bool::Int(l, op, r))
            }
            (Typed::Ip, Typed::Str(Str::Lit(addr))) if matches!(op, Op::Eq | Op::Ne) => {
                let net = Net::parse(&addr)
                    .ok_or_else(|| err(right.pos, format!("invalid IP address {addr:?}")))?;
                let is = Bool::IpIn(vec![net]);
                Ok(if op == Op::Eq {
                    is
                } else {
                    Bool::Not(Box::new(is))
                })
            }
            (l, r) => Err(mismatch(&l, &r)),
        }
    }

    fn regex(&mut self, pattern: &str, pos: usize) -> Result<Regex, CompileError> {
        self.regexes += 1;
        if self.regexes > MAX_REGEXES {
            return Err(err(pos, format!("more than {MAX_REGEXES} regexes")));
        }
        if pattern.len() > MAX_PATTERN {
            return Err(err(
                pos,
                format!("regex longer than {MAX_PATTERN} characters"),
            ));
        }
        RegexBuilder::new(pattern)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map_err(|e| err(pos, format!("invalid regex: {e}")))
    }

    fn membership(&mut self, left: &Node, set: &Set, pos: usize) -> Result<Bool, CompileError> {
        let items: Vec<(String, Option<i64>, usize)> = match set {
            Set::Literal(nodes) => nodes
                .iter()
                .map(|n| match &n.kind {
                    Kind::Str(s) => (s.clone(), None, n.pos),
                    Kind::Int(i) => (i.to_string(), Some(*i), n.pos),
                    _ => (String::new(), None, n.pos),
                })
                .collect(),
            Set::List(name) => self
                .lists
                .get(name)
                .ok_or_else(|| err(pos, format!("unknown list ${name}")))?
                .iter()
                .map(|s| (s.clone(), s.parse().ok(), pos))
                .collect(),
        };
        match self.typed(left)? {
            Typed::Str(s) => Ok(Bool::StrIn(
                s,
                items.into_iter().map(|(s, _, _)| s).collect(),
            )),
            Typed::Int(i) => Ok(Bool::IntIn(
                i,
                items
                    .into_iter()
                    .map(|(s, n, p)| n.ok_or_else(|| err(p, format!("{s:?} is not an integer"))))
                    .collect::<Result<_, _>>()?,
            )),
            Typed::Ip => Ok(Bool::IpIn(
                items
                    .into_iter()
                    .map(|(s, _, p)| {
                        Net::parse(s.trim())
                            .ok_or_else(|| err(p, format!("{s:?} is not an IP address or network")))
                    })
                    .collect::<Result<_, _>>()?,
            )),
            Typed::Bool(_) => Err(err(pos, "in needs a string, int or ip on the left")),
        }
    }
}

fn header<'a>(request: &Request<'a>, name: &http::HeaderName) -> Cow<'a, str> {
    let mut values = request.headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (None, _) => Cow::Borrowed(""),
        (Some(one), None) => one
            .to_str()
            .map_or_else(|_| String::from_utf8_lossy(one.as_bytes()), Cow::Borrowed),
        (Some(_), Some(_)) => Cow::Owned(
            request
                .headers
                .get_all(name)
                .iter()
                .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                .collect::<Vec<_>>()
                .join(", "),
        ),
    }
}

/// Percent-decoding (`+` stays unless `plus` is set); invalid sequences stay as they are.
fn percent_decode(text: &str, plus: bool) -> Cow<'_, str> {
    if !(text.contains('%') || plus && text.contains('+')) {
        return Cow::Borrowed(text);
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    out.push(u8::try_from(h * 16 + l).unwrap_or(0));
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b'+' if plus => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

fn string<'a>(s: &'a Str, request: &Request<'a>) -> Cow<'a, str> {
    let auth = request.auth.unwrap_or_default();
    match s {
        Str::Lit(text) => Cow::Borrowed(text),
        Str::Method => Cow::Borrowed(request.method),
        Str::Host => Cow::Borrowed(request.host),
        Str::Path => Cow::Borrowed(request.path),
        Str::Query => Cow::Borrowed(request.query),
        Str::Uri if request.query.is_empty() => Cow::Borrowed(request.path),
        Str::Uri => Cow::Owned(format!("{}?{}", request.path, request.query)),
        Str::Header(name) => header(request, name),
        Str::Cookie(name) => {
            let cookies = header(request, &http::header::COOKIE);
            let value = cookies
                .split(';')
                .filter_map(|pair| pair.trim().split_once('='))
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.to_owned());
            Cow::Owned(value.unwrap_or_default())
        }
        Str::Arg(name) => {
            let value = request.query.split('&').find_map(|pair| {
                let (n, v) = pair.split_once('=').unwrap_or((pair, ""));
                (percent_decode(n, true) == name.as_str())
                    .then(|| percent_decode(v, true).into_owned())
            });
            Cow::Owned(value.unwrap_or_default())
        }
        Str::ApiVersion => Cow::Borrowed(request.version),
        Str::AuthMethod => Cow::Borrowed(auth.method),
        Str::AuthSubject => Cow::Borrowed(auth.subject),
        Str::AuthClient => Cow::Borrowed(auth.client_id),
        Str::AuthKey => Cow::Borrowed(auth.key_id),
        Str::Country => Cow::Borrowed(request.geo.country),
        Str::AsOrg => Cow::Borrowed(request.geo.as_org),
        Str::BotName => Cow::Borrowed(request.bot.verified),
        Str::Ja4 => Cow::Borrowed(request.ja4),
        Str::Lower(inner) => Cow::Owned(string(inner, request).to_lowercase()),
        Str::UrlDecode(inner) => {
            Cow::Owned(percent_decode(&string(inner, request), false).into_owned())
        }
    }
}

fn int(i: &Int, request: &Request<'_>) -> i64 {
    match i {
        Int::Lit(v) => *v,
        Int::ContentLength => header(request, &http::header::CONTENT_LENGTH)
            .trim()
            .parse()
            .unwrap_or(0),
        Int::Asn => i64::from(request.geo.asn),
        Int::BotScore => i64::from(request.bot.score),
        Int::Len(s) => i64::try_from(string(s, request).chars().count()).unwrap_or(i64::MAX),
    }
}

fn eval(b: &Bool, request: &Request<'_>) -> bool {
    match b {
        Bool::Const(v) => *v,
        Bool::And(items) => items.iter().all(|i| eval(i, request)),
        Bool::Or(items) => items.iter().any(|i| eval(i, request)),
        Bool::Not(inner) => !eval(inner, request),
        Bool::Str(l, op, r) => {
            let (l, r) = (string(l, request), string(r, request));
            match op {
                StrOp::Eq => l == r,
                StrOp::Ne => l != r,
                StrOp::Contains => l.contains(r.as_ref()),
                StrOp::StartsWith => l.starts_with(r.as_ref()),
                StrOp::EndsWith => l.ends_with(r.as_ref()),
            }
        }
        Bool::Regex(s, regex) => regex.is_match(&string(s, request)),
        Bool::StrIn(s, set) => set.contains(string(s, request).as_ref()),
        Bool::Int(l, op, r) => {
            let (l, r) = (int(l, request), int(r, request));
            match op {
                Op::Eq => l == r,
                Op::Ne => l != r,
                Op::Lt => l < r,
                Op::Le => l <= r,
                Op::Gt => l > r,
                Op::Ge => l >= r,
                _ => false,
            }
        }
        Bool::IntIn(i, set) => set.contains(&int(i, request)),
        Bool::IpIn(nets) => nets.iter().any(|n| n.contains(request.ip)),
        Bool::Verified => !request.bot.verified.is_empty(),
    }
}

#[cfg(test)]
mod tests;
