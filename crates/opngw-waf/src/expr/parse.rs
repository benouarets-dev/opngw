//! Lexer and parser: source text → untyped syntax tree with positions.

use super::{CompileError, MAX_DEPTH, MAX_NODES, MAX_SOURCE};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Token {
    Ident(String),
    Str(String),
    Int(i64),
    List(String),
    Op(Op),
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
}

/// Binary operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
    StartsWith,
    EndsWith,
    Matches,
}

impl Op {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Contains => "contains",
            Self::StartsWith => "starts_with",
            Self::EndsWith => "ends_with",
            Self::Matches => "matches",
        }
    }
}

fn err(pos: usize, message: impl Into<String>) -> CompileError {
    CompileError {
        pos,
        message: message.into(),
    }
}

/// Comparison operator at `i`: the operator and its length.
fn operator(bytes: &[u8], i: usize) -> Result<(Op, usize), CompileError> {
    let two = bytes.get(i + 1) == Some(&b'=');
    let op = match (bytes[i], two) {
        (b'=', true) => Op::Eq,
        (b'!', true) => Op::Ne,
        (b'<', true) => Op::Le,
        (b'>', true) => Op::Ge,
        (b'<', false) => Op::Lt,
        (b'>', false) => Op::Gt,
        _ => return Err(err(i, "expected == or !=")),
    };
    Ok((op, if two { 2 } else { 1 }))
}

/// String literal starting with the quote at `start`: its text and length in bytes.
fn string(source: &str, start: usize) -> Result<(String, usize), CompileError> {
    let mut text = String::new();
    let mut i = start + 1;
    loop {
        match source[i..].chars().next() {
            None => return Err(err(start, "unterminated string")),
            Some('"') => return Ok((text, i + 1 - start)),
            Some('\\') => {
                match source[i + 1..].chars().next() {
                    Some(c @ ('"' | '\\')) => text.push(c),
                    _ => return Err(err(i, "only \\\" and \\\\ are escapes")),
                }
                i += 2;
            }
            Some(c) => {
                text.push(c);
                i += c.len_utf8();
            }
        }
    }
}

fn lex(source: &str) -> Result<Vec<(Token, usize)>, CompileError> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        let b = bytes[i];
        let token = match b {
            b' ' | b'\t' | b'\n' | b'\r' => {
                i += 1;
                continue;
            }
            b'(' => Token::LParen,
            b')' => Token::RParen,
            b'{' => Token::LBrace,
            b'}' => Token::RBrace,
            b'[' => Token::LBracket,
            b']' => Token::RBracket,
            b',' => Token::Comma,
            b'=' | b'!' | b'<' | b'>' => {
                let (op, len) = operator(bytes, i)?;
                i += len;
                tokens.push((Token::Op(op), start));
                continue;
            }
            b'"' => {
                let (text, len) = string(source, i)?;
                i += len;
                tokens.push((Token::Str(text), start));
                continue;
            }
            b'0'..=b'9' | b'-' => {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let value = source[start..i]
                    .parse()
                    .map_err(|_| err(start, "invalid integer"))?;
                tokens.push((Token::Int(value), start));
                continue;
            }
            b'$' | b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.'))
                {
                    i += 1;
                }
                let word = &source[start..i];
                tokens.push((
                    match word.strip_prefix('$') {
                        Some("") => return Err(err(start, "list name expected after $")),
                        Some(name) => Token::List(name.to_owned()),
                        None => match word {
                            "contains" => Token::Op(Op::Contains),
                            "starts_with" => Token::Op(Op::StartsWith),
                            "ends_with" => Token::Op(Op::EndsWith),
                            "matches" => Token::Op(Op::Matches),
                            _ => Token::Ident(word.to_owned()),
                        },
                    },
                    start,
                ));
                continue;
            }
            _ => {
                return Err(err(
                    start,
                    format!(
                        "unexpected character {:?}",
                        source[start..].chars().next().unwrap_or(' ')
                    ),
                ));
            }
        };
        tokens.push((token, start));
        i += 1;
    }
    Ok(tokens)
}

/// Syntax tree node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Node {
    pub kind: Kind,
    pub pos: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Kind {
    And(Vec<Node>),
    Or(Vec<Node>),
    Not(Box<Node>),
    Cmp(Box<Node>, Op, Box<Node>),
    In(Box<Node>, Set),
    Field(String, Option<String>),
    Call(String, Box<Node>),
    Str(String),
    Int(i64),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Set {
    Literal(Vec<Node>),
    List(String),
}

struct Parser {
    tokens: Vec<(Token, usize)>,
    next: usize,
    end: usize,
    nodes: usize,
}

/// Parses an expression.
pub(super) fn parse(source: &str) -> Result<Node, CompileError> {
    if source.len() > MAX_SOURCE {
        return Err(err(0, format!("expression longer than {MAX_SOURCE} bytes")));
    }
    let mut parser = Parser {
        tokens: lex(source)?,
        next: 0,
        end: source.len(),
        nodes: 0,
    };
    let node = parser.or(0)?;
    match parser.tokens.get(parser.next) {
        None => Ok(node),
        Some((_, pos)) => Err(err(*pos, "unexpected input after the expression")),
    }
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.next).map(|(t, _)| t)
    }

    fn pos(&self) -> usize {
        self.tokens.get(self.next).map_or(self.end, |(_, p)| *p)
    }

    fn keyword(&mut self, word: &str) -> bool {
        if matches!(self.peek(), Some(Token::Ident(w)) if w == word) {
            self.next += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, token: &Token, what: &str) -> Result<(), CompileError> {
        if self.peek() == Some(token) {
            self.next += 1;
            Ok(())
        } else {
            Err(err(self.pos(), format!("expected {what}")))
        }
    }

    fn node(&mut self, kind: Kind, pos: usize) -> Result<Node, CompileError> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(err(
                pos,
                format!("expression has more than {MAX_NODES} parts"),
            ));
        }
        Ok(Node { kind, pos })
    }

    fn depth(&self, depth: usize) -> Result<usize, CompileError> {
        if depth >= MAX_DEPTH {
            Err(err(
                self.pos(),
                format!("nested deeper than {MAX_DEPTH} levels"),
            ))
        } else {
            Ok(depth + 1)
        }
    }

    fn or(&mut self, depth: usize) -> Result<Node, CompileError> {
        let depth = self.depth(depth)?;
        let pos = self.pos();
        let mut items = vec![self.and(depth)?];
        while self.keyword("or") {
            items.push(self.and(depth)?);
        }
        if items.len() == 1 {
            return Ok(items.remove(0));
        }
        self.node(Kind::Or(items), pos)
    }

    fn and(&mut self, depth: usize) -> Result<Node, CompileError> {
        let pos = self.pos();
        let mut items = vec![self.not(depth)?];
        while self.keyword("and") {
            items.push(self.not(depth)?);
        }
        if items.len() == 1 {
            return Ok(items.remove(0));
        }
        self.node(Kind::And(items), pos)
    }

    fn not(&mut self, depth: usize) -> Result<Node, CompileError> {
        let pos = self.pos();
        if self.keyword("not") {
            let depth = self.depth(depth)?;
            let inner = self.not(depth)?;
            return self.node(Kind::Not(Box::new(inner)), pos);
        }
        self.comparison(depth)
    }

    fn comparison(&mut self, depth: usize) -> Result<Node, CompileError> {
        let left = self.value(depth)?;
        let pos = self.pos();
        if let Some(Token::Op(op)) = self.peek().cloned() {
            self.next += 1;
            let right = self.value(depth)?;
            return self.node(Kind::Cmp(Box::new(left), op, Box::new(right)), pos);
        }
        if self.keyword("in") {
            let set = match self.peek().cloned() {
                Some(Token::List(name)) => {
                    self.next += 1;
                    Set::List(name)
                }
                Some(Token::LBrace) => {
                    self.next += 1;
                    let mut items = Vec::new();
                    while self.peek() != Some(&Token::RBrace) {
                        let item_pos = self.pos();
                        let kind = match self.peek().cloned() {
                            Some(Token::Str(s)) => Kind::Str(s),
                            Some(Token::Int(i)) => Kind::Int(i),
                            _ => {
                                return Err(err(item_pos, "set items must be strings or integers"));
                            }
                        };
                        self.next += 1;
                        items.push(self.node(kind, item_pos)?);
                        if self.peek() == Some(&Token::Comma) {
                            self.next += 1;
                        } else if self.peek() != Some(&Token::RBrace) {
                            return Err(err(self.pos(), "expected , or }"));
                        }
                    }
                    self.next += 1;
                    if items.is_empty() {
                        return Err(err(pos, "empty set"));
                    }
                    Set::Literal(items)
                }
                _ => return Err(err(self.pos(), "expected { … } or $list after in")),
            };
            return self.node(Kind::In(Box::new(left), set), pos);
        }
        Ok(left)
    }

    fn value(&mut self, depth: usize) -> Result<Node, CompileError> {
        let pos = self.pos();
        let Some(token) = self.peek().cloned() else {
            return Err(err(pos, "unexpected end of the expression"));
        };
        self.next += 1;
        let kind = match token {
            Token::Str(s) => Kind::Str(s),
            Token::Int(i) => Kind::Int(i),
            Token::LParen => {
                let inner = self.or(depth)?;
                self.expect(&Token::RParen, ")")?;
                return Ok(inner);
            }
            Token::Ident(word) if word == "true" || word == "false" => Kind::Bool(word == "true"),
            Token::Ident(word) if self.peek() == Some(&Token::LParen) => {
                self.next += 1;
                let depth = self.depth(depth)?;
                let arg = self.value(depth)?;
                self.expect(&Token::RParen, ")")?;
                Kind::Call(word, Box::new(arg))
            }
            Token::Ident(word) => {
                let key = if self.peek() == Some(&Token::LBracket) {
                    self.next += 1;
                    let Some(Token::Str(key)) = self.peek().cloned() else {
                        return Err(err(self.pos(), "expected a string key"));
                    };
                    self.next += 1;
                    self.expect(&Token::RBracket, "]")?;
                    Some(key)
                } else {
                    None
                };
                Kind::Field(word, key)
            }
            _ => return Err(err(pos, "expected a field, value or (")),
        };
        self.node(kind, pos)
    }
}
