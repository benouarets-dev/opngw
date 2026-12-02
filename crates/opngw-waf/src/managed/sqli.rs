//! SQL injection by tokenization (the approach of libinjection): the input is tokenized as SQL in
//! three contexts – as is (numeric injection), after `'` and after `"` (breaking out of a string) –
//! and the token sequence is matched against shapes that only injected SQL has. Plain text that
//! merely contains SQL words ("select a plan", "O'Brien") does not form these shapes.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    /// String literal (also unterminated).
    Str,
    Num,
    /// Keyword.
    Kw(Kw),
    /// Word followed by `(`.
    Func(Func),
    /// Other word.
    Word,
    /// Comparison or arithmetic operator.
    Op,
    /// `--`, `#` or `/*`.
    Comment,
    Semicolon,
    Open,
    Close,
    Comma,
    /// `@var`.
    Var,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kw {
    Union,
    Select,
    From,
    And,
    Or,
    Like,
    Order,
    Group,
    Having,
    Insert,
    Update,
    Delete,
    Drop,
    Exec,
    Declare,
    Shutdown,
    Waitfor,
    Into,
    Null,
    All,
    Distinct,
    Is,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Func {
    /// Time-based blind injection.
    Delay,
    /// Error-based or file access.
    Dangerous,
    /// Any other function.
    Other,
}

fn keyword(word: &str) -> Option<Kw> {
    Some(match word {
        "union" => Kw::Union,
        "select" => Kw::Select,
        "from" => Kw::From,
        "and" | "&&" => Kw::And,
        "or" | "||" | "xor" => Kw::Or,
        "like" | "rlike" | "regexp" | "sounds" => Kw::Like,
        "order" => Kw::Order,
        "group" => Kw::Group,
        "having" => Kw::Having,
        "insert" => Kw::Insert,
        "update" => Kw::Update,
        "delete" => Kw::Delete,
        "drop" | "truncate" | "alter" | "create" => Kw::Drop,
        "exec" | "execute" | "xp_cmdshell" => Kw::Exec,
        "declare" => Kw::Declare,
        "shutdown" => Kw::Shutdown,
        "waitfor" => Kw::Waitfor,
        "into" => Kw::Into,
        "null" => Kw::Null,
        "all" => Kw::All,
        "distinct" => Kw::Distinct,
        "is" => Kw::Is,
        "not" => Kw::Not,
        _ => return None,
    })
}

fn function(word: &str) -> Func {
    match word {
        "sleep" | "pg_sleep" | "benchmark" | "dbms_pipe.receive_message" | "randomblob" => {
            Func::Delay
        }
        "extractvalue"
        | "updatexml"
        | "load_file"
        | "exp"
        | "geometrycollection"
        | "polygon"
        | "multipoint"
        | "utl_inaddr.get_host_name"
        | "dbms_xmlgen.getxml"
        | "xp_dirtree"
        | "convert"
        | "cast"
        | "char"
        | "chr"
        | "concat"
        | "group_concat"
        | "version"
        | "user"
        | "database"
        | "@@version" => Func::Dangerous,
        _ => Func::Other,
    }
}

/// Upper bound of tokens looked at per context.
const MAX_TOKENS: usize = 64;

/// Index of the quote closing the literal that starts at `start` (doubled quotes and backslashes
/// escape), or the end of the input.
fn quoted_end(input: &[u8], start: usize) -> usize {
    let quote = input[start];
    let mut j = start + 1;
    while j < input.len() {
        if input[j] == quote {
            if input.get(j + 1) == Some(&quote) {
                j += 2;
                continue;
            }
            break;
        }
        if input[j] == b'\\' {
            j += 1;
        }
        j += 1;
    }
    j
}

/// `/* … */` at `start`: where scanning continues, and whether it was a comment. MySQL executes
/// `/*! … */`, so its content is tokenized as SQL (only the opener is skipped).
fn block_comment(input: &[u8], start: usize) -> (usize, bool) {
    if input.get(start + 2) == Some(&b'!') {
        let mut i = start + 3;
        while i < input.len() && input[i].is_ascii_digit() {
            i += 1;
        }
        return (i, false);
    }
    let end = input[start + 2..]
        .windows(2)
        .position(|w| w == b"*/")
        .map_or(input.len(), |p| start + 2 + p + 2);
    (end, true)
}

fn tokenize(input: &[u8]) -> Vec<Tok> {
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < input.len() && tokens.len() < MAX_TOKENS {
        let b = input[i];
        let token = match b {
            b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | 0xa0 => {
                i += 1;
                continue;
            }
            b'\'' | b'"' | b'`' => {
                i = quoted_end(input, i) + 1;
                tokens.push(if b == b'`' { Tok::Word } else { Tok::Str });
                continue;
            }
            b'-' if input.get(i + 1) == Some(&b'-') => {
                i = input.len();
                Tok::Comment
            }
            b'#' => {
                i = input.len();
                Tok::Comment
            }
            b'/' if input.get(i + 1) == Some(&b'*') => {
                let (end, comment) = block_comment(input, i);
                i = end;
                if comment {
                    tokens.push(Tok::Comment);
                }
                continue;
            }
            b'*' if input.get(i + 1) == Some(&b'/') => {
                i += 2;
                continue;
            }
            b';' => Tok::Semicolon,
            b'(' => Tok::Open,
            b')' => Tok::Close,
            b',' => Tok::Comma,
            b'=' | b'<' | b'>' | b'!' | b'+' | b'-' | b'*' | b'/' | b'%' | b'^' | b'~' => {
                i += 1;
                while i < input.len() && matches!(input[i], b'=' | b'<' | b'>') {
                    i += 1;
                }
                tokens.push(Tok::Op);
                continue;
            }
            b'|' | b'&' if input.get(i + 1) == Some(&b) => {
                i += 2;
                tokens.push(Tok::Kw(if b == b'|' { Kw::Or } else { Kw::And }));
                continue;
            }
            b'@' => {
                i += 1;
                while i < input.len()
                    && (input[i].is_ascii_alphanumeric() || matches!(input[i], b'_' | b'@' | b'.'))
                {
                    i += 1;
                }
                tokens.push(Tok::Var);
                continue;
            }
            b'0'..=b'9' | b'.' => {
                while i < input.len() && (input[i].is_ascii_alphanumeric() || input[i] == b'.') {
                    i += 1;
                }
                tokens.push(Tok::Num);
                continue;
            }
            b if b.is_ascii_alphabetic() || b == b'_' || b == b'$' => {
                let start = i;
                while i < input.len()
                    && (input[i].is_ascii_alphanumeric() || matches!(input[i], b'_' | b'$' | b'.'))
                {
                    i += 1;
                }
                let word = String::from_utf8_lossy(&input[start..i]).to_ascii_lowercase();
                let mut next = i;
                while next < input.len() && input[next].is_ascii_whitespace() {
                    next += 1;
                }
                // Keywords win over calls: `OR (` is not a function.
                tokens.push(match keyword(&word) {
                    Some(kw) => Tok::Kw(kw),
                    None if input.get(next) == Some(&b'(') => Tok::Func(function(&word)),
                    None => Tok::Word,
                });
                continue;
            }
            _ => {
                i += 1;
                Tok::Word
            }
        };
        tokens.push(token);
        i += 1;
    }
    tokens
}

const fn value(t: Tok) -> bool {
    matches!(
        t,
        Tok::Str | Tok::Num | Tok::Word | Tok::Var | Tok::Kw(Kw::Null) | Tok::Func(_)
    )
}

/// Matches the token shapes of injected SQL; `broke_out` is set for the string contexts, where the
/// first token is the string the input closed.
fn classify(tokens: &[Tok], broke_out: bool) -> Option<&'static str> {
    use Kw::{All, And, Distinct, Like, Or, Select, Union};
    for (i, window) in tokens.windows(2).enumerate() {
        match window {
            // UNION [ALL|DISTINCT] SELECT
            [Tok::Kw(Union), Tok::Kw(Select)] => return Some("sqli.union"),
            [Tok::Kw(Union), Tok::Kw(All | Distinct)]
                if tokens.get(i + 2) == Some(&Tok::Kw(Select)) =>
            {
                return Some("sqli.union");
            }
            // Stacked query: ; DROP / INSERT / EXEC …
            [
                Tok::Semicolon,
                Tok::Kw(
                    Kw::Drop
                    | Kw::Insert
                    | Kw::Update
                    | Kw::Delete
                    | Kw::Exec
                    | Kw::Declare
                    | Kw::Shutdown
                    | Kw::Waitfor
                    | Select,
                ),
            ] => {
                return Some("sqli.stacked");
            }
            _ => {}
        }
    }
    if tokens.contains(&Tok::Func(Func::Delay))
        || tokens
            .windows(2)
            .any(|w| w == [Tok::Kw(Kw::Waitfor), Tok::Word])
    {
        // A delay function next to SQL structure (not just the word "sleep").
        if tokens
            .iter()
            .any(|t| matches!(t, Tok::Kw(_) | Tok::Op | Tok::Semicolon | Tok::Comment))
            || broke_out
        {
            return Some("sqli.blind");
        }
    }
    if broke_out {
        let rest = &tokens[1..];
        match rest {
            // ' --   ' #   ' /*   (cut the rest of the query off)
            [Tok::Comment, ..] | [Tok::Close, Tok::Comment, ..] => return Some("sqli.comment"),
            // ' OR 'a'='a   ' AND 1=1   ' OR 1 --
            [Tok::Kw(And | Or), a, Tok::Op | Tok::Kw(Like), b, ..] if value(*a) && value(*b) => {
                return Some("sqli.tautology");
            }
            [Tok::Kw(And | Or), a, Tok::Comment, ..] if value(*a) => return Some("sqli.tautology"),
            // ' AND SLEEP(5)  ' OR EXTRACTVALUE(…)
            [
                Tok::Kw(And | Or),
                Tok::Func(Func::Delay | Func::Dangerous),
                ..,
            ] => {
                return Some("sqli.function");
            }
            // ') OR ('1'='1
            [Tok::Close, Tok::Kw(And | Or), ..] => return Some("sqli.tautology"),
            // '; …
            [Tok::Semicolon, ..] => return Some("sqli.stacked"),
            // ' ORDER BY 5 --
            [Tok::Kw(Kw::Order | Kw::Group), Tok::Word, Tok::Num, ..] => return Some("sqli.order"),
            _ => {}
        }
    } else {
        match tokens {
            // 1 OR 1=1   1 AND 2>1   1 OR 1 --
            [
                Tok::Num,
                Tok::Kw(And | Or),
                a,
                Tok::Op | Tok::Kw(Like),
                b,
                ..,
            ] if value(*a) && value(*b) => {
                return Some("sqli.tautology");
            }
            [Tok::Num, Tok::Kw(And | Or), Tok::Num, Tok::Comment, ..] => {
                return Some("sqli.tautology");
            }
            [
                Tok::Num,
                Tok::Kw(And | Or),
                Tok::Func(Func::Delay | Func::Dangerous),
                ..,
            ] => {
                return Some("sqli.function");
            }
            [Tok::Num, Tok::Semicolon, Tok::Kw(_), ..] => return Some("sqli.stacked"),
            [Tok::Num, Tok::Comment] => return Some("sqli.comment"),
            _ => {}
        }
    }
    // Error-based and file functions in SQL structure: AND EXTRACTVALUE(…), INTO OUTFILE
    if tokens.windows(2).any(|w| {
        matches!(
            w,
            [Tok::Kw(And | Or), Tok::Func(Func::Dangerous)] | [Tok::Kw(Kw::Into), Tok::Word]
        ) && tokens
            .iter()
            .any(|t| matches!(t, Tok::Kw(Select | Union) | Tok::Comment | Tok::Semicolon))
    }) {
        return Some("sqli.function");
    }
    None
}

/// Rule id if `input` looks like SQL injection.
#[must_use]
pub fn detect(input: &str) -> Option<&'static str> {
    // Plain words and numbers cannot be SQL injection; most parameters stop here.
    if input
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-' | b'.' | b'@'))
    {
        return None;
    }
    let bytes = input.as_bytes();
    if let Some(rule) = classify(&tokenize(bytes), false) {
        return Some(rule);
    }
    for quote in *b"'\"" {
        // Inside a string literal, the first quote of the input ends it – even if a second quote
        // follows (which would otherwise read as an escaped quote).
        let Some(at) = bytes.iter().position(|b| *b == quote) else {
            continue;
        };
        let mut tokens = vec![Tok::Str];
        tokens.extend(tokenize(&bytes[at + 1..]));
        if let Some(rule) = classify(&tokens, true) {
            return Some(rule);
        }
    }
    None
}
