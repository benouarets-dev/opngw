//! Rule expressions (ADR-0019) and, step by step, the web application firewall engine (PLAN §5.8).
//!
//! Expressions are compiled once – when a rule is saved and when a node activates a configuration
//! version – into a typed tree that requests only evaluate. There are no loops; regexes run in linear
//! time; source size, node count, depth and regex count are bounded.

pub mod bot;
pub mod crs;
pub mod discovery;
pub mod expr;
pub mod leaked;
pub mod managed;
pub mod openapi;
pub mod response;
pub mod scripts;
pub mod sequence;
pub mod simulate;
pub mod spam;
pub mod tls;

pub use expr::{CompileError, Expression, Lists, Request, ValueExpression};
