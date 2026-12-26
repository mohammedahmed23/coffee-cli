//! Bounded, offline POSIX-inspired shell command parser.
//!
//! # Scope and Limitations
//! Coffee parses common interactive shell commands (simple commands, flags,
//! single/double/ANSI-C quoting, backslash escapes, pipelines, redirections,
//! logical/sequence operators, environment variable references and prefix
//! assignments, subshells, command groups, and command substitutions) without
//! ever executing any shell code or resolving runtime state.
//!
//! Complex scripting syntax (here-documents, process substitutions, control
//! flow such as `if`/`for`/`while`/`case`, function definitions, and extended
//! `[[ ... ]]` tests) is explicitly flagged as unsupported so downstream risk
//! analysis and guarded execution fail conservatively.

pub mod ast;
pub mod lexer;
pub mod recursive;

use ast::{ParsedScript, Span};
use thiserror::Error;

/// Default maximum command input length (64 KiB).
pub const DEFAULT_MAX_INPUT_BYTES: usize = 64 * 1024;
/// Default maximum token count per parsed input.
pub const DEFAULT_MAX_TOKENS: usize = 4_096;
/// Default maximum nesting depth for subshells and command substitutions.
pub const DEFAULT_MAX_DEPTH: usize = 16;

/// Resource limits preventing `DoS` on adversarial or accidentally pasted huge inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParserLimits {
    pub max_input_bytes: usize,
    pub max_tokens: usize,
    pub max_depth: usize,
}

impl Default for ParserLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_tokens: DEFAULT_MAX_TOKENS,
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }
}

/// Errors produced when input exceeds parser limits or contains malformed syntax.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ParseError {
    #[error("unsupported ANSI-C escape at byte {start}")]
    UnsupportedEscape { start: usize },

    #[error("NUL bytes are not valid shell arguments")]
    NulByte,

    #[error("input is empty")]
    EmptyInput,

    #[error("input exceeds maximum allowed size ({actual} bytes > {max} bytes)")]
    InputTooLarge { actual: usize, max: usize },

    #[error("input exceeds maximum token limit ({max} tokens)")]
    TooManyTokens { max: usize },

    #[error("input exceeds maximum nesting depth ({max} levels)")]
    MaxDepthExceeded { max: usize },

    #[error("unterminated quote `{quote}` starting at byte {start}", start = span.start)]
    UnterminatedQuote { quote: char, span: Span },

    #[error("unterminated {kind} substitution starting at byte {start}", start = span.start)]
    UnterminatedSubstitution { kind: &'static str, span: Span },

    #[error("unclosed `{delimiter}` starting at byte {start}", start = span.start)]
    UnclosedDelimiter { delimiter: char, span: Span },

    #[error("trailing backslash at end of input (byte {start})", start = span.start)]
    TrailingBackslash { span: Span },

    #[error("unexpected token `{token}` at byte {start}", start = span.start)]
    UnexpectedToken { token: String, span: Span },

    #[error("trailing operator `{operator}` without following command at byte {start}", start = span.start)]
    TrailingOperator { operator: String, span: Span },

    #[error("expected target word after redirection at byte {start}", start = span.start)]
    ExpectedRedirectTarget { span: Span },
}

/// Parses a shell command string using default safety limits.
pub fn parse(input: &str) -> Result<ParsedScript, ParseError> {
    parse_with_limits(input, &ParserLimits::default())
}

/// Parses a shell command string using explicit resource limits.
pub fn parse_with_limits(input: &str, limits: &ParserLimits) -> Result<ParsedScript, ParseError> {
    parse_with_depth(input, limits, 0)
}

pub(crate) fn parse_with_depth(
    input: &str,
    limits: &ParserLimits,
    depth: usize,
) -> Result<ParsedScript, ParseError> {
    if input.contains('\0') {
        return Err(ParseError::NulByte);
    }
    let tokens = lexer::tokenize(input, limits, depth)?;
    recursive::parse_tokens(input, tokens, limits, depth)
}
