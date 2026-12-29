//! Bounded POSIX-inspired shell lexer with exact byte spans.

use crate::parser::ast::{QuoteStyle, RedirectKind, Span, Word, WordPart};
use crate::parser::{parse_with_depth, ParseError, ParserLimits};

/// Lexical token produced by the shell lexer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Word(Word),
    Pipe,
    PipeBoth,
    And,
    Or,
    Semi,
    DoubleSemi,
    Background,
    Newline,
    LParen,
    RParen,
    Redirect { fd: Option<u32>, kind: RedirectKind },
    Comment(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

/// Tokenizes a shell command string under strict resource bounds.
pub fn tokenize(
    input: &str,
    limits: &ParserLimits,
    depth: usize,
) -> Result<Vec<Token>, ParseError> {
    if input.len() > limits.max_input_bytes {
        return Err(ParseError::InputTooLarge {
            actual: input.len(),
            max: limits.max_input_bytes,
        });
    }
    if depth > limits.max_depth {
        return Err(ParseError::MaxDepthExceeded {
            max: limits.max_depth,
        });
    }

    let mut lexer = Lexer {
        input,
        pos: 0,
        limits,
        depth,
        tokens: Vec::new(),
    };
    lexer.lex_all()?;
    Ok(lexer.tokens)
}

struct Lexer<'a> {
    input: &'a str,
    pos: usize,
    limits: &'a ParserLimits,
    depth: usize,
    tokens: Vec<Token>,
}

impl<'a> Lexer<'a> {
    fn remaining(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.remaining().chars().next()
    }

    fn peek_second(&self) -> Option<char> {
        let mut chars = self.remaining().chars();
        chars.next()?;
        chars.next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn push_token(&mut self, kind: TokenKind, start: usize, end: usize) -> Result<(), ParseError> {
        if self.tokens.len() >= self.limits.max_tokens {
            return Err(ParseError::TooManyTokens {
                max: self.limits.max_tokens,
            });
        }
        self.tokens.push(Token {
            kind,
            span: Span::new(start, end),
        });
        Ok(())
    }

    fn lex_all(&mut self) -> Result<(), ParseError> {
        while let Some(ch) = self.peek() {
            // Skip horizontal whitespace.
            if matches!(ch, ' ' | '\t' | '\r') {
                self.bump();
                continue;
            }

            // Line continuation: backslash followed by newline.
            if ch == '\\' && self.peek_second() == Some('\n') {
                self.bump();
                self.bump();
                continue;
            }

            let start = self.pos;

            // Comments start with '#' at a token boundary.
            if ch == '#' {
                while let Some(c) = self.peek() {
                    if c == '\n' {
                        break;
                    }
                    self.bump();
                }
                let text = self.input[start..self.pos].to_string();
                self.push_token(TokenKind::Comment(text), start, self.pos)?;
                continue;
            }

            // Newline separator.
            if ch == '\n' {
                self.bump();
                self.push_token(TokenKind::Newline, start, self.pos)?;
                continue;
            }

            // Parentheses (subshells).
            if ch == '(' {
                self.bump();
                self.push_token(TokenKind::LParen, start, self.pos)?;
                continue;
            }
            if ch == ')' {
                self.bump();
                self.push_token(TokenKind::RParen, start, self.pos)?;
                continue;
            }

            // Semicolons.
            if ch == ';' {
                self.bump();
                if self.peek() == Some(';') {
                    self.bump();
                    self.push_token(TokenKind::DoubleSemi, start, self.pos)?;
                } else {
                    self.push_token(TokenKind::Semi, start, self.pos)?;
                }
                continue;
            }

            // Pipe / Or / PipeBoth.
            if ch == '|' {
                self.bump();
                match self.peek() {
                    Some('|') => {
                        self.bump();
                        self.push_token(TokenKind::Or, start, self.pos)?;
                    }
                    Some('&') => {
                        self.bump();
                        self.push_token(TokenKind::PipeBoth, start, self.pos)?;
                    }
                    _ => {
                        self.push_token(TokenKind::Pipe, start, self.pos)?;
                    }
                }
                continue;
            }

            // And / Background / &> / &>>.
            if ch == '&' {
                if self.remaining().starts_with("&>>") {
                    self.pos += 3;
                    self.push_token(
                        TokenKind::Redirect {
                            fd: None,
                            kind: RedirectKind::OutputAndErrorAppend,
                        },
                        start,
                        self.pos,
                    )?;
                    continue;
                }
                if self.remaining().starts_with("&>") {
                    self.pos += 2;
                    self.push_token(
                        TokenKind::Redirect {
                            fd: None,
                            kind: RedirectKind::OutputAndErrorOverwrite,
                        },
                        start,
                        self.pos,
                    )?;
                    continue;
                }
                self.bump();
                if self.peek() == Some('&') {
                    self.bump();
                    self.push_token(TokenKind::And, start, self.pos)?;
                } else {
                    self.push_token(TokenKind::Background, start, self.pos)?;
                }
                continue;
            }

            // Process substitution `<(...)` or `>(...)` -> lex as word containing Unsupported part.
            if (ch == '<' || ch == '>') && self.peek_second() == Some('(') {
                let word = self.lex_word()?;
                let end = word.span.end;
                self.push_token(TokenKind::Word(word), start, end)?;
                continue;
            }

            // Redirections without explicit FD (`>`, `>>`, `>|`, `>&`, `<`, `<>`, `<&`, `<<`, `<<-`, `<<<`).
            if ch == '>' || ch == '<' {
                let kind = self.lex_redirect_op();
                self.push_token(TokenKind::Redirect { fd: None, kind }, start, self.pos)?;
                continue;
            }

            // Check for explicit file-descriptor redirection (e.g., `2>`, `2>&1`, `1>>`).
            if ch.is_ascii_digit() {
                if let Some((fd, kind, end_pos)) = self.try_lex_fd_redirect() {
                    self.pos = end_pos;
                    self.push_token(TokenKind::Redirect { fd: Some(fd), kind }, start, self.pos)?;
                    continue;
                }
            }

            // Otherwise, lex a shell word.
            let word = self.lex_word()?;
            let end = word.span.end;
            self.push_token(TokenKind::Word(word), start, end)?;
        }
        Ok(())
    }

    fn try_lex_fd_redirect(&self) -> Option<(u32, RedirectKind, usize)> {
        let rest = self.remaining();
        let digit_len = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 || digit_len > 3 {
            return None;
        }
        let after = &rest[digit_len..];
        // Process substitution after digits is not an FD redirect.
        if after.starts_with("<(") || after.starts_with(">(") {
            return None;
        }
        let (kind, op_len) = match_redirect_prefix(after)?;
        let fd = rest[..digit_len].parse::<u32>().ok()?;
        Some((fd, kind, self.pos + digit_len + op_len))
    }

    fn lex_redirect_op(&mut self) -> RedirectKind {
        let (kind, len) =
            match_redirect_prefix(self.remaining()).expect("caller verified leading '<' or '>'");
        self.pos += len;
        kind
    }

    fn lex_word(&mut self) -> Result<Word, ParseError> {
        let word_start = self.pos;
        let mut parts: Vec<WordPart> = Vec::new();
        let mut literal_buf = String::new();
        let mut literal_start = self.pos;

        let flush_literal =
            |parts: &mut Vec<WordPart>, buf: &mut String, start: usize, end: usize| {
                if !buf.is_empty() {
                    parts.push(WordPart::Literal {
                        value: std::mem::take(buf),
                        quote: QuoteStyle::Unquoted,
                        span: Span::new(start, end),
                    });
                }
            };

        while let Some(ch) = self.peek() {
            // Stop at unquoted token delimiters.
            if matches!(ch, ' ' | '\t' | '\r' | '\n' | '|' | '&' | ';' | '(' | ')') {
                break;
            }
            if (ch == '<' || ch == '>') && self.peek_second() != Some('(') {
                break;
            }

            // Process substitution `<(...)` or `>(...)`
            if (ch == '<' || ch == '>') && self.peek_second() == Some('(') {
                flush_literal(&mut parts, &mut literal_buf, literal_start, self.pos);
                let proc_start = self.pos;
                let dir = self.bump().unwrap();
                self.bump(); // consume '('
                let inner = self.scan_balanced_parens(proc_start)?;
                let raw = format!("{dir}({inner})");
                parts.push(WordPart::Unsupported {
                    kind: "process_substitution".to_string(),
                    raw,
                    reason: "Process substitution feeds command output/input via a temporary FIFO or file descriptor and cannot be safely flattened into static arguments.".to_string(),
                    span: Span::new(proc_start, self.pos),
                });
                literal_start = self.pos;
                continue;
            }

            // Leading tilde expansion (`~` or `~user` at start of word before `/` or end).
            if ch == '~' && self.pos == word_start {
                let tilde_start = self.pos;
                self.bump();
                let user_start = self.pos;
                while let Some(c) = self.peek() {
                    if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                        self.bump();
                    } else {
                        break;
                    }
                }
                // Only treat as tilde expansion if terminated by `/` or token boundary.
                let valid_boundary = self.peek().is_none_or(|c| {
                    matches!(
                        c,
                        '/' | ' ' | '\t' | '\r' | '\n' | '|' | '&' | ';' | '(' | ')' | '<' | '>'
                    )
                });
                if valid_boundary {
                    let user = if self.pos > user_start {
                        Some(self.input[user_start..self.pos].to_string())
                    } else {
                        None
                    };
                    parts.push(WordPart::Tilde {
                        user,
                        span: Span::new(tilde_start, self.pos),
                    });
                    literal_start = self.pos;
                    continue;
                }
                // Otherwise rewind and treat as plain literal.
                self.pos = tilde_start;
            }

            // Single-quoted string: everything literal until matching `'`.
            if ch == '\'' {
                flush_literal(&mut parts, &mut literal_buf, literal_start, self.pos);
                let q_start = self.pos;
                self.bump(); // opening '
                let content_start = self.pos;
                let mut closed = false;
                while let Some(c) = self.bump() {
                    if c == '\'' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err(ParseError::UnterminatedQuote {
                        quote: '\'',
                        span: Span::new(q_start, self.pos),
                    });
                }
                let content = self.input[content_start..self.pos - 1].to_string();
                parts.push(WordPart::Literal {
                    value: content,
                    quote: QuoteStyle::Single,
                    span: Span::new(q_start, self.pos),
                });
                literal_start = self.pos;
                continue;
            }

            // ANSI-C quoting `$'...'`.
            if ch == '$' && self.peek_second() == Some('\'') {
                flush_literal(&mut parts, &mut literal_buf, literal_start, self.pos);
                let q_start = self.pos;
                self.bump(); // $
                self.bump(); // '
                let decoded = self.lex_ansi_c_string(q_start)?;
                parts.push(WordPart::Literal {
                    value: decoded,
                    quote: QuoteStyle::AnsiC,
                    span: Span::new(q_start, self.pos),
                });
                literal_start = self.pos;
                continue;
            }

            // Double-quoted string: preserves spaces/globs, allows `$VAR`, `$(...)`, `` `...` ``.
            if ch == '"' {
                flush_literal(&mut parts, &mut literal_buf, literal_start, self.pos);
                self.lex_double_quoted(&mut parts)?;
                literal_start = self.pos;
                continue;
            }

            // Backslash escape outside quotes.
            if ch == '\\' {
                if literal_buf.is_empty() {
                    literal_start = self.pos;
                }
                self.bump();
                match self.bump() {
                    Some('\n') => {
                        // Line continuation inside word: ignored.
                    }
                    Some(escaped) => literal_buf.push(escaped),
                    None => {
                        return Err(ParseError::TrailingBackslash {
                            span: Span::new(self.pos.saturating_sub(1), self.pos),
                        });
                    }
                }
                continue;
            }

            // Dollar expansions: `$((...))`, `$(...)`, `${...}`, `$VAR`, `$?`, etc.
            if ch == '$' {
                if let Some(part) = self.try_lex_dollar(QuoteStyle::Unquoted)? {
                    flush_literal(
                        &mut parts,
                        &mut literal_buf,
                        literal_start,
                        part_span(&part).start,
                    );
                    parts.push(part);
                    literal_start = self.pos;
                    continue;
                }
                // Bare `$` not followed by valid expansion -> literal `$`.
                if literal_buf.is_empty() {
                    literal_start = self.pos;
                }
                self.bump();
                literal_buf.push('$');
                continue;
            }

            // Backtick command substitution `` `...` ``.
            if ch == '`' {
                flush_literal(&mut parts, &mut literal_buf, literal_start, self.pos);
                let part = self.lex_backtick(QuoteStyle::Unquoted)?;
                parts.push(part);
                literal_start = self.pos;
                continue;
            }

            // Unquoted glob characters (`*`, `?`, `[...]`).
            if ch == '*' || ch == '?' {
                flush_literal(&mut parts, &mut literal_buf, literal_start, self.pos);
                let g_start = self.pos;
                let mut pat = String::new();
                while let Some(c) = self.peek() {
                    if c == '*' || c == '?' {
                        pat.push(c);
                        self.bump();
                    } else {
                        break;
                    }
                }
                parts.push(WordPart::Glob {
                    pattern: pat,
                    span: Span::new(g_start, self.pos),
                });
                literal_start = self.pos;
                continue;
            }

            if ch == '[' && !self.remaining().starts_with("[[") {
                // Only treat as glob character class if there is a closing `]` in the same word
                // and it's not a standalone `[` test command.
                if let Some(bracket_len) = find_glob_bracket_len(self.remaining()) {
                    if self.pos != word_start || bracket_len > 2 {
                        flush_literal(&mut parts, &mut literal_buf, literal_start, self.pos);
                        let g_start = self.pos;
                        let pat = self.remaining()[..bracket_len].to_string();
                        self.pos += bracket_len;
                        parts.push(WordPart::Glob {
                            pattern: pat,
                            span: Span::new(g_start, self.pos),
                        });
                        literal_start = self.pos;
                        continue;
                    }
                }
            }

            // Unquoted brace expansion `{a,b}` or `{1..5}` (excluding standalone `{` group
            // delimiter and `{}` placeholder used by `find -exec`).
            if ch == '{' {
                if let Some(brace_len) = find_brace_expansion_len(self.remaining()) {
                    flush_literal(&mut parts, &mut literal_buf, literal_start, self.pos);
                    let b_start = self.pos;
                    let raw = self.remaining()[..brace_len].to_string();
                    self.pos += brace_len;
                    parts.push(WordPart::Unsupported {
                        kind: "brace_expansion".to_string(),
                        raw,
                        reason: "Shell brace expansion generates multiple arguments at runtime and is not fully evaluated for execution.".to_string(),
                        span: Span::new(b_start, self.pos),
                    });
                    literal_start = self.pos;
                    continue;
                }
            }

            // Regular literal character.
            if literal_buf.is_empty() {
                literal_start = self.pos;
            }
            self.bump();
            literal_buf.push(ch);
        }

        flush_literal(&mut parts, &mut literal_buf, literal_start, self.pos);

        let raw = self.input[word_start..self.pos].to_string();
        Ok(Word {
            parts,
            raw,
            span: Span::new(word_start, self.pos),
        })
    }

    fn lex_ansi_c_string(&mut self, q_start: usize) -> Result<String, ParseError> {
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            if ch == '\'' {
                return Ok(out);
            }
            if ch == '\\' {
                match self.bump() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('\\') => out.push('\\'),
                    Some('\'') => out.push('\''),
                    Some('"') => out.push('"'),
                    Some('a') => out.push('\x07'),
                    Some('b') => out.push('\x08'),
                    Some('e' | 'E') => out.push('\x1b'),
                    Some('x') => {
                        let hex: String = self
                            .remaining()
                            .chars()
                            .take(2)
                            .take_while(char::is_ascii_hexdigit)
                            .collect();
                        self.pos += hex.len();
                        match u8::from_str_radix(&hex, 16) {
                            Ok(0) => return Err(ParseError::NulByte),
                            Ok(byte @ 1..=127) => out.push(char::from(byte)),
                            _ => return Err(ParseError::UnsupportedEscape { start: q_start }),
                        }
                    }
                    Some('v') => out.push('\x0b'),
                    Some('f') => out.push('\x0c'),
                    Some('?') => out.push('?'),
                    Some(_) => return Err(ParseError::UnsupportedEscape { start: q_start }),
                    None => break,
                }
            } else {
                out.push(ch);
            }
        }
        Err(ParseError::UnterminatedQuote {
            quote: '\'',
            span: Span::new(q_start, self.pos),
        })
    }

    fn lex_double_quoted(&mut self, parts: &mut Vec<WordPart>) -> Result<(), ParseError> {
        let q_start = self.pos;
        self.bump(); // opening "
        let mut buf = String::new();
        let mut seg_start = q_start;
        let mut emitted_any = false;

        while let Some(ch) = self.peek() {
            if ch == '"' {
                self.bump();
                if !buf.is_empty() || !emitted_any {
                    parts.push(WordPart::Literal {
                        value: buf,
                        quote: QuoteStyle::Double,
                        span: Span::new(seg_start, self.pos),
                    });
                }
                return Ok(());
            }

            if ch == '\\' {
                self.bump();
                match self.peek() {
                    Some(next @ ('"' | '\\' | '$' | '`')) => {
                        self.bump();
                        buf.push(next);
                    }
                    Some('\n') => {
                        self.bump();
                    }
                    Some(_) => {
                        buf.push('\\');
                    }
                    None => break,
                }
                continue;
            }

            if ch == '$' {
                let dollar_pos = self.pos;
                if let Some(part) = self.try_lex_dollar(QuoteStyle::Double)? {
                    if !buf.is_empty() {
                        parts.push(WordPart::Literal {
                            value: std::mem::take(&mut buf),
                            quote: QuoteStyle::Double,
                            span: Span::new(seg_start, dollar_pos),
                        });
                    }
                    parts.push(part);
                    emitted_any = true;
                    seg_start = self.pos;
                    continue;
                }
                self.bump();
                buf.push('$');
                continue;
            }

            if ch == '`' {
                let bt_pos = self.pos;
                if !buf.is_empty() {
                    parts.push(WordPart::Literal {
                        value: std::mem::take(&mut buf),
                        quote: QuoteStyle::Double,
                        span: Span::new(seg_start, bt_pos),
                    });
                }
                let part = self.lex_backtick(QuoteStyle::Double)?;
                parts.push(part);
                emitted_any = true;
                seg_start = self.pos;
                continue;
            }

            self.bump();
            buf.push(ch);
        }

        Err(ParseError::UnterminatedQuote {
            quote: '"',
            span: Span::new(q_start, self.pos),
        })
    }

    fn try_lex_dollar(&mut self, quote: QuoteStyle) -> Result<Option<WordPart>, ParseError> {
        let start = self.pos;
        let rest = self.remaining();
        debug_assert!(rest.starts_with('$'));

        // Arithmetic expansion `$(( ... ))`
        if rest.starts_with("$((") {
            self.pos += 3;
            let mut paren_depth: usize = 0;
            let mut closed = false;
            while let Some(c) = self.peek() {
                if paren_depth == 0 && self.remaining().starts_with("))") {
                    self.pos += 2;
                    closed = true;
                    break;
                }
                if c == '(' {
                    paren_depth += 1;
                } else if c == ')' {
                    paren_depth = paren_depth.saturating_sub(1);
                }
                self.bump();
            }
            if !closed {
                return Err(ParseError::UnterminatedSubstitution {
                    kind: "$((...))",
                    span: Span::new(start, self.pos),
                });
            }
            return Ok(Some(WordPart::Arithmetic {
                raw: self.input[start..self.pos].to_string(),
                quote,
                span: Span::new(start, self.pos),
            }));
        }

        // Command substitution `$( ... )`
        if rest.starts_with("$(") {
            self.pos += 2;
            let inner = self.scan_balanced_parens(start)?;
            let raw = self.input[start..self.pos].to_string();
            let parsed = if inner.trim().is_empty() {
                None
            } else {
                match parse_with_depth(&inner, self.limits, self.depth + 1) {
                    Ok(script) => Some(Box::new(script)),
                    Err(ParseError::MaxDepthExceeded { max }) => {
                        return Err(ParseError::MaxDepthExceeded { max });
                    }
                    Err(_) => None,
                }
            };
            return Ok(Some(WordPart::CommandSubstitution {
                raw,
                backtick: false,
                quote,
                parsed,
                span: Span::new(start, self.pos),
            }));
        }

        // Braced parameter expansion `${ ... }`
        if rest.starts_with("${") {
            self.pos += 2;
            let mut brace_depth: usize = 1;
            let content_start = self.pos;
            while let Some(c) = self.peek() {
                if c == '\\' {
                    self.bump();
                    self.bump();
                    continue;
                }
                if c == '\'' {
                    self.bump();
                    while let Some(sc) = self.bump() {
                        if sc == '\'' {
                            break;
                        }
                    }
                    continue;
                }
                if c == '"' {
                    self.bump();
                    while let Some(dc) = self.bump() {
                        if dc == '\\' {
                            self.bump();
                        } else if dc == '"' {
                            break;
                        }
                    }
                    continue;
                }
                if c == '{' {
                    brace_depth += 1;
                } else if c == '}' {
                    brace_depth -= 1;
                    self.bump();
                    if brace_depth == 0 {
                        break;
                    }
                    continue;
                }
                self.bump();
            }
            if brace_depth != 0 {
                return Err(ParseError::UnterminatedSubstitution {
                    kind: "${...}",
                    span: Span::new(start, self.pos),
                });
            }
            let inner = &self.input[content_start..self.pos - 1];
            let trimmed_prefix = inner.strip_prefix('#').unwrap_or(inner);
            let name_len = trimmed_prefix
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            let name = if name_len > 0 {
                trimmed_prefix[..name_len].to_string()
            } else {
                inner.to_string()
            };
            let has_modifier = name != inner;
            return Ok(Some(WordPart::Variable {
                name,
                raw: self.input[start..self.pos].to_string(),
                braced: true,
                has_modifier,
                quote,
                span: Span::new(start, self.pos),
            }));
        }

        // Unbraced variable `$VAR` or special parameter `$?`, `$1`, `$@`, `$*`, `$$`, `$#`, `$!`.
        let mut chars = rest.chars();
        chars.next(); // skip '$'
        if let Some(next) = chars.next() {
            if next.is_ascii_alphabetic() || next == '_' {
                self.bump(); // '$'
                let name_start = self.pos;
                while let Some(c) = self.peek() {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        self.bump();
                    } else {
                        break;
                    }
                }
                let name = self.input[name_start..self.pos].to_string();
                return Ok(Some(WordPart::Variable {
                    name,
                    raw: self.input[start..self.pos].to_string(),
                    braced: false,
                    has_modifier: false,
                    quote,
                    span: Span::new(start, self.pos),
                }));
            }
            if next.is_ascii_digit() || matches!(next, '?' | '#' | '@' | '*' | '$' | '!' | '-') {
                self.bump(); // '$'
                self.bump(); // special char
                return Ok(Some(WordPart::Variable {
                    name: next.to_string(),
                    raw: self.input[start..self.pos].to_string(),
                    braced: false,
                    has_modifier: false,
                    quote,
                    span: Span::new(start, self.pos),
                }));
            }
        }

        Ok(None)
    }

    fn lex_backtick(&mut self, quote: QuoteStyle) -> Result<WordPart, ParseError> {
        let start = self.pos;
        self.bump(); // opening `
        let mut inner = String::new();
        let mut closed = false;
        while let Some(c) = self.bump() {
            if c == '`' {
                closed = true;
                break;
            }
            if c == '\\' {
                match self.peek() {
                    Some(esc @ ('`' | '\\' | '$')) => {
                        self.bump();
                        inner.push(esc);
                    }
                    Some(_) => inner.push('\\'),
                    None => break,
                }
            } else {
                inner.push(c);
            }
        }
        if !closed {
            return Err(ParseError::UnterminatedSubstitution {
                kind: "`...`",
                span: Span::new(start, self.pos),
            });
        }
        let raw = self.input[start..self.pos].to_string();
        let parsed = if inner.trim().is_empty() {
            None
        } else {
            match parse_with_depth(&inner, self.limits, self.depth + 1) {
                Ok(script) => Some(Box::new(script)),
                Err(ParseError::MaxDepthExceeded { max }) => {
                    return Err(ParseError::MaxDepthExceeded { max });
                }
                Err(_) => None,
            }
        };
        Ok(WordPart::CommandSubstitution {
            raw,
            backtick: true,
            quote,
            parsed,
            span: Span::new(start, self.pos),
        })
    }

    /// Scans until the matching closing `)` for an already-opened `(` (e.g. `$(` or `<(`),
    /// respecting single quotes, double quotes, backslash escapes, and nested parentheses.
    fn scan_balanced_parens(&mut self, open_span_start: usize) -> Result<String, ParseError> {
        let content_start = self.pos;
        let mut depth: usize = 1;
        while let Some(c) = self.peek() {
            match c {
                '\\' => {
                    self.bump();
                    self.bump();
                }
                '\'' => {
                    self.bump();
                    while let Some(sc) = self.bump() {
                        if sc == '\'' {
                            break;
                        }
                    }
                }
                '"' => {
                    self.bump();
                    while let Some(dc) = self.bump() {
                        if dc == '\\' {
                            self.bump();
                        } else if dc == '"' {
                            break;
                        }
                    }
                }
                '(' => {
                    depth += 1;
                    self.bump();
                }
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        let content_end = self.pos;
                        self.bump(); // consume closing ')'
                        return Ok(self.input[content_start..content_end].to_string());
                    }
                    self.bump();
                }
                _ => {
                    self.bump();
                }
            }
        }
        Err(ParseError::UnterminatedSubstitution {
            kind: "$(...)",
            span: Span::new(open_span_start, self.pos),
        })
    }
}

fn match_redirect_prefix(s: &str) -> Option<(RedirectKind, usize)> {
    if s.starts_with("<<<") {
        Some((RedirectKind::HereString, 3))
    } else if s.starts_with("<<-") {
        Some((RedirectKind::HereDoc, 3))
    } else if s.starts_with("<<") {
        Some((RedirectKind::HereDoc, 2))
    } else if s.starts_with(">>") {
        Some((RedirectKind::OutputAppend, 2))
    } else if s.starts_with(">|") {
        Some((RedirectKind::OutputClobber, 2))
    } else if s.starts_with(">&") {
        Some((RedirectKind::DupOutput, 2))
    } else if s.starts_with("<&") {
        Some((RedirectKind::DupInput, 2))
    } else if s.starts_with("<>") {
        Some((RedirectKind::InputOutput, 2))
    } else if s.starts_with('>') {
        Some((RedirectKind::OutputOverwrite, 1))
    } else if s.starts_with('<') {
        Some((RedirectKind::Input, 1))
    } else {
        None
    }
}

fn find_glob_bracket_len(s: &str) -> Option<usize> {
    if !s.starts_with('[') {
        return None;
    }
    let mut chars = s.char_indices();
    chars.next()?; // skip '['
    for (idx, c) in chars {
        if matches!(c, ' ' | '\t' | '\n' | '\r' | '|' | '&' | ';') {
            return None;
        }
        if c == ']' && idx > 1 {
            return Some(idx + 1);
        }
    }
    None
}

fn find_brace_expansion_len(s: &str) -> Option<usize> {
    if !s.starts_with('{') {
        return None;
    }
    let mut depth = 0usize;
    let mut has_comma_or_range = false;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(
            b,
            b' ' | b'\t' | b'\n' | b'\r' | b'|' | b'&' | b';' | b'(' | b')' | b'<' | b'>'
        ) {
            return None;
        }
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return if has_comma_or_range {
                    Some(i + 1)
                } else {
                    None
                };
            }
        } else if depth == 1 && (b == b',' || (b == b'.' && bytes.get(i + 1) == Some(&b'.'))) {
            has_comma_or_range = true;
        }
        i += 1;
    }
    None
}

const fn part_span(part: &WordPart) -> Span {
    match part {
        WordPart::Literal { span, .. }
        | WordPart::Variable { span, .. }
        | WordPart::CommandSubstitution { span, .. }
        | WordPart::Arithmetic { span, .. }
        | WordPart::Tilde { span, .. }
        | WordPart::Glob { span, .. }
        | WordPart::Unsupported { span, .. } => *span,
    }
}
