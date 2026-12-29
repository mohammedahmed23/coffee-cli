//! Recursive-descent parser transforming shell tokens into a structured AST.

use crate::parser::ast::{
    CommandNode, EnvAssignment, ListEntry, ListOperator, ParseDiagnostic, ParsedScript,
    PipeOperator, Pipeline, Redirect, RedirectKind, SimpleCommand, Span, UnsupportedNotice, Word,
    WordPart,
};
use crate::parser::lexer::{Token, TokenKind};
use crate::parser::{ParseError, ParserLimits};

/// Shell reserved keywords that introduce multi-clause control-flow structures.
const CONTROL_FLOW_KEYWORDS: &[&str] = &[
    "if", "then", "elif", "else", "fi", "for", "select", "while", "until", "do", "done", "case",
    "esac", "function",
];

pub fn parse_tokens(
    input: &str,
    tokens: Vec<Token>,
    limits: &ParserLimits,
    depth: usize,
) -> Result<ParsedScript, ParseError> {
    if depth > limits.max_depth {
        return Err(ParseError::MaxDepthExceeded {
            max: limits.max_depth,
        });
    }

    let mut parser = Parser {
        input,
        tokens,
        pos: 0,
        limits,
        depth,
        comments: Vec::new(),
        unsupported: Vec::new(),
        diagnostics: Vec::new(),
    };

    let script = parser.parse_script(None)?;
    if script.entries.is_empty() && script.unsupported.is_empty() {
        return Err(ParseError::EmptyInput);
    }
    Ok(script)
}

struct Parser<'a> {
    input: &'a str,
    tokens: Vec<Token>,
    pos: usize,
    limits: &'a ParserLimits,
    depth: usize,
    comments: Vec<(String, Span)>,
    unsupported: Vec<UnsupportedNotice>,
    diagnostics: Vec<ParseDiagnostic>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopDelimiter {
    RParen,
    RBrace,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn bump(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(tok)
        } else {
            None
        }
    }

    fn skip_newlines_and_comments(&mut self) {
        while let Some(tok) = self.peek() {
            match &tok.kind {
                TokenKind::Newline => {
                    self.pos += 1;
                }
                TokenKind::Comment(text) => {
                    self.comments.push((text.clone(), tok.span));
                    self.pos += 1;
                }
                _ => break,
            }
        }
    }

    fn at_stop(&self, stop: Option<StopDelimiter>) -> bool {
        match (stop, self.peek()) {
            (Some(StopDelimiter::RParen), Some(t)) => matches!(t.kind, TokenKind::RParen),
            (Some(StopDelimiter::RBrace), Some(t)) => is_literal_word(t, "}"),
            (_, None) => true,
            _ => false,
        }
    }

    fn parse_script(&mut self, stop: Option<StopDelimiter>) -> Result<ParsedScript, ParseError> {
        let start_pos = self.peek().map_or(0, |t| t.span.start);
        let mut entries = Vec::new();

        self.skip_newlines_and_comments();

        while !self.at_stop(stop) {
            if let Some(tok) = self.peek() {
                // Unexpected stray closing delimiters or leading operators.
                match &tok.kind {
                    TokenKind::RParen => {
                        return Err(ParseError::UnexpectedToken {
                            token: ")".to_string(),
                            span: tok.span,
                        });
                    }
                    TokenKind::Pipe
                    | TokenKind::PipeBoth
                    | TokenKind::And
                    | TokenKind::Or
                    | TokenKind::Semi
                    | TokenKind::DoubleSemi
                    | TokenKind::Background => {
                        let span = tok.span;
                        let token_str = span.slice(self.input).to_string();
                        return Err(ParseError::UnexpectedToken {
                            token: token_str,
                            span,
                        });
                    }
                    _ => {}
                }
            }

            let pipeline = self.parse_pipeline(stop)?;
            let mut operator = None;

            if let Some(tok) = self.peek() {
                match &tok.kind {
                    TokenKind::And => {
                        let span = tok.span;
                        self.pos += 1;
                        operator = Some((ListOperator::And, span));
                    }
                    TokenKind::Or => {
                        let span = tok.span;
                        self.pos += 1;
                        operator = Some((ListOperator::Or, span));
                    }
                    TokenKind::Semi => {
                        let span = tok.span;
                        self.pos += 1;
                        operator = Some((ListOperator::Sequence, span));
                    }
                    TokenKind::Background => {
                        let span = tok.span;
                        self.pos += 1;
                        operator = Some((ListOperator::Background, span));
                    }
                    TokenKind::Newline => {
                        let span = tok.span;
                        self.pos += 1;
                        operator = Some((ListOperator::Newline, span));
                    }
                    TokenKind::Comment(text) => {
                        self.comments.push((text.clone(), tok.span));
                        self.pos += 1;
                    }
                    TokenKind::DoubleSemi => {
                        let span = tok.span;
                        self.unsupported.push(UnsupportedNotice {
                            construct: "case_terminator".to_string(),
                            reason:
                                "Shell `case` statements (`;;`) are not fully parsed by Coffee."
                                    .to_string(),
                            span,
                        });
                        self.pos += 1;
                    }
                    _ => {}
                }
            }

            // Require a command after `&&` or `||`.
            if let Some((op @ (ListOperator::And | ListOperator::Or), op_span)) = operator {
                self.skip_newlines_and_comments();
                if self.at_stop(stop) {
                    return Err(ParseError::TrailingOperator {
                        operator: op.symbol().to_string(),
                        span: op_span,
                    });
                }
            } else {
                self.skip_newlines_and_comments();
            }

            entries.push(ListEntry { pipeline, operator });
        }

        let end_pos = entries.last().map_or(start_pos, |e| e.pipeline.span.end);

        Ok(ParsedScript {
            entries,
            comments: std::mem::take(&mut self.comments),
            unsupported: std::mem::take(&mut self.unsupported),
            diagnostics: std::mem::take(&mut self.diagnostics),
            span: Span::new(start_pos, end_pos),
        })
    }

    fn parse_pipeline(&mut self, stop: Option<StopDelimiter>) -> Result<Pipeline, ParseError> {
        let mut negated = false;
        let start_span = self.peek().map_or(Span::new(0, 0), |t| t.span);

        if let Some(tok) = self.peek() {
            if is_literal_word(tok, "!") {
                negated = true;
                self.pos += 1;
            }
        }

        let first = self.parse_command(stop)?;
        let mut end_pos = first.span().end;
        let mut commands = vec![first];
        let mut pipes = Vec::new();

        while let Some(tok) = self.peek() {
            let pipe_op = match tok.kind {
                TokenKind::Pipe => PipeOperator::Pipe,
                TokenKind::PipeBoth => PipeOperator::PipeBoth,
                _ => break,
            };
            let pipe_span = tok.span;
            self.pos += 1;
            self.skip_newlines_and_comments();

            if self.at_stop(stop) {
                return Err(ParseError::TrailingOperator {
                    operator: pipe_op.symbol().to_string(),
                    span: pipe_span,
                });
            }

            let next_cmd = self.parse_command(stop)?;
            end_pos = next_cmd.span().end;
            pipes.push((pipe_op, pipe_span));
            commands.push(next_cmd);
        }

        Ok(Pipeline {
            negated,
            commands,
            pipes,
            span: Span::new(start_span.start, end_pos),
        })
    }

    fn parse_command(&mut self, stop: Option<StopDelimiter>) -> Result<CommandNode, ParseError> {
        let tok = self.peek().ok_or(ParseError::EmptyInput)?;

        // Subshell `( ... )`
        if matches!(tok.kind, TokenKind::LParen) {
            return self.parse_subshell();
        }

        // Command group `{ ...; }`
        if is_literal_word(tok, "{") {
            return self.parse_group();
        }

        // Extended test `[[ ... ]]`
        if is_literal_word(tok, "[[") {
            return Ok(self.consume_unsupported_clause(
                "extended_test",
                "Bash/Zsh extended test expressions (`[[ ... ]]`) are recognized as unsupported syntax for static safety.",
                stop,
            ));
        }

        // Control-flow reserved words (`if`, `for`, `while`, `until`, `case`, `function`, etc.).
        // Always record an unsupported notice so execution is refused and UNKNOWN is preserved,
        // while still parsing any command that follows clause keywords (`if`, `then`, `elif`,
        // `else`, `while`, `until`, `do`) so dangerous commands inside control flow are analyzed!
        if let TokenKind::Word(w) = &tok.kind {
            if let Some(val) = w.static_value() {
                if !w.has_quoting() && CONTROL_FLOW_KEYWORDS.contains(&val.as_str()) {
                    let kw_span = tok.span;
                    let reason = format!(
                        "Shell control-flow keyword `{val}` starts a compound script construct that Coffee does not fully evaluate statically."
                    );
                    if matches!(
                        val.as_str(),
                        "if" | "then" | "elif" | "else" | "while" | "until" | "do"
                    ) {
                        self.unsupported.push(UnsupportedNotice {
                            construct: "control_flow".to_string(),
                            reason,
                            span: kw_span,
                        });
                        self.pos += 1;
                        // If a real command follows immediately (e.g., `then rm -rf /usr`),
                        // parse it so downstream risk analysis still inspects it!
                        if !self.at_stop(stop)
                            && !matches!(
                                self.peek().map(|t| &t.kind),
                                Some(
                                    TokenKind::Pipe
                                        | TokenKind::PipeBoth
                                        | TokenKind::And
                                        | TokenKind::Or
                                        | TokenKind::Semi
                                        | TokenKind::DoubleSemi
                                        | TokenKind::Background
                                        | TokenKind::Newline
                                        | TokenKind::Comment(_)
                                )
                            )
                        {
                            return self.parse_command(stop);
                        }
                        return Ok(CommandNode::Unsupported {
                            construct: "control_flow".to_string(),
                            raw: val,
                            reason: "Control-flow keyword.".to_string(),
                            span: kw_span,
                        });
                    }
                    return Ok(self.consume_unsupported_clause("control_flow", &reason, stop));
                }
            }
        }

        self.parse_simple_command(stop)
    }

    fn parse_subshell(&mut self) -> Result<CommandNode, ParseError> {
        if self.depth + 1 > self.limits.max_depth {
            return Err(ParseError::MaxDepthExceeded {
                max: self.limits.max_depth,
            });
        }
        let open = self.bump().expect("LParen checked");
        self.depth += 1;
        let saved_comments = std::mem::take(&mut self.comments);
        let saved_unsupported = std::mem::take(&mut self.unsupported);
        let saved_diagnostics = std::mem::take(&mut self.diagnostics);

        let body_res = self.parse_script(Some(StopDelimiter::RParen));

        self.depth -= 1;
        let mut body = body_res?;
        // Restore parent collections while keeping inner notices on body.
        self.comments = saved_comments;
        self.unsupported = saved_unsupported;
        self.diagnostics = saved_diagnostics;

        let close = match self.peek() {
            Some(t) if matches!(t.kind, TokenKind::RParen) => self.bump().unwrap(),
            _ => {
                return Err(ParseError::UnclosedDelimiter {
                    delimiter: '(',
                    span: open.span,
                });
            }
        };

        if body.entries.is_empty() {
            body.diagnostics.push(ParseDiagnostic {
                message: "Empty subshell `()`.".to_string(),
                span: open.span.merge(close.span),
            });
        }

        let redirects = self.parse_trailing_redirects()?;
        let end = redirects.last().map_or(close.span.end, |r| r.span.end);

        Ok(CommandNode::Subshell {
            body: Box::new(body),
            redirects,
            span: Span::new(open.span.start, end),
        })
    }

    fn parse_group(&mut self) -> Result<CommandNode, ParseError> {
        if self.depth + 1 > self.limits.max_depth {
            return Err(ParseError::MaxDepthExceeded {
                max: self.limits.max_depth,
            });
        }
        let open = self.bump().expect("`{` checked");
        self.depth += 1;
        let saved_comments = std::mem::take(&mut self.comments);
        let saved_unsupported = std::mem::take(&mut self.unsupported);
        let saved_diagnostics = std::mem::take(&mut self.diagnostics);

        let body_res = self.parse_script(Some(StopDelimiter::RBrace));

        self.depth -= 1;
        let body = body_res?;
        self.comments = saved_comments;
        self.unsupported = saved_unsupported;
        self.diagnostics = saved_diagnostics;

        let close = match self.peek() {
            Some(t) if is_literal_word(t, "}") => self.bump().unwrap(),
            _ => {
                return Err(ParseError::UnclosedDelimiter {
                    delimiter: '{',
                    span: open.span,
                });
            }
        };

        let redirects = self.parse_trailing_redirects()?;
        let end = redirects.last().map_or(close.span.end, |r| r.span.end);

        Ok(CommandNode::Group {
            body: Box::new(body),
            redirects,
            span: Span::new(open.span.start, end),
        })
    }

    fn consume_unsupported_clause(
        &mut self,
        construct: &str,
        reason: &str,
        stop: Option<StopDelimiter>,
    ) -> CommandNode {
        let start = self.peek().map_or(0, |t| t.span.start);
        let mut end = start;
        while !self.at_stop(stop) {
            if let Some(tok) = self.peek() {
                if matches!(
                    tok.kind,
                    TokenKind::Pipe
                        | TokenKind::PipeBoth
                        | TokenKind::And
                        | TokenKind::Or
                        | TokenKind::Semi
                        | TokenKind::Background
                        | TokenKind::Newline
                        | TokenKind::Comment(_)
                ) {
                    break;
                }
                end = tok.span.end;
                self.pos += 1;
            } else {
                break;
            }
        }
        let span = Span::new(start, end);
        let raw = span.slice(self.input).to_string();
        self.unsupported.push(UnsupportedNotice {
            construct: construct.to_string(),
            reason: reason.to_string(),
            span,
        });
        CommandNode::Unsupported {
            construct: construct.to_string(),
            raw,
            reason: reason.to_string(),
            span,
        }
    }

    fn parse_simple_command(
        &mut self,
        stop: Option<StopDelimiter>,
    ) -> Result<CommandNode, ParseError> {
        let mut assignments = Vec::new();
        let mut words: Vec<Word> = Vec::new();
        let mut redirects = Vec::new();
        let start = self.peek().map_or(0, |t| t.span.start);
        let mut end = start;

        while !self.at_stop(stop) {
            let Some(tok) = self.peek() else {
                break;
            };
            match &tok.kind {
                TokenKind::Pipe
                | TokenKind::PipeBoth
                | TokenKind::And
                | TokenKind::Or
                | TokenKind::Semi
                | TokenKind::DoubleSemi
                | TokenKind::Background
                | TokenKind::Newline
                | TokenKind::RParen
                | TokenKind::Comment(_) => break,
                TokenKind::LParen => {
                    // Function definition syntax like `foo() { ... }`
                    if words.len() == 1 {
                        let fn_start = words[0].span.start;
                        let mut fn_end = tok.span.end;
                        self.pos += 1;
                        while !self.at_stop(stop) {
                            if let Some(t) = self.peek() {
                                if matches!(t.kind, TokenKind::Newline | TokenKind::Comment(_)) {
                                    break;
                                }
                                fn_end = t.span.end;
                                self.pos += 1;
                            } else {
                                break;
                            }
                        }
                        let span = Span::new(fn_start, fn_end);
                        let reason = "Shell function definitions are not fully parsed by Coffee."
                            .to_string();
                        self.unsupported.push(UnsupportedNotice {
                            construct: "function_definition".to_string(),
                            reason: reason.clone(),
                            span,
                        });
                        return Ok(CommandNode::Unsupported {
                            construct: "function_definition".to_string(),
                            raw: span.slice(self.input).to_string(),
                            reason,
                            span,
                        });
                    }
                    return Err(ParseError::UnexpectedToken {
                        token: "(".to_string(),
                        span: tok.span,
                    });
                }
                TokenKind::Redirect { fd, kind } => {
                    let fd = *fd;
                    let kind = *kind;
                    let redir_start = tok.span.start;
                    self.pos += 1;
                    let target = match self.bump() {
                        Some(Token {
                            kind: TokenKind::Word(w),
                            ..
                        }) => w,
                        Some(other) => {
                            return Err(ParseError::ExpectedRedirectTarget { span: other.span });
                        }
                        None => {
                            return Err(ParseError::ExpectedRedirectTarget {
                                span: Span::new(redir_start, self.input.len()),
                            });
                        }
                    };
                    let redir_span = Span::new(redir_start, target.span.end);
                    end = redir_span.end;
                    if kind == RedirectKind::HereDoc {
                        self.unsupported.push(UnsupportedNotice {
                            construct: "heredoc".to_string(),
                            reason: "Here-documents (`<<`) span subsequent input lines and are not fully evaluated statically.".to_string(),
                            span: redir_span,
                        });
                    }
                    collect_word_unsupported(&target, &mut self.unsupported);
                    redirects.push(Redirect {
                        fd,
                        kind,
                        target,
                        span: redir_span,
                    });
                }
                TokenKind::Word(_) => {
                    let Token {
                        kind: TokenKind::Word(word),
                        span,
                    } = self.bump().expect("word checked")
                    else {
                        unreachable!()
                    };
                    end = span.end;
                    collect_word_unsupported(&word, &mut self.unsupported);

                    // Before the command name appears, recognize `NAME=value` assignments.
                    if words.is_empty() {
                        if let Some(assign) = try_split_assignment(&word) {
                            assignments.push(assign);
                            continue;
                        }
                    }
                    words.push(word);
                }
            }
        }

        if assignments.is_empty() && words.is_empty() && redirects.is_empty() {
            return Err(ParseError::UnexpectedToken {
                token: self.peek().map_or_else(
                    || "EOF".to_string(),
                    |t| t.span.slice(self.input).to_string(),
                ),
                span: self.peek().map_or(Span::new(start, start), |t| t.span),
            });
        }

        Ok(CommandNode::Simple(SimpleCommand {
            assignments,
            words,
            redirects,
            span: Span::new(start, end),
        }))
    }

    fn parse_trailing_redirects(&mut self) -> Result<Vec<Redirect>, ParseError> {
        let mut redirects = Vec::new();
        while let Some(Token {
            kind: TokenKind::Redirect { fd, kind },
            span,
        }) = self.peek()
        {
            let fd = *fd;
            let kind = *kind;
            let redir_start = span.start;
            self.pos += 1;
            let target = match self.bump() {
                Some(Token {
                    kind: TokenKind::Word(w),
                    ..
                }) => w,
                Some(other) => {
                    return Err(ParseError::ExpectedRedirectTarget { span: other.span });
                }
                None => {
                    return Err(ParseError::ExpectedRedirectTarget {
                        span: Span::new(redir_start, self.input.len()),
                    });
                }
            };
            let redir_span = Span::new(redir_start, target.span.end);
            if kind == RedirectKind::HereDoc {
                self.unsupported.push(UnsupportedNotice {
                    construct: "heredoc".to_string(),
                    reason: "Here-documents (`<<`) span subsequent input lines and are not fully evaluated statically.".to_string(),
                    span: redir_span,
                });
            }
            collect_word_unsupported(&target, &mut self.unsupported);
            redirects.push(Redirect {
                fd,
                kind,
                target,
                span: redir_span,
            });
        }
        Ok(redirects)
    }
}

fn is_literal_word(tok: &Token, expected: &str) -> bool {
    matches!(
        &tok.kind,
        TokenKind::Word(w) if !w.has_quoting() && w.static_value().as_deref() == Some(expected)
    )
}

fn try_split_assignment(word: &Word) -> Option<EnvAssignment> {
    // The variable name must be in an unquoted leading literal containing `=`.
    let first = word.parts.first()?;
    let WordPart::Literal {
        value,
        quote: crate::parser::ast::QuoteStyle::Unquoted,
        span: first_span,
    } = first
    else {
        return None;
    };
    let eq_idx = value.find('=')?;
    let name = &value[..eq_idx];
    if !is_valid_env_name(name) || word.raw.split_once('=')?.0 != name {
        return None;
    }

    let mut value_parts = Vec::new();
    let after_eq = &value[eq_idx + 1..];
    let val_start = first_span.start + eq_idx + 1;
    if !after_eq.is_empty() {
        value_parts.push(WordPart::Literal {
            value: after_eq.to_string(),
            quote: crate::parser::ast::QuoteStyle::Unquoted,
            span: Span::new(val_start, first_span.end),
        });
    }
    value_parts.extend(word.parts[1..].iter().cloned());
    if value_parts.is_empty() {
        value_parts.push(WordPart::Literal {
            value: String::new(),
            quote: crate::parser::ast::QuoteStyle::Unquoted,
            span: Span::new(val_start, word.span.end),
        });
    }

    let raw_value = word
        .raw
        .find('=')
        .map_or_else(String::new, |i| word.raw[i + 1..].to_string());

    Some(EnvAssignment {
        name: name.to_string(),
        value: Word {
            parts: value_parts,
            raw: raw_value,
            span: Span::new(val_start, word.span.end),
        },
        span: word.span,
    })
}

fn is_valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn collect_word_unsupported(word: &Word, out: &mut Vec<UnsupportedNotice>) {
    for part in &word.parts {
        match part {
            WordPart::Unsupported {
                kind, reason, span, ..
            } => {
                out.push(UnsupportedNotice {
                    construct: kind.clone(),
                    reason: crate::sanitize::sanitize_inline(reason),
                    span: *span,
                });
            }
            WordPart::CommandSubstitution {
                parsed: None,
                raw,
                span,
                ..
            } => {
                let safe_raw = crate::sanitize::sanitize_inline(raw);
                out.push(UnsupportedNotice {
                    construct: "unparsed_command_substitution".to_string(),
                    reason: format!(
                        "Could not fully parse command substitution `{safe_raw}`; its runtime effects are opaque."
                    ),
                    span: *span,
                });
            }
            _ => {}
        }
    }
}
