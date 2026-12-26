//! AST definitions for Coffee's bounded POSIX-inspired shell parser.

use serde::{Deserialize, Serialize};

/// Byte-offset span within the analyzed input string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// Safely extracts the corresponding slice from `input`.
    pub fn slice<'a>(&self, input: &'a str) -> &'a str {
        input.get(self.start..self.end).unwrap_or("")
    }

    #[must_use]
    pub const fn merge(self, other: Self) -> Self {
        let start = if self.start < other.start {
            self.start
        } else {
            other.start
        };
        let end = if self.end > other.end {
            self.end
        } else {
            other.end
        };
        Self { start, end }
    }
}

/// Quoting style applied to a word segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuoteStyle {
    Unquoted,
    Single,
    Double,
    AnsiC,
}

/// A structural component inside a shell word.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WordPart {
    Literal {
        value: String,
        quote: QuoteStyle,
        span: Span,
    },
    Variable {
        name: String,
        raw: String,
        braced: bool,
        has_modifier: bool,
        quote: QuoteStyle,
        span: Span,
    },
    CommandSubstitution {
        raw: String,
        backtick: bool,
        quote: QuoteStyle,
        parsed: Option<Box<ParsedScript>>,
        span: Span,
    },
    Arithmetic {
        raw: String,
        quote: QuoteStyle,
        span: Span,
    },
    Tilde {
        user: Option<String>,
        span: Span,
    },
    Glob {
        pattern: String,
        span: Span,
    },
    Unsupported {
        kind: String,
        raw: String,
        reason: String,
        span: Span,
    },
}

/// A single shell word (command name, flag, argument, redirect target, or assignment value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Word {
    pub parts: Vec<WordPart>,
    pub raw: String,
    pub span: Span,
}

impl Word {
    /// Returns `true` when the word consists exclusively of literal text
    /// (including single/double/ANSI-C quoted strings with no expansions or globs).
    pub fn is_statically_literal(&self) -> bool {
        !self.parts.is_empty()
            && self
                .parts
                .iter()
                .all(|part| matches!(part, WordPart::Literal { .. }))
    }

    /// Returns the exact literal value if statically resolved (no variable
    /// expansion, command substitution, globbing, tilde, or unsupported parts).
    pub fn static_value(&self) -> Option<String> {
        if !self.is_statically_literal() {
            return None;
        }
        let mut out = String::new();
        for part in &self.parts {
            if let WordPart::Literal { value, .. } = part {
                out.push_str(value);
            }
        }
        Some(out)
    }

    /// Best-effort static textual representation for display and pattern inspection.
    /// Never evaluates variables or substitutions.
    pub fn display_value(&self) -> String {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                WordPart::Literal { value, .. } => out.push_str(value),
                WordPart::Variable { raw, .. }
                | WordPart::CommandSubstitution { raw, .. }
                | WordPart::Arithmetic { raw, .. }
                | WordPart::Unsupported { raw, .. } => out.push_str(raw),
                WordPart::Tilde { user, .. } => {
                    out.push('~');
                    if let Some(u) = user {
                        out.push_str(u);
                    }
                }
                WordPart::Glob { pattern, .. } => out.push_str(pattern),
            }
        }
        out
    }

    pub fn has_variables(&self) -> bool {
        self.parts
            .iter()
            .any(|p| matches!(p, WordPart::Variable { .. }))
    }

    pub fn has_command_substitution(&self) -> bool {
        self.parts
            .iter()
            .any(|p| matches!(p, WordPart::CommandSubstitution { .. }))
    }

    pub fn has_globs(&self) -> bool {
        self.parts
            .iter()
            .any(|p| matches!(p, WordPart::Glob { .. }))
    }

    pub fn has_tilde(&self) -> bool {
        self.parts
            .iter()
            .any(|p| matches!(p, WordPart::Tilde { .. }))
    }

    pub fn has_unsupported(&self) -> bool {
        self.parts
            .iter()
            .any(|p| matches!(p, WordPart::Unsupported { .. }))
    }

    pub fn has_quoting(&self) -> bool {
        self.parts.iter().any(|p| match p {
            WordPart::Literal { quote, .. }
            | WordPart::Variable { quote, .. }
            | WordPart::CommandSubstitution { quote, .. }
            | WordPart::Arithmetic { quote, .. } => *quote != QuoteStyle::Unquoted,
            _ => false,
        })
    }

    /// Returns true if the entire word was single-quoted (suppressing all expansion).
    pub fn is_single_quoted(&self) -> bool {
        self.parts.len() == 1
            && matches!(
                self.parts.first(),
                Some(WordPart::Literal {
                    quote: QuoteStyle::Single,
                    ..
                })
            )
    }

    /// Returns true if any part of this word is double-quoted.
    pub fn has_double_quotes(&self) -> bool {
        self.parts.iter().any(|p| {
            matches!(
                p,
                WordPart::Literal {
                    quote: QuoteStyle::Double,
                    ..
                } | WordPart::Variable {
                    quote: QuoteStyle::Double,
                    ..
                } | WordPart::CommandSubstitution {
                    quote: QuoteStyle::Double,
                    ..
                }
            )
        })
    }
}

/// Environment variable assignment preceding or standing alone in a command (`FOO=bar`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvAssignment {
    pub name: String,
    pub value: Word,
    pub span: Span,
}

/// Redirection operator kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedirectKind {
    OutputOverwrite,
    OutputAppend,
    OutputClobber,
    Input,
    InputOutput,
    OutputAndErrorOverwrite,
    OutputAndErrorAppend,
    DupOutput,
    DupInput,
    HereString,
    HereDoc,
}

impl RedirectKind {
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::OutputOverwrite => ">",
            Self::OutputAppend => ">>",
            Self::OutputClobber => ">|",
            Self::Input => "<",
            Self::InputOutput => "<>",
            Self::OutputAndErrorOverwrite => "&>",
            Self::OutputAndErrorAppend => "&>>",
            Self::DupOutput => ">&",
            Self::DupInput => "<&",
            Self::HereString => "<<<",
            Self::HereDoc => "<<",
        }
    }

    pub const fn is_destructive_overwrite(self) -> bool {
        matches!(
            self,
            Self::OutputOverwrite | Self::OutputClobber | Self::OutputAndErrorOverwrite
        )
    }

    pub const fn writes_to_file(self) -> bool {
        matches!(
            self,
            Self::OutputOverwrite
                | Self::OutputAppend
                | Self::OutputClobber
                | Self::InputOutput
                | Self::OutputAndErrorOverwrite
                | Self::OutputAndErrorAppend
        )
    }
}

/// A shell I/O redirection attached to a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redirect {
    pub fd: Option<u32>,
    pub kind: RedirectKind,
    pub target: Word,
    pub span: Span,
}

/// A simple command with optional env assignments, program + arguments, and redirections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimpleCommand {
    pub assignments: Vec<EnvAssignment>,
    pub words: Vec<Word>,
    pub redirects: Vec<Redirect>,
    pub span: Span,
}

impl SimpleCommand {
    /// Returns the first word (the command / executable) if present.
    pub fn program_word(&self) -> Option<&Word> {
        self.words.first()
    }

    /// Returns the argument words following the command name.
    pub fn arg_words(&self) -> &[Word] {
        if self.words.len() > 1 {
            &self.words[1..]
        } else {
            &[]
        }
    }
}

/// A single command element inside a pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommandNode {
    Simple(SimpleCommand),
    Subshell {
        body: Box<ParsedScript>,
        redirects: Vec<Redirect>,
        span: Span,
    },
    Group {
        body: Box<ParsedScript>,
        redirects: Vec<Redirect>,
        span: Span,
    },
    Unsupported {
        construct: String,
        raw: String,
        reason: String,
        span: Span,
    },
}

impl CommandNode {
    pub const fn span(&self) -> Span {
        match self {
            Self::Simple(cmd) => cmd.span,
            Self::Subshell { span, .. }
            | Self::Group { span, .. }
            | Self::Unsupported { span, .. } => *span,
        }
    }
}

/// Pipe operator separating commands in a pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipeOperator {
    Pipe,
    PipeBoth,
}

impl PipeOperator {
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Pipe => "|",
            Self::PipeBoth => "|&",
        }
    }
}

/// A sequence of commands connected by pipes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pipeline {
    pub negated: bool,
    pub commands: Vec<CommandNode>,
    pub pipes: Vec<(PipeOperator, Span)>,
    pub span: Span,
}

/// Control operator joining pipelines in a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListOperator {
    And,
    Or,
    Sequence,
    Background,
    Newline,
}

impl ListOperator {
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::And => "&&",
            Self::Or => "||",
            Self::Sequence => ";",
            Self::Background => "&",
            Self::Newline => "\\n",
        }
    }
}

/// One pipeline entry in a command list, with its optional trailing separator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListEntry {
    pub pipeline: Pipeline,
    pub operator: Option<(ListOperator, Span)>,
}

/// Notice for syntax that Coffee intentionally does not fully interpret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedNotice {
    pub construct: String,
    pub reason: String,
    pub span: Span,
}

/// Non-fatal parser diagnostic attached to a parsed script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseDiagnostic {
    pub message: String,
    pub span: Span,
}

/// Root AST node for a parsed shell input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedScript {
    pub entries: Vec<ListEntry>,
    pub comments: Vec<(String, Span)>,
    pub unsupported: Vec<UnsupportedNotice>,
    pub diagnostics: Vec<ParseDiagnostic>,
    pub span: Span,
}

impl ParsedScript {
    /// Returns `true` if no unsupported syntax notices or parser diagnostics exist
    /// anywhere in the AST (including nested subshells and command substitutions).
    pub fn is_fully_supported(&self) -> bool {
        if !self.unsupported.is_empty() || !self.diagnostics.is_empty() {
            return false;
        }
        for entry in &self.entries {
            for cmd in &entry.pipeline.commands {
                match cmd {
                    CommandNode::Unsupported { .. } => return false,
                    CommandNode::Subshell {
                        body, redirects, ..
                    }
                    | CommandNode::Group {
                        body, redirects, ..
                    } => {
                        if !body.is_fully_supported()
                            || redirects
                                .iter()
                                .any(|r| !word_is_fully_supported(&r.target))
                        {
                            return false;
                        }
                    }
                    CommandNode::Simple(simple) => {
                        for w in &simple.words {
                            if !word_is_fully_supported(w) {
                                return false;
                            }
                        }
                        for a in &simple.assignments {
                            if !word_is_fully_supported(&a.value) {
                                return false;
                            }
                        }
                        for r in &simple.redirects {
                            if r.kind == RedirectKind::HereDoc
                                || !word_is_fully_supported(&r.target)
                            {
                                return false;
                            }
                        }
                    }
                }
            }
        }
        true
    }

    /// Returns the lone `SimpleCommand` if this script contains exactly one
    /// un-negated, un-piped, non-backgrounded simple command with no trailing operator.
    pub fn as_single_simple_command(&self) -> Option<&SimpleCommand> {
        if self.entries.len() != 1 {
            return None;
        }
        let entry = &self.entries[0];
        if let Some((op, _)) = entry.operator {
            if op == ListOperator::Background {
                return None;
            }
        }
        if entry.pipeline.negated || entry.pipeline.commands.len() != 1 {
            return None;
        }
        match &entry.pipeline.commands[0] {
            CommandNode::Simple(simple) => Some(simple),
            _ => None,
        }
    }
}

fn word_is_fully_supported(word: &Word) -> bool {
    for part in &word.parts {
        match part {
            WordPart::Arithmetic { raw, .. } | WordPart::Variable { raw, .. }
                if raw.strip_prefix("$((").unwrap_or(raw).contains("$(") || raw.contains('`') =>
            {
                return false
            }
            WordPart::Unsupported { .. } | WordPart::CommandSubstitution { parsed: None, .. } => {
                return false;
            }
            WordPart::CommandSubstitution {
                parsed: Some(inner),
                ..
            } if !inner.is_fully_supported() => {
                return false;
            }
            _ => {}
        }
    }
    true
}
