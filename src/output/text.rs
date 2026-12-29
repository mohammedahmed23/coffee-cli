//! Polished, accessible human-readable terminal renderer.
//!
//! Enforces output-boundary sanitization on every dynamic string so raw ANSI
//! escape sequences, C0/C1 controls, bidi overrides, or invisible characters
//! can never reach the terminal even if a caller misses a sanitization step.

use std::fmt::Write;

use anstyle::{AnsiColor, Effects, Style};

use crate::explain::BreakdownKind;
use crate::output::{OutputFormat, RenderOptions};
use crate::risk::rules::RuleDefinition;
use crate::risk::RiskLevel;
use crate::sanitize::{sanitize_inline, sanitize_multiline};
use crate::AnalysisResult;

struct Palette {
    enabled: bool,
}

impl Palette {
    const fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    fn paint(&self, style: Style, text: &str) -> String {
        if self.enabled {
            format!("{style}{text}{style:#}")
        } else {
            text.to_string()
        }
    }

    fn brand(&self, text: &str) -> String {
        self.paint(
            Style::new().bold().fg_color(Some(AnsiColor::Yellow.into())),
            text,
        )
    }

    fn heading(&self, text: &str) -> String {
        self.paint(Style::new().bold().effects(Effects::UNDERLINE), text)
    }

    fn token(&self, text: &str, known: bool) -> String {
        let color = if known {
            AnsiColor::Cyan
        } else {
            AnsiColor::Magenta
        };
        self.paint(Style::new().bold().fg_color(Some(color.into())), text)
    }

    fn dim(&self, text: &str) -> String {
        self.paint(Style::new().dimmed(), text)
    }

    fn risk(&self, level: RiskLevel) -> String {
        let style = match level {
            RiskLevel::Info => Style::new().bold().fg_color(Some(AnsiColor::Green.into())),
            RiskLevel::Low => Style::new().bold().fg_color(Some(AnsiColor::Cyan.into())),
            RiskLevel::Unknown => Style::new()
                .bold()
                .fg_color(Some(AnsiColor::Magenta.into())),
            RiskLevel::Medium => Style::new().bold().fg_color(Some(AnsiColor::Yellow.into())),
            RiskLevel::High => Style::new().bold().fg_color(Some(AnsiColor::Red.into())),
            RiskLevel::Critical => Style::new()
                .bold()
                .fg_color(Some(AnsiColor::BrightWhite.into()))
                .bg_color(Some(AnsiColor::Red.into())),
        };
        self.paint(style, level.as_str())
    }
}

/// Renders an `AnalysisResult` according to `opts` (Text, Compact, or Plain).
pub fn render_analysis(result: &AnalysisResult, opts: RenderOptions) -> String {
    let p = Palette::new(opts.color);
    let mut out = String::new();

    match opts.format {
        OutputFormat::Compact => render_compact(&mut out, result, &p, opts),
        OutputFormat::Plain | OutputFormat::Text | OutputFormat::Json => {
            render_standard(&mut out, result, &p, opts);
        }
    }

    out
}

fn render_standard(out: &mut String, result: &AnalysisResult, p: &Palette, opts: RenderOptions) {
    let is_plain = opts.format == OutputFormat::Plain;
    let mode_title = if opts.check_only {
        "Security risk check"
    } else {
        "Command explanation"
    };

    let _ = writeln!(out, "{}", p.brand("Coffee"));
    let _ = writeln!(out, "{}", p.dim(mode_title));
    let _ = writeln!(out);
    let _ = writeln!(out, "Command: {}", sanitize_inline(&result.command));

    if opts.check_only {
        let _ = writeln!(out);
    } else {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", p.heading("Command breakdown"));
        let _ = writeln!(out);

        for item in &result.explanation.items {
            let tag = if item.known {
                ""
            } else {
                match item.kind {
                    BreakdownKind::Unsupported => " [unsupported]",
                    BreakdownKind::UnknownFlag => " [unknown flag]",
                    _ => " [unknown]",
                }
            };
            let span_str = if opts.verbose {
                format!(" ({}..{})", item.span.start, item.span.end)
            } else {
                String::new()
            };

            let _ = writeln!(
                out,
                "{}{}{}",
                p.token(&sanitize_inline(&item.token), item.known),
                p.dim(tag),
                p.dim(&span_str)
            );
            let _ = writeln!(out, "  {}", sanitize_inline(&item.description));
            for note in &item.notes {
                let _ = writeln!(
                    out,
                    "  {}",
                    p.dim(&format!("Note: {}", sanitize_inline(note)))
                );
            }
            let _ = writeln!(out);
        }
    }

    // Risk summary
    let _ = writeln!(out, "Risk: {}", p.risk(result.risk.overall));
    let _ = writeln!(out, "{}", p.dim(result.risk.overall.summary_label()));

    if !result.risk.findings.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", p.heading("Findings"));
        for finding in &result.risk.findings {
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "[{}] {} — {}",
                p.risk(finding.severity),
                sanitize_inline(&finding.rule_id),
                sanitize_inline(&finding.title)
            );
            let _ = writeln!(out, "  Reason: {}", sanitize_inline(&finding.explanation));
            if opts.verbose || opts.check_only {
                let _ = writeln!(
                    out,
                    "  Span: {}..{} (`{}`)",
                    finding.span.start,
                    finding.span.end,
                    sanitize_inline(&finding.matched_text)
                );
                let _ = writeln!(
                    out,
                    "  Consequences: {}",
                    sanitize_inline(&finding.consequences)
                );
            }
            if let Some(alt) = &finding.safer_alternative {
                let _ = writeln!(out, "  Suggested action: {}", sanitize_inline(alt));
            }
        }
    }

    if opts.verbose && !result.explanation.platform_notes.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", p.heading("Platform notes (macOS / Linux)"));
        for note in &result.explanation.platform_notes {
            let bullet = if is_plain { "-" } else { "*" };
            let _ = writeln!(out, "  {bullet} {}", sanitize_inline(note));
        }
    }

    // Optional AI supplementary explanation (clearly separated and marked untrusted)
    if let Some(ai) = &result.ai {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", p.heading("Optional AI explanation"));
        if let Some(expl) = &ai.explanation {
            let _ = writeln!(
                out,
                "{}",
                p.dim(&format!(
                    "Provider: {} ({}) | {}",
                    sanitize_inline(&expl.provider),
                    sanitize_inline(&expl.model),
                    sanitize_inline(&expl.untrusted_notice)
                ))
            );
            if ai.redactions_applied > 0 {
                let _ = writeln!(
                    out,
                    "{}",
                    p.dim(&format!(
                        "Privacy: {} likely secret(s) redacted before request.",
                        ai.redactions_applied
                    ))
                );
            }
            let _ = writeln!(out, "{}", sanitize_multiline(&expl.text));
        } else if let Some(fallback) = &ai.fallback_reason {
            let _ = writeln!(out, "{}", p.dim(&sanitize_inline(fallback)));
        }
    }

    if opts.verbose || opts.check_only || result.risk.overall >= RiskLevel::Unknown {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", p.dim(&sanitize_inline(&result.risk.disclaimer)));
    }
}

fn render_compact(out: &mut String, result: &AnalysisResult, p: &Palette, opts: RenderOptions) {
    let _ = writeln!(
        out,
        "{} | Risk: {} | {}",
        p.brand("Coffee"),
        p.risk(result.risk.overall),
        sanitize_inline(&result.command)
    );
    if !opts.check_only {
        for item in &result.explanation.items {
            let _ = writeln!(
                out,
                "  {} — {}",
                p.token(&sanitize_inline(&item.token), item.known),
                sanitize_inline(&item.description)
            );
        }
    }
    for finding in &result.risk.findings {
        let _ = writeln!(
            out,
            "  [{} {}] {}",
            p.risk(finding.severity),
            sanitize_inline(&finding.rule_id),
            sanitize_inline(&finding.explanation)
        );
        if let Some(alt) = &finding.safer_alternative {
            let _ = writeln!(out, "    -> {}", sanitize_inline(alt));
        }
    }
    if let Some(ai) = &result.ai {
        if let Some(expl) = &ai.explanation {
            let _ = writeln!(
                out,
                "  [AI/{} untrusted] {}",
                sanitize_inline(&expl.provider),
                sanitize_inline(&expl.text)
            );
        } else if let Some(reason) = &ai.fallback_reason {
            let _ = writeln!(out, "  [AI fallback] {}", sanitize_inline(reason));
        }
    }
}

/// Renders the security rules list for `coffee rules list`.
pub fn render_rules_list(rules: &[RuleDefinition], opts: RenderOptions) -> String {
    let p = Palette::new(opts.color);
    let mut out = String::new();

    if opts.format != OutputFormat::Compact {
        let _ = writeln!(out, "{}", p.brand("Coffee — Deterministic Security Rules"));
        let _ = writeln!(out);
    }

    for rule in rules {
        let _ = writeln!(
            out,
            "{:<8} {:<10} {} ({})",
            sanitize_inline(&rule.id),
            p.risk(rule.default_severity),
            sanitize_inline(&rule.title),
            sanitize_inline(&rule.category)
        );
    }

    if opts.format != OutputFormat::Compact {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{}",
            p.dim("Run `coffee rules show <rule-id>` for full details and safer alternatives.")
        );
    }
    out
}

/// Renders detailed documentation for one security rule (`coffee rules show <id>`).
pub fn render_rule_detail(rule: &RuleDefinition, opts: RenderOptions) -> String {
    let p = Palette::new(opts.color);
    let mut out = String::new();

    let _ = writeln!(
        out,
        "{} — {}",
        p.brand(&sanitize_inline(&rule.id)),
        sanitize_inline(&rule.title)
    );
    let _ = writeln!(out, "Severity: {}", p.risk(rule.default_severity));
    let _ = writeln!(out, "Category: {}", sanitize_inline(&rule.category));
    let _ = writeln!(out);
    let _ = writeln!(out, "Description:");
    let _ = writeln!(out, "  {}", sanitize_inline(&rule.description));
    let _ = writeln!(out);
    let _ = writeln!(out, "Rationale:");
    let _ = writeln!(out, "  {}", sanitize_inline(&rule.rationale));
    let _ = writeln!(out);
    let _ = writeln!(out, "Possible consequences:");
    let _ = writeln!(out, "  {}", sanitize_inline(&rule.consequences));
    let _ = writeln!(out);
    let _ = writeln!(out, "Suggested safer alternative:");
    let _ = writeln!(out, "  {}", sanitize_inline(&rule.safer_alternative));
    if !rule.examples.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Examples:");
        for ex in &rule.examples {
            let _ = writeln!(out, "  - {}", sanitize_inline(ex));
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "Limitations:");
    let _ = writeln!(out, "  {}", sanitize_inline(&rule.limitations));

    out
}
