//! Opt-in local Ollama AI explanation provider (defaults to loopback `127.0.0.1`).

use std::time::Duration;

use crate::ai::{AiError, AiExplainRequest, AiExplanation, AiProvider};
use crate::config::{AiConfig, DEFAULT_OLLAMA_ENDPOINT, DEFAULT_OLLAMA_MODEL};
use crate::sanitize::sanitize_multiline;

#[derive(Debug, Clone)]
pub struct OllamaProvider {
    pub endpoint: String,
    pub model: String,
    pub timeout: Duration,
}

impl OllamaProvider {
    pub fn from_config(cfg: &AiConfig) -> Self {
        let endpoint = if cfg.endpoint.is_empty() {
            DEFAULT_OLLAMA_ENDPOINT.to_string()
        } else {
            cfg.endpoint.clone()
        };
        let model = if cfg.model.is_empty() {
            DEFAULT_OLLAMA_MODEL.to_string()
        } else {
            cfg.model.clone()
        };
        Self {
            endpoint,
            model,
            timeout: Duration::from_secs(cfg.timeout_secs),
        }
    }
}

impl AiProvider for OllamaProvider {
    fn name(&self) -> &'static str {
        "ollama"
    }

    fn is_remote(&self) -> bool {
        !crate::config::is_local_endpoint(&self.endpoint)
    }

    fn privacy_notice(&self) -> String {
        if self.is_remote() {
            format!(
                "When enabled, Coffee sends the redacted command text to Ollama at `{}` (model `{}`).",
                self.endpoint, self.model
            )
        } else {
            format!(
                "When enabled, Coffee sends the redacted command text to your local Ollama server at `{}` (model `{}`). No data leaves your machine by default.",
                self.endpoint, self.model
            )
        }
    }

    fn explain(&self, request: &AiExplainRequest) -> Result<AiExplanation, AiError> {
        self.send_request(request)
    }
}

impl OllamaProvider {
    #[cfg(feature = "ai")]
    fn send_request(&self, request: &AiExplainRequest) -> Result<AiExplanation, AiError> {
        use crate::ai::MAX_AI_RESPONSE_BYTES;
        use std::io::Read;

        let prompt = format!(
            "Explain the following shell command concisely in plain English (3-5 sentences). \
             Never claim the command is safe if risks or unknowns exist, and never contradict \
             deterministic risk warnings.\n\n\
             Command (redacted): {}\n\
             Deterministic risk level: {}\n\
             Local summary: {}",
            request.redacted_command, request.local_risk_level, request.local_summary
        );

        let payload = serde_json::json!({
            "model": self.model,
            "prompt": prompt,
            "stream": false
        });

        crate::config::validate_endpoint(&self.endpoint, "ollama")
            .map_err(|_| AiError::Network("invalid provider endpoint".into()))?;
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(self.timeout)
            .timeout_connect(self.timeout)
            .timeout_read(self.timeout)
            .timeout_write(self.timeout)
            .build();

        let resp = agent
            .post(&self.endpoint)
            .set("Content-Type", "application/json")
            .send_string(&payload.to_string())
            .map_err(|err| match err {
                ureq::Error::Status(code, _) => AiError::HttpStatus { status: code },
                ureq::Error::Transport(_) => AiError::Network("transport failure".into()),
            })?;

        if !(200..300).contains(&resp.status()) {
            return Err(AiError::HttpStatus {
                status: resp.status(),
            });
        }
        let mut body = String::new();
        resp.into_reader()
            .take(MAX_AI_RESPONSE_BYTES as u64)
            .read_to_string(&mut body)
            .map_err(|e| AiError::Network(e.to_string()))?;

        parse_ollama_response(&body, &self.model)
    }

    #[cfg(not(feature = "ai"))]
    #[allow(clippy::unused_self)]
    fn send_request(&self, _request: &AiExplainRequest) -> Result<AiExplanation, AiError> {
        Err(AiError::FeatureNotCompiled)
    }
}

/// Parses an Ollama `/api/generate` JSON response and sanitizes untrusted model text.
pub fn parse_ollama_response(raw_json: &str, model: &str) -> Result<AiExplanation, AiError> {
    let val: serde_json::Value =
        serde_json::from_str(raw_json).map_err(|e| AiError::InvalidResponse(e.to_string()))?;
    let content = val
        .get("response")
        .and_then(|s| s.as_str())
        .ok_or_else(|| {
            AiError::InvalidResponse("missing `response` field in Ollama JSON".to_string())
        })?;

    let sanitized = sanitize_multiline(content.trim());
    Ok(AiExplanation {
        provider: "ollama".to_string(),
        model: model.to_string(),
        text: sanitized,
        untrusted_notice: crate::ai::AI_UNTRUSTED_NOTICE.to_string(),
    })
}
