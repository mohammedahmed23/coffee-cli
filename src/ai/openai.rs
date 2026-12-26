//! Opt-in OpenAI-compatible remote AI explanation provider.
//!
//! Reads the API key exclusively from an environment variable (never stored in
//! config files or logs), sends only secret-redacted command text, and sanitizes
//! returned text as untrusted data.

use std::time::Duration;

use crate::ai::{AiError, AiExplainRequest, AiExplanation, AiProvider};
use crate::config::{AiConfig, DEFAULT_OPENAI_ENDPOINT, DEFAULT_OPENAI_MODEL};
use crate::sanitize::sanitize_multiline;

#[derive(Debug, Clone)]
pub struct OpenAiProvider {
    pub endpoint: String,
    pub model: String,
    pub api_key_env: String,
    pub timeout: Duration,
}

impl OpenAiProvider {
    pub fn from_config(cfg: &AiConfig) -> Self {
        let endpoint = if cfg.endpoint.is_empty() {
            DEFAULT_OPENAI_ENDPOINT.to_string()
        } else {
            cfg.endpoint.clone()
        };
        let model = if cfg.model.is_empty() {
            DEFAULT_OPENAI_MODEL.to_string()
        } else {
            cfg.model.clone()
        };
        let api_key_env = if cfg.api_key_env.is_empty() {
            crate::config::DEFAULT_API_KEY_ENV.to_string()
        } else {
            cfg.api_key_env.clone()
        };
        Self {
            endpoint,
            model,
            api_key_env,
            timeout: Duration::from_secs(cfg.timeout_secs),
        }
    }

    pub fn has_api_key(&self) -> bool {
        std::env::var(&self.api_key_env).is_ok_and(|v| !v.trim().is_empty())
    }
}

impl AiProvider for OpenAiProvider {
    fn name(&self) -> &'static str {
        "openai"
    }

    fn is_remote(&self) -> bool {
        true
    }

    fn privacy_notice(&self) -> String {
        format!(
            "When enabled, Coffee sends the redacted command text and local analysis summary over HTTPS to `{}` (model `{}`). Likely secrets are redacted locally before transmission, but review sensitive commands before enabling.",
            self.endpoint, self.model
        )
    }

    fn explain(&self, request: &AiExplainRequest) -> Result<AiExplanation, AiError> {
        let api_key = std::env::var(&self.api_key_env)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| AiError::MissingCredentials {
                env_var: self.api_key_env.clone(),
            })?;

        self.send_request(request, &api_key)
    }
}

impl OpenAiProvider {
    #[cfg(feature = "ai")]
    fn send_request(
        &self,
        request: &AiExplainRequest,
        api_key: &str,
    ) -> Result<AiExplanation, AiError> {
        use crate::ai::MAX_AI_RESPONSE_BYTES;
        use std::io::Read;

        let system_prompt = "You are a concise, security-conscious terminal command explainer. \
            Explain what the provided shell command does in plain English for a human reader. \
            Never claim a command is safe if risks or unknowns are present. Do not contradict \
            deterministic security warnings and do not suggest running untrusted remote scripts.";

        let user_prompt = format!(
            "Command (redacted):\n{}\n\nLocal deterministic risk level: {}\nLocal summary: {}\n\nProvide a concise plain-language explanation (3-5 sentences).",
            request.redacted_command, request.local_risk_level, request.local_summary
        );

        let payload = serde_json::json!({
            "model": self.model,
            "temperature": 0.1,
            "max_tokens": 300,
            "messages": [
                { "role": "system", "content": system_prompt },
                { "role": "user", "content": user_prompt }
            ]
        });

        crate::config::validate_endpoint(&self.endpoint, "openai")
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
            .set("Authorization", &format!("Bearer {api_key}"))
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

        parse_openai_response(&body, &self.model)
    }

    #[cfg(not(feature = "ai"))]
    #[allow(clippy::unused_self)]
    fn send_request(
        &self,
        _request: &AiExplainRequest,
        _api_key: &str,
    ) -> Result<AiExplanation, AiError> {
        Err(AiError::FeatureNotCompiled)
    }
}

/// Parses an `OpenAI` Chat Completions JSON response and sanitizes untrusted model text.
pub fn parse_openai_response(raw_json: &str, model: &str) -> Result<AiExplanation, AiError> {
    let val: serde_json::Value =
        serde_json::from_str(raw_json).map_err(|e| AiError::InvalidResponse(e.to_string()))?;
    let content = val
        .get("choices")
        .and_then(|c| c.get(0))
        .and_then(|first| first.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|s| s.as_str())
        .ok_or_else(|| {
            AiError::InvalidResponse("missing `choices[0].message.content` in response".to_string())
        })?;

    let sanitized = sanitize_multiline(content.trim());
    Ok(AiExplanation {
        provider: "openai".to_string(),
        model: model.to_string(),
        text: sanitized,
        untrusted_notice: crate::ai::AI_UNTRUSTED_NOTICE.to_string(),
    })
}
