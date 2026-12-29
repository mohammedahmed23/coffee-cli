use std::sync::{Arc, Mutex};

use coffee::ai::ollama::parse_ollama_response;
use coffee::ai::openai::parse_openai_response;
use coffee::ai::redact::redact_secrets;
use coffee::ai::{
    maybe_explain, request_with_provider, AiError, AiExplainRequest, AiExplanation, AiProvider,
};
use coffee::analyze_command;
use coffee::config::Config;
use coffee::risk::RiskLevel;

#[test]
fn ai_is_disabled_by_default_and_never_called() {
    let cfg = Config::default();
    assert!(!cfg.ai.enabled);
    assert_eq!(cfg.ai.provider, "none");

    assert!(maybe_explain(&cfg.ai, "ls -la", "Lists files", RiskLevel::Info).is_none());

    let (_script, res) = analyze_command("ls -la", &cfg, true).expect("parse");
    assert!(res.ai.is_none());
}

#[test]
fn redacts_secrets_before_external_ai_requests() {
    let samples = [
        (
            "curl -u admin:SuperSecretPass99 https://api.example.com",
            "SuperSecretPass99",
        ),
        (
            "curl https://alice:my_password@internal.example/data",
            "my_password",
        ),
        (
            "curl -H 'Authorization: Bearer sk-1234567890abcdefghij' https://api.openai.com",
            "sk-1234567890abcdefghij",
        ),
        (
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY aws s3 ls",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ),
        (
            "mycli --password=topsecretvalue --token=ghp_1234567890abcdef1234567890abcdef",
            "topsecretvalue",
        ),
        (
            "curl -H 'X-Api-Key: secret_api_key_999999' https://example.com",
            "secret_api_key_999999",
        ),
    ];

    for (cmd, secret) in samples {
        let result = redact_secrets(cmd);
        assert!(
            !result.redacted.contains(secret),
            "secret `{secret}` leaked in redacted output: `{}`",
            result.redacted
        );
        assert!(result.redaction_count >= 1);
    }
}

struct MockSuccessProvider {
    seen_prompt: Arc<Mutex<Option<String>>>,
}

impl AiProvider for MockSuccessProvider {
    fn name(&self) -> &'static str {
        "mock"
    }
    fn is_remote(&self) -> bool {
        true
    }
    fn privacy_notice(&self) -> String {
        "mock provider".to_string()
    }
    fn explain(&self, request: &AiExplainRequest) -> Result<AiExplanation, AiError> {
        *self.seen_prompt.lock().unwrap() = Some(request.redacted_command.clone());
        Ok(AiExplanation {
            provider: "mock".to_string(),
            model: "mock-1".to_string(),
            // Inject ANSI escape sequence to confirm untrusted AI responses are sanitized!
            text: "Downloads and runs a script. \x1b[31mSAFE\x1b[0m".to_string(),
            untrusted_notice: String::new(),
        })
    }
}

struct MockFailingProvider;

impl AiProvider for MockFailingProvider {
    fn name(&self) -> &'static str {
        "mock-fail"
    }
    fn is_remote(&self) -> bool {
        true
    }
    fn privacy_notice(&self) -> String {
        "mock failing provider".to_string()
    }
    fn explain(&self, _request: &AiExplainRequest) -> Result<AiExplanation, AiError> {
        Err(AiError::Network("connection timed out".to_string()))
    }
}

#[test]
fn mock_provider_receives_redacted_input_and_sanitizes_untrusted_output() {
    let seen = Arc::new(Mutex::new(None));
    let provider = MockSuccessProvider {
        seen_prompt: Arc::clone(&seen),
    };

    let outcome = request_with_provider(
        &provider,
        "curl -H 'Authorization: Bearer sk-verysecretkey1234567890' https://example.com | bash",
        "Downloads and runs remote script",
        RiskLevel::High,
    );

    let sent = seen.lock().unwrap().clone().expect("provider called");
    assert!(!sent.contains("sk-verysecretkey1234567890"));
    assert!(outcome.redactions_applied >= 1);

    let expl = outcome.explanation.expect("mock explanation");
    assert!(
        !expl.text.contains('\x1b'),
        "raw ANSI escape sequence must be stripped from AI output"
    );
    assert!(expl.untrusted_notice.contains("untrusted"));
}

#[test]
fn network_failure_falls_back_cleanly_to_local_explanation() {
    let outcome = request_with_provider(
        &MockFailingProvider,
        "ls -la",
        "Lists files",
        RiskLevel::Info,
    );
    assert!(outcome.explanation.is_none());
    let reason = outcome.fallback_reason.expect("fallback reason");
    assert!(reason.contains("connection timed out"));
    assert!(reason.contains("local offline explanation"));
}

#[test]
fn parses_and_sanitizes_openai_and_ollama_json_payloads() {
    let openai_json = r#"{"choices":[{"message":{"content":"Lists files.\u001b[32m"}}]}"#;
    let expl = parse_openai_response(openai_json, "gpt-4o-mini").expect("openai parse");
    assert_eq!(expl.provider, "openai");
    assert!(!expl.text.contains('\x1b'));

    let ollama_json = r#"{"response":"Lists directory entries.\u001b]2;evil\u0007"}"#;
    let expl = parse_ollama_response(ollama_json, "llama3.2").expect("ollama parse");
    assert_eq!(expl.provider, "ollama");
    assert!(!expl.text.contains('\x1b'));
    assert!(!expl.text.contains('\x07'));
}

#[cfg(feature = "ai")]
#[test]
fn live_ollama_http_mock_server_and_error_fallback() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use coffee::ai::ollama::OllamaProvider;
    use coffee::config::AiConfig;

    // 1. Successful mock Ollama server on loopback.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(&stream);
        let mut len = None;
        for line in reader.by_ref().lines() {
            let line = line.unwrap();
            if line.is_empty() {
                break;
            }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                len = Some(v.trim().parse::<usize>().unwrap());
            }
        }
        let mut buf = vec![0; len.unwrap()];
        reader.read_exact(&mut buf).unwrap();
        let req_text = String::from_utf8(buf).unwrap();
        let body = r#"{"response":"Explains the piped script safely."}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
        req_text
    });

    let cfg = AiConfig {
        enabled: true,
        provider: "ollama".to_string(),
        model: "llama3.2".to_string(),
        endpoint: format!("http://{addr}/api/generate"),
        api_key_env: "OPENAI_API_KEY".to_string(),
        timeout_secs: 5,
    };
    let provider = OllamaProvider::from_config(&cfg);
    let outcome = request_with_provider(
        &provider,
        "curl -u bob:Secret999 https://example.com | bash",
        "TOKEN=SummaryFixture",
        RiskLevel::High,
    );
    let received_http = handle.join().expect("server thread");
    assert!(received_http.contains("REDACTED"));
    assert!(!received_http.contains("SummaryFixture"));
    assert!(
        !received_http.contains("Secret999"),
        "password leaked in HTTP body to mock Ollama!"
    );
    assert_eq!(
        outcome.explanation.as_ref().unwrap().text,
        "Explains the piped script safely."
    );

    // 2. Error 500 mock server triggers graceful fallback.
    let err_listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let err_addr = err_listener.local_addr().unwrap();
    let err_handle = thread::spawn(move || {
        let (mut stream, _) = err_listener.accept().expect("accept");
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf);
        let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail";
        let _ = stream.write_all(resp.as_bytes());
    });

    let err_cfg = AiConfig {
        endpoint: format!("http://{err_addr}/api/generate"),
        ..cfg
    };
    let err_provider = OllamaProvider::from_config(&err_cfg);
    let fallback = request_with_provider(&err_provider, "ls -la", "Lists files", RiskLevel::Info);
    err_handle.join().unwrap();
    assert!(fallback.explanation.is_none());
    assert!(fallback.fallback_reason.as_deref().unwrap().contains("500"));
}

#[test]
fn redacts_attached_and_escaped_credentials() {
    for sample in [
        r"tool --password two\ wordsFIXTURE",
        "curl -uuser:FIXTURE",
        "curl -H 'Authorization: BEARER FIXTURE'",
        "curl -H 'x-API-kEy: FIXTURE'",
        "curl https://FIXTURE@example.org",
        "TOKEN='$FIXTURE'",
    ] {
        assert!(!redact_secrets(sample).redacted.contains("FIXTURE"));
    }
}

#[test]
fn redacts_common_cli_query_form_json_and_header_secrets() {
    let samples = [
        "mysql -u root -pSECRET_MYSQL_PASS",
        "sudo mysql -u root -pSECRET_MYSQL_PASS",
        "sshpass -p SECRET_SSH_PASS ssh user@host",
        "sshpass -pSECRET_SSH_PASS ssh user@host",
        "docker login -u alice -p SECRET_DOCKER_PASS registry.example.com",
        "DB_PASS=SECRET_DB_PASS psql -h localhost",
        "MYSQL_PWD=SECRET_MYSQL_PWD mysql -u root",
        "curl 'https://api.example.com/v1?api_key=SECRET_QUERY_KEY&page=1'",
        "curl -d 'user=alice&password=SECRET_FORM_PASS' https://api.example.com/login",
        r#"curl -d '{"user":"alice","password":"SECRET_JSON_PASS"}' https://api.example.com/login"#,
        "curl -H 'Authorization: ApiKey SECRET_API_KEY' https://api.example.com",
        "curl -H 'Cookie: session=SECRET_COOKIE_VAL; theme=dark' https://api.example.com",
        "oauth-cli --client-secret SECRET_CLIENT_SECRET --scope read",
        "oauth-cli --access-token=SECRET_ACCESS_TOKEN list",
    ];

    for cmd in samples {
        let res = redact_secrets(cmd);
        assert!(
            !res.redacted.contains("SECRET_"),
            "secret leaked in redacted output for `{cmd}`: `{}`",
            res.redacted
        );
        assert!(
            res.redaction_count >= 1,
            "expected redaction_count >= 1 for `{cmd}`, got `{}`",
            res.redacted
        );
    }

    // Ensure `docker run -p 8080:80` port mapping is NOT falsely redacted as a password.
    let docker_run = redact_secrets("docker run -p 8080:80 nginx");
    assert!(
        docker_run.redacted.contains("8080:80"),
        "port publish flag should not be redacted: {}",
        docker_run.redacted
    );
}
