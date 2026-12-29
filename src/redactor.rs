use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::OnceLock;

/// Categories of secrets detected by the deterministic redactor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SecretKind {
    AwsAccessKey,
    OpenAiKey,
    AnthropicKey,
    GitHubToken,
    StripeKey,
    GoogleApiKey,
    SlackToken,
    Jwt,
    BearerToken,
    PrivateKeyPem,
    ConnectionString,
    EnvSecret,
    HighEntropy,
}

impl SecretKind {
    /// Compact label for UI badges, e.g. `[REDACTED: AWS, JWT]`.
    pub fn short_label(self) -> &'static str {
        match self {
            Self::AwsAccessKey => "AWS",
            Self::OpenAiKey => "OpenAI",
            Self::AnthropicKey => "Anthropic",
            Self::GitHubToken => "GitHub",
            Self::StripeKey => "Stripe",
            Self::GoogleApiKey => "GCP",
            Self::SlackToken => "Slack",
            Self::Jwt => "JWT",
            Self::BearerToken => "Bearer",
            Self::PrivateKeyPem => "PEM",
            Self::ConnectionString => "ConnStr",
            Self::EnvSecret => "ENV",
            Self::HighEntropy => "Entropy",
        }
    }
}

/// A single detected secret span within the original input text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    pub kind: SecretKind,
    pub start: usize,
    pub end: usize,
}

/// Output of scanning and redacting a text clip or OCR transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionResult {
    pub has_secrets: bool,
    pub findings: Vec<SecretFinding>,
    pub redacted_text: String,
}

impl RedactionResult {
    /// Returns unique short labels in order of appearance.
    pub fn unique_labels(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for f in &self.findings {
            let label = f.kind.short_label();
            if seen.insert(label) {
                out.push(label.to_string());
            }
        }
        out
    }
}

struct CompiledRules {
    pem_full: Regex,
    pem_truncated: Regex,
    anthropic: Regex,
    stripe: Regex,
    openai: Regex,
    aws: Regex,
    github: Regex,
    gcp: Regex,
    slack: Regex,
    jwt: Regex,
    conn_str: Regex,
    bearer: Regex,
    env_assign: Regex,
    entropy_token: Regex,
    entropy_keyword: Regex,
}

fn rules() -> &'static CompiledRules {
    static RULES: OnceLock<CompiledRules> = OnceLock::new();
    RULES.get_or_init(|| CompiledRules {
        pem_full: Regex::new(
            r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .unwrap(),
        pem_truncated: Regex::new(
            r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----(?:\r?\n|\\n)[A-Za-z0-9+/=\r\n\\]{32,}",
        )
        .unwrap(),
        anthropic: Regex::new(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b").unwrap(),
        stripe: Regex::new(r"\b((?:sk|rk)_(?:live|test)_)[A-Za-z0-9]{16,}\b").unwrap(),
        openai: Regex::new(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b").unwrap(),
        aws: Regex::new(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
        github: Regex::new(
            r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b",
        )
        .unwrap(),
        gcp: Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").unwrap(),
        slack: Regex::new(r"\b(xox[baprs]-)[0-9A-Za-z-]{10,}\b").unwrap(),
        jwt: Regex::new(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
            .unwrap(),
        conn_str: Regex::new(
            r#"(?i)\b((?:postgres(?:ql)?|mongodb(?:\+srv)?|rediss?|mysql|mariadb|amqps?|mssql)://)([^:\s/@"']+):([^@\s/"']+)@([^\s"'`<>]+)"#,
        )
        .unwrap(),
        bearer: Regex::new(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{20,})").unwrap(),
        env_assign: Regex::new(
            r#"(?i)\b(?:[A-Z0-9_]*?(?:API_KEY|SECRET_KEY|SECRET|ACCESS_KEY|AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|CLIENT_SECRET|SIGNING_KEY|WEBHOOK_SECRET|DATABASE_URL|DB_PASS|DB_PASSWORD|AWS_SECRET_ACCESS_KEY))\b\s*[:=]\s*["']?([^\s"';#,`]{6,})["']?"#,
        )
        .unwrap(),
        entropy_token: Regex::new(r"[A-Za-z0-9_\-+/=]{20,128}").unwrap(),
        entropy_keyword: Regex::new(
            r"(?i)\b(?:secret|token|apikey|api[_-]?key|password|passwd|pwd|auth|credential|private|signing|webhook|access[_-]?key|bearer|master[_-]?key|encryption[_-]?key)\b",
        )
        .unwrap(),
    })
}

#[derive(Debug)]
struct Candidate {
    kind: SecretKind,
    priority: u8,
    start: usize,
    end: usize,
    replacement: String,
}

/// Deterministically scans `input` for secrets and returns findings plus masked text.
pub fn redact(input: &str) -> RedactionResult {
    if input.is_empty() {
        return RedactionResult {
            has_secrets: false,
            findings: Vec::new(),
            redacted_text: String::new(),
        };
    }

    let r = rules();
    let mut candidates: Vec<Candidate> = Vec::new();

    // 1. PEM Private Keys (highest priority)
    for cap in r.pem_full.captures_iter(input) {
        let m = cap.get(0).unwrap();
        let label = cap.get(1).map(|g| g.as_str()).unwrap_or("PRIVATE KEY");
        candidates.push(Candidate {
            kind: SecretKind::PrivateKeyPem,
            priority: 100,
            start: m.start(),
            end: m.end(),
            replacement: format!(
                "-----BEGIN {label}-----\n****REDACTED****\n-----END {label}-----"
            ),
        });
    }
    for cap in r.pem_truncated.captures_iter(input) {
        let m = cap.get(0).unwrap();
        let label = cap.get(1).map(|g| g.as_str()).unwrap_or("PRIVATE KEY");
        candidates.push(Candidate {
            kind: SecretKind::PrivateKeyPem,
            priority: 99,
            start: m.start(),
            end: m.end(),
            replacement: format!("-----BEGIN {label}-----\n****REDACTED****"),
        });
    }

    // 2. Provider-specific keys
    for m in r.anthropic.find_iter(input) {
        candidates.push(Candidate {
            kind: SecretKind::AnthropicKey,
            priority: 95,
            start: m.start(),
            end: m.end(),
            replacement: "sk-ant-****REDACTED****".to_string(),
        });
    }
    for cap in r.stripe.captures_iter(input) {
        let m = cap.get(0).unwrap();
        let prefix = cap.get(1).map(|g| g.as_str()).unwrap_or("sk_live_");
        candidates.push(Candidate {
            kind: SecretKind::StripeKey,
            priority: 94,
            start: m.start(),
            end: m.end(),
            replacement: format!("{prefix}****REDACTED****"),
        });
    }
    for m in r.openai.find_iter(input) {
        if m.as_str().starts_with("sk-ant-") {
            continue;
        }
        candidates.push(Candidate {
            kind: SecretKind::OpenAiKey,
            priority: 90,
            start: m.start(),
            end: m.end(),
            replacement: "sk-****REDACTED****".to_string(),
        });
    }
    for cap in r.aws.captures_iter(input) {
        let m = cap.get(0).unwrap();
        let prefix = cap.get(1).map(|g| g.as_str()).unwrap_or("AKIA");
        candidates.push(Candidate {
            kind: SecretKind::AwsAccessKey,
            priority: 90,
            start: m.start(),
            end: m.end(),
            replacement: format!("{prefix}****REDACTED****"),
        });
    }
    for m in r.github.find_iter(input) {
        let s = m.as_str();
        let prefix = if s.starts_with("github_pat_") {
            "github_pat_"
        } else {
            &s[..4]
        };
        candidates.push(Candidate {
            kind: SecretKind::GitHubToken,
            priority: 90,
            start: m.start(),
            end: m.end(),
            replacement: format!("{prefix}****REDACTED****"),
        });
    }
    for m in r.gcp.find_iter(input) {
        candidates.push(Candidate {
            kind: SecretKind::GoogleApiKey,
            priority: 90,
            start: m.start(),
            end: m.end(),
            replacement: "AIza****REDACTED****".to_string(),
        });
    }
    for cap in r.slack.captures_iter(input) {
        let m = cap.get(0).unwrap();
        let prefix = cap.get(1).map(|g| g.as_str()).unwrap_or("xoxb-");
        candidates.push(Candidate {
            kind: SecretKind::SlackToken,
            priority: 90,
            start: m.start(),
            end: m.end(),
            replacement: format!("{prefix}****REDACTED****"),
        });
    }

    // 3. JWTs
    for m in r.jwt.find_iter(input) {
        candidates.push(Candidate {
            kind: SecretKind::Jwt,
            priority: 85,
            start: m.start(),
            end: m.end(),
            replacement: "eyJ****REDACTED_JWT****".to_string(),
        });
    }

    // 4. Connection strings with embedded password
    for cap in r.conn_str.captures_iter(input) {
        let full = cap.get(0).unwrap();
        let scheme = cap.get(1).unwrap().as_str();
        let user = cap.get(2).unwrap().as_str();
        let pass = cap.get(3).unwrap().as_str();
        let host = cap.get(4).unwrap().as_str();
        if is_placeholder(pass) {
            continue;
        }
        candidates.push(Candidate {
            kind: SecretKind::ConnectionString,
            priority: 82,
            start: full.start(),
            end: full.end(),
            replacement: format!("{scheme}{user}:****REDACTED****@{host}"),
        });
    }

    // 5. Generic Bearer tokens (lower priority than JWT / provider keys so specific types win)
    for cap in r.bearer.captures_iter(input) {
        let tok = cap.get(1).unwrap();
        if is_placeholder(tok.as_str()) {
            continue;
        }
        candidates.push(Candidate {
            kind: SecretKind::BearerToken,
            priority: 80,
            start: tok.start(),
            end: tok.end(),
            replacement: "****REDACTED****".to_string(),
        });
    }

    // 6. .env / Config assignments
    for cap in r.env_assign.captures_iter(input) {
        let val = cap.get(1).unwrap();
        let val_str = val.as_str();
        if is_placeholder(val_str) {
            continue;
        }
        candidates.push(Candidate {
            kind: SecretKind::EnvSecret,
            priority: 70,
            start: val.start(),
            end: val.end(),
            replacement: "****REDACTED****".to_string(),
        });
    }

    // 7. High-entropy fallback adjacent to secret-like keywords
    for m in r.entropy_token.find_iter(input) {
        let token = m.as_str();
        if is_placeholder(token) || looks_like_path_or_url_fragment(input, m.start()) {
            continue;
        }
        // Check preceding same-line context window (up to 48 bytes) for a secret keyword.
        let line_start = input[..m.start()].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let raw_window_start = m.start().saturating_sub(48).max(line_start);
        let window_start = ceil_char_boundary(input, raw_window_start);
        let prefix = &input[window_start..m.start()];
        if !r.entropy_keyword.is_match(prefix) {
            continue;
        }

        let entropy = shannon_entropy(token);
        let classes = char_class_count(token);
        if (classes >= 3 && entropy >= 3.8) || (classes >= 2 && token.len() >= 24 && entropy >= 4.2)
        {
            candidates.push(Candidate {
                kind: SecretKind::HighEntropy,
                priority: 50,
                start: m.start(),
                end: m.end(),
                replacement: "****REDACTED****".to_string(),
            });
        }
    }

    if candidates.is_empty() {
        return RedactionResult {
            has_secrets: false,
            findings: Vec::new(),
            redacted_text: input.to_string(),
        };
    }

    // Resolve overlaps: highest priority wins, then longest span, then earliest start.
    candidates.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| a.start.cmp(&b.start))
    });

    let mut accepted: Vec<Candidate> = Vec::new();
    for cand in candidates {
        let overlaps = accepted
            .iter()
            .any(|a| cand.start < a.end && a.start < cand.end);
        if !overlaps {
            accepted.push(cand);
        }
    }

    // Emit findings and build redacted output in document order.
    accepted.sort_by_key(|c| c.start);

    let mut redacted = String::with_capacity(input.len());
    let mut findings = Vec::with_capacity(accepted.len());
    let mut cursor = 0usize;

    for c in accepted {
        redacted.push_str(&input[cursor..c.start]);
        redacted.push_str(&c.replacement);
        cursor = c.end;
        findings.push(SecretFinding {
            kind: c.kind,
            start: c.start,
            end: c.end,
        });
    }
    redacted.push_str(&input[cursor..]);

    RedactionResult {
        has_secrets: !findings.is_empty(),
        findings,
        redacted_text: redacted,
    }
}

/// Computes Shannon entropy in bits per byte/character for ASCII token strings.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn char_class_count(s: &str) -> u8 {
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' => has_upper = true,
            b'a'..=b'z' => has_lower = true,
            b'0'..=b'9' => has_digit = true,
            _ => has_symbol = true,
        }
    }
    (has_upper as u8) + (has_lower as u8) + (has_digit as u8) + (has_symbol as u8)
}

fn is_placeholder(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.contains("REDACTED") || trimmed.starts_with("${") || trimmed.starts_with("{{") {
        return true;
    }
    if trimmed.starts_with('<') && trimmed.ends_with('>') {
        return true;
    }
    if trimmed
        .chars()
        .all(|c| c == '*' || c == 'x' || c == 'X' || c == '.')
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "changeme"
            | "change_me"
            | "placeholder"
            | "example"
            | "your_api_key"
            | "your-api-key"
            | "your_secret"
            | "your-secret"
            | "your_token"
            | "dummy"
            | "test"
            | "true"
            | "false"
            | "null"
            | "none"
            | "undefined"
    )
}

fn looks_like_path_or_url_fragment(input: &str, start: usize) -> bool {
    let before = &input[..start];
    before.ends_with("://") || before.ends_with('\\')
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn redacts_cloud_and_ai_keys() {
        // Construct synthetic test tokens dynamically so static secret scanners do not flag test fixtures.
        let sample = format!(
            "AWS_ACCESS_KEY_ID={aws}\n\
             OPENAI_API_KEY={openai}\n\
             ANTHROPIC_API_KEY={anthropic}\n\
             GH_TOKEN={ghp}\n\
             GH_PAT={ghpat}\n\
             STRIPE_KEY={stripe}\n\
             GCP_KEY={gcp}\n\
             SLACK_BOT={slack}",
            aws = ["AKIA", "IOSFODNN7EXAMPLE"].concat(),
            openai = ["sk-proj-", "1234567890abcdefghijklmnopQRSTUV"].concat(),
            anthropic = ["sk-ant-", "api03-abcdef1234567890ABCDEF1234567890"].concat(),
            ghp = ["ghp_", "1234567890abcdefghijklmnopqrstuvwxyz"].concat(),
            ghpat = ["github_pat_", "11AAAAAA0123456789abcdef_ABCDEF123456"].concat(),
            stripe = ["sk_", "live_", "51N9xAbCdEfGhIjKlMnOpQrStUvWx"].concat(),
            gcp = ["AIza", "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"].concat(),
            slack = [
                "xox",
                "b-",
                "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
            ]
            .concat(),
        );

        let res = redact(&sample);
        assert!(res.has_secrets);
        assert!(res
            .redacted_text
            .contains("AWS_ACCESS_KEY_ID=AKIA****REDACTED****"));
        assert!(res
            .redacted_text
            .contains("OPENAI_API_KEY=sk-****REDACTED****"));
        assert!(res
            .redacted_text
            .contains("ANTHROPIC_API_KEY=sk-ant-****REDACTED****"));
        assert!(res.redacted_text.contains("GH_TOKEN=ghp_****REDACTED****"));
        assert!(res
            .redacted_text
            .contains("GH_PAT=github_pat_****REDACTED****"));
        assert!(res
            .redacted_text
            .contains("STRIPE_KEY=sk_live_****REDACTED****"));
        assert!(res.redacted_text.contains("GCP_KEY=AIza****REDACTED****"));
        assert!(res
            .redacted_text
            .contains("SLACK_BOT=xoxb-****REDACTED****"));

        let labels = res.unique_labels();
        for expected in [
            "AWS",
            "OpenAI",
            "Anthropic",
            "GitHub",
            "Stripe",
            "GCP",
            "Slack",
        ] {
            assert!(
                labels.iter().any(|l| l == expected),
                "missing label {expected} in {labels:?}"
            );
        }
    }

    #[test]
    fn redacts_jwt_bearer_pem_and_connection_strings() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRldiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let sample = format!(
            "Authorization: Bearer {jwt}\n\
             Authorization: Bearer opaque_token_AbCdEf0123456789XYZ\n\
             DATABASE_URL=postgres://admin:SuperS3cretPass!@prod.db.internal:5432/app\n\
             -----BEGIN RSA PRIVATE KEY-----\n\
             MIIEpAIBAAKCAQEA7VJTUt9us8cKjMzEfYyjiWA4R4/M2bS1GB4t7\n\
             -----END RSA PRIVATE KEY-----"
        );
        let res = redact(&sample);
        assert!(res.has_secrets);
        assert!(res
            .redacted_text
            .contains("Authorization: Bearer eyJ****REDACTED_JWT****"));
        assert!(res
            .redacted_text
            .contains("Authorization: Bearer ****REDACTED****"));
        assert!(res
            .redacted_text
            .contains("DATABASE_URL=postgres://admin:****REDACTED****@prod.db.internal:5432/app"));
        assert!(res.redacted_text.contains(
            "-----BEGIN RSA PRIVATE KEY-----\n****REDACTED****\n-----END RSA PRIVATE KEY-----"
        ));
        assert!(!res.redacted_text.contains("SuperS3cretPass!"));
        assert!(!res.redacted_text.contains("MIIEpAIBAAKCAQEA"));
    }

    #[test]
    fn redacts_env_secrets_and_high_entropy_fallback() {
        let sample = "\
DB_PASSWORD=my-prod-pass-991
signing: 9fK2mP8qR4vW7xZ1cB5nM3jH6tL0yD8sA2eF4gU
normal_text = hello world 12345";

        let res = redact(sample);
        assert!(res.has_secrets);
        assert!(res.redacted_text.contains("DB_PASSWORD=****REDACTED****"));
        assert!(res.redacted_text.contains("signing: ****REDACTED****"));
        assert!(res
            .redacted_text
            .contains("normal_text = hello world 12345"));
    }

    #[test]
    fn skips_placeholders_and_clean_text() {
        let clean = "API_KEY=your_api_key\nPASSWORD=${DB_PASS}\nJust a regular developer note with café UTF-8.";
        let res = redact(clean);
        assert!(!res.has_secrets);
        assert_eq!(res.redacted_text, clean);
    }

    #[test]
    fn handles_utf8_boundaries_mongo_redis_and_openssh_keys() {
        let stripe_rk = ["rk_", "live_", "99AbCdEfGhIjKlMnOpQrStUv"].concat();
        let sample = format!(
            "🔒 clé secrète: mongodb+srv://root:P4ssW0rd99@cluster0.example.net/prod\n\
             redis://default:r3d1sS3cr3t@10.0.0.5:6379/0\n\
             STRIPE_RESTRICTED={stripe_rk}\n\
             -----BEGIN OPENSSH PRIVATE KEY-----\n\
             b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
             -----END OPENSSH PRIVATE KEY-----"
        );
        let res = redact(&sample);
        assert!(res.has_secrets);
        assert!(res
            .redacted_text
            .contains("mongodb+srv://root:****REDACTED****@cluster0.example.net/prod"));
        assert!(res
            .redacted_text
            .contains("redis://default:****REDACTED****@10.0.0.5:6379/0"));
        assert!(res
            .redacted_text
            .contains("STRIPE_RESTRICTED=rk_live_****REDACTED****"));
        assert!(res.redacted_text.contains(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n****REDACTED****\n-----END OPENSSH PRIVATE KEY-----"
        ));
        assert!(!res.redacted_text.contains("P4ssW0rd99"));
        assert!(!res.redacted_text.contains("r3d1sS3cr3t"));
    }

    #[test]
    fn redactor_executes_under_one_millisecond() {
        let key = ["sk-proj-", "1234567890abcdefghijklmnopQRSTUV"].concat();
        let input =
            format!("OPENAI_API_KEY={key}\nDATABASE_URL=postgres://u:p123456@localhost:5432/db\n")
                .repeat(4);
        // Warm up regex OnceLock
        let _ = redact(&input);
        let start = Instant::now();
        let res = redact(&input);
        let elapsed = start.elapsed();
        assert!(res.has_secrets);
        assert!(
            elapsed.as_micros() < 5_000,
            "redaction took {:?} (expected <1ms in release, <5ms in debug)",
            elapsed
        );
    }
}
