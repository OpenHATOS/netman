use netman_core::{
    config::ControllerConfig,
    error::{Delivery, Error, Result, VendorError},
    model::{Kind, matches},
};
use reqwest::{
    Method,
    header::{HeaderMap, HeaderValue},
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use std::{collections::HashSet, error::Error as StdError, time::Duration};
use tokio::sync::OnceCell;
use unifly_api::{
    ControllerPlatform, SessionClient, TlsMode, TransportConfig, session::SessionAuth,
};

pub struct Client {
    session: SessionClient,
    site: String,
    site_id: OnceCell<String>,
    key: SecretString,
    pub(crate) official_retry_delays: [Duration; 4],
}

pub fn netman_error(delivery: Delivery, message: impl Into<String>) -> VendorError {
    VendorError::netman(delivery, message)
}

pub fn unsupported() -> VendorError {
    netman_error(Delivery::Rejected, "not supported yet")
}

fn tls_error() -> VendorError {
    netman_error(
        Delivery::NotSent,
        "TLS certificate verification failed; check ca_file and tls_insecure",
    )
}

fn certificate_error(error: &dyn StdError) -> bool {
    let mut source = Some(error);
    while let Some(error) = source {
        if error
            .to_string()
            .to_ascii_lowercase()
            .contains("certificate")
        {
            return true;
        }
        source = error.source();
    }
    false
}

fn transport_error(
    error: &dyn StdError,
    timeout: bool,
    connect: bool,
    status: Option<u16>,
) -> VendorError {
    if connect && certificate_error(error) {
        tls_error()
    } else if timeout {
        netman_error(Delivery::Unknown, "request timed out")
    } else if connect {
        netman_error(Delivery::NotSent, "connection failed")
    } else if let Some(status) = status {
        status_error(status)
    } else {
        netman_error(Delivery::Unknown, "controller request failed")
    }
}

pub(crate) fn http_status(error: &VendorError) -> Option<u16> {
    error.message.strip_prefix("HTTP ")?.get(..3)?.parse().ok()
}

fn retryable(error: &VendorError, detail: bool) -> bool {
    matches!(http_status(error), Some(422 | 500 | 502 | 503 | 504))
        || (detail && http_status(error) == Some(404))
}

fn status_error(status: u16) -> VendorError {
    if status == 401 || status == 403 {
        return netman_error(
            Delivery::Rejected,
            format!("HTTP {status}: API key was refused"),
        );
    }
    netman_error(
        if (400..500).contains(&status) {
            Delivery::Rejected
        } else {
            Delivery::Unknown
        },
        format!("HTTP {status}"),
    )
}

fn map_error(error: &unifly_api::Error) -> VendorError {
    use unifly_api::Error as ApiError;
    match error {
        ApiError::Tls(_) => tls_error(),
        ApiError::Transport(e) => transport_error(
            e,
            e.is_timeout(),
            e.is_connect(),
            e.status().map(|s| s.as_u16()),
        ),
        ApiError::Timeout { .. } => netman_error(Delivery::Unknown, "request timed out"),
        ApiError::InvalidApiKey | ApiError::Authentication { .. } | ApiError::SessionExpired => {
            status_error(401)
        }
        ApiError::Integration { status, .. } => status_error(*status),
        ApiError::SessionApi { message } => message
            .strip_prefix("HTTP ")
            .or_else(|| message.strip_prefix("UniFi OS error "))
            .and_then(|s| s.get(..3))
            .and_then(|s| s.parse().ok())
            .map_or_else(
                || netman_error(Delivery::Rejected, "controller rejected request"),
                status_error,
            ),
        _ => netman_error(Delivery::Unknown, "controller request failed"),
    }
}

fn array(value: &Value) -> std::result::Result<Vec<Value>, VendorError> {
    value["data"]
        .as_array()
        .cloned()
        .ok_or_else(|| netman_error(Delivery::Unknown, "invalid controller data"))
}

impl Client {
    pub fn connect(cfg: &ControllerConfig, key: SecretString, timeout: Duration) -> Result<Self> {
        cfg.validate_url()?;
        let mut header = HeaderValue::from_str(key.expose_secret())
            .map_err(|_| Error::Config("invalid API key header value".into()))?;
        header.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert("X-API-KEY", header);
        let config = TransportConfig {
            tls: if cfg.tls_insecure {
                TlsMode::DangerAcceptInvalid
            } else if let Some(path) = &cfg.ca_file {
                TlsMode::CustomCa(path.clone())
            } else {
                TlsMode::System
            },
            timeout,
            cookie_jar: None,
        };
        // unifly's builder cannot set a redirect policy. reqwest's default
        // redirect policy forwards custom headers, including X-API-KEY.
        unifly_api::transport::ensure_crypto_provider();
        let mut builder = reqwest::Client::builder()
            .timeout(config.timeout)
            .user_agent("unifly/0.1.0")
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never());
        match config.tls {
            TlsMode::System => {}
            TlsMode::DangerAcceptInvalid => builder = builder.danger_accept_invalid_certs(true),
            TlsMode::CustomCa(path) => {
                let pem = std::fs::read(path).map_err(|_| Error::Vendor(tls_error()))?;
                let cert =
                    reqwest::Certificate::from_pem(&pem).map_err(|_| Error::Vendor(tls_error()))?;
                builder = builder.add_root_certificate(cert);
            }
        }
        let http = builder.build().map_err(|_| Error::Vendor(tls_error()))?;
        Ok(Self {
            session: SessionClient::with_client(
                http,
                cfg.url.clone(),
                cfg.site.clone(),
                ControllerPlatform::UnifiOs,
                SessionAuth::ApiKey,
            ),
            site: cfg.site.clone(),
            site_id: OnceCell::new(),
            key,
            official_retry_delays: [
                Duration::from_millis(250),
                Duration::from_millis(500),
                Duration::from_secs(1),
                Duration::from_secs(2),
            ],
        })
    }

    fn safe_message(&self, message: &str, body: Option<&Value>) -> Option<String> {
        let key = self.key.expose_secret();
        if (!key.is_empty() && message.contains(key))
            || [
                "x-api-key",
                "authorization:",
                "cookie:",
                "content-type:",
                "set-cookie:",
            ]
            .iter()
            .any(|header| message.to_ascii_lowercase().contains(header))
            || body.is_some_and(|b| contains_secret_value(message, b, false))
        {
            None
        } else {
            Some(message.to_owned())
        }
    }

    async fn raw(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        official: bool,
    ) -> std::result::Result<Value, VendorError> {
        let result = match method {
            Method::GET => self.session.raw_get(path).await,
            Method::POST => {
                self.session
                    .raw_post(path, body.unwrap_or(&Value::Null))
                    .await
            }
            Method::PUT => {
                self.session
                    .raw_put(path, body.unwrap_or(&Value::Null))
                    .await
            }
            Method::DELETE => self.session.raw_delete(path).await.map(|()| Value::Null),
            _ => return Err(unsupported()),
        };
        result.map_err(|error| {
            let mut mapped = map_error(&error);
            self.append_reason(&error, &mut mapped, body, official);
            mapped
        })
    }

    fn append_reason(
        &self,
        error: &unifly_api::Error,
        mapped: &mut VendorError,
        body: Option<&Value>,
        official: bool,
    ) {
        let mut details = Vec::new();
        match error {
            unifly_api::Error::SessionApi { message } => {
                if let Some((_, raw)) = message
                    .strip_prefix("HTTP ")
                    .and_then(|s| s.split_once(": "))
                {
                    let parsed = serde_json::from_str::<Value>(raw);
                    let cut_short = raw.len() >= 200 && parsed.is_err();
                    let os_error = parsed.as_ref().is_ok_and(|v| v.get("error").is_some());
                    let fields: &[&str] = if official || os_error {
                        &["message", "code"]
                    } else {
                        &["msg"]
                    };
                    for field in fields {
                        let value = parsed
                            .as_ref()
                            .ok()
                            .and_then(|v| {
                                if official || os_error {
                                    v.get(*field).or_else(|| v.get("error")?.get(*field))
                                } else {
                                    v.get("meta")?.get(*field)
                                }
                            })
                            .cloned()
                            .or_else(|| cut_short.then(|| preview_field(raw, field)).flatten());
                        if let Some(value) = value
                            && let Some(text) = value
                                .as_str()
                                .map(str::to_owned)
                                .or_else(|| value.is_number().then(|| value.to_string()))
                        {
                            details.push(text);
                        }
                    }
                    if cut_short {
                        mapped
                            .message
                            .push_str(" (controller message was cut short)");
                    }
                } else if let Some((code, reason)) = message
                    .strip_prefix("UniFi OS error ")
                    .and_then(|s| s.split_once(": "))
                {
                    details.push(code.to_owned());
                    details.push(reason.to_owned());
                }
            }
            unifly_api::Error::Authentication { message } => {
                if let Some(reason) = message.strip_prefix("API key rejected: ") {
                    details.push(reason.to_owned());
                }
            }
            _ => {}
        }
        for detail in details {
            if let Some(message) = self.safe_message(&detail, body) {
                mapped.append_controller_text(&message);
            }
        }
    }

    pub async fn legacy(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> std::result::Result<Vec<Value>, VendorError> {
        // unifly raw_delete discards the response body, so it cannot validate
        // a legacy envelope. Deletes must use the official API.
        if method == Method::DELETE {
            return Err(netman_error(
                Delivery::Rejected,
                "legacy DELETE is unsupported",
            ));
        }
        let value = self
            .raw(method, &format!("api/s/{}/{path}", self.site), body, false)
            .await?;
        let rc = value
            .as_object()
            .and_then(|v| v.get("meta"))
            .and_then(Value::as_object)
            .and_then(|v| v.get("rc"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                netman_error(
                    Delivery::Unknown,
                    "invalid legacy envelope: missing or invalid meta.rc",
                )
            })?;
        if rc != "ok" {
            return Err(value["meta"]["msg"]
                .as_str()
                .and_then(|msg| self.safe_message(msg, body))
                .map_or_else(
                    || netman_error(Delivery::Rejected, "controller rejected request"),
                    |message| VendorError::new(Delivery::Rejected, message),
                ));
        }
        array(&value)
    }

    pub async fn site_id(&self) -> std::result::Result<&str, VendorError> {
        self.site_id
            .get_or_try_init(|| async {
                let sites = self.pages("integration/v1/sites").await?;
                sites
                    .iter()
                    .find(|v| v["internalReference"] == self.site)
                    .and_then(|v| v["id"].as_str())
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        let names = sites
                            .iter()
                            .filter_map(|v| v["internalReference"].as_str())
                            .filter_map(|s| self.safe_message(s, None))
                            .collect::<Vec<_>>()
                            .join(", ");
                        let site = self.safe_message(&self.site, None).unwrap_or_default();
                        let mut error = netman_error(
                            Delivery::Rejected,
                            format!("unknown site {site}; available sites"),
                        );
                        error.append_controller_text(&names);
                        error
                    })
            })
            .await
            .map(String::as_str)
    }

    pub async fn info(&self) -> std::result::Result<Value, VendorError> {
        self.raw(Method::GET, "integration/v1/info", None, true)
            .await
    }

    pub async fn official(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> std::result::Result<Value, VendorError> {
        let site = self.site_id().await?;
        self.raw(
            method,
            &format!("integration/v1/sites/{site}/{path}"),
            body,
            true,
        )
        .await
    }

    async fn official_get(
        &self,
        path: &str,
        detail: bool,
    ) -> std::result::Result<Value, VendorError> {
        let original = match self.raw(Method::GET, path, None, true).await {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        if !retryable(&original, detail) {
            return Err(original);
        }
        for delay in self.official_retry_delays {
            tokio::time::sleep(delay).await;
            match self.raw(Method::GET, path, None, true).await {
                Ok(value) => return Ok(value),
                Err(error) if retryable(&error, detail) => {}
                Err(error) => return Err(error),
            }
        }
        Err(original)
    }

    pub async fn official_detail(&self, path: &str) -> std::result::Result<Value, VendorError> {
        let site = self.site_id().await?;
        self.official_get(&format!("integration/v1/sites/{site}/{path}"), true)
            .await
    }

    pub async fn official_all(&self, path: &str) -> std::result::Result<Vec<Value>, VendorError> {
        let site = self.site_id().await?;
        self.pages(&format!("integration/v1/sites/{site}/{path}"))
            .await
    }

    async fn pages(&self, path: &str) -> std::result::Result<Vec<Value>, VendorError> {
        let mut items = Vec::new();
        let mut seen_ids = HashSet::new();
        loop {
            let offset = items.len();
            let page = self
                .official_get(&format!("{path}?offset={offset}&limit=200"), false)
                .await?;
            let data = array(&page)?;
            let empty = data.is_empty();
            for item in &data {
                if let Some(id) = item["id"].as_str().filter(|id| !id.trim().is_empty())
                    && !seen_ids.insert(id.to_owned())
                {
                    return Err(netman_error(
                        Delivery::Unknown,
                        "duplicate ID in controller pages",
                    ));
                }
            }
            items.extend(data);
            let total = page["totalCount"]
                .as_u64()
                .ok_or_else(|| netman_error(Delivery::Unknown, "invalid controller page count"))?;
            if items.len() as u64 >= total {
                return Ok(items);
            }
            if empty {
                return Err(netman_error(
                    Delivery::Unknown,
                    "incomplete controller page",
                ));
            }
        }
    }
}

// A preview may end partway through a JSON object. Only recover complete
// scalar values, never include raw response text in an error.
fn preview_field(raw: &str, field: &str) -> Option<Value> {
    let (_, tail) = raw.split_once(&format!("\"{field}\""))?;
    let tail = tail.trim_start().strip_prefix(':')?.trim_start();
    serde_json::Deserializer::from_str(tail)
        .into_iter::<Value>()
        .next()?
        .ok()
}

fn contains_secret_value(message: &str, body: &Value, secret: bool) -> bool {
    match body {
        Value::Object(fields) => fields.iter().any(|(key, value)| {
            contains_secret_value(
                message,
                value,
                secret || matches(crate::kinds::schema(Kind::Networks).secret, key),
            )
        }),
        Value::Array(items) => items
            .iter()
            .any(|v| contains_secret_value(message, v, secret)),
        Value::String(s) => secret && !s.is_empty() && message.contains(s),
        _ => secret && !body.is_null() && message.contains(&body.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

    #[tokio::test]
    async fn official_writes_never_retry() {
        for status in [422, 503] {
            let s = MockServer::start().await;
            let cfg = ControllerConfig {
                vendor: "unifi".into(),
                url: s.uri().parse().unwrap(),
                site: "default".into(),
                api_key_secret: "ref".into(),
                ca_file: None,
                tls_insecure: false,
            };
            let client =
                Client::connect(&cfg, "example-value".into(), Duration::from_secs(30)).unwrap();
            client.site_id.set("site-1".into()).unwrap();
            for verb in [Method::POST, Method::PUT, Method::DELETE] {
                Mock::given(method(verb.as_str()))
                    .respond_with(ResponseTemplate::new(status))
                    .expect(1)
                    .mount(&s)
                    .await;
                let error = client
                    .official(verb, "networks/n1", None)
                    .await
                    .unwrap_err();
                assert!(error.message.starts_with(&format!("HTTP {status}")));
            }
            s.verify().await;
        }
    }

    #[test]
    fn self_signed_certificate_error_names_the_settings() {
        let error = map_error(&unifly_api::Error::Tls(
            "invented certificate detail".into(),
        ));
        assert_eq!(error.delivery, Delivery::NotSent);
        assert!(error.message.contains("ca_file") && error.message.contains("tls_insecure"));
        assert!(!error.message.contains("invented certificate detail"));
        let source = std::io::Error::other("certificate rejected");
        let transport = std::io::Error::other(source);
        let error = transport_error(&transport, false, true, None);
        assert_eq!(error.delivery, Delivery::NotSent);
        assert!(error.message.contains("ca_file") && error.message.contains("tls_insecure"));
        assert_eq!(
            transport_error(&transport, true, false, None).delivery,
            Delivery::Unknown
        );
    }

    #[tokio::test]
    async fn timeout_is_unknown() {
        let s = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(1)))
            .mount(&s)
            .await;
        unifly_api::transport::ensure_crypto_provider();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(10))
            .build()
            .unwrap();
        let error = http.get(s.uri()).send().await.unwrap_err();
        assert_eq!(
            map_error(&unifly_api::Error::Transport(error)).delivery,
            Delivery::Unknown
        );
    }

    #[tokio::test]
    async fn legacy_delete_is_rejected_without_sending() {
        let s = MockServer::start().await;
        let cfg = ControllerConfig {
            vendor: "unifi".into(),
            url: s.uri().parse().unwrap(),
            site: "default".into(),
            api_key_secret: "ref".into(),
            ca_file: None,
            tls_insecure: false,
        };
        let client =
            Client::connect(&cfg, "example-value".into(), Duration::from_secs(30)).unwrap();
        Mock::given(method("DELETE"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"meta":{"rc":"error","msg":"api.err.Invalid"}})),
            )
            .mount(&s)
            .await;
        let error = client
            .legacy(Method::DELETE, "rest/networkconf/n1", None)
            .await
            .unwrap_err();
        assert_eq!(error.delivery, Delivery::Rejected);
        assert!(s.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn structured_errors_do_not_echo_request_or_response() {
        let s = MockServer::start().await;
        let cfg = ControllerConfig {
            vendor: "unifi".into(),
            url: s.uri().parse().unwrap(),
            site: "default".into(),
            api_key_secret: "ref".into(),
            ca_file: None,
            tls_insecure: false,
        };
        let client = Client::connect(&cfg, "invented-key".into(), Duration::from_secs(30)).unwrap();
        let body = json!({"password":"invented-password"});
        for (message, expected) in [
            ("invalid input", true),
            ("invented-password", false),
            ("invented-key", false),
            ("X-API-KEY: value", false),
        ] {
            s.reset().await;
            Mock::given(method("POST"))
                .respond_with(
                    ResponseTemplate::new(400)
                        .set_body_json(json!({"message":message,"extra":"raw-response"})),
                )
                .mount(&s)
                .await;
            let error = client
                .raw(Method::POST, "integration/v1/test", Some(&body), true)
                .await
                .unwrap_err();
            assert_eq!(error.delivery, Delivery::Rejected);
            assert_eq!(error.message.contains(message), expected);
            assert!(!error.message.contains("raw-response"));
        }
    }
}
