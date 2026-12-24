use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use reqwest::blocking::{multipart, Client, Response};
use reqwest::{redirect, StatusCode, Url};

use crate::error::{ApiError, ErrorKind};
use crate::telemetry;

/// Attempts for a safe (GET) request, including the first one.
const MAX_ATTEMPTS: u32 = 3;
/// Longest `Retry-After` we will sit through rather than handing the user an error.
const MAX_RETRY_AFTER: u64 = 30;

static DRY_RUN: AtomicBool = AtomicBool::new(false);
static TIMEOUT_SECS: AtomicU64 = AtomicU64::new(60);

/// Applied once at startup, before any client is built.
pub fn configure(dry_run: bool, timeout: Option<u64>) {
    DRY_RUN.store(dry_run, Ordering::SeqCst);
    if let Some(secs) = timeout {
        TIMEOUT_SECS.store(secs.max(1), Ordering::SeqCst);
    }
}

/// In dry-run the request is described and the process stops there. Stopping at
/// the first call is deliberate: a command whose second request depends on the
/// first has no honest URL to print for it.
fn dry_run_guard(method: &str, url: &str) {
    if DRY_RUN.load(Ordering::SeqCst) {
        crate::ui::restore();
        println!("{method} {url}");
        std::process::exit(0);
    }
}

pub struct MlabClient {
    client: Client,
    /// Site root, e.g. `https://mlab.sh`. A few endpoints (file upload) live
    /// here rather than under the versioned API prefix.
    root_url: String,
    base_url: String,
    api_key: String,
}

impl MlabClient {
    pub fn new(hostname: &str, api_key: &str) -> Self {
        let root_url = hostname.trim_end_matches('/').to_string();
        let base_url = format!("{}/api/v1", root_url);
        Self {
            client: http_client(redirect::Policy::default()),
            root_url,
            base_url,
            api_key: api_key.to_string(),
        }
    }

    fn auth_header(&self) -> String {
        format!("token {}", self.api_key)
    }

    /// GETs are safe to replay, so transport blips and 5xx are retried with a
    /// short backoff; a 429 is honoured when the server names a sane delay.
    pub fn get(&self, path: &str) -> Result<Response, ApiError> {
        let url = format!("{}{}", self.base_url, path);
        dry_run_guard("GET", &url);
        let mut attempt = 1;
        loop {
            let result = self
                .client
                .get(&url)
                .header("Authorization", self.auth_header())
                .send();

            match retry_decision(result, attempt) {
                Attempt::Done(r) => return r,
                Attempt::RetryAfter(delay) => {
                    thread::sleep(delay);
                    attempt += 1;
                }
            }
        }
    }

    /// Not retried: replaying a scan launch would spend the caller's quota twice.
    pub fn post_json(&self, path: &str, body: &serde_json::Value) -> Result<Response, ApiError> {
        let url = format!("{}{}", self.base_url, path);
        dry_run_guard("POST", &url);
        self.client
            .post(url)
            .header("Authorization", self.auth_header())
            .header("Content-Type", "application/json")
            .json(body)
            .send()
            .map_err(ApiError::transport)
    }

    /// Upload lives at the site root (`/upload/file`), NOT under `/api/v1` —
    /// the API router has no `upload` route, so the prefixed URL 404s.
    pub fn upload_file(&self, file_path: &Path) -> Result<Response, ApiError> {
        let url = format!("{}/upload/file", self.root_url);
        dry_run_guard("POST", &url);

        let form = multipart::Form::new()
            .file("file", file_path)
            .map_err(|e| {
                ApiError::new(None, format!("cannot read {}: {e}", file_path.display()))
            })?;

        self.client
            .post(url)
            .header("Authorization", self.auth_header())
            .multipart(form)
            .send()
            .map_err(ApiError::transport)
    }
}

fn http_client(redirects: redirect::Policy) -> Client {
    Client::builder()
        .timeout(Duration::from_secs(TIMEOUT_SECS.load(Ordering::SeqCst)))
        .user_agent(concat!("mlab-cli/", env!("CARGO_PKG_VERSION")))
        .redirect(redirects)
        .build()
        .unwrap_or_else(|_| Client::new())
}

enum Attempt {
    Done(Result<Response, ApiError>),
    RetryAfter(Duration),
}

/// Shared by both hosts: decide whether a result is final or worth replaying.
fn retry_decision(result: Result<Response, reqwest::Error>, attempt: u32) -> Attempt {
    let last = attempt >= MAX_ATTEMPTS;
    match result {
        Ok(resp) => {
            let status = resp.status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                // The server tells us how long to wait; obey it when the wait is
                // short enough to be worth it, and surface a quota error if not.
                if let Some(delay) = retry_after(&resp) {
                    if !last && delay.as_secs() <= MAX_RETRY_AFTER {
                        return Attempt::RetryAfter(delay);
                    }
                    return Attempt::Done(Err(ApiError {
                        status: Some(429),
                        message: format!(
                            "rate limited — retry in {}s (Retry-After)",
                            delay.as_secs()
                        ),
                        kind: ErrorKind::Quota,
                    }));
                }
            }
            if status.is_server_error() && !last {
                return Attempt::RetryAfter(backoff(attempt));
            }
            Attempt::Done(Ok(resp))
        }
        Err(e) if !last && is_retryable(&e) => Attempt::RetryAfter(backoff(attempt)),
        Err(e) => Attempt::Done(Err(ApiError::transport(e))),
    }
}

/// How long to wait before replaying a refused (429) upload, when the server
/// names a short enough delay and attempts remain.
fn cooldown_wait(resp: &Response, attempt: u32) -> Option<Duration> {
    if resp.status() != StatusCode::TOO_MANY_REQUESTS || attempt >= MAX_ATTEMPTS {
        return None;
    }
    retry_after(resp).filter(|d| d.as_secs() <= MAX_RETRY_AFTER)
}

fn is_retryable(e: &reqwest::Error) -> bool {
    e.is_timeout() || e.is_connect() || e.is_request()
}

fn backoff(attempt: u32) -> Duration {
    Duration::from_millis(300 * 2u64.pow(attempt.saturating_sub(1)))
}

pub fn retry_after(resp: &Response) -> Option<Duration> {
    resp.headers()
        .get("retry-after")?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

fn is_telemetry_host(url: Option<&Url>) -> bool {
    url.and_then(Url::host_str) == Some(telemetry::HOST)
}

/// Client for the auxiliary hosts — `vuln.mlab.sh` and `actors.mlab.sh` — which
/// share a shape that differs from the main API: no `/api/v1` prefix baked into
/// the base URL, most routes public, and an optional bearer token (vuln's
/// personal CI credential) rather than a required one.
pub struct HostClient {
    client: Client,
    base_url: String,
    token: Option<String>,
    telemetry: bool,
}

impl HostClient {
    pub fn new(hostname: &str, token: Option<String>, telemetry: bool) -> Self {
        // Checked on the host itself, so an override gets nothing.
        let telemetry = telemetry && is_telemetry_host(Url::parse(hostname).ok().as_ref());
        // reqwest strips `Authorization` from a cross-host redirect but not a
        // custom header, so such a redirect is not followed.
        let redirects = if telemetry {
            redirect::Policy::custom(|attempt| {
                if is_telemetry_host(Some(attempt.url())) {
                    redirect::Policy::default().redirect(attempt)
                } else {
                    attempt.stop()
                }
            })
        } else {
            redirect::Policy::default()
        };
        Self {
            client: http_client(redirects),
            base_url: hostname.trim_end_matches('/').to_string(),
            token: token.filter(|t| !t.trim().is_empty()),
            telemetry,
        }
    }

    /// Headers every request to this host carries. Called after
    /// `dry_run_guard`, so a dry run never creates the install id.
    fn authorize(
        &self,
        req: reqwest::blocking::RequestBuilder,
    ) -> reqwest::blocking::RequestBuilder {
        let req = if self.telemetry {
            req.header(telemetry::HEADER, telemetry::header_value())
        } else {
            req
        };
        match &self.token {
            Some(t) => req.header("Authorization", format!("Bearer {t}")),
            None => req,
        }
    }

    pub fn get(&self, path: &str) -> Result<Response, ApiError> {
        let url = format!("{}{}", self.base_url, path);
        dry_run_guard("GET", &url);
        let mut attempt = 1;
        loop {
            let result = self.authorize(self.client.get(&url)).send();
            match retry_decision(result, attempt) {
                Attempt::Done(r) => return r,
                Attempt::RetryAfter(delay) => {
                    thread::sleep(delay);
                    attempt += 1;
                }
            }
        }
    }

    /// A scan is metered, so it is never replayed automatically.
    pub fn post_json(&self, path: &str, body: &serde_json::Value) -> Result<Response, ApiError> {
        let url = format!("{}{}", self.base_url, path);
        dry_run_guard("POST", &url);
        self.authorize(self.client.post(url))
            .header("Content-Type", "application/json")
            .json(body)
            .send()
            .map_err(ApiError::transport)
    }

    /// Raw lockfile upload: the scanner accepts the file as the body and detects
    /// the format itself, so nothing has to be parsed client-side.
    ///
    /// Only a 429 is replayed: it is a refusal (the server spaces scans by a
    /// cooldown of a few seconds), so nothing was spent, and scanning several
    /// lockfiles in a row hits it by design. Anything else could have been
    /// scanned and metered, so it is returned as is.
    pub fn post_raw(&self, path: &str, body: Vec<u8>) -> Result<Response, ApiError> {
        let url = format!("{}{}", self.base_url, path);
        dry_run_guard("POST", &url);
        let mut attempt = 1;
        loop {
            let resp = self
                .authorize(self.client.post(&url))
                .header("Content-Type", "application/octet-stream")
                .body(body.clone())
                .send()
                .map_err(ApiError::transport)?;
            match cooldown_wait(&resp, attempt) {
                Some(delay) => {
                    thread::sleep(delay);
                    attempt += 1;
                }
                None => return Ok(resp),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_with_each_attempt() {
        assert!(backoff(2) > backoff(1));
        assert!(backoff(3) > backoff(2));
    }

    #[test]
    fn the_api_prefix_is_appended_once_and_the_root_kept_separate() {
        let c = MlabClient::new("https://mlab.sh/", "k");
        assert_eq!(c.root_url, "https://mlab.sh");
        assert_eq!(c.base_url, "https://mlab.sh/api/v1");
    }
}
