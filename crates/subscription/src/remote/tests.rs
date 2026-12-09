use ureq::Body;
use ureq::http::Response as HttpResponse;

use super::request::build;
use super::response::read;
use super::*;
use crate::feed::MAX_BODY_BYTES;

const URL: &str = "https://sub.example.org/secret?key=secret";
const HWID: &str = "0123456789abcdef";

#[test]
fn identity_is_optional_sensitive_and_sent_exactly_once() {
    let standard = build(URL, Some(HWID), false).expect("request");
    let headers = standard.headers();
    assert_eq!(headers["x-hwid"], HWID);
    assert!(headers["x-hwid"].is_sensitive());
    assert!(headers.contains_key("x-device-os"));
    assert!(!headers.contains_key("cookie"));
    assert!(!format!("{headers:?}").contains(HWID));
    let cookie = build(URL, Some(HWID), true).expect("cookie");
    assert_eq!(cookie.headers()["cookie"], HWID);
    assert!(!cookie.headers().contains_key("x-hwid"));
    let anonymous = build(URL, None, true).expect("anonymous");
    for name in ["x-hwid", "x-device-os", "x-device-model", "cookie"] {
        assert!(!anonymous.headers().contains_key(name));
    }
}

#[test]
fn bad_requests_fail_before_network_and_redact_input() {
    for url in [
        "http://example.org/secret",
        "https://secret@example.org/",
        "https://example.org:0/secret",
        "https://example.org:66000/secret",
        "https://localhost/secret",
        "https://127.0.0.1/secret",
        "https://[::1]/secret",
        "https://example.org/secret\n",
    ] {
        let err = build(url, None, false).expect_err("invalid");
        assert!(!format!("{err:?} {err}").contains("secret"));
    }
    for bad in ["too-short", "0123456789\r\nInjected: true", &"1".repeat(65)] {
        assert!(build(URL, Some(bad), false).is_err());
    }
    for timeout in [0, 61] {
        assert!(matches!(
            fetch(URL, None, false, timeout),
            Err(RemoteError::TimeoutRange)
        ));
    }
}

#[test]
fn reads_plain_and_base64_metadata_with_bounds() {
    for (value, wanted) in [
        ("base64:0KLQtdGB0YI=", Some("Тест")),
        (" Test ", Some("Test")),
        ("base64:INVALID!", None),
        ("base64:YQpi", None),
        (&"X".repeat(129), None),
    ] {
        let response = HttpResponse::builder()
            .header("Profile-Title", value)
            .header("Profile-Update-Interval", "2")
            .body(Body::builder().data("ok"))
            .expect("response");
        let data = read(response).expect("metadata");
        assert_eq!(data.title.as_deref(), wanted);
        assert_eq!(data.interval_hours, Some(2));
        assert_eq!(data.body, b"ok");
    }
}

#[test]
fn ignores_unsafe_update_intervals_and_limits_streams() {
    for hours in ["0", "169", "-1", "24h"] {
        let response = HttpResponse::builder()
            .header("profile-update-interval", hours)
            .body(Body::builder().data("ok"))
            .expect("response");
        assert_eq!(read(response).expect("metadata").interval_hours, None);
    }
    let oversized = Body::builder().reader(std::io::repeat(0));
    assert!(matches!(
        read(HttpResponse::new(oversized)),
        Err(RemoteError::TooLarge)
    ));
    let full = Body::builder().data(vec![0; MAX_BODY_BYTES]);
    assert_eq!(
        read(HttpResponse::new(full)).expect("body").body.len(),
        MAX_BODY_BYTES
    );
}

#[test]
fn detects_device_limits_even_in_successful_http_responses() {
    for header in [
        "x-hwid-limit",
        "x-hwid-max-devices-reached",
        "x-hwid-not-supported",
    ] {
        let response = HttpResponse::builder()
            .header(header, "true")
            .body(Body::builder().data("dummy profiles"))
            .expect("response");
        assert!(matches!(
            read(response),
            Err(RemoteError::DeviceLimit | RemoteError::DeviceRequired)
        ));
    }
    for status in [206, 302, 401, 403, 404, 500] {
        let response = HttpResponse::builder()
            .status(status)
            .body(Body::builder().data("secret"))
            .expect("response");
        assert!(matches!(read(response), Err(RemoteError::Status(n)) if n == status));
    }
}
