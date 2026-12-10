use ureq::Body;
use ureq::http::Response as HttpResponse;

use super::request::build;
use super::response::read;
use super::*;
use crate::feed::MAX_BODY_BYTES;

const URL: &str = "https://sub.example.org/secret?key=secret";
const HWID: &str = "0123456789abcdef";
const DEVICE: DeviceInfo<'_> = DeviceInfo {
    hwid: HWID,
    model: "Pingwin-Mac-YGFOZJ7Y",
    os_version: "27.2.1",
};

#[test]
fn subscription_presets_change_only_the_user_agent() {
    let default = build(Client::KoalaClash, URL, Some(DEVICE), false).unwrap();
    for (client, value) in [
        (Client::KoalaClash, "koala-clash/1.6.1"),
        (
            Client::Happ,
            concat!("Happ/compatible Penguin/", env!("CARGO_PKG_VERSION")),
        ),
        (
            Client::Penguin,
            concat!("penguin/", env!("CARGO_PKG_VERSION")),
        ),
    ] {
        let mut request = build(client, URL, Some(DEVICE), false).unwrap();
        let headers = request.headers_mut();
        assert_eq!(headers["user-agent"], value);
        assert_eq!(headers.get_all("user-agent").iter().count(), 1);
        headers.insert("user-agent", default.headers()["user-agent"].clone());
        assert_eq!(headers, default.headers());
    }
}

#[test]
fn browser_user_agents_identify_the_platform_without_sending_device_data() {
    for (client, platform, browser) in [
        (
            Client::SafariIos,
            "iPhone OS 18_5",
            "Mobile/15E148 Safari/604.1",
        ),
        (
            Client::SafariMacos,
            "Mac OS X 10_15_7",
            "Version/18.5 Safari/605.1.15",
        ),
        (Client::FirefoxWin, "Windows NT 10.0", "Firefox/144.0"),
        (Client::FirefoxLinux, "X11; Linux x86_64", "Firefox/144.0"),
        (
            Client::ChromeWin,
            "Windows NT 10.0",
            "Chrome/144.0.0.0 Safari/537.36",
        ),
        (
            Client::ChromeAndroid,
            "Android 10; K",
            "Chrome/144.0.0.0 Mobile Safari/537.36",
        ),
    ] {
        let request = build(client, URL, None, true).unwrap();
        let headers = request.headers();
        let ua = headers["user-agent"].to_str().unwrap();
        assert!(ua.starts_with("Mozilla/5.0 (") && ua.contains(platform) && ua.ends_with(browser));
        assert_eq!(headers.get_all("user-agent").iter().count(), 1);
        assert!(!headers.contains_key("x-hwid"));
        assert!(!headers.contains_key("cookie"));
        let identified = build(client, URL, Some(DEVICE), true).unwrap();
        assert_eq!(identified.headers()["user-agent"], ua);
        assert_eq!(identified.headers()["cookie"], HWID);
    }
}

#[test]
fn identity_is_optional_sensitive_and_sent_exactly_once() {
    let standard = build(Client::KoalaClash, URL, Some(DEVICE), false).expect("request");
    let headers = standard.headers();
    assert_eq!(headers["user-agent"], "koala-clash/1.6.1");
    assert_eq!(headers["accept"], "application/json, text/plain, */*");
    assert_eq!(headers["x-hwid"], HWID);
    assert!(headers["x-hwid"].is_sensitive());
    assert!(headers.contains_key("x-device-os"));
    assert_eq!(headers["x-device-model"], DEVICE.model);
    assert!(headers["x-device-model"].is_sensitive());
    assert_eq!(headers["x-ver-os"], DEVICE.os_version);
    assert!(!headers.contains_key("cookie"));
    assert!(!format!("{headers:?}").contains(HWID));
    assert!(!format!("{headers:?}").contains(DEVICE.model));
    let cookie = build(Client::KoalaClash, URL, Some(DEVICE), true).expect("cookie");
    assert_eq!(cookie.headers()["cookie"], HWID);
    assert_eq!(cookie.headers()["x-device-model"], DEVICE.model);
    assert!(!cookie.headers().contains_key("x-hwid"));
    let legacy = build(Client::Happ, URL, Some(DEVICE), false).expect("legacy");
    assert_eq!(legacy.headers()["x-device-model"], DEVICE.model);
    assert_eq!(legacy.headers()["x-hwid"], HWID);
    let anonymous = build(Client::Happ, URL, None, true).expect("anonymous");
    assert!(
        anonymous.headers()["user-agent"]
            .as_bytes()
            .starts_with(b"Happ/")
    );
    for name in [
        "x-hwid",
        "x-device-os",
        "x-ver-os",
        "x-device-model",
        "cookie",
    ] {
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
        let err = build(Client::KoalaClash, url, None, false).expect_err("invalid");
        assert!(!format!("{err:?} {err}").contains("secret"));
    }
    for bad in ["too-short", "0123456789\r\nInjected: true", &"1".repeat(65)] {
        let device = DeviceInfo {
            hwid: bad,
            ..DEVICE
        };
        assert!(build(Client::KoalaClash, URL, Some(device), false).is_err());
    }
    for timeout in [0, 61] {
        assert!(matches!(
            fetch(Client::KoalaClash, URL, None, false, timeout, None),
            Err(RemoteError::TimeoutRange)
        ));
    }
}

#[test]
fn routing_header_is_separate_from_server_data() {
    let response = HttpResponse::builder()
        .header("Routing", "happ://routing/off")
        .body(Body::builder().data("ok"))
        .unwrap();
    let result = read(response).unwrap();
    assert_eq!(result.routing.as_deref(), Some("happ://routing/off"));
    assert_eq!(result.body, b"ok");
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

#[test]
fn specific_hwid_denial_takes_precedence_over_the_shared_flag() {
    for status in [200, 403, 502] {
        let response = HttpResponse::builder()
            .status(status)
            .header("x-hwid-active", "true")
            .header("x-hwid-limit", "true")
            .header("x-hwid-not-supported", "true")
            .body(Body::builder().data("dummy profiles"))
            .expect("response");
        assert!(matches!(read(response), Err(RemoteError::DeviceRequired)));
    }
}

#[test]
fn gateway_failure_is_distinct_from_a_device_denial() {
    let response = HttpResponse::builder()
        .status(502)
        .header("x-hwid-active", "true")
        .header("x-hwid-max-devices-reached", "false")
        .header("announce", URL)
        .body(Body::builder().data("secret"))
        .expect("response");
    let Err(error) = read(response) else {
        panic!("expected gateway error");
    };
    let message = error.to_string();
    assert!(message.contains("502") && message.contains("шлюз"));
    assert!(!message.contains("устройств"));
    assert!(!format!("{error:?} {error}").contains("secret"));
}

#[test]
fn koala_device_denial_beats_http_success_and_placeholder_yaml() {
    for prefix in ["", "provider-"] {
        let response = HttpResponse::builder()
            .header("content-type", "text/yaml; charset=utf-8")
            .header("x-hwid-active", "true")
            .header(format!("{prefix}x-hwid-limit"), "true")
            .header(format!("{prefix}x-hwid-max-devices-reached"), "true")
            .body(Body::builder().data("proxies: []"))
            .unwrap();
        assert!(matches!(read(response), Err(RemoteError::DeviceLimit)));
    }
}

#[test]
fn compressed_feeds_are_bounded_after_decoding() {
    use flate2::Compression;
    use flate2::read::{GzEncoder, ZlibEncoder};

    let data = b"proxies: []";
    let compressed = GzEncoder::new(&data[..], Compression::fast());
    let response = HttpResponse::builder()
        .header("content-encoding", "gzip")
        .header("prefix-profile-title", "Test")
        .header("prefix-profile-update-interval", "4")
        .body(Body::builder().reader(compressed))
        .unwrap();
    let feed = read(response).expect("gzip");
    assert_eq!(feed.body, data);
    assert_eq!(feed.title.as_deref(), Some("Test"));
    assert_eq!(feed.interval_hours, Some(4));

    let large = vec![0; MAX_BODY_BYTES + 1];
    let compressed = ZlibEncoder::new(std::io::Cursor::new(large), Compression::fast());
    let response = HttpResponse::builder()
        .header("content-encoding", "deflate")
        .body(Body::builder().reader(compressed))
        .unwrap();
    assert!(matches!(read(response), Err(RemoteError::TooLarge)));
}
