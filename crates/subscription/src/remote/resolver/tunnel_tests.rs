use super::*;

struct TestDns(Vec<IpAddr>);

impl TunnelDns for TestDns {
    fn is_fake(&self, ip: IpAddr) -> bool {
        matches!(ip, IpAddr::V4(v4) if v4.octets()[..2] == [198, 18])
    }

    fn lookup(&self, host: &str, timeout: Duration) -> Vec<IpAddr> {
        assert_eq!(host, "sub.example.net");
        assert_eq!(timeout, Duration::from_secs(3));
        self.0.clone()
    }
}

fn resolve(system: &[&str], upstream: &[&str]) -> Result<ResolvedSocketAddrs, RemoteError> {
    let ips = upstream.iter().map(|ip| ip.parse().unwrap()).collect();
    let dns = PublicResolver(Some(Arc::new(TestDns(ips))));
    let mut addresses = dns.empty();
    for ip in system {
        addresses.push(SocketAddr::new(ip.parse().unwrap(), 8443));
    }
    let uri = "https://sub.example.net:8443/secret?token=hidden"
        .parse()
        .unwrap();
    dns.checked(&uri, addresses, Duration::from_secs(3))
}

#[test]
fn replaces_only_fake_answers_and_preserves_the_original_port() {
    let got = resolve(&["198.18.0.27"], &["1.1.1.1", "2606:4700:4700::1111"]).unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0], "1.1.1.1:8443".parse().unwrap());
    assert_eq!(got[1], "[2606:4700:4700::1111]:8443".parse().unwrap());
    let plain = resolve(&["8.8.8.8"], &[]).unwrap();
    assert_eq!(plain[0], "8.8.8.8:8443".parse().unwrap());
    assert_eq!(
        resolve(&["198.18.0.27"], &["1.1.1.1"; 80]).unwrap().len(),
        16
    );
}

#[test]
fn rejects_private_mixed_and_repeated_fake_answers() {
    for ip in ["127.0.0.1", "10.1.2.3", "::ffff:169.254.169.254", "fd00::1"] {
        assert!(matches!(
            resolve(&[ip], &["1.1.1.1"]),
            Err(RemoteError::NonPublic)
        ));
        assert!(matches!(
            resolve(&["198.18.0.27"], &["1.1.1.1", ip]),
            Err(RemoteError::NonPublic)
        ));
    }
    assert!(matches!(
        resolve(&["198.18.0.27", "127.0.0.1"], &["1.1.1.1"]),
        Err(RemoteError::NonPublic)
    ));
    assert!(matches!(
        resolve(&["198.18.0.27"], &["198.18.0.28"]),
        Err(RemoteError::NonPublic)
    ));
    assert!(matches!(
        resolve(&["198.18.0.27"], &[]),
        Err(RemoteError::FakeIp)
    ));
}

#[test]
fn no_lookup_after_deadline_or_for_an_ip_literal() {
    let dns = PublicResolver(Some(Arc::new(TestDns(Vec::new()))));
    let fake = || {
        let mut addresses = dns.empty();
        addresses.push("198.18.0.27:443".parse().unwrap());
        addresses
    };
    let uri = "https://sub.example.net/secret".parse().unwrap();
    assert!(matches!(
        dns.checked(&uri, fake(), Duration::ZERO),
        Err(RemoteError::Timeout)
    ));
    let literal = "https://198.18.0.27/secret".parse().unwrap();
    assert!(matches!(
        dns.checked(&literal, fake(), Duration::from_secs(3)),
        Err(RemoteError::NonPublic)
    ));
}
