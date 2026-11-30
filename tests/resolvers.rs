//! Which resolvers a scan queries (deviation 25, Plan 4 Task P5): the
//! public Cloudflare and Google resolvers by default, the system's with
//! `--nameservers system` (`Resolvers::System`), or a given list. Nothing
//! here sends a packet: the resolvers are built, never queried, and the
//! IPv6 route check is replaced by the `public_ipv6` test hook.

use dnstwist::cli::args::{Parsed, parse};
use dnstwist::cli::options_from_args;
use dnstwist::testing::{NsAddr, ScanError, scan_resolver};
use dnstwist::{Options, Resolvers, ScanOptions, validate_pre_output};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

fn udp(addrs: &[&str]) -> Vec<NsAddr> {
    addrs
        .iter()
        .map(|a| NsAddr::Udp(a.parse::<SocketAddr>().unwrap()))
        .collect()
}

const PUBLIC_V4: [&str; 4] = ["1.1.1.1:53", "1.0.0.1:53", "8.8.8.8:53", "8.8.4.4:53"];
const PUBLIC_V6: [&str; 4] = [
    "[2606:4700:4700::1111]:53",
    "[2606:4700:4700::1001]:53",
    "[2001:4860:4860::8888]:53",
    "[2001:4860:4860::8844]:53",
];

fn with_ipv6(resolvers: Resolvers, ipv6: bool) -> ScanOptions {
    let mut o = ScanOptions::default();
    o.resolvers = resolvers;
    o.test_hooks.public_ipv6 = Some(ipv6);
    o
}

/// A resolv.conf in the temp directory, removed on drop.
struct TempConf(PathBuf);

impl TempConf {
    fn new(name: &str, text: &str) -> TempConf {
        let path = std::env::temp_dir().join(format!(
            "dnstwist-resolvers-{}-{name}.conf",
            std::process::id()
        ));
        std::fs::write(&path, text).unwrap();
        TempConf(path)
    }
}

impl Drop for TempConf {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn default_is_public() {
    assert_eq!(ScanOptions::default().resolvers, Resolvers::Public);
    assert_eq!(ScanOptions::from_env().resolvers, Resolvers::Public);
    assert_eq!(Options::new("x.com").scan.resolvers, Resolvers::Public);
}

#[test]
fn public_is_cloudflare_and_google_ipv4_without_an_ipv6_route() {
    let r = scan_resolver(&with_ipv6(Resolvers::Public, false)).unwrap();
    assert_eq!(r.nameservers, udp(&PUBLIC_V4));
}

#[test]
fn public_adds_their_ipv6_addresses_with_an_ipv6_route() {
    let r = scan_resolver(&with_ipv6(Resolvers::Public, true)).unwrap();
    let want: Vec<&str> = PUBLIC_V4.iter().chain(&PUBLIC_V6).copied().collect();
    assert_eq!(r.nameservers, udp(&want));
}

#[test]
fn public_keeps_upstream_resolver_settings() {
    // The same timeouts and rotate as any other resolver.
    let mut o = with_ipv6(Resolvers::Public, false);
    o.tunables.dns_timeout = 1.5;
    o.tunables.dns_retries = 3;
    let r = scan_resolver(&o).unwrap();
    assert_eq!(r.timeout, std::time::Duration::from_secs_f64(1.5));
    assert_eq!(r.lifetime, std::time::Duration::from_secs_f64(4.5));
    assert!(r.rotate);
}

#[test]
fn custom_lists_are_used_as_given() {
    let r = scan_resolver(&with_ipv6(
        Resolvers::Custom(vec!["192.0.2.53".into(), "2001:db8::53".into()]),
        true,
    ))
    .unwrap();
    assert_eq!(r.nameservers, udp(&["192.0.2.53:53", "[2001:db8::53]:53"]));
    assert_eq!(
        scan_resolver(&with_ipv6(
            Resolvers::Custom(vec!["192.0.2.53".into(), "not-an-ip".into()]),
            false
        ))
        .err(),
        Some(ScanError::InvalidNameserver("not-an-ip".into()))
    );
    // An empty list gives no resolvers (deviation 18), not the default.
    assert_eq!(
        scan_resolver(&with_ipv6(Resolvers::Custom(Vec::new()), false)).err(),
        Some(ScanError::NoResolvers)
    );
}

#[test]
fn system_reads_resolv_conf_and_fails_without_nameservers() {
    let conf = TempConf::new("ok", "nameserver 192.0.2.1\nnameserver 192.0.2.2\n");
    let mut o = with_ipv6(Resolvers::System, true);
    o.test_hooks.resolv_conf = Some(conf.0.clone());
    let r = scan_resolver(&o).unwrap();
    assert_eq!(r.nameservers, udp(&["192.0.2.1:53", "192.0.2.2:53"]));

    // Deviation 18 applies to the system's resolvers only.
    let empty = TempConf::new("empty", "search example.com\n");
    o.test_hooks.resolv_conf = Some(empty.0.clone());
    assert_eq!(scan_resolver(&o).err(), Some(ScanError::NoResolvers));
    // The default never reads resolv.conf, so an empty one does not matter.
    o.resolvers = Resolvers::Public;
    assert_eq!(
        scan_resolver(&o).unwrap().nameservers,
        udp(&PUBLIC_V4
            .iter()
            .chain(&PUBLIC_V6)
            .copied()
            .collect::<Vec<_>>())
    );
}

#[test]
fn the_dns_servers_hook_overrides_every_choice() {
    for resolvers in [
        Resolvers::Public,
        Resolvers::System,
        Resolvers::Custom(vec!["192.0.2.53".into()]),
    ] {
        let mut o = with_ipv6(resolvers, true);
        o.test_hooks.dns_servers = vec!["127.0.0.1:5353".parse().unwrap()];
        assert_eq!(
            scan_resolver(&o).unwrap().nameservers,
            udp(&["127.0.0.1:5353"])
        );
    }
}

fn cli(args: &[&str]) -> Options {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let Ok(Parsed::Args(a)) = parse(&args, 4, "ua") else {
        panic!("{args:?}");
    };
    options_from_args(&a, &HashMap::new())
}

#[test]
fn cli_nameservers_select_the_resolvers() {
    assert_eq!(cli(&["x.com"]).scan.resolvers, Resolvers::Public);
    // Upstream treats an empty list as not given.
    assert_eq!(
        cli(&["--nameservers", "", "x.com"]).scan.resolvers,
        Resolvers::Public
    );
    assert_eq!(
        cli(&["--nameservers", "system", "x.com"]).scan.resolvers,
        Resolvers::System
    );
    assert_eq!(
        cli(&["--nameservers", "1.1.1.1,::1", "x.com"])
            .scan
            .resolvers,
        Resolvers::Custom(vec!["1.1.1.1".into(), "::1".into()])
    );
    // --strict-parity does not switch back to the system's resolvers
    // (user decision U-D1).
    assert_eq!(
        cli(&["--strict-parity", "x.com"]).scan.resolvers,
        Resolvers::Public
    );
}

#[test]
fn system_is_a_keyword_only_on_its_own() {
    for (given, bad) in [
        ("system,1.1.1.1", "system"),
        ("1.1.1.1,system", "system"),
        ("System", "System"),
        (" system", " system"),
    ] {
        let o = cli(&["--nameservers", given, "x.com"]);
        assert_eq!(
            validate_pre_output(&o).unwrap_err().to_string(),
            format!("invalid nameserver: {bad}"),
            "{given:?}"
        );
    }
    assert!(validate_pre_output(&cli(&["--nameservers", "system", "x.com"])).is_ok());
}

#[test]
fn library_custom_lists_are_validated_as_the_cli_validates_them() {
    let mut o = Options::new("example.test");
    o.scan.resolvers = Resolvers::Custom(vec!["1.2.3.4".into(), "::1".into(), "bad".into()]);
    assert_eq!(
        validate_pre_output(&o).unwrap_err().to_string(),
        "invalid nameserver: bad"
    );
    o.scan.resolvers = Resolvers::System;
    assert!(validate_pre_output(&o).is_ok());
}
