//! Unit tests for the `urlopen` exchange's parts against CPython 3.12.16:
//! error kinds, URL and proxy splitting, host:port parsing and header
//! checks.

use super::*;

// Expected values below come from CPython 3.12.16.

#[test]
fn kinds_follow_the_cause() {
    use FetchErrorKind as K;
    let cases = [
        (
            FetchError::Http {
                code: 404,
                msg: "Not Found".into(),
            },
            K::HttpStatus(404),
        ),
        (FetchError::Url("timed out".into()), K::Timeout),
        (FetchError::Raw("timed out".into()), K::Timeout),
        (
            FetchError::Url("[Errno 61] Connection refused".into()),
            K::Connect,
        ),
        (
            FetchError::Url("[Errno 8] nodename nor servname provided, or not known".into()),
            K::Connect,
        ),
        (
            FetchError::Url("Tunnel connection failed: 407 Proxy Authentication Required".into()),
            K::Connect,
        ),
        (
            FetchError::Raw("[Errno 54] Connection reset by peer".into()),
            K::Connect,
        ),
        (
            FetchError::Url("unknown url type: socks5".into()),
            K::Protocol,
        ),
        (FetchError::Url("ftp not supported".into()), K::Protocol),
        (
            FetchError::Raw("Remote end closed connection without response".into()),
            K::Protocol,
        ),
        (
            FetchError::Raw("IncompleteRead(3 bytes read, 7 more expected)".into()),
            K::Protocol,
        ),
        (
            FetchError::Tls("invalid peer certificate: UnknownIssuer".into()),
            K::Tls,
        ),
        (
            FetchError::Decode("Not a gzipped file (b'xx')".into()),
            K::Decode,
        ),
        (FetchError::TooLarge, K::TooLarge),
        (FetchError::Cancelled, K::Cancelled),
    ];
    for (e, want) in cases {
        assert_eq!(e.kind(), want, "{e}");
    }
    // The new variants display as before.
    assert_eq!(
        FetchError::Tls("invalid dns name".into()).to_string(),
        "<urlopen error invalid dns name>"
    );
    assert_eq!(
        FetchError::Decode("CRC check failed".into()).to_string(),
        "CRC check failed"
    );
    assert_eq!(
        super::super::gzip::decompress(b"xx", 100, &CancelToken::new())
            .unwrap_err()
            .kind(),
        K::Decode
    );
}

#[test]
fn hostport_like_http_client() {
    let hp = |h: &str| get_hostport(h, 80).map_err(|e| e.to_string());
    let ok = |h: &str, p: i64| Ok((h.to_string(), p));
    assert_eq!(hp("a:+80"), ok("a", 80));
    assert_eq!(hp("a:"), ok("a", 80));
    assert_eq!(hp("[::1]:8080"), ok("::1", 8080));
    assert_eq!(hp("[::1]"), ok("::1", 80));
    assert_eq!(hp("a: 81 "), ok("a", 81));
    assert_eq!(hp("a:1_0"), ok("a", 10));
    assert_eq!(hp("[::1"), ok("[:", 1));
    assert_eq!(hp("a]:5"), ok("a]", 5));
    assert_eq!(hp("a:b"), Err("nonnumeric port: 'b'".to_string()));
    assert_eq!(
        hp("user:pass@h"),
        Err("nonnumeric port: 'pass@h'".to_string())
    );
}

#[test]
fn header_names_like_python_str_methods() {
    assert_eq!(capitalize("user-agent"), "User-agent");
    assert_eq!(capitalize("ÉTÉ-éte"), "Été-éte");
    assert_eq!(title("User-agent"), "User-Agent");
    assert_eq!(title("x-ONE_two"), "X-One_Two");
    let mut d = Vec::new();
    dict_set(&mut d, "A", "1");
    dict_set(&mut d, "B", "2");
    dict_set(&mut d, "A", "3");
    assert_eq!(d, [("A".into(), "3".into()), ("B".into(), "2".into())]);
}

#[test]
fn url_splitting_like_urllib() {
    assert_eq!(unquote("a%41%e9%C3%A9%zz%"), "aA\u{fffd}é%zz%");
    assert_eq!(unquote("é%41"), "éA");
    assert_eq!(unquote("%f0%9f%98%80%f0%9f"), "😀\u{fffd}");
    assert_eq!(split_type("HTTP://x"), (Some("http".into()), "//x"));
    assert_eq!(split_type("/a:b"), (None, "/a:b"));
    assert_eq!(split_type("1:2"), (Some("1".into()), "2"));
    assert_eq!(split_type(":x"), (None, ":x"));
    assert_eq!(split_host("//h?q"), (Some("h"), "/?q".into()));
    assert_eq!(split_host("//h"), (Some("h"), String::new()));
    assert_eq!(split_host("/x"), (None, "/x".into()));
    assert_eq!(split_host("//u@h:1/p#f"), (Some("u@h:1"), "/p#f".into()));
    let r = Request::new("  <URL: http://x/a#b#c > ").unwrap();
    assert_eq!(
        (
            r.full_url().as_str(),
            r.selector.as_str(),
            r.fragment.as_deref()
        ),
        ("http://x/a#b#c", "/a#b", Some("c"))
    );
    assert_eq!(
        Request::new("nourl").err().unwrap().to_string(),
        "unknown url type: 'nourl'"
    );
}

#[test]
fn proxy_urls_like_parse_proxy() {
    let p = |s: &str| {
        parse_proxy(s).map_err(|e| e.to_string()).map(|p| {
            (
                p.scheme.unwrap_or_default(),
                p.user.unwrap_or_else(|| "-".into()),
                p.password.unwrap_or_else(|| "-".into()),
                p.hostport,
            )
        })
    };
    let ok = |a: &str, b: &str, c: &str, d: &str| {
        Ok((a.to_string(), b.to_string(), c.to_string(), d.to_string()))
    };
    assert_eq!(p("http://u:p@h:1/x"), ok("http", "u", "p", "h:1"));
    assert_eq!(p("h:1"), ok("", "-", "-", "h:1"));
    assert_eq!(p("socks5://h"), ok("socks5", "-", "-", "h"));
    assert_eq!(p("http://a@b@h/"), ok("http", "a@b", "-", "h"));
    assert_eq!(p("http://u:@h"), ok("http", "u", "", "h"));
    assert_eq!(
        p("http:/h"),
        Err("proxy URL with no authority: 'http:/h'".to_string())
    );
    // the credentials never reach the error text (deviation 22)
    assert_eq!(
        p("http:/u:s3cret@h"),
        Err("proxy URL with no authority: '***'".to_string())
    );
    assert_eq!(
        format!("{:?}", parse_proxy("http://u:s3cret@h:1").unwrap()),
        "ProxyParts { scheme: Some(\"http\"), user: Some(\"***\"), \
         password: Some(\"***\"), hostport: \"h:1\" }"
    );
    assert_eq!(base64(b"u:p"), "dTpw");
    assert_eq!(base64(b"uA:p@ss"), "dUE6cEBzcw==");
    assert_eq!(base64(b"ab"), "YWI=");
    assert_eq!(base64(b""), "");
}

#[test]
fn header_lines_are_checked_like_putheader() {
    assert_eq!(header_line("X-A", "v\r\n w").unwrap(), b"X-A: v\r\n w");
    let err = |n: &str, v: &str| header_line(n, v).unwrap_err().to_string();
    assert_eq!(err("X-A", "a\nb"), "Invalid header value b'a\\nb'");
    assert_eq!(err("X-A", "a\rb"), "Invalid header value b'a\\rb'");
    assert_eq!(err(" X", "v"), "Invalid header name b' X'");
    assert_eq!(err("X:Y", "v"), "Invalid header name b'X:Y'");
    assert_eq!(
        err("X-A", "a\u{101}"),
        "'latin-1' codec can't encode character '\\u0101' in position 1: ordinal not in range(256)"
    );
    assert_eq!(header_line("X-A", "\u{e9}").unwrap(), b"X-A: \xe9");
}
