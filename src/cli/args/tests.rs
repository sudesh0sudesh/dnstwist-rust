//! Unit tests for the argparse port: textwrap chunking, Python `int` and
//! `repr`, accepted option forms and argparse's error messages.

use super::*;

fn p(args: &[&str]) -> Result<Parsed, String> {
    let v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    parse(&v, 16, "ua")
}

fn args(a: &[&str]) -> Args {
    match p(a) {
        Ok(Parsed::Args(a)) => *a,
        other => panic!("{other:?}"),
    }
}

#[test]
fn textwrap_chunks() {
    assert_eq!(
        tw_split("Look, goof-ball -- use the -b option!"),
        [
            "Look,", " ", "goof-", "ball", " ", "--", " ", "use", " ", "the", " ", "-b", " ",
            "option!"
        ]
    );
    assert_eq!(tw_split("User-Agent"), ["User-", "Agent"]);
    assert_eq!(tw_split("a-b-c-d"), ["a-b-", "c-d"]);
    assert_eq!(tw_split("x--y"), ["x", "--", "y"]);
}

#[test]
fn textwrap_long_words() {
    assert_eq!(tw_wrap("abcdefghij", 4), ["abcd", "efgh", "ij"]);
    // Values from Python 3.12 `textwrap.wrap`.
    assert_eq!(tw_wrap("ab-cdefgh xy", 5), ["ab-cd", "efgh", "xy"]);
    assert_eq!(tw_wrap("a1-defghijkl", 6), ["a1-", "defghi", "jkl"]);
    assert_eq!(tw_wrap("--abcdefgh", 5), ["--abc", "defgh"]);
    assert_eq!(tw_wrap("x abcdefgh", 4), ["x ab", "cdef", "gh"]);
    assert_eq!(tw_wrap("a b", 1), ["a", "b"]);
}

#[test]
fn python_int_and_repr() {
    assert_eq!(py_int(" 1_0 "), Some(10));
    assert_eq!(py_int("+7"), Some(7));
    assert_eq!(py_int("-0"), Some(0));
    assert_eq!(py_int("99999999999999999999999"), Some(i64::MAX));
    assert_eq!(py_int("-99999999999999999999999"), Some(i64::MIN));
    for bad in ["", "_1", "1_", "1__0", "0x1", "- 1", "1.0", "abc"] {
        assert_eq!(py_int(bad), None, "{bad}");
    }
    assert_eq!(py_repr("abc"), "'abc'");
    assert_eq!(py_repr("a'b"), "\"a'b\"");
    assert_eq!(py_repr("a'\"b"), "'a\\'\"b'");
    assert_eq!(py_repr("\t\x01\u{200b}é\\"), "'\\t\\x01\\u200bé\\\\'");
}

#[test]
fn parses_argparse_forms() {
    let a = args(&["-rb", "-t5", "--form=list", "--reg", "x.com"]);
    assert!(a.registered && a.banners);
    assert_eq!(
        (a.threads, a.format.as_str(), a.domain.as_str()),
        (5, "list", "x.com")
    );
    let a = args(&["-f=list", "--lsh", "--", "-x"]);
    assert_eq!(
        (a.format.as_str(), a.lsh.as_deref()),
        ("list", Some("ssdeep"))
    );
    assert_eq!(a.domain, "-x");
    let a = args(&["-rt=7", "-1"]);
    assert_eq!((a.threads, a.domain.as_str()), (7, "-1"));
    assert_eq!(p(&["--vers", "-t", "x"]), Ok(Parsed::Version));
}

#[test]
fn argparse_errors() {
    let e = |a: &[&str]| p(a).unwrap_err();
    assert_eq!(
        e(&["--ls", "x"]),
        "ambiguous option: --ls could match --lsh, --lsh-url"
    );
    assert_eq!(
        e(&["-rb=x", "x"]),
        "argument -b/--banners: ignored explicit argument 'x'"
    );
    assert_eq!(
        e(&["--all=", "x"]),
        "argument -a/--all: ignored explicit argument ''"
    );
    assert_eq!(
        e(&["-r-b", "x"]),
        "argument -r/--registered: ignored explicit argument '-b'"
    );
    assert_eq!(e(&["-rx", "x"]), "unrecognized arguments: -x");
    assert_eq!(e(&["x", "y"]), "unrecognized arguments: y");
    assert_eq!(
        e(&["-f", "--", "list"]),
        "argument -f/--format: expected one argument"
    );
    assert_eq!(
        e(&["-f", "list"]),
        "the following arguments are required: domain"
    );
    assert_eq!(
        e(&["--lsh", "x.com"]),
        "argument --lsh: invalid choice: 'x.com' (choose from ssdeep, tlsh)"
    );
    assert!(e(&["--=x", "a"]).ends_with("--useragent, --version"));
}
