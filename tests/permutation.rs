use dnstwist::Format;
use dnstwist::fuzzer::{Permutation, permutations, sort_permutations};

fn reg(f: &str, d: &str, a: &[&str]) -> Permutation {
    let mut p = Permutation::new(f, d);
    p.dns_a = Some(a.iter().map(|s| s.to_string()).collect());
    p
}

#[test]
fn is_registered_means_any_scanner_field() {
    let mut p = Permutation::new("addition", "a.com");
    assert!(!p.is_registered());
    p.ssdeep = Some(0);
    assert!(p.is_registered());
}

#[test]
fn sort_key_matches_spec() {
    let p = reg("addition", "b.com", &["1.2.3.4"]);
    assert_eq!(p.sort_key(), ("addition", "1.2.3.4b.com".to_string()));
    let mut q = Permutation::new("addition", "b.com");
    q.dns_ns = Some(vec!["ns".into()]);
    assert_eq!(q.sort_key().1, "b.com");
    let u = Permutation::new("addition", "b.com");
    assert_eq!(u.sort_key().1, "b.com");
}

#[test]
fn sorting_is_total_and_stable_across_input_orders() {
    let rows = [
        reg("addition", "z.com", &["1.1.1.1"]),
        Permutation::new("addition", "m.com"),
        Permutation::new("addition", "a.com"),
    ];
    let idx = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let mut outs = vec![];
    for o in idx {
        let mut v: Vec<_> = o.iter().map(|&i| rows[i].clone()).collect();
        sort_permutations(&mut v);
        outs.push(v);
    }
    for o in &outs[1..] {
        assert_eq!(o, &outs[0]);
    }
}

#[test]
fn permutations_filters_and_cuts() {
    let rows = vec![
        {
            let mut p = reg("b", "r.com", &["2.2.2.2", "1.1.1.1"]);
            p.dns_ns = Some(vec!["n1".into(), "n2".into()]);
            p.dns_aaaa = Some(vec!["::1".into(), "::2".into()]);
            p.dns_mx = Some(vec!["m1".into(), "m2".into()]);
            p
        },
        Permutation::new("a", "u.com"),
    ];
    let r = permutations(&rows, true, false, true, false);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].dns_a.as_ref().unwrap().len(), 2);
    let u = permutations(&rows, false, true, true, false);
    assert_eq!(u.len(), 1);
    assert_eq!(u[0].domain, "u.com");
    assert_eq!(permutations(&rows, true, true, true, false).len(), 2);
    assert_eq!(permutations(&rows, false, false, true, false).len(), 2);
    let c = permutations(&rows, false, false, false, false);
    assert_eq!(c[0].domain, "u.com");
    let reg = &c[1];
    assert_eq!(reg.dns_a.as_ref().unwrap().len(), 1);
    assert_eq!(reg.dns_ns.as_ref().unwrap().len(), 1);
    assert_eq!(reg.dns_aaaa.as_ref().unwrap().len(), 1);
    assert_eq!(reg.dns_mx.as_ref().unwrap().len(), 1);
    let uni = permutations(
        &[Permutation::new("a", "xn--mnchen-3ya.de")],
        false,
        false,
        true,
        true,
    );
    assert_eq!(uni[0].domain, "münchen.de");
}

#[test]
fn star_original_sorts_first() {
    let mut v = [
        Permutation::new("addition", "a.com"),
        Permutation::new("*original", "z.com"),
    ];
    sort_permutations(&mut v);
    assert_eq!(v[0].fuzzer, "*original");
}

/// `sort_permutations` and `Format::list` against the reference: a stable
/// sort on an owned copy of `Permutation::sort_key`. Random row sets cover
/// registered rows with and without an A record, an empty `dns_a`,
/// duplicate keys and odd fuzzer names.
#[test]
fn display_sort_matches_cached_key_stable_sort() {
    let fuzz = [
        "homoglyph",
        "addition",
        "*original",
        "zz",
        "",
        "tld-swap",
        "\u{3a9}",
        "addition ",
    ];
    let doms = [
        "a.com",
        "b.com",
        "xn--a-1ga.com",
        "a.com",
        "",
        "\u{e9}.com",
        "1.2.3.4",
    ];
    let ips = ["1.2.3.4", "10.0.0.1", "", "9.9.9.9"];
    let mut x: u64 = 0x1234_5678_9abc_def1;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..5_000 {
        let n = (next() % 40) as usize;
        let rows: Vec<Permutation> = (0..n)
            .map(|i| {
                let suffix = if next() % 3 == 0 {
                    i.to_string()
                } else {
                    String::new()
                };
                let dom = format!("{}{suffix}", doms[(next() % 7) as usize]);
                let mut p = Permutation::new(fuzz[(next() % 8) as usize], &dom);
                match next() % 4 {
                    0 => p.dns_a = Some(vec![ips[(next() % 4) as usize].to_string()]),
                    1 => p.dns_a = Some(vec![]),
                    2 => p.dns_ns = Some(vec!["ns".into()]),
                    _ => {}
                }
                // An identity tag, so equal keys show their relative order.
                p.banner_http = Some(i.to_string());
                p
            })
            .collect();
        let mut want = rows.clone();
        want.sort_by_cached_key(|p| {
            let (f, s) = p.sort_key();
            (f.to_string(), s)
        });
        let mut got = rows.clone();
        sort_permutations(&mut got);
        assert_eq!(got, want);
        let list_want: Vec<&str> = want.iter().map(|p| p.domain.as_str()).collect();
        assert_eq!(Format::new(&rows).list(), list_want.join("\n"));
    }
}
