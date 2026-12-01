//! Unit tests for the health layer's probes: the second try of each probe
//! question and which check can report a SERVFAIL cause.

use super::*;
use crate::scanner::dns::transport::NsAddr;
use hickory_proto::op::{Message, OpCode, ResponseCode};
use std::sync::mpsc;

/// One step of a scripted probe: the reply to the next exchange.
#[derive(Clone, Copy)]
enum Step {
    Lost,
    Rcode(ResponseCode),
}

/// A health layer over one nameserver whose exchanges follow `script`
/// (then time out), and the number of exchanges made.
fn scripted(script: Vec<Step>) -> (Arc<Health>, Arc<Mutex<usize>>) {
    let asked = Arc::new(Mutex::new(0usize));
    let count = asked.clone();
    let mut resolver =
        Resolver::with_nameservers(vec![NsAddr::Udp("127.0.0.1:9".parse().unwrap())]);
    resolver.set_exchange(Arc::new(move |_, query: &Message, _, _, _| {
        let mut n = count.lock().unwrap();
        let step = script.get(*n).copied().unwrap_or(Step::Lost);
        *n += 1;
        match step {
            Step::Lost => Err(TransportError::Timeout),
            Step::Rcode(rcode) => {
                let mut reply = Message::response(query.metadata.id, OpCode::Query);
                reply.add_query(query.queries[0].clone());
                reply.metadata.response_code = rcode;
                Ok(reply)
            }
        }
    }));
    let cfg = HealthConfig {
        resolver,
        tld: "test".into(),
        unit: Duration::from_millis(50),
        budget: Duration::from_secs(60),
        log: None,
    };
    let snapshot: Arc<[Permutation]> = vec![Permutation::new("addition", "a.test")].into();
    let (tx, _rx) = mpsc::channel();
    let health = Health::new(cfg, snapshot, vec![0].into(), CancelToken::new(), tx);
    (Arc::new(health), asked)
}

#[test]
fn each_probe_question_gets_a_second_try() {
    use ResponseCode::{NXDomain, NoError, Refused, ServFail};
    use Step::{Lost, Rcode};
    let cases = [
        // A lost `. NS`, then a reply: alive; the recursion check passes.
        (
            vec![Lost, Rcode(NoError), Rcode(NXDomain)],
            ProbeVerdict::Pass,
            3,
        ),
        // A lost recursion question, then NOERROR.
        (
            vec![Rcode(NoError), Lost, Rcode(NoError)],
            ProbeVerdict::Pass,
            3,
        ),
        // Nothing answers: two tries of `. NS`, no recursion check.
        (vec![], ProbeVerdict::Fail, 2),
        // Alive but refusing to recurse, twice.
        (
            vec![Rcode(NoError), Rcode(ServFail), Rcode(Refused)],
            ProbeVerdict::RecursionRefused,
            3,
        ),
        // A refusal, then a lost retry: no reply refused the second time.
        (vec![Rcode(NoError), Rcode(ServFail)], ProbeVerdict::Fail, 3),
    ];
    for (script, want, exchanges) in cases {
        let (health, asked) = scripted(script);
        assert_eq!(health.probe(0, Kind::Full), Some(want));
        assert_eq!(*asked.lock().unwrap(), exchanges);
    }
    // The SERVFAIL check asks only the recursion question.
    let (health, asked) = scripted(vec![Rcode(ServFail), Rcode(ServFail)]);
    assert_eq!(
        health.probe(0, Kind::Recursion),
        Some(ProbeVerdict::RecursionRefused)
    );
    assert_eq!(*asked.lock().unwrap(), 2);
}

#[test]
fn servfail_cause_only_from_the_recursion_check() {
    let cases = [
        // A Suspect resolver's full probe times out, though a SERVFAIL
        // run joined it: a plain outage.
        (Kind::Full, ProbeVerdict::Fail, false),
        // Its recursion step got only refusals.
        (Kind::Full, ProbeVerdict::RecursionRefused, true),
        // The check a `!ServFail` run asked for failed.
        (Kind::Recursion, ProbeVerdict::Fail, true),
        (Kind::Recursion, ProbeVerdict::RecursionRefused, true),
    ];
    for (kind, verdict, servfail) in cases {
        let (health, _) = scripted(vec![]);
        // No re-probe thread: the test applies the verdict by hand.
        health.stop.cancel();
        let mut st = health.lock();
        st.res[0].phase = Phase::Suspect;
        st.checks.insert(
            0,
            ServfailCheck {
                outstanding: 1,
                failed: false,
            },
        );
        st.res[0].job = Some(Job {
            kind,
            due: Instant::now(),
            running: true,
            servfail_runs: vec![0],
        });
        health.apply(&mut st, 0, kind, verdict);
        assert_eq!(st.res[0].phase, Phase::Down);
        assert!(st.checks[&0].failed, "the run's rows are re-queued");
        drop(st);
        assert_eq!(health.outcome(), (false, servfail), "{kind:?} {verdict:?}");
    }
}

/// A row the health layer gives up on loses every DNS field, the extra
/// records (deviation 36) included, even when the extras had run.
#[test]
fn not_scanned_clears_the_extra_fields() {
    let mut row = Permutation::new("addition", "a.test");
    row.dns_a = Some(vec!["192.0.2.1".to_string()]);
    row.dns_spf = Some(vec!["v=spf1 -all".to_string()]);
    row.dns_dmarc = Some(vec!["v=DMARC1; p=none".to_string()]);
    row.dns_caa = Some(vec!["0 issue \"ca.test\"".to_string()]);
    let cleared = not_scanned(&row);
    assert_eq!(cleared.dns_status, Some(DnsStatus::NotScanned));
    assert_eq!(
        (
            &cleared.dns_a,
            &cleared.dns_spf,
            &cleared.dns_dmarc,
            &cleared.dns_caa
        ),
        (&None, &None, &None, &None)
    );
    assert_eq!(
        (cleared.fuzzer.as_str(), cleared.domain.as_str()),
        ("addition", "a.test")
    );
}
