use crate::{
    Result,
    input::bounded,
    name::Name,
    store::{Pending, Period, Receipt, Store},
};
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CHALLENGE_TTL: u64 = 15 * 60;
pub(crate) const RECEIPT_TTL: u64 = 30 * 24 * 60 * 60;
const DNS_LIMIT: usize = 64 * 1024;
const PREFIX: &str = "_dnstwist-rust.";
const TOKEN_PREFIX: &str = "dnstwist-rust=";

#[derive(Serialize)]
pub(crate) struct Challenge {
    pub(crate) owner: String,
    pub(crate) token: String,
    pub(crate) expires_at: u64,
}

pub(crate) fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is before the Unix epoch")?
        .as_secs())
}

pub(crate) fn begin(store: &Store, name: Name, now: u64) -> Result<Challenge> {
    let owner = owner(&name)?;
    let period = Period::new(now, CHALLENGE_TTL)?;
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|_| "operating system randomness unavailable")?;
    let mut token = String::from(TOKEN_PREFIX);
    for byte in nonce {
        write!(token, "{byte:02x}").expect("writing to a String cannot fail");
    }
    let pending = Pending {
        token: token.clone(),
        period,
    };
    let expires_at = pending.period.expires_at;

    store.update(|state| {
        state.prune_expired(now);
        state
            .entries
            .entry(name.as_str().to_owned())
            .or_default()
            .challenge = Some(pending);
        Ok(())
    })?;
    Ok(Challenge {
        owner,
        token,
        expires_at,
    })
}

pub(crate) trait TxtResolver {
    fn lookup(&self, owner: &str) -> Result<Vec<u8>>;
}

pub(crate) struct GoogleDns;

impl TxtResolver for GoogleDns {
    fn lookup(&self, owner: &str) -> Result<Vec<u8>> {
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(5)))
            .build()
            .new_agent();
        let mut response = agent
            .get("https://dns.google/resolve")
            .query("name", format!("{owner}."))
            .query("type", "TXT")
            .call()
            .map_err(|_| "DNS verification lookup failed")?;
        if response.status().as_u16() != 200 {
            return Err("DNS verification lookup failed".into());
        }
        bounded(response.body_mut().as_reader(), DNS_LIMIT, "DNS response")
    }
}

pub(crate) fn verify(
    store: &Store,
    name: Name,
    resolver: &impl TxtResolver,
    clock: impl Fn() -> Result<u64>,
) -> Result<Receipt> {
    let owner = owner(&name)?;
    let pending = store.read(|state| {
        let now = clock()?;
        let pending = state
            .entries
            .get(name.as_str())
            .and_then(|entry| entry.challenge.as_ref())
            .filter(|pending| pending.period.valid_at(now, CHALLENGE_TTL))
            .ok_or("scope has no active challenge; run scope begin")?;
        if !valid_token(&pending.token) {
            return Err("scope state contains an invalid challenge".into());
        }
        Ok(pending.clone())
    })?;
    let body = resolver.lookup(&owner)?;
    if !matches_answer(&body, &owner, &pending.token)? {
        return Err("verification TXT did not match the active challenge".into());
    }
    store.update(|state| {
        let now = clock()?;
        state.prune_expired(now);
        let entry = state
            .entries
            .get_mut(name.as_str())
            .ok_or("challenge changed or expired")?;
        if entry.challenge.as_ref() != Some(&pending)
            || !pending.period.valid_at(now, CHALLENGE_TTL)
        {
            return Err("challenge changed or expired".into());
        }
        let period = Period::new(now, RECEIPT_TTL)?;
        entry.receipt = Some(period.clone());
        entry.challenge = None;
        Ok(Receipt::from_successful_verification(name.clone(), period))
    })
}

fn valid_token(token: &str) -> bool {
    token.strip_prefix(TOKEN_PREFIX).is_some_and(|nonce| {
        nonce.len() == 64
            && nonce
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn owner(name: &Name) -> Result<String> {
    let owner = format!("{PREFIX}{}", name.as_str());
    if owner.len() > 253 {
        return Err("scope is too long for its verification DNS owner".into());
    }
    Ok(owner)
}

#[derive(Deserialize)]
struct DnsResponse {
    #[serde(rename = "Status")]
    status: u16,
    #[serde(rename = "TC")]
    truncated: bool,
    #[serde(rename = "Answer", default)]
    answers: Vec<Answer>,
}

#[derive(Deserialize)]
struct Answer {
    name: String,
    #[serde(rename = "type")]
    kind: u16,
    data: String,
}

fn matches_answer(body: &[u8], owner: &str, token: &str) -> Result<bool> {
    if body.len() > DNS_LIMIT {
        return Err("DNS response exceeds the size limit".into());
    }
    let response: DnsResponse = serde_json::from_slice(body).map_err(|_| "invalid DNS response")?;
    if response.status != 0
        || response.truncated
        || response
            .answers
            .iter()
            .any(|answer| matches!(answer.kind, 5 | 39))
    {
        return Err("DNS challenge response was unsuccessful, truncated, or aliased".into());
    }
    Ok(response.answers.iter().any(|answer| {
        let name = answer.name.strip_suffix('.').unwrap_or(&answer.name);
        answer.kind == 16 && name.eq_ignore_ascii_case(owner) && matches_txt(&answer.data, token)
    }))
}

fn matches_txt(mut data: &str, mut token: &str) -> bool {
    if data == token {
        return true;
    }
    while let Some(chunk) = data.trim_ascii_start().strip_prefix('"') {
        let Some((segment, remaining)) = chunk.split_once('"') else {
            return false;
        };
        let Some(tail) = token.strip_prefix(segment) else {
            return false;
        };
        token = tail;
        data = remaining;
    }
    token.is_empty() && data.trim_ascii().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::sync::Barrier;

    const OWNER: &str = "_dnstwist-rust.example.com";
    const TOKEN: &str = "dnstwist-rust=0123";

    fn answer(owner: &str, kind: u16, data: &str) -> serde_json::Value {
        serde_json::json!({"name": owner, "type": kind, "data": data})
    }

    fn body(status: u16, truncated: bool, answers: &[serde_json::Value]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "Status": status,
            "TC": truncated,
            "Answer": answers,
        }))
        .unwrap()
    }

    #[test]
    fn proof_decodes_chunks_from_one_exact_txt_record() {
        let valid = answer(
            "_DNSTWIST-RUST.Example.COM.",
            16,
            r#""dnstwist-" "rust=0123""#,
        );
        assert!(matches_answer(&body(0, false, &[valid]), OWNER, TOKEN).unwrap());
        let adjacent = [
            answer(OWNER, 16, r#""dnstwist-""#),
            answer(OWNER, 16, r#""rust=0123""#),
        ];
        assert!(!matches_answer(&body(0, false, &adjacent), OWNER, TOKEN).unwrap());
    }

    #[test]
    fn dns_decoder_accepts_plain_provider_answer_without_relaxing_matching() {
        let raw = br#"{"Status":0,"TC":false,"Question":[{"name":"_dnstwist-rust.example.com.","type":16}],"Answer":[{"name":"_dnstwist-rust.example.com.","type":16,"TTL":300,"data":"dnstwist-rust=0123"}]}"#;
        assert!(matches_answer(raw, OWNER, TOKEN).unwrap());
        assert!(!matches_answer(raw, OWNER, "dnstwist-rust=0124").unwrap());
        assert!(matches_answer(&vec![b' '; DNS_LIMIT + 1], OWNER, TOKEN).is_err());
    }

    #[test]
    fn proof_rejects_wrong_owner_types_alias_and_truncation() {
        let complete = answer(OWNER, 16, r#""dnstwist-rust=0123""#);
        let alias = answer(OWNER, 5, "other.example.com.");
        assert!(matches_answer(&body(0, false, &[alias, complete.clone()]), OWNER, TOKEN).is_err());
        assert!(
            matches_answer(
                &body(0, true, std::slice::from_ref(&complete)),
                OWNER,
                TOKEN
            )
            .is_err()
        );
        assert!(matches_answer(&body(3, false, &[complete]), OWNER, TOKEN).is_err());
        let unrelated = [
            answer("_dnstwist-rust.example.net.", 16, r#""dnstwist-rust=0123""#),
            answer(OWNER, 1, r#""dnstwist-rust=0123""#),
        ];
        assert!(!matches_answer(&body(0, false, &unrelated), OWNER, TOKEN).unwrap());
        assert!(Name::registrable("example.com").is_ok());
    }

    impl<F: Fn(&str) -> Result<Vec<u8>>> TxtResolver for F {
        fn lookup(&self, owner: &str) -> Result<Vec<u8>> {
            self(owner)
        }
    }

    fn response(owner: &str, challenge: &Challenge) -> Vec<u8> {
        body(
            0,
            false,
            &[answer(owner, 16, &format!("\"{}\"", challenge.token))],
        )
    }

    #[test]
    fn verification_consumes_exact_unexpired_challenge() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(&root.path().join("state")).unwrap();
        let name = Name::registrable("example.com").unwrap();
        let challenge = begin(&store, name.clone(), 100).unwrap();
        let valid = |owner: &str| Ok(response(owner, &challenge));
        let wrong = |_: &str| Ok(body(0, false, &[]));

        assert!(verify(&store, name.clone(), &wrong, || Ok(100)).is_err());
        for time in [99, challenge.expires_at] {
            assert!(verify(&store, name.clone(), &valid, || Ok(time)).is_err());
        }
        let time = Cell::new(100);
        assert!(
            verify(&store, name.clone(), &valid, || {
                Ok(time.replace(challenge.expires_at))
            })
            .is_err()
        );
        assert!(store.verified(&name, || Ok(101)).is_err());

        let receipt = verify(&store, name.clone(), &valid, || Ok(101)).unwrap();
        assert_eq!(receipt.expires_at(), 101 + RECEIPT_TTL);
        assert!(verify(&store, name.clone(), &valid, || Ok(102)).is_err());
        assert!(store.verified(&name, || Ok(100)).is_err());
        assert!(store.verified(&name, || Ok(receipt.expires_at())).is_err());
        assert!(store.verified(&name, || Ok(103)).is_ok());
    }

    #[test]
    fn challenge_replacement_during_resolution_cannot_be_consumed() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(&root.path().join("state")).unwrap();
        let name = Name::registrable("example.com").unwrap();
        let original = begin(&store, name.clone(), 100).unwrap();
        let delayed = |owner: &str| {
            begin(&store, name.clone(), 102)?;
            Ok(response(owner, &original))
        };
        assert!(verify(&store, name.clone(), &delayed, || Ok(102)).is_err());
        assert!(store.verified(&name, || Ok(103)).is_err());
    }

    #[test]
    fn malformed_stored_tokens_do_not_reach_the_resolver() {
        for token in ["", "dnstwist-rust=12", "not a valid token"] {
            let root = tempfile::tempdir().unwrap();
            let store = Store::open(&root.path().join("state")).unwrap();
            let name = Name::registrable("example.com").unwrap();
            store
                .update(|state| {
                    state
                        .entries
                        .entry(name.as_str().into())
                        .or_default()
                        .challenge = Some(Pending {
                        token: token.into(),
                        period: Period::new(100, CHALLENGE_TTL)?,
                    });
                    Ok(())
                })
                .unwrap();
            let unexpected =
                |_: &str| -> Result<Vec<u8>> { panic!("resolver received corrupt state") };
            assert!(verify(&store, name, &unexpected, || Ok(101)).is_err());
        }
    }

    #[test]
    fn two_verifiers_have_one_winner_and_updates_preserve_other_scopes() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(&root.path().join("state")).unwrap();
        let name = Name::registrable("example.com").unwrap();
        let other = Name::registrable("example.net").unwrap();
        let (challenge, second) = std::thread::scope(|threads| {
            let first = threads.spawn(|| begin(&store, name.clone(), 100));
            let second = threads.spawn(|| begin(&store, other.clone(), 100));
            (
                first.join().unwrap().unwrap(),
                second.join().unwrap().unwrap(),
            )
        });
        let barrier = Barrier::new(2);
        let resolve = |owner: &str| {
            barrier.wait();
            Ok(response(owner, &challenge))
        };
        let successes = std::thread::scope(|threads| {
            let one = threads.spawn(|| verify(&store, name.clone(), &resolve, || Ok(101)));
            let two = threads.spawn(|| verify(&store, name.clone(), &resolve, || Ok(101)));
            [one.join().unwrap(), two.join().unwrap()]
                .into_iter()
                .filter(std::result::Result::is_ok)
                .count()
        });
        assert_eq!(successes, 1);
        assert!(store.verified(&name, || Ok(101)).is_ok());
        assert!(
            verify(
                &store,
                other,
                &|owner: &str| Ok(response(owner, &second)),
                || Ok(101)
            )
            .is_ok()
        );
    }

    #[test]
    #[ignore = "writes a disposable verified scope for the external CLI smoke test"]
    fn prepare_offline_cli_fixture() {
        let path = std::env::var_os("DNSTWIST_TEST_STATE_DIR").expect("fixture state path");
        let store = Store::open(std::path::Path::new(&path)).unwrap();
        let name = Name::registrable("example.com").unwrap();
        let challenge = begin(&store, name.clone(), now().unwrap()).unwrap();
        let wrong = |_: &str| Ok(body(0, false, &[]));
        assert!(verify(&store, name.clone(), &wrong, now).is_err());
        assert!(store.verified(&name, now).is_err());
        assert!(
            verify(
                &store,
                name,
                &|owner: &str| Ok(response(owner, &challenge)),
                now
            )
            .is_ok()
        );
    }
}
