mod engine;
mod evidence;
mod input;
mod name;
mod output;
mod permissions;
mod proof;
mod store;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum, error::ErrorKind};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Parser)]
#[command(version, about = "Offline lookalike review for verified domains")]
struct Cli {
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start or verify a DNS TXT challenge for a registrable domain.
    Scope {
        #[command(subcommand)]
        action: ScopeCommand,
    },
    /// Generate bounded offline candidates for a verified domain.
    Generate {
        domain: String,
        #[command(flatten)]
        options: CandidateOptions,
        #[command(flatten)]
        report: ReportOptions,
    },
    /// Inspect candidates against a local file of supplied evidence.
    Inspect {
        domain: String,
        #[command(flatten)]
        options: CandidateOptions,
        #[command(flatten)]
        report: ReportOptions,
        /// JSON file containing local registration and CT observations.
        #[arg(long, required_unless_present = "upstream_report")]
        evidence: Option<PathBuf>,
        /// Join a saved Python dnstwist JSON report by candidate name.
        #[arg(long, value_name = "FILE")]
        upstream_report: Option<PathBuf>,
        /// Keep candidates with a confirmed latest registration observation.
        #[arg(short, long, conflicts_with = "unregistered", requires = "evidence")]
        registered: bool,
        /// Keep candidates with a confirmed latest not-found observation.
        #[arg(short, long, requires = "evidence")]
        unregistered: bool,
    },
}

#[derive(Args, Default)]
struct ReportOptions {
    /// Output format. Defaults to list for generate and JSON for inspect.
    #[arg(short, long, value_enum)]
    format: Option<Format>,
    /// Write the report to a new file instead of stdout.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
}

#[derive(Args, Default)]
struct CandidateOptions {
    /// Offline candidate profile. V1 remains the default.
    #[arg(long, default_value = "offline-edits-v1")]
    profile: engine::Profile,
    /// Comma-separated mode names to enable in v2.
    #[arg(long, visible_alias = "fuzzers", value_name = "MODE[,MODE...]")]
    modes: Option<engine::ModeSelection>,
    /// Include the original target in the report.
    #[arg(long)]
    include_original: bool,
    /// UTF-8 wordlist of DNS labels for the dictionary mode.
    #[arg(short, long)]
    dictionary: Option<PathBuf>,
    /// UTF-8 list of public suffixes to opt into with v2.
    #[arg(long, visible_alias = "tld", value_name = "FILE")]
    tld_dictionary: Option<PathBuf>,
}

impl CandidateOptions {
    fn selected_modes(&self) -> &[engine::Mode] {
        self.modes
            .as_ref()
            .map_or_else(|| self.profile.modes(), engine::ModeSelection::as_slice)
    }

    fn validate(&self) -> Result<()> {
        if self.profile == engine::Profile::V1
            && (self.modes.is_some() || self.tld_dictionary.is_some())
        {
            return Err("--modes and --tld-dictionary require --profile offline-edits-v2".into());
        }
        if self.tld_dictionary.is_some()
            && !self.selected_modes().iter().any(|m| m.alternate_suffix())
        {
            return Err("--tld-dictionary requires tld-swap or various to be enabled".into());
        }
        Ok(())
    }
}

#[derive(Subcommand)]
enum ScopeCommand {
    Begin { domain: String },
    Verify { domain: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Cli,
    List,
    Json,
    Csv,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Command::Generate { options, .. } | Command::Inspect { options, .. } = &cli.command
        && let Err(error) = options.validate()
    {
        Cli::command()
            .error(ErrorKind::InvalidValue, error.to_string())
            .exit();
    }
    write_result(
        run_with_clock(cli, proof::now, engine::EXPANDED_WORK_LIMIT),
        io::stdout().lock(),
        io::stderr().lock(),
    )
}

fn write_result(
    result: Result<Vec<u8>>,
    mut stdout: impl Write,
    mut stderr: impl Write,
) -> ExitCode {
    let result = result.and_then(|bytes| {
        stdout
            .write_all(&bytes)
            .map_err(|_| "could not write output".into())
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(stderr, "error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_with_clock(
    cli: Cli,
    clock: impl Fn() -> Result<u64>,
    expanded_work_limit: usize,
) -> Result<Vec<u8>> {
    let (domain, target) = match &cli.command {
        Command::Scope {
            action: ScopeCommand::Begin { domain } | ScopeCommand::Verify { domain },
        } => {
            let name = name::Name::registrable(domain)?;
            (name.clone(), name)
        }
        Command::Generate { domain, .. } | Command::Inspect { domain, .. } => {
            let target = name::Name::from_target(domain)?;
            (target.registrable_domain()?, target)
        }
    };
    let path = match cli.state_dir {
        Some(path) => path,
        None => std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or("HOME is unset; provide --state-dir")?
            .join(".dnstwist-rust"),
    };
    let store = store::Store::open(&path)?;
    match cli.command {
        Command::Scope {
            action: ScopeCommand::Begin { .. },
        } => {
            let challenge = proof::begin(&store, domain, clock()?)?;
            output::json_line(&challenge)
        }
        Command::Scope {
            action: ScopeCommand::Verify { .. },
        } => {
            let receipt = proof::verify(&store, domain, &proof::GoogleDns, &clock)?;
            output::json_line(&serde_json::json!({
                "domain": receipt.name().as_str(),
                "expires_at": receipt.expires_at()
            }))
        }
        Command::Generate {
            options, report, ..
        } => {
            let receipt = store.verified(&domain, &clock)?;
            let batch = generate(&receipt, &target, &options, &clock, expanded_work_limit)?;
            report.render(&batch, None, None, Format::List)
        }
        Command::Inspect {
            options,
            evidence,
            upstream_report,
            report,
            registered,
            unregistered,
            ..
        } => {
            let receipt = store.verified(&domain, &clock)?;
            let mut batch = generate(&receipt, &target, &options, &clock, expanded_work_limit)?;
            receipt.require_live(clock()?)?;
            let inspection = read_optional(&evidence, |file| evidence::inspect(&batch, file))?;
            if registered {
                evidence::filter_registration(
                    &mut batch,
                    &inspection,
                    evidence::Status::Registered,
                );
            }
            if unregistered {
                evidence::filter_registration(&mut batch, &inspection, evidence::Status::NotFound);
            }
            if upstream_report.is_some() {
                receipt.require_live(clock()?)?;
            }
            let upstream = read_optional(&upstream_report, |file| {
                evidence::import_upstream(&batch, file)
            })?;
            report.render(
                &batch,
                evidence.as_ref().map(|_| &inspection),
                upstream_report.as_ref().map(|_| &upstream),
                Format::Json,
            )
        }
    }
}

impl ReportOptions {
    fn render(
        self,
        batch: &engine::Batch,
        inspection: Option<&evidence::Inspection>,
        upstream: Option<&evidence::UpstreamReport>,
        default_format: Format,
    ) -> Result<Vec<u8>> {
        let bytes = output::serialize(
            batch,
            inspection,
            upstream,
            self.format.unwrap_or(default_format),
        )?;
        if let Some(path) = self.output {
            output::write_file(&path, &bytes)?;
            return Ok(Vec::new());
        }
        Ok(bytes)
    }
}

fn generate(
    receipt: &store::Receipt,
    target: &name::Name,
    options: &CandidateOptions,
    clock: impl Fn() -> Result<u64>,
    work_limit: usize,
) -> Result<engine::Batch> {
    let dictionary = read_optional(&options.dictionary, engine::read_dictionary)?;
    let suffixes = read_optional(&options.tld_dictionary, engine::read_suffixes)?;
    receipt.require_live(clock()?)?;
    let mut batch = engine::generate(
        receipt,
        target,
        &dictionary,
        options.profile,
        options.selected_modes(),
        &suffixes,
        work_limit,
    )?;
    if options.include_original || options.selected_modes().contains(&engine::Mode::Original) {
        batch.include_original(target);
    }
    Ok(batch)
}

fn read_optional<T: Default>(
    path: &Option<PathBuf>,
    read: impl FnOnce(std::fs::File) -> Result<T>,
) -> Result<T> {
    path.as_deref()
        .map(|path: &Path| read(input::regular_file(path)?))
        .transpose()
        .map(Option::unwrap_or_default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn enroll_example(state: &Path) -> store::Receipt {
        let store = store::Store::open(state).unwrap();
        let name = name::Name::registrable("example.com").unwrap();
        let challenge = proof::begin(&store, name.clone(), 100).unwrap();
        proof::verify(
            &store, name, &|owner: &str| {
                Ok(serde_json::to_vec(&serde_json::json!({
                    "Status": 0, "TC": false,
                    "Answer": [{"name": owner, "type": 16, "data": format!("\"{}\"", challenge.token)}],
                }))?)
            }, || Ok(101),
        ).unwrap()
    }

    #[test]
    fn generates_nested_url_with_original_and_exclusive_report_file() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        enroll_example(&state);
        let report = dir.path().join("report.json");
        let run = || {
            let cli = Cli::try_parse_from([
                "dnstwist-rust",
                "--state-dir",
                state.to_str().unwrap(),
                "generate",
                "https://x.y.example.com:8443/path",
                "--profile",
                "offline-edits-v2",
                "--fuzzers",
                " Various , *original ",
                "--include-original",
                "-f",
                "json",
                "-o",
                report.to_str().unwrap(),
            ])
            .unwrap();
            run_with_clock(cli, || Ok(102), engine::EXPANDED_WORK_LIMIT)
        };
        assert!(run().unwrap().is_empty());
        let bytes = std::fs::read(&report).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["scope"], "example.com");
        assert_eq!(json["target"], "x.y.example.com");
        assert_eq!(
            json["candidates"][0],
            serde_json::json!({"name": "x.y.example.com", "reasons": ["*original"]})
        );
        assert_eq!(json["candidates"].as_array().unwrap().len(), 6);
        assert!(run().is_err());
        assert_eq!(std::fs::read(&report).unwrap(), bytes);
    }

    #[test]
    fn imports_saved_upstream_details_and_filters_only_on_local_registration() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        enroll_example(&state);
        let evidence = dir.path().join("evidence.json");
        let upstream = dir.path().join("upstream.json");
        std::fs::write(
            &upstream,
            br#"[
                {"domain":"EXMPLE.COM","fuzzer":"omission",
                 "dns_a":["192.0.2.1","192.0.2.2"],"geoip":"Test","phash":90},
                {"domain":"exaple.com","fuzzer":"omission","dns_mx":["!ServFail"]},
                {"domain":"exmple.net","fuzzer":"various","dns_a":["192.0.2.3"]}
            ]"#,
        )
        .unwrap();
        std::fs::write(
            &evidence,
            br#"{"version":1,"rows":[
                {"domain":"exmple.com","kind":"registration","status":"not_found","source":"local","observed_at":1},
                {"domain":"exmple.com","kind":"registration","status":"registered","source":"local","observed_at":2},
                {"domain":"exaple.com","kind":"ct","status":"observed","source":"local","observed_at":2}
            ]}"#,
        )
        .unwrap();
        let base = [
            "dnstwist-rust",
            "--state-dir",
            state.to_str().unwrap(),
            "inspect",
            "example.com",
            "--upstream-report",
            upstream.to_str().unwrap(),
        ];
        let run = |cli| {
            let data = run_with_clock(cli, || Ok(102), engine::EXPANDED_WORK_LIMIT).unwrap();
            serde_json::from_slice::<serde_json::Value>(&data).unwrap()
        };
        let imported = run(Cli::try_parse_from(base).unwrap());
        let report = imported["candidates"].as_array().unwrap();
        let matched = report
            .iter()
            .find(|row| row["name"] == "exaple.com")
            .unwrap();
        assert_eq!(
            matched["upstream"]["dns_mx"],
            serde_json::json!(["!ServFail"])
        );
        assert!(matched.get("evidence").is_none());
        assert!(report.iter().all(|row| row["name"] != "exmple.net"));

        assert!(Cli::try_parse_from(base.into_iter().chain(["-r"])).is_err());
        let cli = Cli::try_parse_from(base.into_iter().chain([
            "--evidence",
            evidence.to_str().unwrap(),
            "-r",
        ]))
        .unwrap();
        let filtered = run(cli);
        let report = filtered["candidates"].as_array().unwrap();
        assert_eq!(report.len(), 1);
        assert_eq!(report[0]["name"], "exmple.com");
        assert_eq!(
            report[0]["upstream"]["dns_a"],
            serde_json::json!(["192.0.2.1", "192.0.2.2"])
        );
        assert_eq!(report[0]["evidence"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn generate_and_inspect_keep_dictionary_candidates_beyond_the_old_cap() {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().join("state");
        enroll_example(&state);
        let dictionary = directory.path().join("words");
        let words: String = (0..60).map(|index| format!("term{index:03}\n")).collect();
        std::fs::write(&dictionary, words).unwrap();
        let evidence = directory.path().join("evidence.json");
        let observation = serde_json::json!({
            "domain": "term059example.com", "kind": "ct", "source": "fixture",
            "observed_at": 20, "status": "observed",
        });
        std::fs::write(
            &evidence,
            serde_json::to_vec(&serde_json::json!({"version": 1, "rows": [&observation]})).unwrap(),
        )
        .unwrap();

        for profile in ["offline-edits-v1", "offline-edits-v2"] {
            for command in ["generate", "inspect"] {
                let mut arguments = vec![
                    "dnstwist-rust",
                    "--state-dir",
                    state.to_str().unwrap(),
                    command,
                    "example.com",
                    "--profile",
                    profile,
                    "--dictionary",
                    dictionary.to_str().unwrap(),
                    "--format",
                    "json",
                ];
                if command == "inspect" {
                    arguments.extend(["--evidence", evidence.to_str().unwrap()]);
                }
                let cli = Cli::try_parse_from(arguments).unwrap();
                let result = run_with_clock(cli, || Ok(102), engine::EXPANDED_WORK_LIMIT);
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                assert_eq!(
                    write_result(result, &mut stdout, &mut stderr),
                    ExitCode::SUCCESS
                );
                let json: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
                let candidates = json["candidates"].as_array().unwrap();
                let dictionary_count = candidates
                    .iter()
                    .filter(|candidate| {
                        candidate["reasons"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|reason| reason == "dictionary")
                    })
                    .count();
                assert_eq!(dictionary_count, 240, "{command} {profile}");
                assert_eq!(json["truncated"], false);
                assert!(stderr.is_empty());
                if command == "inspect" {
                    let matched = candidates
                        .iter()
                        .find(|candidate| candidate["name"] == observation["domain"])
                        .unwrap();
                    assert_eq!(matched["evidence"], serde_json::json!([&observation]));
                }
            }
        }
    }

    #[test]
    fn expanded_work_failure_writes_no_partial_output_in_any_format() {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().join("state");
        enroll_example(&state);

        for command in ["generate", "inspect"] {
            for format in ["list", "json", "csv", "cli"] {
                let mut arguments = vec![
                    "dnstwist-rust",
                    "--state-dir",
                    state.to_str().unwrap(),
                    command,
                    "example.com",
                    "--profile",
                    "offline-edits-v2",
                    "--modes",
                    "omission",
                    "--format",
                    format,
                ];
                if command == "inspect" {
                    arguments.extend(["--evidence", "missing-evidence"]);
                }
                let cli = Cli::try_parse_from(arguments).unwrap();
                let result = run_with_clock(cli, || Ok(102), 1);
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                assert_eq!(
                    write_result(result, &mut stdout, &mut stderr),
                    ExitCode::FAILURE
                );
                assert!(stdout.is_empty(), "{command} {format}");
                assert_eq!(stderr, b"error: candidate work limit exceeded\n");
            }
        }
    }

    #[test]
    fn expiry_after_input_admission_blocks_generation_and_evidence_open() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let path = dir.path().join("dictionary");
        std::fs::write(&path, b"guide\n").unwrap();
        let expires = enroll_example(&state).expires_at();
        for command in [
            Command::Generate {
                domain: "example.com".into(),
                options: CandidateOptions {
                    dictionary: Some(path.clone()),
                    ..Default::default()
                },
                report: ReportOptions::default(),
            },
            Command::Inspect {
                domain: "example.com".into(),
                options: CandidateOptions {
                    dictionary: Some(path.clone()),
                    ..Default::default()
                },
                evidence: Some(dir.path().join("absent")),
                upstream_report: None,
                report: ReportOptions::default(),
                registered: false,
                unregistered: false,
            },
        ] {
            let time = Cell::new(expires - 1);
            let error = run_with_clock(
                Cli {
                    state_dir: Some(state.clone()),
                    command,
                },
                || Ok(time.replace(expires)),
                engine::EXPANDED_WORK_LIMIT,
            )
            .unwrap_err();
            assert!(error.to_string().contains("receipt expired"));
        }
        let calls = Cell::new(0);
        let error = run_with_clock(
            Cli {
                state_dir: Some(state),
                command: Command::Inspect {
                    domain: "example.com".into(),
                    options: CandidateOptions {
                        dictionary: Some(path),
                        ..Default::default()
                    },
                    evidence: Some(dir.path().join("absent")),
                    upstream_report: None,
                    report: ReportOptions::default(),
                    registered: false,
                    unregistered: false,
                },
            },
            || {
                let call = calls.get();
                calls.set(call + 1);
                Ok(if call < 2 { expires - 1 } else { expires })
            },
            engine::EXPANDED_WORK_LIMIT,
        )
        .unwrap_err();
        assert!(error.to_string().contains("receipt expired"));
        assert_eq!(calls.get(), 3);
    }
}
