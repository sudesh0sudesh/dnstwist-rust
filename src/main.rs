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
        #[arg(long, value_enum, default_value = "list")]
        format: Format,
        #[command(flatten)]
        options: CandidateOptions,
    },
    /// Inspect candidates against a local file of supplied evidence.
    Inspect {
        domain: String,
        #[arg(long, value_enum, default_value = "json")]
        format: Format,
        #[command(flatten)]
        options: CandidateOptions,
        #[arg(long)]
        evidence: PathBuf,
    },
}

#[derive(Args, Default)]
struct CandidateOptions {
    /// Offline candidate profile. V1 remains the default.
    #[arg(long, default_value = "offline-edits-v1")]
    profile: engine::Profile,
    /// Comma-separated mode names to enable in v2.
    #[arg(long, value_name = "MODE[,MODE...]")]
    modes: Option<engine::ModeSelection>,
    /// UTF-8 wordlist of DNS labels for the dictionary mode.
    #[arg(long)]
    dictionary: Option<PathBuf>,
    /// UTF-8 list of public suffixes to opt into with v2.
    #[arg(long, value_name = "FILE")]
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
    let domain = match &cli.command {
        Command::Scope {
            action: ScopeCommand::Begin { domain } | ScopeCommand::Verify { domain },
        }
        | Command::Generate { domain, .. }
        | Command::Inspect { domain, .. } => name::Name::registrable(domain)?,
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
            options, format, ..
        } => {
            let receipt = store.verified(&domain, &clock)?;
            let batch = generate(&receipt, &options, &clock, expanded_work_limit)?;
            output::serialize(&batch, None, format)
        }
        Command::Inspect {
            options,
            evidence,
            format,
            ..
        } => {
            let receipt = store.verified(&domain, &clock)?;
            let batch = generate(&receipt, &options, &clock, expanded_work_limit)?;
            receipt.require_live(clock()?)?;
            let inspection = evidence::inspect(&batch, input::regular_file(&evidence)?)?;
            output::serialize(&batch, Some(&inspection), format)
        }
    }
}

fn generate(
    receipt: &store::Receipt,
    options: &CandidateOptions,
    clock: impl Fn() -> Result<u64>,
    work_limit: usize,
) -> Result<engine::Batch> {
    let dictionary = read_optional(&options.dictionary, engine::read_dictionary)?;
    let suffixes = read_optional(&options.tld_dictionary, engine::read_suffixes)?;
    receipt.require_live(clock()?)?;
    engine::generate(
        receipt,
        &dictionary,
        options.profile,
        options.selected_modes(),
        &suffixes,
        work_limit,
    )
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
            for format in ["list", "json", "csv"] {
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
                format: Format::List,
            },
            Command::Inspect {
                domain: "example.com".into(),
                options: CandidateOptions {
                    dictionary: Some(path.clone()),
                    ..Default::default()
                },
                evidence: dir.path().join("absent"),
                format: Format::Json,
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
                    evidence: dir.path().join("absent"),
                    format: Format::Json,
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
