mod engine;
mod evidence;
mod input;
mod name;
mod output;
mod permissions;
mod proof;
mod store;

use clap::{Parser, Subcommand, ValueEnum};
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
        #[arg(long)]
        dictionary: Option<PathBuf>,
    },
    /// Inspect candidates against a local file of supplied evidence.
    Inspect {
        domain: String,
        #[arg(long, value_enum, default_value = "json")]
        format: Format,
        #[arg(long)]
        dictionary: Option<PathBuf>,
        #[arg(long)]
        evidence: PathBuf,
    },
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
    let result = run(Cli::parse()).and_then(|(bytes, truncated)| {
        io::stdout()
            .lock()
            .write_all(&bytes)
            .map_err(|_| "could not write output")?;
        if truncated {
            eprintln!(
                "warning: candidate output truncated to {}",
                engine::MAX_CANDIDATES
            );
        }
        Ok(())
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(Vec<u8>, bool)> {
    run_with_clock(cli, proof::now)
}

fn run_with_clock(cli: Cli, clock: impl Fn() -> Result<u64>) -> Result<(Vec<u8>, bool)> {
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
            Ok((output::json_line(&challenge)?, false))
        }
        Command::Scope {
            action: ScopeCommand::Verify { .. },
        } => {
            let receipt = proof::verify(&store, domain, &proof::GoogleDns, &clock)?;
            Ok((
                output::json_line(&serde_json::json!({
                    "domain": receipt.name().as_str(),
                    "expires_at": receipt.expires_at()
                }))?,
                false,
            ))
        }
        Command::Generate {
            dictionary, format, ..
        } => {
            let receipt = store.verified(&domain, &clock)?;
            let dictionary = dictionary_file(dictionary.as_deref())?;
            receipt.require_live(clock()?)?;
            let batch = engine::generate(&receipt, &dictionary)?;
            Ok((output::serialize(&batch, None, format)?, batch.truncated))
        }
        Command::Inspect {
            dictionary,
            evidence,
            format,
            ..
        } => {
            let receipt = store.verified(&domain, &clock)?;
            let dictionary = dictionary_file(dictionary.as_deref())?;
            receipt.require_live(clock()?)?;
            let batch = engine::generate(&receipt, &dictionary)?;
            receipt.require_live(clock()?)?;
            let inspection = evidence::inspect(&batch, input::regular_file(&evidence)?)?;
            Ok((
                output::serialize(&batch, Some(&inspection), format)?,
                batch.truncated,
            ))
        }
    }
}

fn dictionary_file(path: Option<&Path>) -> Result<Vec<String>> {
    path.map(|path| engine::read_dictionary(input::regular_file(path)?))
        .transpose()
        .map(Option::unwrap_or_default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn expiry_after_input_admission_blocks_generation_and_evidence_open() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let path = dir.path().join("dictionary");
        std::fs::write(&path, b"guide\n").unwrap();
        let store = store::Store::open(&state).unwrap();
        let name = name::Name::registrable("example.com").unwrap();
        let challenge = proof::begin(&store, name.clone(), 100).unwrap();
        let response = |owner: &str| {
            Ok(serde_json::to_vec(&serde_json::json!({
                "Status": 0, "TC": false,
                "Answer": [{"name": owner, "type": 16, "data": format!("\"{}\"", challenge.token)}],
            }))?)
        };
        let expires = proof::verify(&store, name, &response, || Ok(101))
            .unwrap()
            .expires_at();
        for command in [
            Command::Generate {
                domain: "example.com".into(),
                dictionary: Some(path.clone()),
                format: Format::List,
            },
            Command::Inspect {
                domain: "example.com".into(),
                dictionary: Some(path.clone()),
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
                    dictionary: Some(path),
                    evidence: dir.path().join("absent"),
                    format: Format::Json,
                },
            },
            || {
                let call = calls.get();
                calls.set(call + 1);
                Ok(if call < 2 { expires - 1 } else { expires })
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("receipt expired"));
        assert_eq!(calls.get(), 3);
    }
}
