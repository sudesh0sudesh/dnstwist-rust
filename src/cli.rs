use crate::{Result, SimilarityAlgorithm, compare_files, engine, evidence, input, name, output};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum, error::ErrorKind};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(version, about = "Domain lookalike generation and live scanning")]
struct Cli {
    /// Deprecated compatibility option; scope state is no longer used.
    #[arg(long, global = true, hide = true)]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Compare two local HTML snapshots or PNG screenshots.
    Compare {
        #[arg(long, value_enum)]
        algorithm: SimilarityAlgorithm,
        reference: PathBuf,
        candidate: PathBuf,
    },
    /// Render a local HTML snapshot to an isolated PNG screenshot.
    Render {
        input: PathBuf,
        /// Execute scripts embedded in the HTML or in data URLs inside the offline browser.
        #[arg(long)]
        scripts: bool,
        #[arg(short, long, value_name = "FILE")]
        output: PathBuf,
    },
    /// Single-domain DNS lookup and HTTPS snapshot.
    Scope {
        #[command(subcommand)]
        action: ScopeCommand,
    },
    /// Generate bounded offline candidates.
    Generate {
        domain: String,
        #[command(flatten)]
        options: CandidateOptions,
        #[command(flatten)]
        report: ReportOptions,
    },
    /// Inspect candidates against a local file of supplied evidence.
    #[command(group(clap::ArgGroup::new("registration_source")
        .args(["evidence", "records", "python_compatible"]).multiple(true)))]
    Inspect {
        domain: String,
        #[command(flatten)]
        options: CandidateOptions,
        #[command(flatten)]
        report: ReportOptions,
        /// JSON file containing local registration and CT observations.
        #[arg(long, required_unless_present_any = ["upstream_report", "records"])]
        evidence: Option<PathBuf>,
        #[command(flatten)]
        metadata: MetadataOptions,
        /// GeoIP2 or GeoLite2 MMDB file for imported DNS A records.
        #[arg(long, value_name = "FILE", requires = "metadata_source")]
        geoip_db: Option<PathBuf>,
        /// Keep candidates with a confirmed latest registration observation.
        #[arg(
            short,
            long,
            conflicts_with = "unregistered",
            requires = "registration_source"
        )]
        registered: bool,
        /// Keep candidates with a confirmed latest not-found observation.
        #[arg(short, long, requires = "registration_source")]
        unregistered: bool,
    },
    /// Query generated candidates and enrich the report with live observations.
    Scan {
        domain: String,
        #[command(flatten)]
        options: CandidateOptions,
        #[command(flatten)]
        report: ReportOptions,
        #[command(flatten)]
        scan: crate::lookup::scan::ScanOptions,
    },
}

#[derive(Args, Default)]
#[group(id = "metadata_source", multiple = false)]
struct MetadataOptions {
    /// Join a saved Python dnstwist JSON report by candidate name.
    #[arg(long, value_name = "FILE")]
    upstream_report: Option<PathBuf>,
    /// Join a saved Rust scope lookup report by candidate name. Repeat for more files.
    #[arg(long, value_name = "FILE")]
    records: Vec<PathBuf>,
}

#[derive(Args, Default)]
struct ReportOptions {
    /// Output format. Defaults to list for generate and JSON for inspect/scan.
    #[arg(short, long, value_enum)]
    format: Option<Format>,
    /// Write the report to a new file instead of stdout.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Use Python dnstwist's report layout and defaults.
    #[arg(long)]
    python_compatible: bool,
    /// Include every DNS record in Python-compatible output.
    #[arg(short, long, requires = "python_compatible")]
    all: bool,
}

#[derive(Args, Default)]
pub struct CandidateOptions {
    /// Offline candidate profile. Python compatibility and scan default to v2.
    #[arg(long)]
    pub profile: Option<engine::Profile>,
    /// Comma-separated mode names to enable in v2.
    #[arg(long, visible_alias = "fuzzers", value_name = "MODE[,MODE...]")]
    pub modes: Option<engine::ModeSelection>,
    /// Include the original target in the report.
    #[arg(long)]
    pub include_original: bool,
    /// UTF-8 wordlist of DNS labels for the dictionary mode.
    #[arg(short, long)]
    pub dictionary: Option<PathBuf>,
    /// UTF-8 list of public suffixes to opt into with v2.
    #[arg(long, visible_alias = "tld", value_name = "FILE")]
    pub tld_dictionary: Option<PathBuf>,
}

impl CandidateOptions {
    fn profile(&self, python_compatible: bool) -> engine::Profile {
        self.profile.unwrap_or(if python_compatible {
            engine::Profile::V2
        } else {
            engine::Profile::V1
        })
    }

    fn selected_modes(&self, profile: engine::Profile) -> &[engine::Mode] {
        self.modes
            .as_ref()
            .map_or_else(|| profile.modes(), engine::ModeSelection::as_slice)
    }

    fn validate(&self, python_compatible: bool) -> Result<()> {
        let profile = self.profile(python_compatible);
        if profile == engine::Profile::V1 && (self.modes.is_some() || self.tld_dictionary.is_some())
        {
            return Err("--modes and --tld-dictionary require --profile offline-edits-v2".into());
        }
        if self.tld_dictionary.is_some()
            && !self
                .selected_modes(profile)
                .iter()
                .any(|m| m.alternate_suffix())
        {
            return Err("--tld-dictionary requires tld-swap or various to be enabled".into());
        }
        Ok(())
    }
}

#[derive(Subcommand)]
enum ScopeCommand {
    /// Read public DNS records for one registrable domain.
    Lookup {
        domain: String,
        #[command(flatten)]
        options: crate::lookup::LookupOptions,
    },
    /// Save an HTTPS HTML snapshot of one domain.
    Snapshot {
        domain: String,
        /// Path and optional query on the requested hostname.
        #[arg(long, default_value = "/")]
        path: String,
        /// HTTP User-Agent for the snapshot request.
        #[arg(long)]
        useragent: Option<String>,
        /// Render the snapshot to a PNG in an isolated browser.
        #[arg(long)]
        screenshot: bool,
        /// Execute scripts embedded in the captured HTML inside the offline browser.
        #[arg(long, requires = "screenshot")]
        scripts: bool,
        /// Embed a stylesheet, script or image from an exact path on the HTTPS host.
        #[arg(long = "asset", value_name = "PATH", requires = "screenshot")]
        assets: Vec<String>,
        /// Bundle leading CSS imports on the same HTTPS origin.
        #[arg(long, requires = "assets")]
        follow_css_imports: bool,
        /// Write the snapshot to a new file.
        #[arg(short, long, value_name = "FILE")]
        output: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Format {
    Cli,
    List,
    Json,
    Csv,
}

pub(crate) fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Command::Generate {
        options, report, ..
    }
    | Command::Inspect {
        options, report, ..
    } = &cli.command
        && let Err(error) = options.validate(report.python_compatible)
    {
        Cli::command()
            .error(ErrorKind::InvalidValue, error.to_string())
            .exit();
    }
    if let Command::Scan {
        options, report, ..
    } = &cli.command
        && let Err(error) = options.validate(report.python_compatible || options.profile.is_none())
    {
        Cli::command()
            .error(ErrorKind::InvalidValue, error.to_string())
            .exit();
    }
    write_result(
        run_with_clock(cli, now, engine::EXPANDED_WORK_LIMIT),
        io::stdout().lock(),
        io::stderr().lock(),
    )
}

/// Generate offline candidates for a DNS hostname or HTTP(S) URL.
/// Python compatibility selects v2 by default and uses upstream wordlist semantics.
pub fn generate_candidates(
    target: &str,
    options: &CandidateOptions,
    python_compatible: bool,
) -> Result<engine::Batch> {
    options.validate(python_compatible)?;
    let target = name::Name::from_target(target)?;
    let scope = target.registrable_domain()?;
    generate(
        &scope,
        &target,
        options,
        python_compatible,
        engine::EXPANDED_WORK_LIMIT,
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
    let _ = cli.state_dir;
    let command = match cli.command {
        Command::Compare {
            algorithm,
            reference,
            candidate,
        } => {
            return output::json_line(&compare_files(algorithm, &reference, &candidate)?);
        }
        Command::Render {
            input,
            output,
            scripts,
        } => {
            let html = crate::input::bounded(
                crate::input::regular_file(&input)?,
                crate::similarity::HTML_LIMIT,
                "HTML snapshot",
            )?;
            output::write_file(&output, &crate::render::screenshot(&html, scripts)?)?;
            return Ok(Vec::new());
        }
        command => command,
    };
    let (domain, target) = match &command {
        Command::Scope {
            action: ScopeCommand::Lookup { domain, .. } | ScopeCommand::Snapshot { domain, .. },
        } => {
            let name = name::Name::registrable(domain)?;
            (name.clone(), name)
        }
        Command::Generate { domain, .. }
        | Command::Inspect { domain, .. }
        | Command::Scan { domain, .. } => {
            let target = name::Name::from_target(domain)?;
            (target.registrable_domain()?, target)
        }
        Command::Compare { .. } | Command::Render { .. } => unreachable!(),
    };
    match command {
        Command::Scope {
            action: ScopeCommand::Lookup { options, .. },
        } => output::json_line(&crate::lookup::lookup(&domain, options, &clock)?),
        Command::Scope {
            action:
                ScopeCommand::Snapshot {
                    path,
                    useragent,
                    screenshot,
                    scripts,
                    assets,
                    follow_css_imports,
                    output,
                    ..
                },
        } => {
            let html = crate::lookup::snapshot(
                &domain,
                &path,
                useragent.as_deref(),
                &assets,
                follow_css_imports,
            )?;
            let bytes = if screenshot {
                crate::render::screenshot(&html, scripts)?
            } else {
                html
            };
            crate::output::write_file(&output, &bytes)?;
            Ok(Vec::new())
        }
        Command::Generate {
            options, report, ..
        } => {
            let batch = generate(
                &domain,
                &target,
                &options,
                report.python_compatible,
                expanded_work_limit,
            )?;
            report.render(&batch, None, None, Format::List, options.modes.as_ref())
        }
        Command::Inspect {
            options,
            evidence,
            metadata,
            geoip_db,
            report,
            registered,
            unregistered,
            ..
        } => {
            let mut batch = generate(
                &domain,
                &target,
                &options,
                report.python_compatible,
                expanded_work_limit,
            )?;
            let inspection = read_optional(&evidence, |file| evidence::inspect(&batch, file))?;
            let status = match (registered, unregistered) {
                (true, _) => Some(evidence::Status::Registered),
                (_, true) => Some(evidence::Status::NotFound),
                _ => None,
            };
            if let Some(status) = status.filter(|_| evidence.is_some()) {
                evidence::filter_registration(&mut batch, &inspection, status);
            }
            let mut fields = if !metadata.records.is_empty() {
                let imported = crate::lookup::import_record_files(
                    &batch,
                    &metadata.records,
                    report.python_compatible,
                    || Ok(()),
                )?;
                if let Some(status) = status.filter(|_| evidence.is_none()) {
                    batch.candidates.retain(|candidate| {
                        imported.registration.get(&candidate.name) == Some(&status)
                    });
                }
                Some(("records", imported.details))
            } else if let Some(path) = metadata.upstream_report {
                let details = evidence::import_upstream(&batch, input::regular_file(&path)?)?;
                if evidence.is_none() && status.is_some() {
                    batch
                        .candidates
                        .retain(|candidate| details.contains_key(&candidate.name) == registered);
                }
                Some(("upstream", details))
            } else {
                None
            };
            if let (Some(path), Some((_, details))) = (geoip_db, &mut fields) {
                crate::enrich_geoip(details, &path)?;
            }
            report.render(
                &batch,
                evidence.as_ref().map(|_| &inspection),
                fields.as_ref().map(|(label, fields)| (*label, fields)),
                Format::Json,
                options.modes.as_ref(),
            )
        }
        Command::Scan {
            domain: target_input,
            options,
            report,
            scan,
            ..
        } => {
            let mut batch = generate(
                &domain,
                &target,
                &options,
                report.python_compatible || options.profile.is_none(),
                expanded_work_limit,
            )?;
            let mut observations = crate::lookup::scan::run(&target, &batch, &target_input, &scan)?;
            if let Some(path) = &scan.geoip_db {
                crate::enrich_geoip(&mut observations.report, path)?;
            }
            if scan.registered {
                batch
                    .candidates
                    .retain(|row| observations.registered.contains(&row.name));
            } else if scan.unregistered {
                batch
                    .candidates
                    .retain(|row| observations.unregistered.contains(&row.name));
            }
            report.render(
                &batch,
                None,
                Some(("scan", &observations.report)),
                Format::Json,
                options.modes.as_ref(),
            )
        }
        Command::Compare { .. } | Command::Render { .. } => unreachable!(),
    }
}

impl ReportOptions {
    fn render(
        self,
        batch: &engine::Batch,
        inspection: Option<&evidence::Inspection>,
        fields: Option<(&'static str, &evidence::UpstreamReport)>,
        default_format: Format,
        modes: Option<&engine::ModeSelection>,
    ) -> Result<Vec<u8>> {
        let bytes = if self.python_compatible {
            output::python::serialize_with_modes(
                batch,
                fields.map(|(_, details)| details),
                self.format.unwrap_or(Format::Cli),
                self.all,
                modes.map(engine::ModeSelection::as_slice),
            )?
        } else {
            output::serialize_details(
                batch,
                inspection,
                fields,
                self.format.unwrap_or(default_format),
            )?
        };
        if let Some(path) = self.output {
            output::write_file(&path, &bytes)?;
            return Ok(Vec::new());
        }
        Ok(bytes)
    }
}

fn generate(
    scope: &name::Name,
    target: &name::Name,
    options: &CandidateOptions,
    python_compatible: bool,
    work_limit: usize,
) -> Result<engine::Batch> {
    let dictionary = if python_compatible {
        read_optional(&options.dictionary, engine::read_python_dictionary)?
    } else {
        read_optional(&options.dictionary, engine::read_dictionary)?
    };
    let suffixes = read_optional(&options.tld_dictionary, engine::read_suffixes)?;
    let profile = options.profile(python_compatible);
    let modes = options.selected_modes(profile);
    let include_original = options.include_original
        || (python_compatible && options.modes.is_none())
        || modes.contains(&engine::Mode::Original);
    let mut batch = engine::generate_for_scope(
        scope,
        target,
        &dictionary,
        profile,
        modes,
        &suffixes,
        engine::GenerationLimits {
            attempts: work_limit,
            allow_source: python_compatible && !include_original,
        },
    )?;
    if include_original {
        batch.include_original(target);
    }
    Ok(batch)
}

fn now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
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

    #[test]
    fn generates_nested_url_with_original_and_exclusive_report_file() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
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
    fn inspects_native_lookup_records_without_a_python_report() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let records = dir.path().join("lookup.json");
        std::fs::write(&records, br#"{
            "scope":"example.com","observed_at":101,"dns_resolver":"https://dns.google/resolve",
            "dns":{"A":{"rcode":0,"records":["192.0.2.1"]},
                "AAAA":{"rcode":0,"records":[]},"NS":{"rcode":0,"records":["ns.example.com"]},
                "MX":{"rcode":0,"records":["10 mail.example.com"]}},
            "rdap":{"status":"registered","registrar":"Example Registrar","created_at":"2020-01-01T00:00:00Z"},
            "mx_check":"advertised",
            "http_banner":{"status":"response","code":200,"text":"fixture-http"},
            "smtp_banner":{"status":"response","code":220,"text":"fixture-mail"}
        }"#).unwrap();
        let base = [
            "dnstwist-rust",
            "--state-dir",
            state.to_str().unwrap(),
            "inspect",
            "example.com",
            "--include-original",
            "--records",
            records.to_str().unwrap(),
        ];
        let run = |cli| {
            let data = run_with_clock(cli, || Ok(102), engine::EXPANDED_WORK_LIMIT).unwrap();
            serde_json::from_slice::<serde_json::Value>(&data).unwrap()
        };
        let native = run(Cli::try_parse_from(base).unwrap());
        let candidates = native["candidates"].as_array().unwrap();
        let source = &candidates[0];
        assert_eq!(source["name"], "example.com");
        assert_eq!(source["records"]["observed_at"], 101);
        assert_eq!(source["records"]["mx_check"], "advertised");
        assert_eq!(source["records"]["dns_rcodes"]["A"], 0);
        assert_eq!(source["records"]["smtp_banner"]["code"], 220);
        assert!(
            candidates[1..]
                .iter()
                .all(|candidate| candidate.get("records").is_none())
        );
        let compatible = run(Cli::try_parse_from(base.into_iter().chain([
            "--python-compatible",
            "--format",
            "json",
        ]))
        .unwrap());
        assert_eq!(
            compatible[0]["dns_mx"],
            serde_json::json!(["mail.example.com"])
        );
        assert_eq!(compatible[0]["whois_created"], "2020-01-01");
        assert_eq!(compatible[0]["banner_http"], "fixture-http");
        let registered = run(Cli::try_parse_from(base.into_iter().chain([
            "--python-compatible",
            "--format",
            "json",
            "--registered",
        ]))
        .unwrap());
        assert_eq!(registered.as_array().unwrap().len(), 1);
        assert_eq!(registered[0]["domain"], "example.com");

        let mut record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&records).unwrap()).unwrap();
        let additional = dir.path().join("additional.json");
        let extra = || ["--records", additional.to_str().unwrap()];
        let mut second = record.clone();
        second["scope"] = "exmple.com".into();
        second["rdap"] = serde_json::json!({"status":"not_found"});
        std::fs::write(&additional, serde_json::to_vec(&second).unwrap()).unwrap();
        let joined = run(Cli::try_parse_from(base.into_iter().chain(extra())).unwrap());
        let candidates = joined["candidates"].as_array().unwrap();
        let imported: Vec<_> = candidates
            .iter()
            .filter(|candidate| candidate.get("records").is_some())
            .map(|candidate| candidate["name"].as_str().unwrap())
            .collect();
        assert_eq!(imported, ["example.com", "exmple.com"]);

        second = record.clone();
        second["dns_resolver"] = "https://different.example/dns-query".into();
        std::fs::write(&additional, serde_json::to_vec(&second).unwrap()).unwrap();
        let conflict = Cli::try_parse_from(base.into_iter().chain(extra()).chain([
            "--python-compatible",
            "--format",
            "json",
        ]))
        .unwrap();
        let error = run_with_clock(conflict, || Ok(102), engine::EXPANDED_WORK_LIMIT).unwrap_err();
        assert!(error.to_string().contains("share the latest timestamp"));

        second["observed_at"] = 102.into();
        let latest = dir.path().join("latest.json");
        std::fs::write(&latest, serde_json::to_vec(&second).unwrap()).unwrap();
        let joined = run(Cli::try_parse_from(
            base.into_iter()
                .chain(extra())
                .chain(["--records", latest.to_str().unwrap()]),
        )
        .unwrap());
        assert_eq!(joined["candidates"][0]["records"]["observed_at"], 102);

        record.as_object_mut().unwrap().remove("rdap");
        record["whois"] = serde_json::json!({"status":"observed","registrar":"Old"});
        std::fs::write(&records, serde_json::to_vec(&record).unwrap()).unwrap();
        for flag in ["--registered", "--unregistered"] {
            let filtered = run(Cli::try_parse_from(base.into_iter().chain([flag])).unwrap());
            assert!(filtered["candidates"].as_array().unwrap().is_empty());
        }

        record["rdap"] = serde_json::json!({"status":"not_found"});
        std::fs::write(&records, serde_json::to_vec(&record).unwrap()).unwrap();
        let filtered =
            run(Cli::try_parse_from(base.into_iter().chain(["--unregistered"])).unwrap());
        let matches = filtered["candidates"].as_array().unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["name"], "example.com");
    }

    #[test]
    fn generate_and_inspect_keep_dictionary_candidates_beyond_the_old_cap() {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().join("state");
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
    fn screenshot_assets_require_explicit_paths_on_the_requested_host() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let output = dir.path().join("page.png");
        let args = [
            "dnstwist-rust",
            "--state-dir",
            state.to_str().unwrap(),
            "scope",
            "snapshot",
            "example.com",
            "--output",
            output.to_str().unwrap(),
        ];
        assert!(Cli::try_parse_from(args.into_iter().chain(["--asset", "/page.css"])).is_err());
        assert!(
            Cli::try_parse_from(
                args.into_iter()
                    .chain(["--screenshot", "--follow-css-imports"])
            )
            .is_err()
        );
        let cli = Cli::try_parse_from(args.into_iter().chain([
            "--screenshot",
            "--follow-css-imports",
            "--asset",
            "/page.css",
            "--asset",
            "//other.example.net/page.css",
        ]))
        .unwrap();
        let error = run_with_clock(cli, || Ok(102), engine::EXPANDED_WORK_LIMIT).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("path must start with a single slash")
        );
        assert!(!output.exists());
    }

    #[test]
    fn compatible_labels_honor_explicit_fuzzer_order() {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().join("state");
        let dictionary = directory.path().join("words");
        std::fs::write(&dictionary, "com\n").unwrap();
        for (modes, domain, expected) in [
            ("replacement,bitsquatting", "dxample.com", "replacement"),
            ("bitsquatting,replacement", "dxample.com", "bitsquatting"),
            ("various,dictionary", "examplecom.com", "dictionary"),
        ] {
            let cli = Cli::try_parse_from([
                "dnstwist-rust",
                "--state-dir",
                state.to_str().unwrap(),
                "generate",
                "example.com",
                "--python-compatible",
                "--format",
                "json",
                "--modes",
                modes,
                "--dictionary",
                dictionary.to_str().unwrap(),
                "--include-original",
            ])
            .unwrap();
            let report = run_with_clock(cli, || Ok(102), engine::EXPANDED_WORK_LIMIT).unwrap();
            let rows: Vec<serde_json::Value> = serde_json::from_slice(&report).unwrap();
            assert_eq!(rows[0]["fuzzer"], "*original");
            let row = rows.iter().find(|row| row["domain"] == domain).unwrap();
            assert_eq!(row["fuzzer"], expected);
        }
    }

    #[test]
    fn expanded_work_failure_writes_no_partial_output_in_any_format() {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().join("state");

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
}
