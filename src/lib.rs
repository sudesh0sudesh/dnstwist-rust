//! Domain lookalike generation, live scanning, and report processing.

mod cli;
mod engine;
mod evidence;
mod geoip;
mod input;
mod lookup;
mod name;
mod output;
mod render;
mod similarity;

pub use cli::{CandidateOptions, Format, generate_candidates};
pub use engine::{Batch, Candidate, Mode, ModeSelection, Profile};
pub use evidence::{
    Inspection, Kind, Observation, Status, UpstreamReport, import_upstream, inspect,
};
pub use geoip::enrich_geoip;
pub use output::python::{
    serialize as serialize_python_report,
    serialize_with_modes as serialize_python_report_with_modes,
};
pub use output::serialize as serialize_report;
pub use similarity::{Similarity, SimilarityAlgorithm, compare_files};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[doc(hidden)]
pub fn run_cli() -> std::process::ExitCode {
    cli::main()
}
