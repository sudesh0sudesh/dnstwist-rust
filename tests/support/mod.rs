//! Shared helpers for the integration tests. Each test binary includes
//! this with `mod support;` and uses only part of it.
#![allow(dead_code)]

pub mod cli;
pub mod fakes;
pub mod format;
pub mod golden;
pub mod scan;
