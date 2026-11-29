//! Scanner options. For now only the test hooks; `ScanOptions` and the
//! tunables arrive with Task 4.

use std::net::SocketAddr;

/// Hooks for tests. Not part of the public API.
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct TestHooks {
    /// `None`: connect for real. `Some(map)`: every TCP connect made
    /// through `net::connect` is looked up by the literal `(host, port)`
    /// it was given and goes to the mapped address instead; anything
    /// unmapped fails with `ConnectionRefused` (default deny).
    pub connect_map: Option<Vec<((String, u16), SocketAddr)>>,
}
