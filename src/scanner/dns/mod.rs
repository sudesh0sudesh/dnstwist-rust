//! DNS for the scanner: wire adapters and dnspython-compatible text
//! (`wire`), and the UDP, TCP and DoH transports (`transport`). The
//! resolver state machine (Task 3) sits on top of these.

pub(crate) mod transport;
pub(crate) mod wire;
