//! DNS for the scanner: wire adapters and dnspython-compatible text
//! (`wire`), the UDP, TCP and DoH transports (`transport`), and the
//! dnspython resolver state machine on top of them (`resolver`).

pub(crate) mod resolver;
pub(crate) mod transport;
pub(crate) mod wire;
