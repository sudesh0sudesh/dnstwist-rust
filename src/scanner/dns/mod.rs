//! DNS for the scanner: wire adapters and dnspython-compatible text
//! (`wire`), the UDP, TCP and DoH transports (`transport`), the
//! dnspython resolver state machine on top of them (`resolver`), and the
//! default public resolvers (`public`, deviation 25).

pub(crate) mod public;
pub(crate) mod resolver;
pub(crate) mod transport;
pub(crate) mod wire;
