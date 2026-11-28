# Upstream attribution

The compatible offline edit behaviors and reference data derive from
[dnstwist by elceef and contributors](https://github.com/elceef/dnstwist),
revision `341395377f40761fe4152f43fd18eea757b6069a`, licensed under
Apache License 2.0. See `LICENSE`.

`dictionaries/english.dict`, `dictionaries/french.dict`, and
`dictionaries/polish.dict` are unmodified from that revision.
`dictionaries/abused_tlds.dict` is also unmodified.
`dictionaries/common_tlds.dict` omits one entry, `za`, which the pinned
Public Suffix List does not recognize as an exact ICANN suffix.
`src/engine/tables.rs` transcribes the upstream homoglyph, Cyrillic, and
keyboard substitution tables.

This project rewrites the supported behavior in Rust. The upstream Python
implementation is used only as an external test and benchmark reference.

The ssdeep implementation follows the Apache-2.0-licensed
[ppdeep](https://github.com/elceef/ppdeep) 20260221 fallback by Marcin
Ulikowski, based on SpamSum by Andrew Tridgell. The local screenshot
comparison uses the grayscale and Lanczos resampling behavior of
[Pillow 10.3.0](https://github.com/python-pillow/Pillow/tree/10.3.0).
