# Upstream attribution and third-party notices

## dnstwist

The behavior, reference data and golden fixtures derive from
[dnstwist by elceef and contributors](https://github.com/elceef/dnstwist),
revision `341395377f40761fe4152f43fd18eea757b6069a`, licensed under the
Apache License 2.0. See `LICENSE`.

`dictionaries/english.dict`, `dictionaries/french.dict`,
`dictionaries/polish.dict`, `dictionaries/common_tlds.dict` and
`dictionaries/abused_tlds.dict` are unmodified from that revision.
`src/fuzzer/` transcribes the upstream homoglyph, Cyrillic and keyboard
substitution tables.

This project rewrites the supported behavior in Rust. The upstream Python
implementation is used only as an external test reference.

`dictionaries/phishing.dict` is a keyword list curated by this project.
`dictionaries/abused_tlds_2026.dict` is compiled by this project from
Interisle Consulting Group's "Phishing Landscape 2025" report (ranking by
phishing domain score); the source line in the file gives the URL and
retrieval date.

## Python `tld` 0.13.2

`src/tld.rs` ports the `tld` package by Artur Barseghyan, which is
licensed `MPL-1.1 OR GPL-2.0-only OR LGPL-2.1-or-later`. This project
uses it under the MPL-1.1 option. Source: https://github.com/barseghyanartur/tld
The MPL-1.1 text is at https://www.mozilla.org/en-US/MPL/1.1/.

## Public Suffix List

`src/tld/effective_tld_names.dat.txt` is the Public Suffix List from
https://publicsuffix.org/, distributed under the Mozilla Public License 2.0
(https://mozilla.org/MPL/2.0/). The file keeps its original header and is
otherwise unmodified.

## Python `idna` 3.20

`src/idna/` and `tools/gen_idna_tables.py` port and generate tables from the
`idna` package by Kim Davies and contributors.

BSD 3-Clause License

Copyright (c) 2013-2026, Kim Davies and contributors.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

## CPython

`src/idna/punycode.rs` ports `Lib/encodings/punycode.py`, and `py_lower`
in `src/idna/mod.rs` follows the final-sigma handling of `str.lower()`, both
from CPython 3.12. CPython is licensed under the Python Software Foundation
License Version 2 (https://docs.python.org/3/license.html):
Copyright (c) 2001-2024 Python Software Foundation; All Rights Reserved.
