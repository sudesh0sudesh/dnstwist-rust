# Upstream attribution and third-party notices

The crate's `license` field in `Cargo.toml` names every licence below that
covers code or data in it:

    Apache-2.0 AND MPL-1.1 AND MPL-2.0 AND BSD-3-Clause AND PSF-2.0 AND Unicode-3.0 AND ISC AND MIT-CMU

- `Apache-2.0`: this project's own code, and what derives from dnstwist and
  ppdeep;
- `MPL-1.1`: `src/tld.rs` (Python `tld`);
- `MPL-2.0`: `src/tld/effective_tld_names.dat.txt` (the Public Suffix List,
  embedded with `include_str!`);
- `BSD-3-Clause`: `src/idna/` and `tools/gen_idna_tables.py` (Python `idna`);
- `PSF-2.0`: the CPython ports listed under CPython;
- `Unicode-3.0`: the Unicode-derived tables;
- `ISC`: the dnspython ports;
- `MIT-CMU`: the Pillow ports in `src/scanner/phash.rs`.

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

`src/tld.rs` ports the `tld` package by Artur Barseghyan (Copyright (C)
2013-2026 Artur Barseghyan), which is licensed
`MPL-1.1 OR GPL-2.0-only OR LGPL-2.1-or-later`. This project uses it under
the MPL-1.1 option, so **`src/tld.rs` is licensed under the Mozilla Public
License 1.1**, not Apache-2.0. Its header carries the MPL-1.1 Exhibit A
notice. Source: https://github.com/barseghyanartur/tld
The MPL-1.1 text is at https://www.mozilla.org/en-US/MPL/1.1/.

## Public Suffix List

`src/tld/effective_tld_names.dat.txt` is the Public Suffix List from
https://publicsuffix.org/. **It is licensed under the Mozilla Public
License 2.0** (https://mozilla.org/MPL/2.0/), not Apache-2.0. The file
keeps its original header and is otherwise unmodified.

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

Parts of this project are derived from CPython 3.12, which is licensed
under the Python Software Foundation License Version 2, reproduced below
as shipped with CPython 3.12 (`LICENSE.txt`). Copyright notice:

Copyright (c) 2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010,
2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018, 2019, 2020, 2021, 2022,
2023 Python Software Foundation; All Rights Reserved

Summary of changes (PSF License clause 3):

- `src/idna/punycode.rs` ports CPython's `Lib/encodings/punycode.py` to
  Rust.
- `py_lower` in `src/idna/mod.rs` reproduces `str.lower()`, including its
  final-sigma handling; its case tables in `src/idna/tables.rs` derive from
  CPython's `unicodedata` 15.0.0.
- `src/scanner/py_word.rs` holds tables generated from CPython 3.12.16's
  `re` (the `str` `\w` class and case-insensitive letter matching), and
  `src/scanner/http.rs` reproduces `re`'s matching of upstream's two
  `UrlOpener` patterns.
- `src/py.rs` reimplements the `str.strip()`, `str.splitlines()` and
  `OSError.strerror` behaviour the port depends on.
- `src/scanner/proxy.rs` ports `urllib.request`'s `getproxies()`,
  `getproxies_environment()`, `proxy_bypass()` and the macOS
  `_proxy_bypass_macosx_sysconf()`.
- `src/scanner/http/response.rs` ports `http.client.HTTPResponse` (status
  line, headers under `email.parser`'s compat32 rules, body framing, limits
  and exception texts); `src/scanner/http/client.rs` ports the
  `urllib.request.urlopen` exchange (`Request`, `AbstractHTTPHandler`,
  `ProxyHandler`, `http.client.HTTPConnection`/`HTTPSConnection`), and
  `src/scanner/http.rs` the opener's redirect and error handlers.
- `src/scanner/http/gzip.rs` ports `gzip.decompress`.
- `src/url.rs` ports the parts of `urllib.parse.urlparse` (and
  `_checknetloc`) that upstream's `UrlParser` relies on.
- `src/scanner/registration/strptime.rs` ports `_strptime` (the regex it
  builds per format and its group conversion) for `datetime.strptime`.

```
PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2
--------------------------------------------

1. This LICENSE AGREEMENT is between the Python Software Foundation
("PSF"), and the Individual or Organization ("Licensee") accessing and
otherwise using this software ("Python") in source or binary form and
its associated documentation.

2. Subject to the terms and conditions of this License Agreement, PSF hereby
grants Licensee a nonexclusive, royalty-free, world-wide license to reproduce,
analyze, test, perform and/or display publicly, prepare derivative works,
distribute, and otherwise use Python alone or in any derivative version,
provided, however, that PSF's License Agreement and PSF's notice of copyright,
i.e., "Copyright (c) 2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010,
2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018, 2019, 2020, 2021, 2022, 2023 Python Software Foundation;
All Rights Reserved" are retained in Python alone or in any derivative version
prepared by Licensee.

3. In the event Licensee prepares a derivative work that is based on
or incorporates Python or any part thereof, and wants to make
the derivative work available to others as provided herein, then
Licensee hereby agrees to include in any such work a brief summary of
the changes made to Python.

4. PSF is making Python available to Licensee on an "AS IS"
basis.  PSF MAKES NO REPRESENTATIONS OR WARRANTIES, EXPRESS OR
IMPLIED.  BY WAY OF EXAMPLE, BUT NOT LIMITATION, PSF MAKES NO AND
DISCLAIMS ANY REPRESENTATION OR WARRANTY OF MERCHANTABILITY OR FITNESS
FOR ANY PARTICULAR PURPOSE OR THAT THE USE OF PYTHON WILL NOT
INFRINGE ANY THIRD PARTY RIGHTS.

5. PSF SHALL NOT BE LIABLE TO LICENSEE OR ANY OTHER USERS OF PYTHON
FOR ANY INCIDENTAL, SPECIAL, OR CONSEQUENTIAL DAMAGES OR LOSS AS
A RESULT OF MODIFYING, DISTRIBUTING, OR OTHERWISE USING PYTHON,
OR ANY DERIVATIVE THEREOF, EVEN IF ADVISED OF THE POSSIBILITY THEREOF.

6. This License Agreement will automatically terminate upon a material
breach of its terms and conditions.

7. Nothing in this License Agreement shall be deemed to create any
relationship of agency, partnership, or joint venture between PSF and
Licensee.  This License Agreement does not grant permission to use PSF
trademarks or trade name in a trademark sense to endorse or promote
products or services of Licensee, or any third party.

8. By copying, installing or otherwise using Python, Licensee
agrees to be bound by the terms and conditions of this License
Agreement.
```

## Unicode Character Database

The data tables in `src/idna/tables.rs` (generated by
`tools/gen_idna_tables.py`) derive from the Unicode Character Database, via
Python `idna` 3.20 (Unicode 18.0.0) and CPython's `unicodedata` 15.0.0. So
does the table of decimal-digit (Nd) ranges in
`src/scanner/registration/strptime.rs` (what CPython 3.12's `re` `\d`
matches).
The UCD is distributed under the Unicode License v3
(https://www.unicode.org/license.txt):

```
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2026 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.
```

## dnspython 2.9.2

The DNS client behaviour of the scanner is a port of
[dnspython](https://github.com/rthalley/dnspython) 2.9.2, the library
upstream dnstwist uses: the resolver's retry, server rotation and error
mapping (`src/scanner/dns/resolver.rs`), RRset merging and the
presentation-format rendering of names and rdata (`src/scanner/dns/wire.rs`),
and the DoH request handling (deviation 16). dnspython is licensed under the
ISC License, reproduced here from its distribution:

```
ISC License

Copyright (C) Dnspython Contributors

Permission to use, copy, modify, and/or distribute this software for
any purpose with or without fee is hereby granted, provided that the
above copyright notice and this permission notice appear in all
copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL
WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE
AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL
DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR
PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER
TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
PERFORMANCE OF THIS SOFTWARE.



Copyright (C) 2001-2017 Nominum, Inc.
Copyright (C) Google Inc.

Permission to use, copy, modify, and distribute this software and its
documentation for any purpose with or without fee is hereby granted,
provided that the above copyright notice and this permission notice
appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND NOMINUM DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NOMINUM BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

## ppdeep 20260221

`ssdeep_hash` and `ssdeep_compare` in `src/scanner/lsh.rs` port
[ppdeep](https://github.com/elceef/ppdeep) 20260221 (pure-Python ssdeep,
based on SpamSum by Dr. Andrew Tridgell), which upstream dnstwist imports as
`ssdeep`. ppdeep is Copyright Marcin Ulikowski and is licensed under the
Apache License 2.0 (see `LICENSE`); its `f_table` is reproduced unmodified.
The port computes ppdeep's `_common_substring` test as a longest common
substring by dynamic programming, which gives the same result.

TLSH digests come from the `fast-tlsh` crate (Apache-2.0 OR MIT), checked
against py-tlsh 5.0.0 by the golden tests; no py-tlsh code is copied.

## Pillow 13.0.0

`src/scanner/phash.rs` reimplements, from Pillow 13.0.0, the parts of
`Image.convert('L')` (`Convert.c`: the `L24` luma rounding, palette lookup,
the `I;16` clamp and the `;16B` raw modes' high byte) and of
`Image.resize(..., Image.LANCZOS)` (`Resample.c`: `precompute_coeffs`,
`normalize_coeffs_8bpc` and the 8-bit horizontal and vertical passes) that
upstream dnstwist's `pHash` depends on. The golden tests check it against
Pillow 13.0.0 itself. The code follows Pillow's algorithms, constants
and rounding rules. Pillow is licensed under the MIT-CMU License,
reproduced here from its distribution:

```
The Python Imaging Library (PIL) is

    Copyright © 1997-2011 by Secret Labs AB
    Copyright © 1995-2011 by Fredrik Lundh and contributors

Pillow is the friendly PIL fork. It is

    Copyright © 2010 by Jeffrey 'Alex' Clark and contributors

Like PIL, Pillow is licensed under the open source MIT-CMU License:

By obtaining, using, and/or copying this software and/or its associated
documentation, you agree that you have read, understood, and will comply
with the following terms and conditions:

Permission to use, copy, modify and distribute this software and its
documentation for any purpose and without fee is hereby granted,
provided that the above copyright notice appears in all copies, and that
both that copyright notice and this permission notice appear in supporting
documentation, and that the name of Secret Labs AB or the author not be
used in advertising or publicity pertaining to distribution of the software
without specific, written prior permission.

SECRET LABS AB AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS
SOFTWARE, INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS.
IN NO EVENT SHALL SECRET LABS AB OR THE AUTHOR BE LIABLE FOR ANY SPECIAL,
INDIRECT OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE
OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
PERFORMANCE OF THIS SOFTWARE.
```

## Salvaged code and dependencies

- The pHash grayscale and Lanczos code in `src/scanner/phash.rs` is
  salvaged from this project's earlier `src/similarity.rs` (commit
  `5717e67`), re-checked against Pillow 13.0.0. That code is this
  project's own and is under the Apache License 2.0.
- The DNS wire-format handling (use of `hickory-proto` for message
  encoding and decoding) and the RDAP client (`src/scanner/registration.rs`)
  are salvaged from this project's earlier branch, commit `8a7cb89`
  ("wip: snapshot uncommitted dnstwist-expanded-offline work before
  pure-port merge"), then reworked to the dnspython and upstream semantics
  described above. That code is this project's own and is under the
  Apache License 2.0.
- Crates the build depends on keep their own licences and are not
  redistributed in this repository: `hickory-proto`, `ureq` (with
  `rustls`), `maxminddb`, `signal-hook`, `libc`, `getrandom`, `serde`,
  `serde_json`, `unicode-normalization`, `fast-tlsh` and `image` (PNG
  decoding only) and their dependencies are
  under permissive licences (MIT, Apache-2.0, ISC and similar; see each
  crate). A binary distribution must carry the notices those licences
  require; generate them from `Cargo.lock` (for example with
  `cargo about` or `cargo license`).

## MaxMind DB test databases

`tests/data/GeoIP2-Country-Test.mmdb` and `tests/data/GeoIP2-City-Test.mmdb`
are unmodified copies of `test-data/GeoIP2-Country-Test.mmdb` and
`test-data/GeoIP2-City-Test.mmdb` from https://github.com/maxmind/MaxMind-DB
at commit `5c972a8a85df5557c122f79d6e172c7a5cfe93c5`, fetched once from
`https://raw.githubusercontent.com/maxmind/MaxMind-DB/<commit>/test-data/<file>`
(SHA-256 `fc12d6470b35b70bd3e4534dd433d3e262a6c73f7682f85c344e832d4190f02b`
and `1394af009121820d43b620fea19fc4b6f09141698091c00f70f225a982389035`).
They are test fixtures only and are not built into the binary. Copyright (c)
2013 - 2026 by MaxMind, Inc., licensed under the Apache License, Version 2.0
or the MIT License, at your option; this project uses them under the MIT
License:

```
Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
