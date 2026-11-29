#!/usr/bin/env python3
"""Record how the pinned upstream parses WHOIS text, for tests/registration.rs.

Usage (from the repository root, with the venv built by setup.sh):

    DEST/venv/bin/python tools/reference/registration_tables.py --upstream DEST \
        --out tests/data/registration_tables.json

Three tables, all computed by the pinned Python and dnstwist.py:

* ``strptime``: each input against each of ``Whois._brute_datetime``'s
  formats (``datetime.strptime``), as ``[Y, m, d, H, M, S, utcoffset in
  microseconds or null]`` or null for a ValueError, plus the
  ``_brute_datetime`` result as ``%Y-%m-%d``;
* ``extract``: ``Whois._extract(response)``'s registrar and creation date
  (``%Y-%m-%d``);
* ``refer``: the server ``Whois.query`` would follow (its ``refer:`` regex).
"""

import argparse
import ast
import datetime
import inspect
import json
import re
from pathlib import Path

import golden

FORMATS_SOURCE = "formats = ("

STRPTIME_INPUTS = [
    # the documented shapes
    "2001-02-03T04:05:06Z", "2001-02-03 04:05:06+0100", "2001-02-03 04:05",
    "2001.02.03 04:05", "2001.02.03 04:05:06", "03.02.2001 04:05:06",
    "Sat Feb 03 2001", "03-Feb-2001", "2001-02-03",
    # lenient digit counts and case
    "2001-2-3T4:5:6Z", "2001-02-03t04:05:06z", "2001-1-2", "2001-1-12", "2001-11-1",
    "2001-02- 3", " 3.02.2001 04:05:06", "3.2.2001 4:5:6", "2001.2.3 4:05:06",
    "2001-02-03 4:5", "sat feb 3 2001", "SAT FEB  3 2001", "3-FEB-2001", "09-oct-2008",
    "18-JUN-2018", "Thu Jan 01 1970", "Mon Feb 03 2001",
    # ranges, calendars and leftovers
    "2001-02-03T24:00:00Z", "2001-02-03T23:59:60Z", "2001-02-03T23:59:61Z",
    "2001-02-29T00:00:00Z", "2000-02-29T00:00:00Z", "1900-02-29", "2000-02-29",
    "0000-01-01T00:00:00Z", "0001-01-01", "9999-12-31", "2001-13-01", "2001-00-01",
    "2001-1-32", "2001-04-31", "2001-02-031", "2001-02-03T04:05:06.0Z",
    "2001-02-03T04:05:06", "2001-02-03 ", " 2001-02-03", "2001-02-03\t04:05",
    "2001-02-03  04:05", "2001-02-03　04:05", "2001-02-03\n04:05",
    "Mon Feb 30 2001", "Xyz Feb 03 2001", "Sat Fbr 03 2001", "03-Feb-01",
    "10/11/2011", "", " ", "20010203", "2001-1-1 10:00", "12-Feb-2001",
    # %z
    "2001-02-03 04:05:06+01:00", "2001-02-03 04:05:06-0130", "2001-02-03 04:05:06Z",
    "2001-02-03 04:05:06z", "2001-02-03 04:05:06-2359", "2001-02-03 04:05:06+2400",
    "2001-02-03 04:05:06+9959", "2001-02-03 04:05:06+01:00:30", "2001-02-03 04:05:06+010030",
    "2001-02-03 04:05:06+010030.123", "2001-02-03 04:05:06-01:00:30.1234567",
    "2001-02-03 04:05:06+01:00:30.123456", "2001-02-03 04:05:06+01:0030",
    "2001-02-03 04:05:06+0100:30", "2001-02-03 04:05:06+01:60", "2001-02-03 04:05:06+1",
    "2001-02-03 04:05:06 +0100", "2001-02-03 04:05:06+01:00:3",
    "2017-01-01 00:00:00Z", "2016-05-06 07:08:09+01:00",
    # Unicode digits (re \d and int() take any Nd) and case-folding exotics
    "２００１-０２-０３", "٢٠٠١-٢-٣",
    "2001-02-03T04:05:0\U0001d7d6Z", "\U0001d7ec001-02-03",
    "Sat ſep 01 2001", "FRİ Sep 07 2001", "Frı Sep 07 2001", "Fri ſep 07 2001",
    "Fri Sep 07 2001",
]

EXTRACT_INPUTS = [
    "",
    "Registrar: First Line\r\nCreation Date: 2001-02-03\r\n",
    "x\nRegistrar: Example, Inc.\nCreation Date: 2001-02-03T04:05:06Z\n",
    "x\r\nRegistrar:\r\n   Name: Indented Registrar\r\n",
    "x\nRegistrar: Name: Inline\n",
    "x\nRegistrar: Name:  Two Spaces\n",
    "x\nRegistrar: name:\nNext\n",
    "x\nRegistrar:\nName:\nFoo\n",
    "x\nRegistrar:\nname:x\n",
    "x\nRegistrar:\n\n\n",
    "x\nRegistrar:",
    "x\nRegistrar:   \n",
    "x\nRegistrar:　\n",
    "x\nRegistrar:  Foo\n",
    "x\nRegistrar :Foo\n",
    "x\n  Registrar  :  Spaced  \n",
    "x\nREGISTRAR....: Dotted\n",
    "x\nRegistrar. . .: Mixed\n",
    "x\nRegistrar\t: Tab\n",
    "x\nSponsoring Registrar: Sponsor\n",
    "x\n%Registrar: hidden\nRegistrar: shown\n",
    "x\n  %Registrar: kept\nRegistrar: after\n",
    "x\rRegistrar: CR only\r",
    "x\x0bRegistrar: VT\x0b",
    "x Registrar: LS ",
    "x\u0085Registrar: NEL\u0085",
    "x\nregıstrar: dotless\n",
    "x\nREGİSTRAR: dotted capital\n",
    "x\nregiſtrar: long s\n",
    "x\nregistrar: A\nregistrar: B\n",
    "x\nRegistrar: trailing   \t\n",
    "x\nCreated On: 2020-01-02 03:04:05+0000\n",
    "x\nCreated: 2014-02-03\n",
    "x\ncreated on....: 18-JUN-2018\n",
    "x\nCreation Date: 2001.02.03 04:05\n",
    "x\nregistered on: 03-Mar-2019\n",
    "x\nRegistered: 2015-03-04   \n",
    "x\nRegistered On : 2015-03-04\n",
    "x\nCreated:\n2020-01-02\n",
    "x\nCreated: garbage\nCreation Date: 2020-01-02\n",
    "x\nCreation  Date: 2020-01-02\n",
    "x\nCREATION DATE: 10/11/2011\n",
    "x\nCreation Date: 2012-01-02T03:04:05.0Z\n",
    "x\nCreated on: Sat Sep 08 2007\n",
    "x\nRegistered on: 2016-05-06 07:08:09+01:00\n",
    "x\nCreation Date: 2017-01-01 00:00:00Z\n",
    "x\ncreated: 2001-02-29\n",
    "x\nCreated:\n\n",
    "Domain: d\r\n\r\nRegistrar:\r\n\r\n  Name:\tTabbed\r\nCreated:   2001-02-03\r\n",
]

REFER_INPUTS = [
    "refer:        whois.nic.test\n",
    "REFER: whois.nic.example\n",
    "% IANA\n\nrefer:\twhois.x\n",
    "refer:\n  whois.next.line\n",
    "xrefer: a.b\n",
    "refer:whois.no.space\n",
    "refer: _bad\nrefer: good.example\n",
    "refer: WHOIS.UPPER.TEST\n",
    "refer: whoİs.x\n",
    "refer: whoKis.x\n",
    "refer: aéb\n",
    "refer: -.-\n",
    "Refer : spaced.colon\n",
    "nothing here\n",
    "refer:   \n",
]

REFER_RE = r"refer:\s+(?P<server>[-.a-z0-9]+)"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    M, _ = golden.load_upstream(a.upstream)
    whois = M.Whois()

    # the formats, read from the pinned source rather than copied
    src = inspect.getsource(M.Whois._brute_datetime)
    start = src.index(FORMATS_SOURCE) + len("formats = ")
    formats = ast.literal_eval(src[start:src.index(")", start) + 1])
    assert len(formats) == 9, formats
    # the refer: regex is the one Whois.query uses
    assert REFER_RE in inspect.getsource(M.Whois.query)

    def parsed(s, f):
        try:
            dt = datetime.datetime.strptime(s, f)
        except ValueError:
            return None
        off = dt.utcoffset()
        off = None if off is None else off // datetime.timedelta(microseconds=1)
        return [dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, off]

    def ymd(dt):
        return None if dt is None else dt.strftime("%Y-%m-%d")

    strptime = []
    for s in STRPTIME_INPUTS:
        strptime.append({
            "input": s,
            "formats": [parsed(s, f) for f in formats],
            "brute": ymd(whois._brute_datetime(s)),
        })
    extract = []
    for s in EXTRACT_INPUTS:
        r = whois._extract(s)
        extract.append({"input": s, "registrar": r["registrar"], "created": ymd(r["creation_date"])})
    refer = []
    for s in REFER_INPUTS:
        m = re.search(REFER_RE, s, re.IGNORECASE | re.MULTILINE)
        refer.append({"input": s, "server": m.group("server") if m else None})

    table = {"formats": list(formats), "strptime": strptime, "extract": extract, "refer": refer}
    Path(a.out).write_text(json.dumps(table, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print("strptime %d, extract %d, refer %d" % (len(strptime), len(extract), len(refer)))


if __name__ == "__main__":
    main()
