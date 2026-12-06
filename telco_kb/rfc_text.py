# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Parse an IETF RFC (plain text) into clauses.

Pages are separated by form feeds, each with a running footer ('Postel  [Page 3]') and,
from page 2, a running header ('RFC 791  Internet Protocol  September 1981'); both are
dropped. A clause starts at a line in column 0 such as '3.1.  Internet Header Format'
or 'Appendix A.  Examples'; table-of-contents lines (dot leaders, page numbers) are not
headings. Text before the first heading is the front matter.
"""

import re

HEADING_RE = re.compile(r"^((?:\d+(?:\.\d+)*|Appendix [A-Z](?:\.\d+)*|[A-Z](?:\.\d+)+))\.?\s{1,4}(\S.{0,90})$")
# old RFCs (791, 793, ...) center top-level headings in capitals: '   1.  INTRODUCTION'
CENTER_RE = re.compile(r"^\s{8,}(\d+|APPENDIX [A-Z])[.:]?\s{1,4}([A-Z][A-Z0-9 &,/()'-]+)$")
TOC_RE = re.compile(r"\.{3,}|\s\d+\s*$")
FOOTER_RE = re.compile(r"\[Page \d+\]\s*$")
HEADER_RE = re.compile(r"^RFC \d+\s{2,}.*\s{2,}\S.*$")


def clauses(text):
    """[(number, title, depth, text)] in document order."""
    lines = [l.rstrip() for l in text.replace("\r", "").split("\n")
             if not FOOTER_RE.search(l) and not HEADER_RE.match(l.replace("\f", ""))]
    out, cur = [], [None, "(front matter)", 0, []]
    for raw in lines:
        line = raw.replace("\f", "")
        m = HEADING_RE.match(line) or CENTER_RE.match(line)
        if m and not TOC_RE.search(line):
            out.append(cur)
            number = re.sub(r"(?i)^appendix ", "", m[1])
            cur = [number, m[2].strip(), number.count(".") + 1, []]
            continue
        cur[3].append(line)
    out.append(cur)
    return [(n, t, d, re.sub(r"\n{3,}", "\n\n", "\n".join(body)).strip())
            for n, t, d, body in out if n or "\n".join(body).strip()]


if __name__ == "__main__":
    sample = ("RFC 791  x\n\nTable of Contents\n\n  1.  INTRODUCTION ........ 1\n\n"
              "1.  INTRODUCTION\n\n  1.1.  Motivation\n\nThe Internet Protocol is designed.\n\n"
              "Postel                                                          [Page 1]\n\f\n"
              "RFC 791                                                   September 1981\n"
              "                                                 Internet Protocol\n"
              "                              3.  SPECIFICATION\n\n3.1.  Internet Header Format\n\n  A summary of the contents.\n"
              "Appendix A.  Examples & Scenarios\n\n  Example 1.\n")
    got = [(n, t) for n, t, d, x in clauses(sample)]
    assert got == [(None, "(front matter)"), ("1", "INTRODUCTION"), ("3", "SPECIFICATION"),
                   ("3.1", "Internet Header Format"), ("A", "Examples & Scenarios")], got
    assert "Postel" not in "".join(x for *_, x in clauses(sample))
    print("rfc_text ok")
