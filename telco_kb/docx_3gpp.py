# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Parse 3GPP specification .docx files into clauses and tables.

3GPP documents use fixed paragraph styles: "Heading 1".."Heading 9" and "H6"
for clauses ("5.1.3.1<TAB>Title"), "TH" for the caption above a table, "PL"
for program listings (ASN.1). Body elements are walked in document order, so
each table is attached to the clause it appears in and to the TH caption
directly before it. Paragraph text is read from the XML so that equation text
(OMML) is kept in linear form.
"""

import re
from dataclasses import dataclass, field

import docx
from docx.oxml.ns import qn

HEADING_RE = re.compile(r"^Heading ([1-9])$")
CLAUSE_RE = re.compile(r"^([0-9A-Z]+(?:\.[0-9A-Za-z]+)*)\s+(.*)$")
TABLE_LABEL_RE = re.compile(r"^(Table\s+[0-9A-Z][0-9A-Za-z.\-]*)\s*:?\s*(.*)$")


@dataclass
class Clause:
    number: str | None
    title: str
    depth: int
    order: int
    lines: list = field(default_factory=list)

    @property
    def text(self):
        return "\n".join(self.lines).strip()


@dataclass
class Table:
    label: str | None
    caption: str | None
    clause_order: int | None
    header: list
    rows: list                 # list of cell-text lists (merged cells appear once)


W_T, W_TAB, W_BR, W_CR = qn("w:t"), qn("w:tab"), qn("w:br"), qn("w:cr")
M_T = "{http://schemas.openxmlformats.org/officeDocument/2006/math}t"
MC_FALLBACK = "{http://schemas.openxmlformats.org/markup-compatibility/2006}Fallback"


def para_text(p_elem):
    """Visible text of a paragraph: runs, tabs, breaks and equation (OMML) text.

    Walked explicitly: python-docx element classes override .text, so lxml's
    itertext() would return every run several times. Deleted text, field codes
    and markup-compatibility fallbacks are skipped.
    """
    out = []

    def walk(e):
        for c in e:
            tag = c.tag
            if tag == MC_FALLBACK:
                continue
            if tag in (W_T, M_T):
                out.append(c.text or "")
            elif tag == W_TAB:
                out.append("\t")
            elif tag in (W_BR, W_CR):
                out.append("\n")
            else:
                walk(c)
    walk(p_elem)
    return "".join(out).replace("\xa0", " ")


def heading_level(style_name):
    if style_name == "H6":
        return 6
    m = HEADING_RE.match(style_name or "")
    return int(m.group(1)) if m else None


def table_rows(tbl):
    rows = []
    for tr in tbl.rows:
        cells, seen = [], set()
        for c in tr.cells:  # merged cells repeat the same object
            if id(c._tc) in seen:
                continue
            seen.add(id(c._tc))
            cells.append("\n".join(para_text(p._p) for p in c.paragraphs).strip())
        rows.append(cells)
    return rows


def parse(path):
    doc = docx.Document(path)
    styles = {s.style_id: s.name for s in doc.styles}
    clauses, tables = [], []
    current = Clause(number=None, title="(front matter)", depth=0, order=0)
    clauses.append(current)
    pending_caption = None
    body = doc.element.body
    for child in body.iterchildren():
        if child.tag == qn("w:p"):
            ppr = child.find(qn("w:pPr"))
            sid = ppr.find(qn("w:pStyle")).get(qn("w:val")) if ppr is not None and \
                ppr.find(qn("w:pStyle")) is not None else None
            style = styles.get(sid, sid or "Normal")
            text = para_text(child).strip()
            level = heading_level(style)
            if level and text:
                parts = text.split("\t", 1)
                m = CLAUSE_RE.match(text.replace("\t", " "))
                if len(parts) == 2 and re.match(r"^[0-9A-Z]+(\.[0-9A-Za-z]+)*$", parts[0].strip()):
                    number, title = parts[0].strip(), parts[1].strip()
                elif m and style != "Heading 1":
                    number, title = m.group(1), m.group(2)
                else:
                    number, title = None, text.replace("\t", " ")
                current = Clause(number=number, title=title, depth=level, order=len(clauses))
                clauses.append(current)
                pending_caption = None
                continue
            if style == "TH" and text:
                pending_caption = text
                continue
            if text:
                current.lines.append(text)
                pending_caption = None
        elif child.tag == qn("w:tbl"):
            rows = table_rows(docx.table.Table(child, doc))
            label = caption = None
            if pending_caption:
                m = TABLE_LABEL_RE.match(pending_caption)
                label, caption = (m.group(1), m.group(2)) if m else (None, pending_caption)
            header = rows[0] if rows else []
            tables.append(Table(label=label, caption=caption, clause_order=current.order,
                                header=header, rows=rows[1:]))
            pending_caption = None
    return clauses, tables
