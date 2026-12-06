# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Parse SCF specification PDFs into clauses and tables.

Clauses come from the PDF bookmark tree. Tables come from pdfplumber's ruled
grid. SCF documents print the "Table x-y ..." caption below the table; a table
spanning pages is a run of grid parts with the same header row that ends at the
part with a caption under it. Running headers/footers are removed from clause
text.

Field tables (Field / Type / Description) keep the nesting the spec encodes by
indentation: the grid column a field name starts in is its depth.
"""

import re
from collections import Counter
from dataclasses import dataclass, field

import pdfplumber
import pypdf

TOP_OF_PAGE = 130  # pt; body text starts below the running header (~85pt) in SCF documents
Y_TOL = 5  # code-font words sit ~3.5pt off the body-text baseline
CAPTION_RE = re.compile(r"^(Table\s+[0-9A-Z][0-9A-Za-z.]*-[0-9a-z]+)\s*(.*)$")
IDENT_LINE_RE = re.compile(r"^[A-Za-z0-9_\-\[\]\.\(\)/]+$")


@dataclass
class Clause:
    number: str | None
    title: str
    depth: int
    page: int                  # 1-based page of the heading
    top: float | None = None   # y of the heading on that page, when found
    text: str = ""


@dataclass
class Table:
    label: str | None
    caption: str | None
    pages: list
    header: list
    top: float = 0.0                           # y of the table's first part on pages[0]
    x0: float = 0.0                            # left/right edges of the table grid
    x1: float = 0.0
    rows: list = field(default_factory=list)   # list of dicts
    depth_column: str | None = None            # header whose cells carry nesting depth


# ------------------------------------------------------------------ clauses

def outline(path):
    r = pypdf.PdfReader(path)
    out = []

    def walk(items, depth):
        for it in items:
            if isinstance(it, list):
                walk(it, depth + 1)
                continue
            title = " ".join(it.title.split())
            m = re.match(r"^([0-9]+(?:\.[0-9A-Za-z]+)*)\.?\s+(.*)$", title)
            out.append(Clause(number=m.group(1) if m else None,
                              title=m.group(2) if m else title,
                              depth=depth, page=r.get_destination_page_number(it) + 1))
    walk(r.outline, 0)
    return out


def running_lines(pdf, sample=40):
    """Lines that repeat on most pages (headers/footers), digits normalised."""
    pages = pdf.pages[:: max(1, len(pdf.pages) // sample)]
    counts = Counter()
    for p in pages:
        lines = {re.sub(r"\d+", "#", ln.strip()) for ln in (p.extract_text() or "").splitlines()}
        counts.update(lines)
    return {ln for ln, n in counts.items() if n >= 0.6 * len(pages) and ln}


# ------------------------------------------------------------------- tables

def cell_text(chars, bbox):
    """Text of the characters whose centre lies inside bbox.

    Cropping would also take characters that merely touch the cell, which in
    these specs pulls letters out of neighbouring cells (the tables use thin
    padding cells that span many rows).
    """
    if bbox is None:
        return None
    x0, top, x1, bottom = bbox
    inside = [c for c in chars
              if x0 <= (c["x0"] + c["x1"]) / 2 <= x1 and top <= (c["top"] + c["bottom"]) / 2 <= bottom]
    return pdfplumber.utils.extract_text(inside, x_tolerance=1.5, y_tolerance=Y_TOL) if inside else ""


def join_ident(text):
    """Join a wrapped identifier ('num-PRB-Sym-RM-Pat\\nterns-v4') without spaces."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if lines and all(IDENT_LINE_RE.match(ln) for ln in lines):
        return "".join(lines)
    return " ".join(lines)


def join_type(text):
    out, depth = "", 0
    for ln in (ln.strip() for ln in text.splitlines() if ln.strip()):
        if out and depth == 0:
            out += " "
        out += ln
        depth += ln.count("[") - ln.count("]")
    return out


def table_rows(page, tbl):
    """Rows as lists of (x0, x1, text) for the cells of each grid row."""
    rows, chars = [], page.chars
    for row in tbl.rows:
        cells = [(c[0], c[2], cell_text(chars, c)) for c in row.cells if c is not None]
        cells = [(x0, x1, t) for x0, x1, t in cells if t is not None]
        rows.append(cells)
    return rows


def header_of(rows):
    if not rows:
        return None
    first = [(x0, x1, " ".join(t.split())) for x0, x1, t in rows[0] if t.strip()]
    return first or None


def caption_below(bottom, lines, max_gap=30):
    """'Table x-y ...' line printed just under y=bottom, if any."""
    for ln in lines:
        if bottom - 1 <= ln["top"] <= bottom + max_gap:
            m = CAPTION_RE.match(ln["text"].strip())
            if m:
                return m.group(1), m.group(2).strip()
    return None


def assign(header, x0, x1):
    """Header column whose x-range contains the cell's centre."""
    cx = (x0 + x1) / 2
    for hx0, hx1, name in header:
        if hx0 - 1 <= cx <= hx1 + 1:
            return name
    return None


def build_rows(table, raw_rows):
    header = table.header
    names = [h[2] for h in header]
    depth_col = names[0] if names else None
    first_x0, first_x1 = header[0][0], header[0][1]
    second_x0 = header[1][0] if len(header) > 1 else first_x1
    for cells in raw_rows:
        if not any(t.strip() for _, _, t in cells):
            continue
        rec, depth_x = {}, None
        for x0, x1, t in cells:
            if not t.strip():
                continue
            if first_x0 - 6 <= x0 < first_x1 and x1 > second_x0 + 5:
                # A cell starting in the first column and spanning past it: loop
                # brackets ("For num-PDUs {", "} // num-PDUs") and notes.
                rec["_span"] = " ".join(t.split())
                depth_x = x0 if depth_x is None else depth_x
                continue
            col = assign(header, x0, x1)
            if col is None and x0 >= first_x0 - 1 and x0 < first_x1:
                col = depth_col
            if col is None:
                continue
            if col == depth_col and depth_x is None:
                depth_x = x0
            joined = join_ident(t) if col in (depth_col, "Field", "Message", "Tag") else (
                join_type(t) if col.lower() == "type" else t.strip())
            rec[col] = (rec[col] + "\n" + joined) if col in rec else joined
        if not rec:
            continue
        only_last = set(rec) == {names[-1]} and len(names) > 1
        if only_last and table.rows and "_span" not in table.rows[-1]:
            # Description wrapped onto its own grid row (or the next page).
            prev = table.rows[-1]
            prev[names[-1]] = (prev.get(names[-1], "") + "\n" + rec[names[-1]]).strip()
            continue
        rec["_x"] = depth_x
        table.rows.append(rec)


def finalize_depth(table):
    xs = sorted({round(r["_x"]) for r in table.rows if r.get("_x") is not None})
    levels = []
    for x in xs:  # cluster positions closer than 3pt
        if not levels or x - levels[-1] > 3:
            levels.append(x)
    for r in table.rows:
        x = r.pop("_x")
        if x is not None and len(levels) > 1:
            r["_depth"] = max(i for i, lv in enumerate(levels) if round(x) >= lv - 3)
    table.depth_column = table.header[0][2] if len(levels) > 1 else None


def outer_tables(page):
    """Tables on the page minus those drawn inside another table's cell.

    The outer cell already holds the nested table's text.
    """
    found = page.find_tables()

    def inside(a, b):
        return a is not b and a[0] >= b[0] - 1 and a[1] >= b[1] - 1 and a[2] <= b[2] + 1 \
            and a[3] <= b[3] + 1
    return [t for t in found if not any(inside(t.bbox, o.bbox) for o in found if o is not t)]


def tables(path):
    out, open_table = [], None
    with pdfplumber.open(path) as pdf:
        for pno, page in enumerate(pdf.pages, start=1):
            lines = page.extract_text_lines(y_tolerance=Y_TOL)
            for tbl in sorted(outer_tables(page), key=lambda t: t.bbox[1]):
                raw = table_rows(page, tbl)
                header = header_of(raw)
                if not header:
                    continue
                names = [h[2] for h in header]
                same_header = open_table is not None and [h[2] for h in open_table.header] == names
                # Some documents (e.g. SCF223) do not repeat the header row on the next
                # page: a part at the top of the page with the same left/right edges as
                # a still-open (uncaptioned) table continues it.
                headless = (open_table is not None and not same_header
                            and open_table.pages[-1] == pno - 1
                            and tbl.bbox[1] < TOP_OF_PAGE
                            and abs(tbl.bbox[0] - open_table.x0) < 3
                            and abs(tbl.bbox[2] - open_table.x1) < 3)
                if same_header or headless:
                    open_table.pages.append(pno)
                    body = raw[1:] if same_header else raw
                else:
                    open_table = Table(label=None, caption=None, pages=[pno], header=header,
                                       top=tbl.bbox[1], x0=tbl.bbox[0], x1=tbl.bbox[2])
                    out.append(open_table)
                    body = raw[1:]
                build_rows(open_table, body)
                cap = caption_below(tbl.bbox[3], lines)
                if cap:
                    open_table.label, open_table.caption = cap
                    open_table = None
    for t in out:
        finalize_depth(t)
        t.header = [h[2] for h in t.header]
    return out


HEADING_RE = re.compile(r"^(\d+(?:\.\d+){0,6}|Annex [A-Z])\.?\s+([A-Z].{1,120})$")


def text_headings(cands, body_font):
    """Clauses from numbered heading lines, for PDFs without a bookmark tree. A heading is set
    in another font or size than the body text (this also skips margin line numbers, which
    are in the body font). The last line with a number wins, so the table of contents (which
    comes first) is overridden by the body; lines ending in dot leaders or a page number are
    contents lines."""
    found = {}
    for pno, top, chars in cands:
        while chars and chars[0]["text"].isdigit() and (chars[0]["fontname"], round(chars[0]["size"])) == body_font:
            chars = chars[1:]                   # margin line number
        if not chars or (chars[0]["fontname"], round(chars[0]["size"])) == body_font:
            continue
        t = chars[0]["text"]
        for a, b in zip(chars, chars[1:]):
            t += (" " if b["x0"] - a["x1"] > 1 else "") + b["text"]
        t = " ".join(t.split())
        m = HEADING_RE.match(t)
        if m and not re.search(r"(?:\.{3,}|\s\d+)$", t):
            found[m[1]] = Clause(number=m[1], title=m[2], depth=m[1].count("."), page=pno, top=top)
    return list(found.values())


def clause_texts(path, clauses, table_boxes):
    """Fill clause.text: page text between consecutive headings, minus tables and running lines."""
    with pdfplumber.open(path) as pdf:
        drop = running_lines(pdf)
        page_lines, fonts, cands = {}, Counter(), []
        for pno, page in enumerate(pdf.pages, start=1):
            boxes = table_boxes.get(pno, [])
            kept = page.filter(lambda o: not any(
                b[0] <= o.get("x0", 0) <= b[2] and b[1] <= o.get("top", 0) <= b[3] for b in boxes))
            lines = [ln for ln in kept.extract_text_lines(y_tolerance=Y_TOL)
                     if re.sub(r"\d+", "#", ln["text"].strip()) not in drop]
            page_lines[pno] = [(ln["top"], ln["text"]) for ln in lines]
            if not clauses:                     # no bookmarks: collect heading-like lines
                for ln in lines:
                    chars = [c for c in ln["chars"] if c["text"].strip()]
                    fonts.update((c["fontname"], round(c["size"])) for c in chars)
                    if re.match(r"^\s*(?:\d+\s+)?(?:\d|Annex )", ln["text"]):
                        cands.append((pno, ln["top"], chars))
    if not clauses:
        clauses = text_headings(cands, fonts.most_common(1)[0][0] if fonts else None)
    for c in clauses:  # locate each heading on its page
        key = f"{c.number} {c.title}" if c.number else c.title
        for top, text in page_lines.get(c.page, []):
            if " ".join(text.split()).startswith(" ".join(key.split())[:40]):
                c.top = top
                break
    order = sorted(range(len(clauses)), key=lambda i: (clauses[i].page, clauses[i].top or 0))
    for k, i in enumerate(order):
        c = clauses[i]
        end = clauses[order[k + 1]] if k + 1 < len(order) else None
        chunks = []
        last_page = end.page if end else max(page_lines)
        for pno in range(c.page, last_page + 1):
            for top, text in page_lines.get(pno, []):
                if pno == c.page and c.top is not None and top <= c.top:
                    continue
                if end and pno == end.page and end.top is not None and top >= end.top:
                    continue
                if end and pno == end.page and end.top is None:
                    continue
                chunks.append(text)
        c.text = "\n".join(chunks).strip()
    return clauses


def table_bboxes(path):
    boxes = {}
    with pdfplumber.open(path) as pdf:
        for pno, page in enumerate(pdf.pages, start=1):
            boxes[pno] = [t.bbox for t in outer_tables(page)]
    return boxes


def parse(path):
    tbls = tables(path)
    cls = clause_texts(path, outline(path), table_bboxes(path))
    return cls, tbls
