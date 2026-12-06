# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Fetch the 3GPP specs listed in specs.yaml and record every spec file.

For each 3GPP spec, the newest zip of the configured release is downloaded from
the 3GPP archive and unpacked. SCF files are not downloaded (they are supplied
manually) but are checked and hashed. Everything is recorded in
<data_root>/specs/manifest.json.

Usage: python -m telco_kb.fetch_specs
"""

import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

from . import config

SPECS_FILE = config.AI_ROOT / "specs.yaml"
UA = {"User-Agent": "Mozilla/5.0 (telco-kb spec fetcher)"}  # the 3GPP server rejects empty agents


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def http_get(url, tries=5):
    for n in range(tries):      # the 3GPP server drops a connection now and then
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r:
                return r.read()
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.IncompleteRead):
            if n == tries - 1:
                raise
            time.sleep(10 * (n + 1))


def decode_version(code: str) -> str:
    """3GPP version code to dotted form: 'j50' -> '19.5.0' (digits 0-9, then a=10 ...)."""
    return ".".join(str(int(c, 36)) for c in code)


def series_dir(number: str) -> str:
    return f"{number.split('.')[0]}_series"


def fetch_3gpp(cfg, manifest):
    """Pinned specs: newest version in the newest release from `release` up to `all_up_to`."""
    base, low = cfg["base_url"], int(cfg["release"].split("-")[1])
    rels = [f"Rel-{n}" for n in range(cfg.get("all_up_to", low), low - 1, -1)]
    present = {rel: set(re.findall(r"\d+_series", http_get(f"{base}/{rel}/").decode())) for rel in rels}
    listings = {}
    for number, meta in cfg["specs"].items():
        series, stem = series_dir(number), number.replace(".", "")
        for rel in rels:
            if series not in present[rel]:      # a release has only the series it changed
                continue
            if (rel, series) not in listings:
                listings[rel, series] = http_get(f"{base}/{rel}/{series}/").decode("utf-8", "replace")
            codes = sorted(set(re.findall(rf"{stem}-([0-9a-z]{{3}})\.zip", listings[rel, series])),
                           key=version_key)
            if codes:
                download(f"{base}/{rel}/{series}", stem, codes[-1], rel, number, meta, manifest)
                break
        else:
            print(f"[missing] TS {number}: no version in {rels[-1]}..{rels[0]}", file=sys.stderr)


CONVERT_IMAGE = "telco-kb/doc-convert"  # built from deploy/doc-convert


def doc_to_docx(doc: Path):
    """Convert a legacy .doc to .docx beside it (headless LibreOffice in Docker)."""
    out = doc.with_suffix(".docx")
    if not out.exists():
        subprocess.run(["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
                        "-e", "HOME=/tmp", "-v", f"{doc.parent}:/data", CONVERT_IMAGE,
                        "/data", f"/data/{doc.name}"], check=True, capture_output=True)


def version_key(code):
    return [int(ch, 36) for ch in code]


def download(url_dir, stem, code, rel, number, meta, manifest, key=None):
    dest = config.SPECS_DIR / "3gpp" / rel / f"{stem}-{code}"
    zpath = dest.with_suffix(".zip")
    if not zpath.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        zpath.write_bytes(http_get(f"{url_dir}/{stem}-{code}.zip"))
    with zipfile.ZipFile(zpath) as z:
        z.extractall(dest)
        members = [m for m in z.namelist() if not m.endswith("/")]
    for m in [m for m in members if m.lower().endswith(".doc")]:
        doc_to_docx(dest / m)
        members.append(str(Path(m).with_suffix(".docx")))
    manifest[key or f"3gpp/{number}"] = {
        **({"extra": True} if key else {}),
        "org": "3gpp", "number": number, "release": rel, "version": decode_version(code),
        "version_code": code, "zip": str(zpath.relative_to(config.DATA_ROOT)),
        "zip_sha256": sha256(zpath),
        "files": [str((dest / m).relative_to(config.DATA_ROOT)) for m in members],
        "cited_by": meta.get("cited_by", []),
    }
    print(f"[ok] {number} {decode_version(code)} ({rel}, {len(members)} files)")


def fetch_3gpp_archive_latest(cfg, manifest):
    """Newest version of each spec in its archive folder, whatever its release."""
    for number, meta in cfg.get("archive_latest", {}).items():
        stem = number.replace(".", "")
        url_dir = f"{cfg['archive_base_url']}/{series_dir(number)}/{number}"
        codes = sorted(set(re.findall(rf"{stem}-([0-9a-z]{{3}})\.zip",
                                      http_get(url_dir + "/").decode("utf-8", "replace"))),
                       key=version_key)
        if not codes:
            print(f"[missing] {number}: nothing in {url_dir}", file=sys.stderr)
            continue
        code = codes[-1]
        download(url_dir, stem, code, f"Rel-{int(code[0], 36)}", number, meta, manifest)


def fetch_3gpp_all(cfg, manifest):
    """Every other spec in Specs/latest: its newest version in a release up to `all_up_to`."""
    top, base, best = cfg["all_up_to"], cfg["base_url"], {}
    pinned = {n.replace(".", "") for n in [*cfg["specs"], *cfg.get("archive_latest", {})]}
    rels = sorted({int(r) for r in re.findall(r"Rel-(\d+)", http_get(f"{base}/").decode())})
    for rel in [r for r in rels if r <= top]:
        page = http_get(f"{base}/Rel-{rel}/").decode("utf-8", "replace")
        for series in sorted(set(re.findall(r"\d+_series", page))):
            listing = http_get(f"{base}/Rel-{rel}/{series}/").decode("utf-8", "replace")
            for stem, code in set(re.findall(r"/(\d{5}(?:-\d+)*)-([0-9a-z]{3})\.zip", listing)):
                if stem not in pinned and (stem not in best or
                                           (rel, version_key(code)) > best[stem][:2]):
                    best[stem] = (rel, version_key(code), code, series)
    print(f"{len(best)} specs up to Rel-{top}", flush=True)
    for stem, (rel, _, code, series) in sorted(best.items()):
        number = f"{stem[:2]}.{stem[2:]}"
        try:
            download(f"{base}/Rel-{rel}/{series}", stem, code, f"Rel-{rel}", number, {}, manifest)
        except Exception as e:      # one bad zip or .doc must not stop the other ~3,000
            print(f"[error] {number}: {e}", file=sys.stderr, flush=True)


def encode_version(version):
    return "".join("0123456789abcdefghijklmnopqrstuvwxyz"[int(x)] for x in version.split("."))


def fetch_3gpp_extras(cfg, manifest):
    """Older versions kept beside the newest: the newest version of every spec in each of
    `extra_releases`, and the exact `extra_versions` (from the per-spec archive). A version
    equal to the spec's main one is skipped. Downloads run 8 at a time."""
    base, jobs = cfg["base_url"], []
    for rel in cfg.get("extra_releases", []):
        best = {}
        for series in sorted(set(re.findall(r"\d+_series", http_get(f"{base}/{rel}/").decode()))):
            listing = http_get(f"{base}/{rel}/{series}/").decode("utf-8", "replace")
            for stem, code in set(re.findall(r"/(\d{5}(?:-\d+)*)-([0-9a-z]{3})\.zip", listing)):
                if stem not in best or version_key(code) > version_key(best[stem][0]):
                    best[stem] = (code, f"{base}/{rel}/{series}")
        jobs += [(url, stem, code, rel) for stem, (code, url) in best.items()]
    for number, versions in cfg.get("extra_versions", {}).items():
        stem = number.replace(".", "")
        for v in versions:
            code = encode_version(v)
            jobs.append((f"{cfg['archive_base_url']}/{series_dir(number)}/{number}", stem, code,
                         f"Rel-{int(code[0], 36)}"))
    todo = {}
    for url, stem, code, rel in jobs:
        number, v = f"{stem[:2]}.{stem[2:]}", decode_version(code)
        main = manifest.get(f"3gpp/{number}", {})
        key = f"3gpp/{number}@{v}"
        if main.get("version") != v and key not in manifest:
            todo[key] = (url, stem, code, rel, number)
    print(f"{len(todo)} extra versions to fetch", flush=True)

    def one(item):
        key, (url, stem, code, rel, number) = item
        try:
            download(url, stem, code, rel, number, {}, manifest, key=key)
        except Exception as e:
            print(f"[error] {key}: {e}", file=sys.stderr, flush=True)

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(one, sorted(todo.items())))


def fetch_rfcs(cfg, manifest):
    """IETF RFCs as plain text; the title comes from the RFC's JSON record."""
    out = config.SPECS_DIR / "ietf"
    out.mkdir(parents=True, exist_ok=True)
    for n in cfg.get("rfcs", []):
        key, path = f"ietf/RFC{n}", out / f"rfc{n}.txt"
        if key in manifest and path.exists():
            continue
        try:
            path.write_bytes(http_get(f"{cfg['base_url']}/rfc{n}.txt"))
            title = json.loads(http_get(f"{cfg['base_url']}/rfc{n}.json")).get("title", "")
        except Exception as e:
            print(f"[error] RFC {n}: {e}", file=sys.stderr, flush=True)
            continue
        manifest[key] = {"org": "ietf", "number": f"RFC{n}", "version": "1",
                         "title": f"RFC {n}: {title}".strip(": "),
                         "file": str(path.relative_to(config.DATA_ROOT)), "sha256": sha256(path),
                         "files": [str(path.relative_to(config.DATA_ROOT))]}
        print(f"[ok] RFC {n} {title}", flush=True)


ETSI_DIR_RE = re.compile(r'HREF="(/deliver/[^"]+/)"', re.I)


def fetch_etsi_nfv(cfg, manifest):
    """Newest version of release `nfv_release` of every ETSI NFV GS and GR document."""
    base, rel = cfg["base_url"], int(cfg.get("nfv_release", 5))
    root = base.rsplit("/deliver", 1)[0]
    ls = lambda url: [root + h for h in ETSI_DIR_RE.findall(http_get(url).decode("utf-8", "replace"))
                      if len(root + h) > len(url)]
    docs = []
    for kind in ("etsi_gs", "etsi_gr"):
        for group in ls(f"{base}/{kind}/"):
            if "/NFV" not in group:
                continue
            for rng in ls(group):
                docs += ls(rng)
    print(f"{len(docs)} ETSI NFV documents", flush=True)
    out = config.SPECS_DIR / "etsi"

    def one(doc):
        vers = [v for v in ls(doc) if re.search(rf"/0?{rel}\.\d\d\.\d\d_\d\d/$", v)]
        if not vers:
            return
        vdir = max(vers, key=lambda v: [int(x) for x in re.findall(r"\d+", v.rstrip("/").rsplit("/", 1)[1])])
        pdfs = [h for h in re.findall(r'HREF="([^"]+\.pdf)"', http_get(vdir).decode("utf-8", "replace"), re.I)]
        if not pdfs:
            return
        parts = doc.rstrip("/").split("/")          # .../etsi_gs/NFV-IFA/001_099/011
        kind, group, num = parts[-4].split("_")[1].upper(), parts[-3], parts[-1]
        version = ".".join(str(int(x)) for x in vdir.rstrip("/").rsplit("/", 1)[1].split("_")[0].split("."))
        number = f"{kind} {group} {num}"
        path = out / f"{kind}_{group}_{num}_v{version}.pdf"
        key = f"etsi/{number}"
        if manifest.get(key, {}).get("version") == version and path.exists():
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(http_get(root + pdfs[0]))
        manifest[key] = {"org": "etsi", "number": number, "version": version, "release": f"NFV Release {rel}",
                         "title": f"ETSI {number} V{version}", "file": str(path.relative_to(config.DATA_ROOT)),
                         "sha256": sha256(path), "files": [str(path.relative_to(config.DATA_ROOT))]}
        print(f"[ok] {number} {version}", flush=True)

    def safe(doc):
        try:
            one(doc)
        except Exception as e:
            print(f"[error] {doc}: {e}", file=sys.stderr, flush=True)

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(safe, docs))


ORAN_RE = re.compile(r"^(?:\d{4}\.\d\d\.\d\d-)?(?:O-RAN|ORAN)?[ ._-]*(?P<id>.+?)(?:-R(?P<rel>\d{3}))?"
                     r"[ ._-]+[vV](?P<ver>\d+(?:\.\d+)*)\s*\.(?P<ext>pdf|docx)$", re.I)
ORAN_MOVES = {"WG1": "WG10", "SFG": "WG11"}     # specs that moved to another working group
ORAN_GROUP = re.compile(r"^(WG\d+|SFG|SuFG|TIFG|TSC)[ ._-](.+)$")


def oran_id(raw):
    """'WG11.Security-Test-Specifications-TR.O' -> ('WG11', 'securitytestspecification',
    'Security-Test-Specifications'): working group, grouping key, display name. The same spec
    is filed as X, X.0, X.O (letter O), X-TR.0, 'X Y', ... over its versions."""
    m = ORAN_GROUP.match(raw.strip())
    if not m:
        return None                             # drafts and files with no working group
    name = re.sub(r"\.R00\d$", "", m[2])
    name = re.sub(r"(?i)^(?:TR|TS)[.-]|^O-RAN-", "", name)
    name = re.sub(r"(?i)[.-](?:TR|TS)(?=[.-]|$)", "", name)
    name = re.sub(r"[.-][0O]$", "", name.strip())
    return m[1], re.sub(r"[^a-z0-9]", "", name.lower().replace("&", "n")).rstrip("s"), name


def check_oran(manifest):
    """O-RAN specs, supplied manually in specs/oran (the download needs a licence click-through):
    the newest Word or PDF version of each spec, Word preferred. YANG/xlsx bundles are not text."""
    groups = {}
    for f in sorted((config.SPECS_DIR / "oran").iterdir()):
        m = ORAN_RE.match(f.name) if f.is_file() else None
        if not m or "-ERR" in m["id"]:          # unversioned drafts, errata
            continue
        ident = oran_id(re.sub(r"\.(?:TS|TR)\.", ".", m["id"]))
        if not ident:
            continue
        wg, k, name = ident
        ver = tuple(int(x) for x in m["ver"].split("."))
        groups.setdefault((wg, k), []).append((m["rel"] or "", ver, m["ext"].lower() == "docx", name, f))
    for wg, k in list(groups):
        if (ORAN_MOVES.get(wg), k) in groups:
            groups[ORAN_MOVES[wg], k] += groups.pop((wg, k))
    for key in [k for k in manifest if k.startswith("oran/")]:
        del manifest[key]
    names = {}
    for (wg, _), versions in sorted(groups.items()):
        rel, ver, _, name, path = max(versions)  # newest release, then version; Word over PDF
        sid = f"{wg}.{name}"
        names[sid] = names.get(sid, 0) + 1
        sid += f"~{names[sid]}" if names[sid] > 1 else ""
        manifest[f"oran/{sid}"] = {
            "org": "oran", "number": sid, "version": ".".join(f"{v:02d}" for v in ver),
            "release": f"R{rel}" if rel else None, "title": path.stem,
            "file": str(path.relative_to(config.DATA_ROOT)), "sha256": sha256(path),
            "files": [str(path.relative_to(config.DATA_ROOT))]}
    print(f"[ok] O-RAN: {len(groups)} specs")


def check_scf(entries, manifest):
    scf_dir = config.SPECS_DIR / "scf"
    for e in entries:
        path = scf_dir / e["file"]
        if not path.exists():
            print(f"[missing] SCF{e['number']}: {path}", file=sys.stderr)
            continue
        manifest[f"scf/{e['number']}"] = {
            "org": "scf", "number": e["number"], "title": e["title"],
            "version": e.get("version"), "file": str(path.relative_to(config.DATA_ROOT)),
            "sha256": sha256(path),
            "yang_dir": (str((scf_dir / e["yang_dir"]).relative_to(config.DATA_ROOT))
                         if e.get("yang_dir") else None),
        }
        print(f"[ok] SCF{e['number']} {e.get('version') or '(version not in filename)'}")


def main():
    cfg = yaml.safe_load(SPECS_FILE.read_text())
    path = config.SPECS_DIR / "manifest.json"
    manifest = json.loads(path.read_text()) if path.exists() else {}
    if "--extras-only" in sys.argv:          # older versions only, the main ones as they are
        fetch_3gpp_extras(cfg["3gpp"], manifest)
        path.write_text(json.dumps(manifest, indent=2, sort_keys=True))
        return
    if "--ietf-etsi" in sys.argv:            # IETF RFCs and ETSI NFV only
        fetch_rfcs(cfg["ietf"], manifest)
        fetch_etsi_nfv(cfg["etsi"], manifest)
        path.write_text(json.dumps(manifest, indent=2, sort_keys=True))
        return
    check_scf(cfg["scf"], manifest)
    check_oran(manifest)
    fetch_3gpp(cfg["3gpp"], manifest)
    fetch_3gpp_archive_latest(cfg["3gpp"], manifest)
    path.parent.mkdir(parents=True, exist_ok=True)
    if cfg["3gpp"].get("all_up_to"):
        fetch_3gpp_all(cfg["3gpp"], manifest)
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True))
    fetch_3gpp_extras(cfg["3gpp"], manifest)
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
