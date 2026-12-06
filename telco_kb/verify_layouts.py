# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Cross-check extracted layouts against gcc/g++.

For each source and profile, the libclang facts are re-extracted and a program
is generated that prints sizeof/alignof of every named record and offsetof of
every named, non-bitfield field, compiled with gcc (C) or g++ (C++) using the
same include paths and defines. Any difference is reported.

Usage: python -m telco_kb.verify_layouts [--source KEY] [--profile NAME]
"""

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from . import layouts


def program(cfg, headers, types):
    cpp = cfg["language"] == "c++"
    lines = [f'#include "{h}"' for h in headers]
    lines += ["#include <stdio.h>", "#include <stddef.h>", "int main(void) {"]
    align = "alignof" if cpp else "_Alignof"
    checks = []
    for name, t in types.items():
        if t.kind == "enum" or not t.c_ref or "." in name or "(anonymous)" in name:
            continue
        ref = t.c_ref
        lines.append(f'printf("T\\t{name}\\t%zu\\t%zu\\n", sizeof({ref}), {align}({ref}));')
        checks.append(("T", name, None, (t.size_bytes, t.align_bytes)))
        for f in t.fields:
            if f["bitfield_width"] is not None or f["name"] == "(anonymous)" \
                    or f["access"] in ("private", "protected"):
                continue
            lines.append(f'printf("F\\t{name}\\t{f["name"]}\\t%zu\\n", offsetof({ref}, {f["name"]}));')
            checks.append(("F", name, f["name"], f["offset_bits"] // 8))
    lines += ["return 0;", "}"]
    return "\n".join(lines) + "\n", checks


def compile_and_run(cfg, root, defines, src):
    cpp = cfg["language"] == "c++"
    with tempfile.TemporaryDirectory() as d:
        c = Path(d) / ("v.cc" if cpp else "v.c")
        c.write_text(src)
        exe = Path(d) / "v"
        cmd = ["g++" if cpp else "gcc", f"-std={cfg['std']}", "-w"]
        if cpp:
            cmd.append("-Wno-invalid-offsetof")
        cmd += [f"-I{root / inc}" for inc in cfg.get("include", [])]
        cmd += [f"-isystem{d}" for d in layouts.system_includes(cfg)]
        cmd += [f"-D{k}={v}" if v != "" else f"-D{k}" for k, v in defines.items()]
        r = subprocess.run(cmd + [str(c), "-o", str(exe)], capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError(r.stderr[-3000:])
        return subprocess.run([str(exe)], capture_output=True, text=True, check=True).stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", action="append")
    ap.add_argument("--profile", action="append")
    a = ap.parse_args()
    roots = yaml.safe_load(layouts.ROOTS_FILE.read_text())
    bad_total = 0
    for key, cfg in roots.items():
        if a.source and key not in a.source:
            continue
        root = layouts.source_root(key)
        for profile, pcfg in cfg["profiles"].items():
            if a.profile and profile not in a.profile:
                continue
            tu, headers = layouts.parse(cfg, root, layouts.clang_args(cfg, root, pcfg["defines"]))
            types, _ = layouts.collect(tu, root, cfg.get("exclude", ()))
            src, checks = program(cfg, headers, types)
            try:
                out = compile_and_run(cfg, root, pcfg["defines"], src)
            except RuntimeError as e:
                print(f"[error] {key} +{profile}: compile failed\n{e}", file=sys.stderr)
                bad_total += 1
                continue
            got = {}
            for line in out.splitlines():
                p = line.split("\t")
                if p[0] == "T":
                    got[("T", p[1], None)] = (int(p[2]), int(p[3]))
                else:
                    got[("F", p[1], p[2])] = int(p[3])
            bad = [(k, n, f, exp, got.get((k, n, f))) for k, n, f, exp in checks
                   if got.get((k, n, f)) != exp]
            types_checked = sum(1 for c in checks if c[0] == "T")
            print(f"[{'ok' if not bad else 'MISMATCH'}] {key} +{profile}: "
                  f"{types_checked} types, {len(checks) - types_checked} field offsets, "
                  f"{len(bad)} mismatches")
            for b in bad[:20]:
                print("   ", b)
            bad_total += len(bad)
    sys.exit(1 if bad_total else 0)


if __name__ == "__main__":
    main()
