# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""fetch.strip_git removes a clone's .git dir and its submodules' .git files. Run: .venv/bin/python tests/test_strip_git.py"""

import tempfile
from pathlib import Path

from telco_kb.fetch import strip_git

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    (root / ".git" / "modules" / "sub").mkdir(parents=True)
    (root / "sub").mkdir()
    (root / "sub" / ".git").write_text("gitdir: ../.git/modules/sub\n")
    (root / "sub" / "a.c").write_text("int a;\n")
    (root / ".gitignore").write_text("build/\n")
    strip_git(root)
    assert sorted(str(p.relative_to(root)) for p in root.rglob("*")) == [".gitignore", "sub", "sub/a.c"]
print("ok")
