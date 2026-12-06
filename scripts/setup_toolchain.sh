#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

# Fetch the headers the parsers need that are not part of the cloned sources.
#   clang-resource-18  clang's builtin headers (stddef.h, ...) matching the libclang wheel
#                      pinned in pyproject.toml; the wheel ships libclang.so without them.
#   cuda-13.3          CUDA runtime headers (cuda_runtime.h, cuda.h, ...): Aerial's cuphy.h
#                      includes them. Aerial builds on nvcr.io/nvidia/cuda:13.3.0-devel
#                      (cuPHY-CP/container/versions.sh) and pins nvcc 13.3.33
#                      (aerial_base_recipe.py); headers from NVIDIA's PyPI wheels
#                      nvidia-cuda-runtime 13.3.29, nvidia-cuda-crt 13.3.33 (crt/) and
#                      nvidia-cuda-cccl 13.3.3.3.1 (nv/target; Aerial's CMakeLists adds
#                      include/cccl). The repo does not record which CCCL build the 13.3.0
#                      image carries; 13.3.3.3.1 is the first in the 13.3 line.
#                      Headers only, nothing is run.
#   gsl-lite, wise_enum, tl-expected, fmt
#                      header-only libraries Aerial's headers include, at the commits
#                      Aerial pins (cuPHY-CP/container/aerial_base_recipe.py).
set -euo pipefail

LLVM_TAG="llvmorg-18.1.1"
CUDA_WHEELS="nvidia-cuda-runtime==13.3.29 nvidia-cuda-crt==13.3.33 nvidia-cuda-cccl==13.3.3.3.1"
DATA="${TELCO_KB_DATA:-$(cd "$(dirname "$0")/../.." && pwd)/kb_data}"
PIP="$(cd "$(dirname "$0")/.." && pwd)/.venv/bin/pip"
TC="$DATA/toolchain"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

DEST="$TC/clang-resource-18"
if [ -f "$DEST/include/stddef.h" ]; then
  echo "clang resource headers already present: $DEST"
else
  git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$LLVM_TAG" --filter=blob:none --sparse \
    https://github.com/llvm/llvm-project.git "$TMP/llvm"
  git -C "$TMP/llvm" sparse-checkout set clang/lib/Headers
  mkdir -p "$DEST"
  rm -rf "$DEST/include"
  cp -r "$TMP/llvm/clang/lib/Headers" "$DEST/include"
  echo "installed clang resource headers ($LLVM_TAG) to $DEST"
fi

DEST="$TC/cuda-13.3"
if [ -f "$DEST/include/cuda_runtime.h" ] && [ -f "$DEST/include/crt/host_config.h" ] && [ -d "$DEST/include/cccl" ]; then
  echo "CUDA headers already present: $DEST"
else
  mkdir -p "$TMP/cuda"
  "$PIP" download --quiet --no-deps --only-binary=:all: --platform manylinux2014_x86_64 \
    -d "$TMP/cuda" $CUDA_WHEELS
  rm -rf "$DEST" && mkdir -p "$DEST"
  python3 -I - "$TMP/cuda" "$DEST" <<'EOF'
import glob, pathlib, sys, zipfile
src, dest = sys.argv[1], pathlib.Path(sys.argv[2])
wheels = sorted(glob.glob(f"{src}/*.whl"))
for whl in wheels:
    with zipfile.ZipFile(whl) as z:
        for n in z.namelist():
            if "/include/" in n and not n.endswith("/"):
                out = dest / "include" / n.split("/include/", 1)[1]
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(z.read(n))
            elif n.endswith(("LICENSE", "License.txt", "LICENSE.txt")):
                (dest / pathlib.Path(n).name).write_bytes(z.read(n))
(dest / "SOURCE").write_text("".join(pathlib.Path(w).name + "\n" for w in wheels))
EOF
  echo "installed CUDA headers ($CUDA_WHEELS) to $DEST"
fi

# Header-only libraries at the commits Aerial pins (cuPHY-CP/container/aerial_base_recipe.py).
# fetch_git NAME URL COMMIT SRC_DIR DEST_SUBDIR: copies SRC_DIR of the checkout to
# $TC/NAME/include/DEST_SUBDIR (the layout the library's CMake install produces).
fetch_git() {
  local name="$1" url="$2" commit="$3" src="$4" sub="$5" dest="$TC/$1"
  if [ -f "$dest/SOURCE" ] && [ "$(cat "$dest/SOURCE")" = "$url $commit" ]; then
    echo "$name already present: $dest"
    return
  fi
  rm -rf "$TMP/$name" && git init --quiet "$TMP/$name"
  git -C "$TMP/$name" fetch --quiet --depth 1 "$url" "$commit"
  git -C "$TMP/$name" -c advice.detachedHead=false checkout --quiet FETCH_HEAD
  rm -rf "$dest" && mkdir -p "$dest/include/$sub"
  if [ -d "$TMP/$name/$src" ] && [ "$src" != "." ]; then
    cp -r "$TMP/$name/$src/." "$dest/include/$sub/"
  else
    cp "$TMP/$name"/*.h* "$dest/include/$sub/"
  fi
  cp "$TMP/$name"/LICENSE* "$dest/" 2>/dev/null || true
  echo "$url $commit" > "$dest/SOURCE"
  echo "installed $name ($commit) to $dest"
}

fetch_git gsl-lite https://github.com/gsl-lite/gsl-lite.git 56dab5ce071c4ca17d3e0dbbda9a94bd5a1cbca1 include ""
fetch_git wise_enum https://github.com/quicknir/wise_enum.git 34ac79f7ea2658a148359ce82508cc9301e31dd3 . wise_enum
fetch_git tl-expected https://github.com/TartanLlama/expected.git 1770e3559f2f6ea4a5fb4f577ad22aeb30fbd8e4 include ""
fetch_git fmt https://github.com/fmtlib/fmt.git e69e5f977d458f2650bb346dadf2ad30c5320281 include ""
