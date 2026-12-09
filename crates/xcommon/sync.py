#!/usr/bin/env python3
"""Keep crust's copy of xcommon byte-identical to the canonical one in xrust.

    python3 crates/xcommon/sync.py --check   # exit 1 on any difference
    python3 crates/xcommon/sync.py --write   # copy xrust -> crust

The canonical crate is xrust/XRUST/crates/xcommon. crust carries a verbatim
copy at crates/xcommon; edit only the canonical copy. Repository roots come
from --xrust/--crust, else XRUST_DIR/CRUST_DIR, else the defaults below.
Build output (target/, Cargo.lock, __pycache__) is not compared.

sync.py --check needs both checkouts, so single-repo CI cannot run it:
run it before every build/rollout that ships either core.
"""

import argparse
import filecmp
import os
import pathlib
import shutil
import sys

DEFAULT_XRUST = str(pathlib.Path(__file__).resolve().parents[2])
DEFAULT_CRUST = str(pathlib.Path(__file__).resolve().parents[2].parent / "crust")
CRATE = pathlib.Path("crates/xcommon")
IGNORED = {"target", "Cargo.lock", "__pycache__"}


def files(root: pathlib.Path) -> set[pathlib.Path]:
    out = set()
    if not root.is_dir():
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED)
        for name in filenames:
            if name in IGNORED or name.endswith(".pyc"):
                continue
            out.add((pathlib.Path(dirpath) / name).relative_to(root))
    return out


def diff(src: pathlib.Path, dst: pathlib.Path) -> list[str]:
    a, b = files(src), files(dst)
    problems = [f"missing in crust: {p}" for p in sorted(a - b)]
    problems += [f"only in crust: {p}" for p in sorted(b - a)]
    for p in sorted(a & b):
        if not filecmp.cmp(src / p, dst / p, shallow=False):
            problems.append(f"differs: {p}")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    ap.add_argument("--xrust", default=os.environ.get("XRUST_DIR", DEFAULT_XRUST))
    ap.add_argument("--crust", default=os.environ.get("CRUST_DIR", DEFAULT_CRUST))
    args = ap.parse_args()

    src = pathlib.Path(args.xrust) / CRATE
    dst = pathlib.Path(args.crust) / CRATE
    if not (src / "Cargo.toml").is_file():
        print(f"canonical crate not found: {src}", file=sys.stderr)
        return 2

    problems = diff(src, dst)
    if args.check:
        for p in problems:
            print(p)
        if problems:
            print(f"xcommon drift: {len(problems)} difference(s); "
                  "run sync.py --write from xrust", file=sys.stderr)
            return 1
        print(f"xcommon in sync ({len(files(src))} files)")
        return 0

    for p in files(dst) - files(src):
        (dst / p).unlink()
    for p in files(src):
        (dst / p).parent.mkdir(parents=True, exist_ok=True)
        # Contents only: the source filesystem may report every file as
        # executable, and git would record that mode in crust.
        shutil.copyfile(src / p, dst / p)
        os.chmod(dst / p, 0o644)
    left = diff(src, dst)
    for p in left:
        print(p)
    print(f"copied {len(files(src))} files to {dst}")
    return 1 if left else 0


if __name__ == "__main__":
    sys.exit(main())
