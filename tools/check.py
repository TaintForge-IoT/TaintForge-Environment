#!/usr/bin/env python3
"""Check this working tree without installing it or using a second repository."""
from pathlib import Path
import argparse
import ast
import hashlib
import importlib
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
META = json.loads((ROOT / "tools/component.json").read_text(encoding="utf-8"))
ROLE = META["role"]


def check(ok, error):
    if not ok:
        raise RuntimeError(error)


def execute(*args, quiet=False):
    env = {k:v for k,v in os.environ.items()
           if not k.startswith(("TF_", "GIT_", "PYTHON", "TAINTFORGE_"))}
    env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(ROOT))
    result = subprocess.run([sys.executable, "-B", "-S", "-m", *map(str,args)],
                            cwd=ROOT, env=env, capture_output=True)
    if result.returncode or not quiet:
        if result.returncode:
            sys.stdout.buffer.write(result.stdout)
        sys.stderr.buffer.write(result.stderr)
    result.check_returncode()


def check_sources():
    package = META["package"]
    other = "unpacker" if ROLE=="Environment" else "taintforge_env"
    check(not (ROOT/other).exists(), "Unexpected peer package: "+other)
    for name, row in META["pinned_inputs"].items():
        file=ROOT/name
        check(file==file.resolve() and hashlib.sha256(file.read_bytes()).hexdigest()==row["sha256"],
              "Pinned file changed: "+name+". Review and refresh it from "+row["owner"]+".")
    sys.path.insert(0,str(ROOT))
    count=0
    for top in (package, "tests", "scripts"):
        for path in sorted((ROOT/top).rglob("*.py")):
            source=path.read_bytes()
            for node in ast.walk(ast.parse(source,filename=str(path))):
                names=[]
                if isinstance(node,ast.Import):
                    names=[item.name for item in node.names]
                elif isinstance(node,ast.ImportFrom) and not node.level:
                    names=[node.module or ""]
                check(all(s.split(".")[0]!=other for s in names), "Direct peer import: "+str(path))
            if path.stem=="__init__":
                continue
            module=".".join(path.relative_to(ROOT).with_suffix("").parts)
            obj=importlib.import_module(module)
            check(Path(obj.__file__).resolve()==path,"Nonlocal module: "+module)
            count+=1
    print(f"{ROLE} · {count} local modules imported · {len(META['pinned_inputs'])} pinned inputs verified", flush=True)


def environment():
    execute("scripts.run_sample","--help",quiet=True)
    execute("scripts.run_synthesis_loop","--help",quiet=True)
    with tempfile.TemporaryDirectory() as tmp:
        out=Path(tmp)/"demo"
        execute("scripts.reconstruct_env","--taint",ROOT/"examples/mock.json","--out",out,quiet=True)
        for rel in ("rootfs/etc/hosts","rootfs/proc/cpuinfo","config/network_policy.json"):
            check((out/rel).is_file(),"Reconstruction did not create "+rel)
        check(isinstance(json.loads((out/"config/network_policy.json").read_bytes()),dict),"Invalid policy")
        print("Mock reconstruction · rootfs and network policy OK",flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--imports",action="store_true",help="Check imports and locked inputs only")
    parser.add_argument("--host",action="store_true",help="Include prebuilt runner tests with Linux host dependencies")
    args=parser.parse_args()
    check_sources()
    if args.imports:
        return
    environment()
    tests=["tests.test_"+n for n in META["local_tests"]]
    if getattr(args,"host",False):
        tests.append("tests.test_prebuilt_runner")
    execute("unittest",*tests)


if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,RuntimeError,subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
