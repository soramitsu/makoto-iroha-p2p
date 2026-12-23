"""Compare native public observer identity tails with stock iroha_p2p::peer::identity_profile_tail."""

import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PACKAGE = HERE.parents[1]


def build(root, p2p, deps, kamotsu):
    rust = root / "rust"
    subprocess.run(["rustc", "--edition=2024", HERE/"reference.rs", "--extern",
                    f"iroha_p2p={p2p}", "-L", f"dependency={deps}", "-o", rust], check=True)
    (root/"src").mkdir()
    shutil.copy(HERE/"driver.mkt", root/"src/main.mkt")
    libs = ["iroha_p2p", "iroha_config_base", "norito"]
    dependencies = "".join(f"{lib}={{path={json.dumps(os.path.relpath(PACKAGE.parent/lib, root))}}}\n" for lib in libs)
    (root/"Kamotsu.toml").write_text('[package]\nname="public_profile"\nversion="0.1.0"\nedition="2027"\n[toolchain]\nmakoto = "0.2.0"\nproof_profile = "makoto-linear/4"\n[capabilities]\nenv = true\nfs = true\nio = true\nnet = true\nrand = true\ntime = true\n[dependencies]\n' + dependencies)
    subprocess.run([kamotsu,"--package",root,"build"], check=True)
    return rust,root/"target/debug/public_profile"


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--p2p-rlib",required=True,type=Path)
    p.add_argument("--kamotsu",required=True,type=Path)
    a=p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp).resolve()
        rust,native=build(root,a.p2p_rlib.resolve(strict=True),a.p2p_rlib.resolve().parent,a.kamotsu.resolve())
        policy=root/"policy"
        hashes=b"".join(hashlib.sha256(bytes([n])).digest() for n in range(4))
        cases=0
        for i,(address,role) in enumerate(itertools.product(
                ["127.0.0.1:1337","[2001:db8:0:abb::f00d]:2448","[::1]:827","Test.ExAmPle:98"],range(3))):
            for mode in (0,1):
                for count in (0,4,8):
                    values=[hashlib.sha256(bytes([5+(n%6)])).digest() for n in reversed(range(count))]
                    b=bytearray([mode])+hashes+bytes([i%2,(i+1)%2,mode,1-mode,2+role,i%2,0,count])
                    b+=b"".join(values)+bytes(32*(8-count))
                    backend=[b"",b"halo2/ipa","verifier/\u03bb".encode()][role]
                    policy.write_bytes(b+backend)
                    cmd=[address,str(role),policy]
                    expected=subprocess.check_output([rust,*cmd])
                    actual=bytes(map(int,subprocess.check_output([native,*cmd]).splitlines()))
                    if expected!=actual:
                        offset=next((j for j,(x,y) in enumerate(zip(expected,actual)) if x!=y),min(len(expected),len(actual)))
                        raise AssertionError((address,role,mode,count,offset,len(expected),len(actual)))
                    cases+=1
        for size in (1200,2048):
            policy.write_bytes(b+bytes([97])*size)
            expected=subprocess.check_output([rust,*cmd])
            native_run=subprocess.run([native,*cmd],capture_output=True)
            assert (native_run.returncode,bytes(map(int,native_run.stdout.splitlines())))==((0,expected) if len(expected)<=2048 else (2,b""))
            cases+=1
        print(f"{cases} Rust/native profile identity comparisons passed",flush=True)


if __name__=="__main__":
    main()
