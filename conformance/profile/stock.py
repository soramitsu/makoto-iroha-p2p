"""Compare MKP1 exported by stock Rust to Makoto using an issuer-authenticated genesis and the same observer config."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PACKAGE = HERE.parents[1]


def compile_reference(work, iroha, signature):
    deps = signature.parents[2] / "deps"
    fingerprints = deps.parent / ".fingerprint"
    required = {row[1]: row[-1].to_bytes(8, "little").hex()
                for row in json.loads(signature.read_text())["deps"]}
    args = ["rustc", "--edition=2024", work / "public_inputs.rs", "-L", f"dependency={deps}"]
    for name in ("iroha_config","iroha_core","iroha_crypto","iroha_data_model","iroha_genesis",
                 "iroha_p2p","iroha_model_base","iroha_sumeragi","hex"):
        package = next(f.parent.name for f in fingerprints.glob("*/lib-"+name)
                       if f.read_text().strip() == required[name]
                       and (deps / f"lib{f.parent.name}.rlib").exists())
        args += ["--extern",f"{name}={deps / ('lib'+package+'.rlib')}"]
    shutil.copy(HERE/"public_inputs.rs",work/"public_inputs.rs")
    shutil.copy(iroha/"crates/iroha_core/examples/makoto_peer/bootstrap.rs",work/"stock_prepare.rs")
    reference = work/"public_inputs"
    subprocess.run([*args,"-o",reference],check=True)
    return reference


def native(work,kamotsu):
    libs=("iroha_p2p","iroha_config","norito")
    dependencies="".join(f"{lib}={{path={json.dumps(os.path.relpath(PACKAGE.parent/lib,work))}}}\n" for lib in libs)
    (work/"src").mkdir()
    shutil.copy(HERE/"stock_driver.mkt",work/"src/main.mkt")
    (work/"Kamotsu.toml").write_text('[package]\nname="stock_profile"\nversion="0.1.0"\nedition="2027"\n[toolchain]\nmakoto = "0.2.0"\nproof_profile = "makoto-linear/4"\n[capabilities]\nenv = true\nfs = true\nalloc = true\nio = true\nnet = true\nrand = true\ntime = true\n[dependencies]\n'+dependencies)
    subprocess.run([kamotsu,"--package",work,"build"],check=True)
    return work/"target/debug/stock_profile"


def public_policy(data):
    if len(data)<118 or data[117]>8 or len(data)!=118+32*data[117]:
        raise ValueError("stock prepare returned an incomplete public policy")
    return {"nexus_policy":data[48:80].hex(),"confidential_policy":data[80:112].hex(),
            "rules_version":int.from_bytes(data[112:116],"little"),"sm_enabled":bool(data[116]),
            "host_profiles":[data[118+32*i:150+32*i].hex() for i in range(data[117])]}


def run_case(rust,peer,exporter,config,genesis,remote,work):
    # The stock exporter places its local secret in an owner-only temporary directory.
    # Only the separate public profile and aggregate comparison hashes enter evidence.
    inputs=subprocess.check_output([rust,"policy",config,genesis,remote])
    (work/"inputs").write_bytes(inputs)
    pin=hashlib.sha256(genesis.read_bytes()).digest()
    (work/"original.sha256").write_bytes(pin)
    subprocess.run([exporter,config,genesis,remote,work/"public.profile",work/"secret"],check=True)
    expected=(work/"public.profile").read_bytes()
    for mode in range(9):
        r=subprocess.run([peer,genesis,work/"original.sha256",config,work/"inputs",str(mode)],
                         env={**os.environ,"PATH":""},capture_output=True,timeout=120)
        if mode in (0,8):
            if r.returncode != 0:
                raise ValueError((mode,r.returncode,r.stderr))
            actual=bytes(map(int,r.stdout.splitlines()))
            if mode == 0 and actual!=expected:
                offset=next((i for i,(a,b) in enumerate(zip(actual,expected)) if a!=b),min(len(actual),len(expected)))
                raise ValueError(("MKP1 differs",len(actual),len(expected),offset))
            if mode == 8 and (len(actual)!=len(expected) or actual==expected):
                raise ValueError("operator policy substitution was not bound into the profile")
        elif r.returncode != 2 or r.stdout:
            raise ValueError(("untrusted profile input accepted",mode,r.returncode))
    result={"genesis_sha256":pin.hex(),"profile_sha256":hashlib.sha256(expected).hexdigest(),
            "profile_bytes":len(expected),"public_policy":public_policy(inputs),
            "remote_bls":inputs[:48].hex(),"stock_profile_comparisons":9}
    print(json.dumps(result,indent=2))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for field in ("iroha","kamotsu","fingerprint","exporter","config","genesis"):
        parser.add_argument("--"+field,type=Path,required=True)
    parser.add_argument("--remote",required=True)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="stock-public-profile-") as folder:
        work=Path(folder).resolve()
        rust=compile_reference(work,args.iroha.resolve(),args.fingerprint.resolve(strict=True))
        peer=native(work,args.kamotsu.resolve(strict=True))
        run_case(rust,peer,args.exporter.resolve(),args.config.resolve(),args.genesis.resolve(),args.remote,work)


if __name__=="__main__":
    main()
