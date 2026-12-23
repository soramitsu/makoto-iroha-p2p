"""Verify the publicly seeded Rust V5 certificate and channel proof with checked native Makoto."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

PACKAGE = Path(__file__).resolve().parents[1]


def array(value):
    return "[" + ", ".join(str(v) for v in value) + "]"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    args = parser.parse_args()
    binary = args.kamotsu.resolve(strict=True)
    fixture = json.loads((PACKAGE / "conformance/delegation_v5.json").read_text())
    values = {key: bytes.fromhex(value) for key, value in fixture.items()}
    values["challenge"] = bytes(range(1, 33))
    values["channel"] = bytes(range(33, 65))
    with tempfile.TemporaryDirectory(prefix="verify-v5-") as temp:
        root = Path(temp).resolve()
        manifest = f'''[package]
name = "verify_v5"
version = "0.1.0"
edition = "2027"
[toolchain]
makoto = "0.2.0"
proof_profile = "makoto-linear/4"
[dependencies]
iroha_p2p = {{path={json.dumps(os.path.relpath(PACKAGE, root))}}}
norito = {{path={json.dumps(os.path.relpath(PACKAGE.parent / "norito", root))}}}
[capabilities]
fs = true
io = true
net = true
rand = true
time = true
'''
        (root / "Kamotsu.toml").write_text(manifest)
        src = ["use payload::Layout;", "fn main() -> u8 {"]
        src.extend(f"let mut {key}: [u8;{len(val)}] = {array(val)};" for key, val in values.items())
        call = "delegation::verify(&frame,4525,&network,&node,&challenge,&channel)"
        src.append("let verified=match " + call + "{Some(v)=>v,None=>{return 1;}};")
        for index, (expected, field) in enumerate([("binding", "delegation_binding"),
                ("digest", "certificate_digest"), ("transport", "transport"), ("pq", "mldsa65")], 2):
            src.append(f"if {expected}!=verified.{field} {{return {index};}}")
        for code, key in enumerate(("network", "node", "challenge", "channel"), 6):
            src.append(f"{key}[0]^=1; if {call}!=None {{return {code};}} {key}[0]^=1;")
        # Preserve header checksum and require the parser to reach the proof signature.
        src.append("frame[4524]^=1;")
        schema = values["frame"][6:22]
        src.append(f"let schema:[u8;16]={array(schema)};")
        src.append("let ok=frame::seal_frame(&mut frame,&schema,Layout::Compact,8,4525);")
        src.append(f"if ok!=Some(4525) || {call}!=None {{return 10;}} 0 }}")
        (root / "src").mkdir()
        (root / "src/main.mkt").write_text("\n".join(src))
        subprocess.run([binary, "build"], cwd=root, check=True)
        subprocess.run([root / "target/debug/verify_v5"], cwd=root, check=True)


if __name__ == "__main__":
    main()
