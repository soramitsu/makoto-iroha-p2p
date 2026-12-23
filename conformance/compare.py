#!/usr/bin/env python3
"""Compare both Makoto execution modes with Iroha's private offline offer codec."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PACKAGE = HERE.parent
MAKOTO = PACKAGE.parents[1]


def run(args, cwd):
    return subprocess.run(args, cwd=cwd, check=True, text=True, stdout=subprocess.PIPE).stdout


def libraries(iroha):
    """Use the exact Norito and Tokio artifacts selected by the locked P2P build."""
    lines = run([iroha / "scripts/cargo_fast.sh", "--stable-local-metadata", "--incremental",
                 "--", "build", "--locked", "--offline", "-p", "iroha_p2p", "--lib",
                 "--message-format=json-render-diagnostics"], iroha)
    result = {}
    for line in lines.splitlines():
        if not line.startswith("{"):
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        name = msg["target"]["name"]
        if name in ("norito", "tokio"):
            for path in map(Path, msg["filenames"]):
                if path.suffix == ".rlib":
                    result[name] = path
    return result["norito"], result["tokio"]


def section(source, first, after):
    start = source.index(first)
    return source[start:source.index(after, start)]


def constant(source, name):
    return re.search(rf"\bconst {name}: usize = [^;]+;", source)[0]


def owner(iroha):
    # Include the original private declaration and both methods verbatim. Avoid
    # copying the protocol logic into the fixture or exposing a public Rust API.
    src = iroha / "crates/iroha_p2p/src"
    peer = src / "peer"
    credit = (peer / "receive_credit.rs").read_text()
    record = (peer / "receive_credit/record.rs").read_text()
    negotiation = (peer / "receive_credit/negotiation.rs").read_text()
    classes = section((src / "network.rs").read_text(), "pub enum TransportAdmissionClass {",
                      "/// Map an ordinary topic to its admission class.")
    return "\n".join([
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]", classes, "}",
        "use TransportAdmissionClass as Class;",
        constant((src / "lib.rs").read_text(), "MAX_ENCRYPTED_FRAME_BYTES"),
        "mod record { pub " + constant(record, "HEADER_CAP") + " }",
        *(constant(credit, name) for name in ("CLASS_COUNT", "MAX_CRYPTO_OVERHEAD", "ENVELOPE_BYTES")),
        constant(negotiation, "OFFER_CAP"),
        section(negotiation, "#[derive(", "impl Offer {"),
        "impl Offer {", section(negotiation, "fn bytes(&self)", "fn commitment("), "}",
    ])


def vector(number, line):
    fields, wire = line.split("|")
    kind, *values = fields.split()
    data = list(map(int, wire.split()))
    # The empty case has an unused backing byte. Keep the oversize case small in source.
    storage = f"[0u8; {max(1, len(data))}]" if not any(data) else str(data)
    source = f"""fn case_{number}() -> bool {{
        let input: [u8; {max(1, len(data))}] = {storage};
        let decoded = receive_credit::decode(&input, {len(data)});
    """
    if kind == "reject" and not values:
        return source + "decoded == None\n}", False
    if kind != "accept" or len(values) != 56 or len(data) != 304:
        raise ValueError(f"unexpected Rust vector {number}")
    # The independent typed values come from the original Rust struct before
    # serialization. Compare every field on read and every byte on write.
    source += "let expected = Offer {\n"
    for field, length in (("counts", 6), ("primary_bytes", 6), ("private_bytes", 6),
                          ("maximum", 6), ("pool_identity", 32)):
        source += f"{field}: [{', '.join(values[:length])}],\n"
        values = values[length:]
    return source + """};
        let encoded = receive_credit::encode(&expected);
        decoded == Some(expected) && encoded == Some(input)
    }""", True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iroha", type=Path, default=MAKOTO.parent / "iroha")
    parser.add_argument("--kamotsu", type=Path, default=MAKOTO / "target/debug/kamotsu")
    parser.add_argument("--rlibs", type=Path, nargs=2, metavar=("NORITO", "TOKIO"),
                        help="reuse explicitly selected Iroha build artifacts")
    args = parser.parse_args()
    iroha, kamotsu = args.iroha.resolve(), args.kamotsu.resolve()
    norito, tokio = map(Path.resolve, args.rlibs or libraries(iroha))
    with tempfile.TemporaryDirectory(prefix="offer-compare-") as tmp:
        root = Path(tmp).resolve()
        (root / "owner.rs").write_text(owner(iroha))
        shutil.copy(HERE / "reference.rs", root)
        cmd = ["rustc", "--edition=2024", root / "reference.rs", "-o", root / "reference"]
        for name, lib in (("norito", norito), ("tokio", tokio)):
            deps = lib.parent if lib.parent.name == "deps" else lib.parent / "deps"
            cmd.extend(["--extern", f"{name}={lib}", "-L", f"dependency={deps}"])
        run(cmd, iroha)
        rows = run([root / "reference"], root).splitlines()
        cases = [vector(i, line) for i, line in enumerate(rows, 1)]
        accepted = sum(ok for _, ok in cases)
        if not (0 < accepted < len(cases) < 256):
            raise ValueError("missing or excessive comparison cases")
        relative = json.dumps(os.path.relpath(PACKAGE, root), ensure_ascii=False)
        (root / "Kamotsu.toml").write_text(f'''[package]
name = "offer_vectors"
version = "0.1.0"
edition = "2027"
[toolchain]
makoto = "0.2.0"
proof_profile = "makoto-linear/4"
[dependencies]
iroha_p2p = {{ path = {relative} }}
[capabilities]
fs = true
io = true
net = true
rand = true
time = true
''')
        source = ["use receive_credit::Offer;", *(code for code, _ in cases), "fn main() -> u8 {"]
        for i in range(1, len(cases) + 1):
            source.append(f"if !case_{i}() {{ return {i}; }}")
        (root / "src").mkdir()
        (root / "src/main.mkt").write_text("\n".join(source) + "\n0\n}\n")
        for backend in ("interpreter", "checked native"):
            if backend == "interpreter":
                cmd = [kamotsu, "run"]
            else:
                run([kamotsu, "build"], root)
                cmd = [root / "target/debug/offer_vectors"]
            run(cmd, root)
            print(f"{backend} matched {accepted} typed offers byte for byte and "
                  f"{len(cases) - accepted} rejections")


if __name__ == "__main__":
    main()
