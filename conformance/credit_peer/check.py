"""Check the native Makoto receive-credit stream against the matching Rust checkout."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile


PACKAGE = Path(__file__).resolve().parent
REFERENCE = PACKAGE.parent / "credit_reference.rs"
CRATES = {"iroha_crypto", "iroha_data_model", "iroha_model_base", "norito"}


def build_reference(iroha, binary):
    command = [iroha / "scripts/cargo_fast.sh", "--stable-local-metadata", "--incremental",
               "--", "build", "--locked", "-p", "iroha_p2p", "--lib",
               "--message-format=json-render-diagnostics"]
    artifacts = subprocess.run(command, cwd=iroha, stdout=subprocess.PIPE, check=True, text=True)
    dependencies = {}
    native_paths = set()
    for line in artifacts.stdout.splitlines():
        if not line.startswith("{"):
            continue
        item = json.loads(line)
        if item["reason"] == "build-script-executed":
            native_paths.update(item["linked_paths"])
        if item["reason"] == "compiler-artifact" and item["target"]["name"] in CRATES:
            for path in map(Path, item["filenames"]):
                if path.suffix == ".rlib":
                    dependencies[item["target"]["name"]] = path
    if dependencies.keys() != CRATES:
        raise ValueError(f"missing Rust fixture dependencies: {CRATES - dependencies.keys()}")
    link = ["rustc", "--edition=2024", "-L", f"dependency={dependencies['norito'].parent}"]
    for path in sorted(native_paths):
        link.extend(["-L", path])
    for name, path in sorted(dependencies.items()):
        link.extend(["--extern", f"{name}={path}"])
    subprocess.run([*link, REFERENCE, "-o", binary], cwd=iroha, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iroha", required=True, type=Path)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--compiled-reference", type=Path, help="reuse an explicitly selected Rust fixture executable")
    args = parser.parse_args()
    subprocess.run([args.kamotsu.resolve(), "--package", PACKAGE, "build"], check=True)
    with tempfile.TemporaryDirectory(prefix="iroha-credit-") as temp:
        reference = Path(temp) / "credit_reference"
        if args.compiled_reference is None:
            build_reference(args.iroha.resolve(), reference)
        else:
            reference = args.compiled_reference.resolve(strict=True)
        subprocess.run([reference, "--client", PACKAGE / "target/debug/credit_peer"],
                       timeout=120, check=True)


if __name__ == "__main__":
    main()
