"""Replay the production relay admission rule without the live library's checked-only socket calls."""
import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        staged = Path(directory)
        (staged / "src").mkdir()
        shutil.copyfile(HERE / "Kamotsu.toml", staged / "Kamotsu.toml")
        for source in ("relay_policy.mkt", "relay_policy.spec.mkt"):
            shutil.copyfile(HERE.parents[1] / "src" / source, staged / "src" / source)
        if (HERE / "proofs").is_dir():
            shutil.copytree(HERE / "proofs", staged / "proofs")
        subprocess.run([args.kamotsu.resolve(), "--package", staged, "prove"], check=True)
