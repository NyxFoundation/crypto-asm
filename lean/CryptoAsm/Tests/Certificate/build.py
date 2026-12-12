"""In-repo Lake executable; artifacts stay under the ignored build/ tree."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[4]


def compile_probe():
    subprocess.run(["lake", "build", "crypto-asm-certificate-probe"], cwd=ROOT, check=True)
    return ROOT/'.lake/build/bin/crypto-asm-certificate-probe'
