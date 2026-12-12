"""Lake owns the complete native dependency graph; no import walker or object cache."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[4]


def compile_probe():
    subprocess.run(['lake', 'build', 'crypto-asm-rsa-probe'], cwd=ROOT, check=True)
    return ROOT/'.lake/build/bin/crypto-asm-rsa-probe'
