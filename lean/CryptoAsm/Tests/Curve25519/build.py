"""Lake owns all dependencies. Artifacts are under the ignored root build/."""
import os
from pathlib import Path
import subprocess
import re

ROOT = Path(__file__).resolve().parents[4]
OUT = ROOT / "lean/CryptoAsm/" / "build/curve25519"


def run(command, *, env=None, binary=False, timeout=3600):
    result = subprocess.run(command, cwd=ROOT, env=env, check=False,
                            capture_output=True, text=not binary, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f'{command[0]} failed:\n{result.stdout}\n{result.stderr}')
    return result.stdout


def build():
    print(run(['lake','--no-cache','build','crypto-asm-curve-probe']),flush=True)
    return str(ROOT/'.lake/build/bin/crypto-asm-curve-probe'),dict(os.environ)


def audit():
    print(run(['lake','--no-cache','build','+CryptoAsm.Tests.Curve25519.ProofAudit:olean',
               '+CryptoAsm.Tests.Curve25519.FieldProbe:olean']),flush=True)
    report=run(['lake','env','lean','lean/CryptoAsm/Tests/Curve25519/ProofAudit.lean'])
    axioms=re.findall(r'depends on axioms:\s*\[([^]]*)\]',report)
    assert len(axioms)+report.count('does not depend on any axioms')==15
    for group in axioms:
        assert {s.strip() for s in group.split(',')} <= {'propext','Classical.choice','Quot.sound'}
    OUT.mkdir(parents=True,exist_ok=True)
    (OUT/'proof-audit.txt').write_text(report)
    print(run(['lake','env','lean','--run','lean/CryptoAsm/Tests/Curve25519/FieldProbe.lean']),end='',flush=True)
