import CryptoAsm.Asm.Crypto.RSA.EMSA

namespace CryptoAsm.Asm.Crypto.RSA
open CodecAsm.Rv64 CodecAsm.Asm.Crypto.Util CodecAsm.Asm.Crypto.Link

/-- Raw public verification entry. a0=128-byte descriptor; a0=status on return.
Full ABI, ownership, mapping, timing and cleanup contract: Tests/RSA/README.md.
PKCS#1 v1.5 is certificate-only; PSS supports certificates/CertificateVerify.
These routines never generate/sign with RSA and never return key material. -/
def verify (usePSS : Bool) : Except String SAsm.Stmt := CodecAsm.Asm.Crypto.Link.program (.seq [
  .asm preflight, .asm beginWork, .asm keyContent, .asm loadOperands,
  precompute, exponentiate, if usePSS then pss else .asm pkcs,
  .asm (block [.ADDI .x10 .x0 0]), .asm endWork])
  [.asm montgomery, .asm doubleMod, .asm (Whole.body .sha256)]

def rsaPkcs1Sha256 : Except String SAsm.Stmt := verify false
def rsaPssRsaeSha256 : Except String SAsm.Stmt := verify true

end CryptoAsm.Asm.Crypto.RSA
