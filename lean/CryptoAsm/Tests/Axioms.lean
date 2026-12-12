import CryptoAsm.Spec.Crypto.SHA256
import CryptoAsm.Spec.Crypto.SHA512
import CryptoAsm.Spec.Crypto.HMAC
import CryptoAsm.Spec.Crypto.HKDF
import CryptoAsm.Tests.AsmCrypto.ProofAudit
import CryptoAsm.Tests.Aead.ProofAudit
import CryptoAsm.Tests.Curve25519.ProofAudit
import CryptoAsm.Tests.RSA.ProofAudit
import CryptoAsm.Tests.Weierstrass.ProofAudit
import Lean
import Lean.Util.CollectAxioms
import Lean.Elab.Command

-- Fail the build if any theorem in this package acquires a nonstandard dependency.
run_cmd do
  let env ← Lean.getEnv
  let allowed := [`propext, `Quot.sound, `Classical.choice]
  for (name, info) in env.constants.toList do
    if (`CryptoAsm).isPrefixOf name && info.isTheorem then
      for dependency in ← Lean.collectAxioms name do
        unless allowed.contains dependency do
          throwError "Unexpected proof dependency in {name}: {dependency}"

#print axioms CryptoAsm.Spec.Crypto.SHA256.hash
#print axioms CryptoAsm.Spec.Crypto.SHA512.hash
#print axioms CryptoAsm.Spec.Crypto.HMAC.sha256
#print axioms CryptoAsm.Spec.Crypto.HKDF.derive
