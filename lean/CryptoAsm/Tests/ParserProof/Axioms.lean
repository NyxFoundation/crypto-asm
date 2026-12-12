import CodecAsm.Tests.ParserProof.Protobuf
import CryptoAsm.Tests.ParserProof.DerEdges
import CryptoAsm.Tests.ParserProof.DerEncodeEdges
import CodecAsm.Refinement.AsmProtobuf.ValueBounds
import CryptoAsm.Refinement.Identity.Canonical
import CodecAsm.Rv64.Logic.ParserAccessExit
import CryptoAsm.Refinement.Identity.View
import Lean.Util.CollectAxioms
import Lean.Elab.Command

run_cmd do
  let env ← Lean.getEnv
  let roots := [`CodecAsm.Refinement.AsmProtobuf, `CryptoAsm.Refinement.AsmDer,
    `CryptoAsm.Refinement.Identity, `CodecAsm.Rv64.Logic.Parser, `CryptoAsm.Tests.ParserProof]
  let allowed := [`propext, `Quot.sound, `Classical.choice]
  let mut count : Nat := 0
  for (name, info) in env.constants.toList do
    if roots.any (·.isPrefixOf name) && info.isTheorem then
      count := count+1
      for dependency in ← Lean.collectAxioms name do
        unless allowed.contains dependency do
          throwError "Unexpected dependency in {name}: {dependency}"
  Lean.logInfo m!"Audited {count} parser-proof theorems and all transitive axioms"

#print axioms CodecAsm.Refinement.AsmProtobuf.decode_with_footprint
#print axioms CryptoAsm.Refinement.AsmDer.decode_with_footprint
#print axioms CryptoAsm.Refinement.AsmDer.decode_reads_header
#print axioms CryptoAsm.Refinement.AsmDer.Encode.encode_embedded
#print axioms CryptoAsm.Refinement.Identity.fuel_irrelevant
#print axioms CryptoAsm.Refinement.Identity.decode_view
#print axioms CryptoAsm.Refinement.Identity.groups_fit
