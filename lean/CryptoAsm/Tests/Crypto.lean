import CryptoAsm.Tests.Crypto.SHA
import CryptoAsm.Tests.Crypto.HMAC
import CryptoAsm.Tests.Crypto.HKDF

namespace CryptoAsm.Tests.Crypto

/-- Reference-specification tests only; no ASM implementation is exercised here. -/
def run : IO Unit := do
  runSHA
  runHMAC
  runHKDF

end CryptoAsm.Tests.Crypto
