import CryptoAsm.Asm.Crypto.GCM.Api
open CryptoAsm
#eval [("sbox", CryptoAsm.Asm.Crypto.AES.subBytes 16), ("core", CryptoAsm.Asm.Crypto.AES.encryptCore),
  ("expand", CryptoAsm.Asm.Crypto.AES.expand), ("encrypt", CryptoAsm.Asm.Crypto.AES.encrypt),
  ("ghash", CryptoAsm.Asm.Crypto.GCM.update), ("ctr", CryptoAsm.Asm.Crypto.GCM.ctr),
  ("seal", CryptoAsm.Asm.Crypto.GCM.seal), ("open", CryptoAsm.Asm.Crypto.GCM.open)].map fun (n,s) => (n,s.size, s.validate)
