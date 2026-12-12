import CryptoAsm.Asm.Crypto.Whole

namespace CryptoAsm.Asm.Crypto.SHA512

/-- One 128-byte SHA-512 block; state uses eight LE64 slots.
Scratch and constants are each 640 bytes. See CodecAsm.Asm.Crypto.Sha2.compress for the full ABI. -/
def compress : CodecAsm.Rv64.SAsm.Stmt := CodecAsm.Asm.Crypto.Sha2.compress .sha512

/-- Whole-message leaf; see Whole.hash for validation and memory contract. -/
def hash : CodecAsm.Rv64.SAsm.Stmt := Whole.hash .sha512

end CryptoAsm.Asm.Crypto.SHA512
