import CryptoAsm.Asm.Crypto.Whole

namespace CryptoAsm.Asm.Crypto.SHA256

/-- One 64-byte SHA-256 block; state uses eight zero-extended LE64 slots.
Scratch and constants are each 512 bytes. See CodecAsm.Asm.Crypto.Sha2.compress for the full ABI. -/
def compress : CodecAsm.Rv64.SAsm.Stmt := CodecAsm.Asm.Crypto.Sha2.compress .sha256

/-- Whole-message leaf; see Whole.hash for validation and memory contract. -/
def hash : CodecAsm.Rv64.SAsm.Stmt := Whole.hash .sha256

end CryptoAsm.Asm.Crypto.SHA256
