from AES import CifradorAES
from cryptography.hazmat.primitives.ciphers import modes
import os
import base64

senha = "senha123"
mensagem = "Texto secreto que sera criptografado pelo chave sometrica aes"

aes = CifradorAES(senha)

modos = {
    "ECB": modes.ECB(),
    "CBC": modes.CBC(os.urandom(16)),
    "CFB": modes.CFB(os.urandom(16)),
    "OFB": modes.OFB(os.urandom(16)),
}

for nome, modo in modos.items():
    texto_cifrado = aes.criptografar(mensagem, modo)
    texto_decifrado = aes.descriptografar(texto_cifrado, modo)

    print(f"\nMODO {nome}")
    print("Texto Cifrado:", base64.b64encode(texto_cifrado).decode())
    print("Texto Decifrado:", texto_decifrado.decode())