from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.backends import default_backend
import os

class CifradorAES:
    def __init__(self, senha: str, sal: bytes = None):
        self.sal = sal or os.urandom(16)
        self.chave = self.gerar_chave(senha)

    def gerar_chave(self, senha: str) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=self.sal,
            iterations=100000,
            backend=default_backend()
        )
        return kdf.derive(senha.encode())

    def aplica_padding(self, texto: bytes) -> bytes:
        padding_size = 16 - (len(texto) % 16)
        return texto + (chr(padding_size) * padding_size).encode()

    def remove_padding(self, texto: bytes) -> bytes:
        return texto[:-ord(texto[-1:])]

    def criptografar(self, mensagem: str, modo):
        mensagem = self.aplica_padding(mensagem.encode())
        cipher = Cipher(algorithms.AES(self.chave), modo, backend=default_backend())
        encryptor = cipher.encryptor()
        return encryptor.update(mensagem) + encryptor.finalize()

    def descriptografar(self, texto_cifrado: bytes, modo):
        cipher = Cipher(algorithms.AES(self.chave), modo, backend=default_backend())
        decryptor = cipher.decryptor()
        return self.remove_padding(decryptor.update(texto_cifrado) + decryptor.finalize())