import oqs_py2
import CryptoFunctions as cf

print("liboqs version:", oqs_py2.oqs_version())
# print("KEMs disponiveis:", len(oqs_py2.get_enabled_kem_mechanisms()))
# for kem in oqs_py2.get_enabled_kem_mechanisms():
#     print("KEM:", kem)
# print("")
# print("SIGs disponiveis:", len(oqs_py2.get_enabled_sig_mechanisms()))
# for sig in oqs_py2.get_enabled_sig_mechanisms():
#     print("SIG:", sig)

# # Exemplo KEM (ML-KEM-768)
# kem_alice = oqs_py2.KeyEncapsulation("ML-KEM-768")
# pk_kem = kem_alice.generate_keypair()

# kem_bob = oqs_py2.KeyEncapsulation("ML-KEM-768")
# ciphertext, shared_secret_bob = kem_bob.encap_secret(pk_kem)
# shared_secret_alice = kem_alice.decap_secret(ciphertext)
# if shared_secret_alice == shared_secret_bob: 
#     print("Shared secret match!")
# else:
#     print("Shared secret mismatch!")

# Exemplo Assinatura Digital (ML-DSA-65)
# signer = oqs_py2.Signature("ML-DSA-65")
# pk_sig = signer.generate_keypair()
# mensagem = "payload critico do sistema legado"
# assinatura = signer.sign(mensagem)

# verifier = oqs_py2.Signature("ML-DSA-65")
# if verifier.verify(mensagem, assinatura, pk_sig):
#     print("Signature valid!")
# else:
#     print("Signature invalid!")

# kem_alice.free()
# kem_bob.free()
# signer.free()
# verifier.free()


# pub, prv = cf.generatePQCKeyPair("ML-DSA-44", "SIG",)

# data = "payload critico do sistema legado"

# signature = cf.signInfoMLDSA(prv, "ML-DSA-44", data)

# data2 = "alteracao maliciosa do payload critico do sistema legado"

# signature2 = cf.signInfoMLDSA(prv, "ML-DSA-44", data2)

# if cf.signVerifyMLDSA(data, signature, pub, "ML-DSA-44"):
#     print("Signature valid!")
# else:
#     print("Signature invalid!")

# pubAlice, privAlice = cf.generatePQCKeyPair("ML-KEM-768", "KEM")
# pubBob, privBob = cf.generatePQCKeyPair("ML-KEM-768", "KEM")

# ciphertext1, sharedSecretAlice1 = cf.encapsulateSecretPQC(pubBob, "ML-KEM-768")
# sharedSecretBob1 = cf.decapsulateSecretPQC(privBob, ciphertext1, "ML-KEM-768")

# ciphertext2, sharedSecretBob2 = cf.encapsulateSecretPQC(pubAlice, "ML-KEM-768")
# sharedSecretAlice2 = cf.decapsulateSecretPQC(privAlice, ciphertext2, "ML-KEM-768")

# shared1 = sharedSecretAlice1 == sharedSecretBob1
# shared2 = sharedSecretAlice2 == sharedSecretBob2

# print("Shared secret 1 match:", shared1)
# print("Shared secret 2 match:", shared2)

