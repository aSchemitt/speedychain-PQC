# -*- coding: utf-8 -*-
import ctypes
import ctypes.util
import os

OQS_SUCCESS = 0


def _to_bytes(data):
    if isinstance(data, unicode):
        return data.encode("utf-8")
    if isinstance(data, str):
        return data
    raise TypeError("Esperado str ou unicode, recebido: %s" % type(data))


def _load_liboqs(custom_path=None):
    candidates = []
    if custom_path:
        candidates.append(custom_path)
    candidates.extend([
        "/usr/local/lib/liboqs.so",
        "/usr/lib/liboqs.so",
        ctypes.util.find_library("oqs"),
    ])
    for path in candidates:
        if path and os.path.exists(path):
            return ctypes.CDLL(path)
    # Fallback pelo nome padrao no linker dinamico
    return ctypes.CDLL("liboqs.so")


_lib = _load_liboqs()

# Inicializacao global da liboqs (deteccao de CPU/AVX2 e RNG)
_lib.OQS_init.argtypes = []
_lib.OQS_init.restype = None
_lib.OQS_init()

_lib.OQS_version.argtypes = []
_lib.OQS_version.restype = ctypes.c_char_p

# Descoberta de KEMs
_lib.OQS_KEM_alg_count.argtypes = []
_lib.OQS_KEM_alg_count.restype = ctypes.c_int

_lib.OQS_KEM_alg_identifier.argtypes = [ctypes.c_size_t]
_lib.OQS_KEM_alg_identifier.restype = ctypes.c_char_p

_lib.OQS_KEM_alg_is_enabled.argtypes = [ctypes.c_char_p]
_lib.OQS_KEM_alg_is_enabled.restype = ctypes.c_int

# Descoberta de Assinaturas
_lib.OQS_SIG_alg_count.argtypes = []
_lib.OQS_SIG_alg_count.restype = ctypes.c_int

_lib.OQS_SIG_alg_identifier.argtypes = [ctypes.c_size_t]
_lib.OQS_SIG_alg_identifier.restype = ctypes.c_char_p

_lib.OQS_SIG_alg_is_enabled.argtypes = [ctypes.c_char_p]
_lib.OQS_SIG_alg_is_enabled.restype = ctypes.c_int


# Mapeamento dos campos iniciais de OQS_KEM (kem.h - liboqs 0.16.0)
class _OQS_KEM_Struct(ctypes.Structure):
    _fields_ = [
        ("method_name", ctypes.c_char_p),
        ("alg_version", ctypes.c_char_p),
        ("claimed_nist_level", ctypes.c_uint8),
        ("ind_cca", ctypes.c_bool),
        ("length_public_key", ctypes.c_size_t),
        ("length_secret_key", ctypes.c_size_t),
        ("length_ciphertext", ctypes.c_size_t),
        ("length_shared_secret", ctypes.c_size_t),
    ]


# Mapeamento dos campos iniciais de OQS_SIG (sig.h - liboqs 0.16.0)
class _OQS_SIG_Struct(ctypes.Structure):
    _fields_ = [
        ("method_name", ctypes.c_char_p),
        ("alg_version", ctypes.c_char_p),
        ("claimed_nist_level", ctypes.c_uint8),
        ("euf_cma", ctypes.c_bool),
        ("suf_cma", ctypes.c_bool),
        ("sig_with_ctx_support", ctypes.c_bool),
        ("length_public_key", ctypes.c_size_t),
        ("length_secret_key", ctypes.c_size_t),
        ("length_signature", ctypes.c_size_t),
    ]


# Assinaturas das funcoes C para KEM
_lib.OQS_KEM_new.argtypes = [ctypes.c_char_p]
_lib.OQS_KEM_new.restype = ctypes.c_void_p

_lib.OQS_KEM_keypair.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
_lib.OQS_KEM_keypair.restype = ctypes.c_int

_lib.OQS_KEM_encaps.argtypes = [
    ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p
]
_lib.OQS_KEM_encaps.restype = ctypes.c_int

_lib.OQS_KEM_decaps.argtypes = [
    ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p
]
_lib.OQS_KEM_decaps.restype = ctypes.c_int

_lib.OQS_KEM_free.argtypes = [ctypes.c_void_p]
_lib.OQS_KEM_free.restype = None

# Assinaturas das funcoes C para SIG
_lib.OQS_SIG_new.argtypes = [ctypes.c_char_p]
_lib.OQS_SIG_new.restype = ctypes.c_void_p

_lib.OQS_SIG_keypair.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
_lib.OQS_SIG_keypair.restype = ctypes.c_int

_lib.OQS_SIG_sign.argtypes = [
    ctypes.c_void_p,
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.c_size_t),
    ctypes.c_char_p,
    ctypes.c_size_t,
    ctypes.c_char_p,
]
_lib.OQS_SIG_sign.restype = ctypes.c_int

_lib.OQS_SIG_verify.argtypes = [
    ctypes.c_void_p,
    ctypes.c_char_p,
    ctypes.c_size_t,
    ctypes.c_char_p,
    ctypes.c_size_t,
    ctypes.c_char_p,
]
_lib.OQS_SIG_verify.restype = ctypes.c_int

_lib.OQS_SIG_free.argtypes = [ctypes.c_void_p]
_lib.OQS_SIG_free.restype = None


def oqs_version():
    return _lib.OQS_version()


def get_enabled_kem_mechanisms():
    enabled = []
    for i in xrange(_lib.OQS_KEM_alg_count()):
        name = _lib.OQS_KEM_alg_identifier(i)
        if name and _lib.OQS_KEM_alg_is_enabled(name):
            enabled.append(name)
    return enabled


def get_enabled_sig_mechanisms():
    enabled = []
    for i in xrange(_lib.OQS_SIG_alg_count()):
        name = _lib.OQS_SIG_alg_identifier(i)
        if name and _lib.OQS_SIG_alg_is_enabled(name):
            enabled.append(name)
    return enabled


class KeyEncapsulation(object):
    def __init__(self, alg_name, secret_key=None):
        self.alg_name = _to_bytes(alg_name)
        self._ptr = _lib.OQS_KEM_new(self.alg_name)
        if not self._ptr:
            raise ValueError("KEM nao suportado ou desabilitado: %s" % self.alg_name)

        meta = ctypes.cast(self._ptr, ctypes.POINTER(_OQS_KEM_Struct)).contents
        self.length_public_key = meta.length_public_key
        self.length_secret_key = meta.length_secret_key
        self.length_ciphertext = meta.length_ciphertext
        self.length_shared_secret = meta.length_shared_secret
        self.claimed_nist_level = meta.claimed_nist_level
        self.ind_cca = meta.ind_cca

        self._sk_buf = None
        if secret_key is not None:
            sk_bytes = _to_bytes(secret_key)
            if len(sk_bytes) != self.length_secret_key:
                raise ValueError("Tamanho invalido de chave privada")
            self._sk_buf = ctypes.create_string_buffer(sk_bytes, self.length_secret_key)

    def generate_keypair(self):
        pk_buf = ctypes.create_string_buffer(self.length_public_key)
        self._sk_buf = ctypes.create_string_buffer(self.length_secret_key)
        rc = _lib.OQS_KEM_keypair(self._ptr, pk_buf, self._sk_buf)
        if rc != OQS_SUCCESS:
            raise RuntimeError("Falha em OQS_KEM_keypair")
        return pk_buf.raw

    def export_secret_key(self):
        if self._sk_buf is None:
            raise RuntimeError("Chave privada nao inicializada")
        return self._sk_buf.raw

    def encap_secret(self, public_key):
        pk_bytes = _to_bytes(public_key)
        if len(pk_bytes) != self.length_public_key:
            raise ValueError("Tamanho invalido de chave publica")
        ct_buf = ctypes.create_string_buffer(self.length_ciphertext)
        ss_buf = ctypes.create_string_buffer(self.length_shared_secret)
        rc = _lib.OQS_KEM_encaps(self._ptr, ct_buf, ss_buf, pk_bytes)
        if rc != OQS_SUCCESS:
            raise RuntimeError("Falha em OQS_KEM_encaps")
        return ct_buf.raw, ss_buf.raw

    def decap_secret(self, ciphertext):
        if self._sk_buf is None:
            raise RuntimeError("Chave privada nao inicializada")
        ct_bytes = _to_bytes(ciphertext)
        if len(ct_bytes) != self.length_ciphertext:
            raise ValueError("Tamanho invalido de ciphertext")
        ss_buf = ctypes.create_string_buffer(self.length_shared_secret)
        rc = _lib.OQS_KEM_decaps(self._ptr, ss_buf, ct_bytes, self._sk_buf)
        if rc != OQS_SUCCESS:
            raise RuntimeError("Falha em OQS_KEM_decaps")
        return ss_buf.raw

    def free(self):
        if self._sk_buf is not None:
            ctypes.memset(self._sk_buf, 0, self.length_secret_key)
            self._sk_buf = None
        if getattr(self, "_ptr", None):
            _lib.OQS_KEM_free(self._ptr)
            self._ptr = None

    def __del__(self):
        self.free()


class Signature(object):
    def __init__(self, alg_name, secret_key=None):
        self.alg_name = _to_bytes(alg_name)
        self._ptr = _lib.OQS_SIG_new(self.alg_name)
        if not self._ptr:
            raise ValueError("Assinatura nao suportada ou desabilitada: %s" % self.alg_name)

        meta = ctypes.cast(self._ptr, ctypes.POINTER(_OQS_SIG_Struct)).contents
        self.length_public_key = meta.length_public_key
        self.length_secret_key = meta.length_secret_key
        self.length_signature = meta.length_signature
        self.claimed_nist_level = meta.claimed_nist_level
        self.euf_cma = meta.euf_cma
        self.suf_cma = meta.suf_cma

        self._sk_buf = None
        if secret_key is not None:
            sk_bytes = _to_bytes(secret_key)
            if len(sk_bytes) != self.length_secret_key:
                raise ValueError("Tamanho invalido de chave privada")
            self._sk_buf = ctypes.create_string_buffer(sk_bytes, self.length_secret_key)

    def generate_keypair(self):
        pk_buf = ctypes.create_string_buffer(self.length_public_key)
        self._sk_buf = ctypes.create_string_buffer(self.length_secret_key)
        rc = _lib.OQS_SIG_keypair(self._ptr, pk_buf, self._sk_buf)
        if rc != OQS_SUCCESS:
            raise RuntimeError("Falha em OQS_SIG_keypair")
        return pk_buf.raw

    def export_secret_key(self):
        if self._sk_buf is None:
            raise RuntimeError("Chave privada nao inicializada")
        return self._sk_buf.raw

    def sign(self, message):
        if self._sk_buf is None:
            raise RuntimeError("Chave privada nao inicializada")
        msg_bytes = _to_bytes(message)
        sig_buf = ctypes.create_string_buffer(self.length_signature)
        sig_len = ctypes.c_size_t(self.length_signature)
        rc = _lib.OQS_SIG_sign(
            self._ptr,
            sig_buf,
            ctypes.byref(sig_len),
            msg_bytes,
            len(msg_bytes),
            self._sk_buf,
        )
        if rc != OQS_SUCCESS:
            raise RuntimeError("Falha em OQS_SIG_sign")
        return sig_buf.raw[: sig_len.value]

    def verify(self, message, signature, public_key):
        msg_bytes = _to_bytes(message)
        sig_bytes = _to_bytes(signature)
        pk_bytes = _to_bytes(public_key)
        if len(pk_bytes) != self.length_public_key:
            raise ValueError("Tamanho invalido de chave publica")
        rc = _lib.OQS_SIG_verify(
            self._ptr,
            msg_bytes,
            len(msg_bytes),
            sig_bytes,
            len(sig_bytes),
            pk_bytes,
        )
        return rc == OQS_SUCCESS

    def free(self):
        if self._sk_buf is not None:
            ctypes.memset(self._sk_buf, 0, self.length_secret_key)
            self._sk_buf = None
        if getattr(self, "_ptr", None):
            _lib.OQS_SIG_free(self._ptr)
            self._ptr = None

    def __del__(self):
        self.free()