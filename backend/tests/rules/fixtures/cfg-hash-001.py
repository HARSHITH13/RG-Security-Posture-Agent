import hashlib

from Crypto.Cipher import AES, DES


def positives(password, key):
    # ruleid: CFG-HASH-001.python
    digest = hashlib.md5(password.encode()).hexdigest()
    # ruleid: CFG-HASH-001.python
    h2 = hashlib.sha1(password.encode())
    # ruleid: CFG-HASH-001.python
    c = DES.new(key, DES.MODE_CBC)
    # ruleid: CFG-HASH-001.python
    c2 = AES.new(key, AES.MODE_ECB)
    return digest, h2, c, c2


def negatives(data, key, nonce):
    # ok: CFG-HASH-001.python
    etag = hashlib.md5(data).hexdigest()
    # ok: CFG-HASH-001.python
    c = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return etag, c
