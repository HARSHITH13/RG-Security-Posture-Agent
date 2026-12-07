import ssl

import requests


def positives(url):
    # ruleid: CFG-TLS-001.python
    requests.get(url, verify=False, timeout=5)
    # ruleid: CFG-TLS-001.python
    ctx = ssl._create_unverified_context()
    s = requests.Session()
    # ruleid: CFG-TLS-001.python
    s.verify = False
    return ctx


def negatives(url, ca_bundle):
    # ok: CFG-TLS-001.python
    requests.get(url, timeout=5)
    # ok: CFG-TLS-001.python
    requests.get(url, verify=ca_bundle, timeout=5)
    # ok: CFG-TLS-001.python
    return ssl.create_default_context()
