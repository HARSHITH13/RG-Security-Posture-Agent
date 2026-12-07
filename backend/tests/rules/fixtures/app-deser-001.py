import json
import pickle

import yaml


def positives(blob, text, fh):
    # ruleid: APP-DESER-001.python
    obj = pickle.loads(blob)
    # ruleid: APP-DESER-001.python
    cfg = yaml.load(text)
    # ruleid: APP-DESER-001.python
    cfg2 = yaml.load(fh, Loader=yaml.Loader)
    return obj, cfg, cfg2


def negatives(text, blob):
    # ok: APP-DESER-001.python
    a = yaml.safe_load(text)
    # ok: APP-DESER-001.python
    b = yaml.load(text, Loader=yaml.SafeLoader)
    # ok: APP-DESER-001.python
    c = json.loads(blob)
    return a, b, c
