import os

from flask import Flask

app = Flask(__name__)
# ruleid: CFG-DEBUG-001.python
DEBUG = True
# ok: CFG-DEBUG-001.python
TESTING = True


def configure():
    # ok: CFG-DEBUG-001.python
    DEBUG = os.environ.get("APP_DEBUG") == "1"
    return DEBUG


if __name__ == "__main__":
    # ruleid: CFG-DEBUG-001.python
    app.run(host="0.0.0.0", debug=True)
    # ok: CFG-DEBUG-001.python
    app.run(host="127.0.0.1")
