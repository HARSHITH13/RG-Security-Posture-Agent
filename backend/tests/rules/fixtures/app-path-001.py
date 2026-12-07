import os

from flask import Flask, request, send_file
from werkzeug.utils import secure_filename

app = Flask(__name__)
BASE = "/srv/reports"


@app.get("/report")
def report():
    name = request.args.get("name")
    # ruleid: APP-PATH-001.python
    with open(os.path.join(BASE, name)) as fh:
        return fh.read()


@app.get("/download")
def download():
    # ruleid: APP-PATH-001.python
    return send_file(request.args["file"])


@app.get("/safe-report")
def safe_report():
    name = secure_filename(request.args.get("name"))
    # ok: APP-PATH-001.python
    with open(os.path.join(BASE, name)) as fh:
        return fh.read()


@app.get("/static-report")
def static_report():
    # ok: APP-PATH-001.python
    return send_file(os.path.join(BASE, "summary.pdf"))
