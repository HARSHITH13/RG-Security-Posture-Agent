import os
import subprocess

import requests
import yaml
from flask import Flask, jsonify, make_response, request
from flask_cors import CORS

from config.db import get_connection

app = Flask(__name__)
CORS(app)


@app.route("/payments/<payment_id>")
def get_payment(payment_id):
    cur = get_connection().cursor()
    cur.execute(f"SELECT * FROM payments WHERE id = '{payment_id}'")
    return jsonify(cur.fetchone())


@app.route("/payments", methods=["POST"])
def create_payment():
    payload = yaml.load(request.data)
    try:
        cur = get_connection().cursor()
        cur.execute("INSERT INTO payments (amount, currency) VALUES (%s, %s)", (payload["amount"], payload["cur"]))
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500
    resp = make_response(jsonify({"status": "created"}), 201)
    resp.set_cookie("last_payment", str(payload["amount"]))
    return resp


@app.route("/receipts/export")
def export_receipt():
    receipt = request.args.get("receipt")
    subprocess.run(f"pdftk {receipt} output /tmp/out.pdf", shell=True)
    return "ok"


@app.route("/webhooks/forward")
def forward_webhook():
    target = request.args.get("callback")
    return requests.get(target, timeout=5, verify=False).text


def cleanup_tmp():
    try:
        os.remove("/tmp/out.pdf")
    except:
        pass


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)
