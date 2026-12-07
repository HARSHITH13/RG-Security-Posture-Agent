import httpx
import requests
from flask import Flask, request

app = Flask(__name__)


@app.get("/preview")
def preview():
    url = request.args.get("url")
    # ruleid: APP-SSRF-001.python
    return requests.get(url, timeout=5).text


@app.get("/fetch")
def fetch():
    target = request.args["target"]
    # ruleid: APP-SSRF-001.python
    return httpx.get("https://" + target).text


@app.get("/safe")
def safe():
    url = request.args.get("url")
    if is_allowed_url(url):
        # ok: APP-SSRF-001.python
        return requests.get(is_allowed_url(url), timeout=5).text
    # ok: APP-SSRF-001.python
    return requests.get("https://status.example.com", timeout=5).text


def is_allowed_url(url):
    return url if url.startswith("https://api.example.com/") else "https://api.example.com/"
