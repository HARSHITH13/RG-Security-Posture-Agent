from flask import Flask, make_response

app = Flask(__name__)
# ruleid: APP-SESS-001.python-config
app.config["SESSION_COOKIE_SECURE"] = False
# ok: APP-SESS-001.python-config
app.config["SESSION_COOKIE_HTTPONLY"] = True


def positives(token):
    resp = make_response("ok")
    # ruleid: APP-SESS-001.python
    resp.set_cookie("session", token)
    # ruleid: APP-SESS-001.python
    resp.set_cookie("session", token, secure=True)
    return resp


def negatives(token):
    resp = make_response("ok")
    # ok: APP-SESS-001.python
    resp.set_cookie("session", token, secure=True, httponly=True, samesite="Lax")
    # ok: APP-SESS-001.python
    resp.set_cookie("session", token, httponly=True, samesite="Strict", secure=True)
    return resp
