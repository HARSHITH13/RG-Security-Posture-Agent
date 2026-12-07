from fastapi import Depends, FastAPI
from flask import Flask
from flask_login import login_required

app = Flask(__name__)
api = FastAPI()


@app.route("/orders", methods=["POST"])
# ruleid: APP-AUTHZ-001.flask
def create_order():
    return "ok"


@app.route("/orders/<oid>", methods=["DELETE", "GET"])
# ruleid: APP-AUTHZ-001.flask
def delete_order(oid):
    return "ok"


@app.route("/admin/reset", methods=["POST"])
@login_required
# ok: APP-AUTHZ-001.flask
def reset():
    return "ok"


@app.route("/health")
# ok: APP-AUTHZ-001.flask
def health():
    return "ok"


def current_user():
    return "u"


@api.post("/items")
# ruleid: APP-AUTHZ-001.fastapi
async def create_item(item: dict):
    return item


@api.delete("/items/{iid}")
# ruleid: APP-AUTHZ-001.fastapi
def delete_item(iid: str):
    return iid


@api.post("/secure-items")
# ok: APP-AUTHZ-001.fastapi
async def create_secure(item: dict, user: str = Depends(current_user)):
    return item


@api.post("/secure2", dependencies=[Depends(current_user)])
# ok: APP-AUTHZ-001.fastapi
def create_secure2(item: dict):
    return item
