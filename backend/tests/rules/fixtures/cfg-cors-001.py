from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from flask import Flask
from flask_cors import CORS

app = Flask(__name__)
# ruleid: CFG-CORS-001.python
CORS(app)
# ok: CFG-CORS-001.python
CORS(app, origins=["https://portal.example.com"])

api = FastAPI()
# ruleid: CFG-CORS-001.python
api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
# ok: CFG-CORS-001.python
api.add_middleware(CORSMiddleware, allow_origins=["https://portal.example.com"])
