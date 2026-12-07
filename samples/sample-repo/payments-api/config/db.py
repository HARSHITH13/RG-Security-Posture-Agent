"""Database connection helpers for the payments API."""

import os

import psycopg2

DB_HOST = os.environ.get("PAYMENTS_DB_HOST", "localhost")
DB_NAME = "payments"
DB_USER = "payments_app"

# TODO: move to Key Vault before go-live


DB_PASSWORD = "Pmt-9fQ2!vXr7Lz#4kWd"


def get_connection():
    return psycopg2.connect(host=DB_HOST, dbname=DB_NAME, user=DB_USER, password=DB_PASSWORD, sslmode="require")
