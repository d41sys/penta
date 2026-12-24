import hashlib
import json
import os
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, render_template_string, request, send_file
from markupsafe import escape
from werkzeug.utils import secure_filename

app = Flask(__name__)
SECRET_KEY = os.environ.get("SECRET_KEY")


@app.route("/stock")
def stock():
    sku = request.args.get("sku")
    cur = sqlite3.connect("shop.db").cursor()
    cur.execute("SELECT qty FROM stock WHERE sku = ?", (sku,))
    return str(cur.fetchall())


@app.route("/lookup")
def lookup():
    return subprocess.check_output(["nslookup", "127.0.0.1"])


@app.route("/invoice")
def invoice():
    name = secure_filename(request.args.get("name"))
    return send_file(os.path.join("invoices", name))


@app.route("/supplier")
def supplier():
    item = int(request.args.get("item"))
    return requests.get(f"http://127.0.0.1:3001/suppliers/{item}").text


@app.route("/cart", methods=["POST"])
def cart():
    return str(json.loads(request.get_data()))


@app.route("/import", methods=["POST"])
def import_catalog():
    return str(yaml.safe_load(request.get_data()))


@app.route("/greet")
def greet():
    return render_template_string("Hello {{ name }}", name=request.args.get("name"))


@app.route("/banner")
def banner():
    return "<b>" + escape(request.args.get("text")) + "</b>"


def password_digest(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1).hex()
