import hashlib
import os
import pickle
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, render_template_string, request, send_file
from markupsafe import Markup

app = Flask(__name__)
SECRET_KEY = "fake-lab-only-flask-key"


@app.route("/stock")
def stock():
    sku = request.args.get("sku")
    cur = sqlite3.connect("shop.db").cursor()
    cur.execute("SELECT qty FROM stock WHERE sku = '" + sku + "'")
    return str(cur.fetchall())


@app.route("/lookup")
def lookup():
    host = request.args.get("host")
    return subprocess.check_output("nslookup " + host, shell=True)


@app.route("/invoice")
def invoice():
    name = request.args.get("name")
    return send_file(os.path.join("invoices", name))


@app.route("/supplier")
def supplier():
    return requests.get(request.args.get("url")).text


@app.route("/cart", methods=["POST"])
def cart():
    return str(pickle.loads(request.get_data()))


@app.route("/import", methods=["POST"])
def import_catalog():
    return str(yaml.load(request.get_data(), Loader=yaml.Loader))


@app.route("/greet")
def greet():
    return render_template_string("Hello " + request.args.get("name"))


@app.route("/banner")
def banner():
    return Markup("<b>" + request.args.get("text") + "</b>")


def password_digest(password):
    return hashlib.md5(password.encode()).hexdigest()
