# Code volontairement vulnérable : sert uniquement au test des outils.
import hashlib
import os
import pickle
import sqlite3

from flask import Flask, request

app = Flask(__name__)


def chercher(nom):
    cur = sqlite3.connect("x.db").cursor()
    cur.execute("SELECT * FROM users WHERE nom = '" + nom + "'")
    return cur.fetchall()


def ping(hote):
    os.system("ping -c 1 " + hote)


def calculer(expr):
    return eval(expr)


def charger(donnees):
    return pickle.loads(donnees)


def empreinte(mdp):
    return hashlib.md5(mdp.encode()).hexdigest()


def chercher_sur(nom):
    cur = sqlite3.connect("x.db").cursor()
    cur.execute("SELECT * FROM users WHERE nom = ?", (nom,))
    return cur.fetchall()


@app.route("/demo")
def demo():
    chercher(request.args["nom"])
    ping(request.args["hote"])
    calculer(request.args["expr"])
    charger(request.args["donnees"].encode())
    empreinte(request.args["mdp"])
    return "ok"
