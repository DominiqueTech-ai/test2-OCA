"""Historique des scans (SQLite)."""
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone


@contextmanager
def connexion():
    con = sqlite3.connect(os.environ.get("OCA_DB", "oca.db"))
    con.row_factory = sqlite3.Row
    con.execute("""CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT, date TEXT, outil TEXT, projet TEXT,
        duree REAL, resultats TEXT, metriques TEXT)""")
    try:
        with con:
            yield con
    finally:
        con.close()


def enregistrer(outil, projet, duree, resultats, metriques=None) -> int:
    with connexion() as con:
        cur = con.execute(
            "INSERT INTO scans(date,outil,projet,duree,resultats,metriques) VALUES(?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), outil, projet, duree,
             json.dumps(resultats), json.dumps(metriques) if metriques else None))
        return cur.lastrowid


def _dict(ligne) -> dict:
    d = dict(ligne)
    d["resultats"] = json.loads(d["resultats"])
    d["metriques"] = json.loads(d["metriques"]) if d["metriques"] else None
    return d


def lister() -> list[dict]:
    with connexion() as con:
        return [_dict(l) for l in con.execute("SELECT * FROM scans ORDER BY id DESC")]


def lire(scan_id: int) -> dict | None:
    with connexion() as con:
        l = con.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        return _dict(l) if l else None
