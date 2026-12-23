import io
import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.analyse import evaluer
from app.main import app
from app.scanners import disponibles

RACINE = Path(__file__).resolve().parent.parent
client = TestClient(app)


@pytest.fixture(autouse=True)
def base_temporaire(tmp_path, monkeypatch):
    monkeypatch.setenv("OCA_DB", str(tmp_path / "test.db"))


def archive(nom="app.py", contenu=None):
    tampon = io.BytesIO()
    with zipfile.ZipFile(tampon, "w") as z:
        z.writestr(nom, contenu or (RACINE / "samples/vulnerable/app.py").read_text("utf-8"))
    return tampon.getvalue()


def test_catalogue_et_comparaison():
    assert len(client.get("/outils").json()) == 5
    assert client.get("/outils/absent").status_code == 404
    r = client.post("/comparaison", json={"profondeur": 1}).json()
    assert r["classement"][0]["id"] == "codeql"
    assert client.post("/comparaison", json={"profondeur": 0}).status_code == 400
    assert client.post("/comparaison", json={"prix": 1}).status_code == 400


def test_metriques():
    verite = [{"fichier": "a.py", "ligne": 3, "cwe": "CWE-89"},
              {"fichier": "a.py", "ligne": 9, "cwe": "CWE-78"}]
    alerte = {"fichier": "a.py", "ligne": 3, "cwe": ["CWE-89"]}
    bruit = {"fichier": "a.py", "ligne": 30, "cwe": ["CWE-327"]}
    m = evaluer([alerte, alerte, bruit], verite)
    assert (m["vrais_positifs"], m["faux_positifs"], m["faux_negatifs"]) == (1, 1, 1)
    assert m["f1"] == 0.5


def test_zip_slip_refuse():
    r = client.post("/scans", data={"outil": "bandit"},
                    files={"archive": ("x.zip", archive("../evasion.py", "x=1"))})
    assert r.status_code == 400


def test_import_sarif_et_rapport():
    sarif = {"runs": [{"tool": {"driver": {"name": "t", "rules": [
        {"id": "r1", "properties": {"tags": ["external/cwe/cwe-089"]}}]}},
        "results": [{"ruleId": "r1", "message": {"text": "m"}, "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": "a.py"},
                                  "region": {"startLine": 4}}}]}]}]}
    r = client.post("/imports", data={"outil": "codeql"},
                    files={"sarif": ("r.sarif", json.dumps(sarif))})
    assert r.json()["resultats"][0]["cwe"] == ["CWE-89"]
    assert client.get("/rapport").status_code == 200
    assert len(client.get("/scans").json()) == 1


@pytest.mark.parametrize("outil", ["semgrep", "bandit", "codeql"])
def test_scan_reel(outil):
    if not disponibles()[outil]:
        pytest.skip(f"{outil} non installé")
    r = client.post("/scans", data={"outil": outil}, files={
        "archive": ("demo.zip", archive()),
        "verite": ("verite.json", (RACINE / "samples/verite.json").read_bytes())})
    assert r.status_code == 200, r.text
    assert r.json()["metriques"]["vrais_positifs"] > 0
