"""API de l'étude de l'existant. Documentation interactive : /docs"""
import io
import json
import stat
import tempfile
import zipfile
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import PlainTextResponse

from . import db, scanners
from .analyse import POIDS_DEFAUT, classement, evaluer
from .sarif import normaliser

RACINE = Path(__file__).resolve().parent.parent
MAX_ARCHIVE = 10 * 1024 * 1024
MAX_EXTRAIT = 50 * 1024 * 1024
MAX_FICHIERS = 2000

app = FastAPI(title="OCA - Étude de l'existant", version="1.0")


def outils() -> list[dict]:
    return json.loads((RACINE / "data" / "outils.json").read_text(encoding="utf-8"))


def extraire(contenu: bytes, dossier: Path) -> None:
    """Extraction protégée contre zip-slip, liens symboliques et zip bombs."""
    try:
        z = zipfile.ZipFile(io.BytesIO(contenu))
    except zipfile.BadZipFile:
        raise HTTPException(400, "Archive zip invalide")
    infos = z.infolist()
    if len(infos) > MAX_FICHIERS or sum(i.file_size for i in infos) > MAX_EXTRAIT:
        raise HTTPException(413, "Archive trop volumineuse une fois extraite")
    base = dossier.resolve()
    for i in infos:
        if not (base / i.filename).resolve().is_relative_to(base) or stat.S_ISLNK(i.external_attr >> 16):
            raise HTTPException(400, f"Entrée interdite : {i.filename}")
    z.extractall(base)
    # Ignorer les réglages fournis par le projet analysé (ils peuvent masquer des failles)
    for nom in (".semgrepignore", ".bandit"):
        for f in base.rglob(nom):
            if f.is_file():
                f.unlink()


def lire_json(fichier: UploadFile):
    try:
        return json.loads(fichier.file.read(MAX_ARCHIVE))
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(400, f"JSON invalide : {fichier.filename}")


def lire_verite(fichier: UploadFile | None) -> list[dict] | None:
    if fichier is None:
        return None
    v = lire_json(fichier)
    if not isinstance(v, list) or not all(
            isinstance(x, dict) and {"fichier", "ligne", "cwe"} <= x.keys() for x in v):
        raise HTTPException(400, "Vérité terrain : liste d'objets {fichier, ligne, cwe}")
    return v


def reponse(outil, projet, duree, resultats, verite):
    metriques = evaluer(resultats, verite) if verite is not None else None
    sid = db.enregistrer(outil, projet, duree, resultats, metriques)
    return {"id": sid, "outil": outil, "duree_s": duree, "nombre": len(resultats),
            "metriques": metriques, "resultats": resultats}


@app.get("/outils")
def liste_outils():
    return outils()


@app.get("/outils/disponibles")
def outils_disponibles():
    return scanners.disponibles()


@app.get("/outils/{outil_id}")
def fiche_outil(outil_id: str):
    for o in outils():
        if o["id"] == outil_id:
            return o
    raise HTTPException(404, "Outil inconnu")


@app.get("/comparaison")
def comparaison():
    return {"poids": POIDS_DEFAUT, "classement": classement(outils(), POIDS_DEFAUT)}


@app.post("/comparaison")
def comparaison_personnalisee(poids: dict[str, float]):
    try:
        return {"poids": poids, "classement": classement(outils(), poids)}
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/scans")
def lancer_scan(archive: UploadFile = File(...), outil: str = Form(...),
                langage: str = Form("python"), verite: UploadFile | None = File(None)):
    contenu = archive.file.read(MAX_ARCHIVE + 1)
    if len(contenu) > MAX_ARCHIVE:
        raise HTTPException(413, "Archive de plus de 10 Mo")
    attendu = lire_verite(verite)
    with tempfile.TemporaryDirectory() as tmp:
        extraire(contenu, Path(tmp))
        try:
            resultats, duree = scanners.scanner(outil, Path(tmp), langage)
        except scanners.ErreurScan as e:
            raise HTTPException(422, str(e))
    return reponse(outil, archive.filename, duree, resultats, attendu)


@app.post("/imports")
def importer_sarif(sarif: UploadFile = File(...), outil: str = Form(...),
                   projet: str = Form("import"), verite: UploadFile | None = File(None)):
    """Pour les rapports produits ailleurs (Snyk, CodeQL sur GitHub Actions...)."""
    contenu = lire_json(sarif)
    try:
        resultats = normaliser(contenu, outil)
    except (AttributeError, KeyError, TypeError):
        raise HTTPException(400, "Structure SARIF non reconnue")
    return reponse(outil, projet, None, resultats, lire_verite(verite))


@app.get("/scans")
def historique():
    return [{**{k: v for k, v in s.items() if k != "resultats"}, "nombre": len(s["resultats"])}
            for s in db.lister()]


@app.get("/scans/{scan_id}")
def detail_scan(scan_id: int):
    scan = db.lire(scan_id)
    if not scan:
        raise HTTPException(404, "Scan inconnu")
    return scan


@app.get("/rapport", response_class=PlainTextResponse)
def rapport():
    """Rapport Markdown de l'étude de l'existant."""
    l = ["# Étude de l'existant : outils d'audit de code", "", "## Présentation", ""]
    for o in outils():
        l += [f"### {o['nom']}", f"- Éditeur : {o['editeur']}", f"- Licence : {o['licence']}",
              f"- Approche : {o['approche']}", f"- Langages : {o['langages']}",
              f"- Forces : {', '.join(o['forces'])}", f"- Limites : {', '.join(o['limites'])}",
              f"- Source : {o['source']}", ""]
    l += ["## Comparaison pondérée", "",
          "Notes attribuées par appréciation, à valider par l'équipe (ce ne sont pas des mesures).",
          "", "| Outil | Score / 5 |", "|---|---|"]
    l += [f"| {x['nom']} | {x['score_sur_5']} |" for x in classement(outils(), POIDS_DEFAUT)]
    mesures = [s for s in db.lister() if s["metriques"]]
    if mesures:
        l += ["", "## Essais mesurés", "",
              "| Essai | Outil | Projet | Précision | Rappel | F1 | Durée (s) |",
              "|---|---|---|---|---|---|---|"]
        for s in reversed(mesures):
            m = s["metriques"]
            projet = str(s["projet"]).replace("|", "/")
            l.append(f"| {s['id']} | {s['outil']} | {projet} | {m['precision']} | "
                     f"{m['rappel']} | {m['f1']} | {s['duree'] if s['duree'] is not None else '-'} |")
    return "\n".join(l) + "\n"
