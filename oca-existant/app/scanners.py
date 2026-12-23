"""Exécution des outils d'audit. Le code analysé n'est jamais exécuté."""
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from .sarif import normaliser

RACINE = Path(__file__).resolve().parent.parent
REGLES_SEMGREP = RACINE / "rules" / "semgrep.yml"
CODEQL_LANGAGES = {"python", "javascript"}
DELAI_MAX = 900  # secondes


class ErreurScan(Exception):
    pass


def disponibles() -> dict[str, bool]:
    return {nom: shutil.which(nom) is not None for nom in ("semgrep", "bandit", "codeql")}


def _lancer(cmd: list[str], cwd: Path, codes_ok=(0,)) -> None:
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=DELAI_MAX)
    except subprocess.TimeoutExpired:
        raise ErreurScan(f"Délai dépassé ({DELAI_MAX}s) : {cmd[0]}")
    if p.returncode not in codes_ok:
        raise ErreurScan(f"{cmd[0]} a échoué (code {p.returncode}) : {(p.stderr or p.stdout)[-800:]}")


def scanner(outil: str, cible: Path, langage: str = "python") -> tuple[list[dict], float]:
    """Retourne (résultats normalisés, durée en secondes)."""
    if outil not in disponibles():
        raise ErreurScan(f"Outil non pris en charge : {outil}")
    if not disponibles()[outil]:
        raise ErreurScan(f"{outil} n'est pas installé sur le serveur")
    cible = cible.resolve()
    debut = time.perf_counter()
    with tempfile.TemporaryDirectory() as tmp:
        sortie = Path(tmp) / "rapport.sarif"
        if outil == "semgrep":
            _lancer(["semgrep", "scan", "--config", str(REGLES_SEMGREP), "--sarif",
                     "--output", str(sortie), "--metrics=off",
                     "--disable-version-check", "--no-git-ignore", "."], cible)
        elif outil == "bandit":
            # code 1 = des failles ont été trouvées
            _lancer(["bandit", "-r", ".", "-f", "sarif", "-o", str(sortie)], cible, (0, 1))
        else:
            if langage not in CODEQL_LANGAGES:
                raise ErreurScan(f"CodeQL : langage à choisir parmi {sorted(CODEQL_LANGAGES)}")
            base = Path(tmp) / "db"
            _lancer(["codeql", "database", "create", str(base), f"--language={langage}",
                     f"--source-root={cible}"], cible)
            _lancer(["codeql", "database", "analyze", str(base),
                     f"codeql/{langage}-queries:codeql-suites/{langage}-security-extended.qls",
                     "--format=sarif-latest", f"--output={sortie}"], cible)
        resultats = normaliser(json.loads(sortie.read_text(encoding="utf-8")), outil)
    for r in resultats:
        r["fichier"] = r["fichier"].removeprefix("./")
        if outil == "semgrep":  # Semgrep préfixe les règles par leur chemin
            r["regle"] = r["regle"].rsplit(".", 1)[-1]
    return resultats, round(time.perf_counter() - debut, 2)
