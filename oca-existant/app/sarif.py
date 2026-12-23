"""Normalisation des rapports SARIF 2.1.0 vers un format commun."""
import re
from urllib.parse import unquote


def _cwe(*textes) -> list[str]:
    trouves = set()
    for t in textes:
        for n in re.findall(r"cwe[-/_ ]?0*(\d+)", str(t), re.IGNORECASE):
            trouves.add(f"CWE-{n}")
    return sorted(trouves)


def normaliser(sarif: dict, outil: str) -> list[dict]:
    resultats = []
    for run in sarif.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        composants = [driver, *run.get("tool", {}).get("extensions", [])]
        regles = {r["id"]: r for c in composants for r in c.get("rules", [])}
        for res in run.get("results", []):
            rid = res.get("ruleId") or res.get("rule", {}).get("id", "inconnue")
            regle = regles.get(rid, {})
            props = regle.get("properties", {})
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            niveau = res.get("level") or regle.get("defaultConfiguration", {}).get("level", "warning")
            resultats.append({
                "outil": outil,
                "regle": rid,
                "niveau": niveau,
                "message": res.get("message", {}).get("text", ""),
                "fichier": unquote(loc.get("artifactLocation", {}).get("uri", "")),
                "ligne": loc.get("region", {}).get("startLine", 0),
                "cwe": _cwe(props.get("tags", []), props.get("cwe", ""),
                            res.get("properties", {}), regle.get("relationships", []),
                            res.get("taxa", [])),
            })
    return resultats
