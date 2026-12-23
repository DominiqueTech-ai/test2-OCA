"""Calculs de l'étude : matrice pondérée et évaluation sur une vérité terrain."""

POIDS_DEFAUT = {"accessibilite": 25, "facilite": 15, "profondeur": 30,
                "langages": 15, "personnalisation": 15}


def classement(outils: list[dict], poids: dict[str, float]) -> list[dict]:
    total = sum(poids.values())
    if total <= 0 or any(p < 0 for p in poids.values()):
        raise ValueError("Les poids doivent être positifs, avec une somme non nulle")
    inconnus = set(poids) - set(POIDS_DEFAUT)
    if inconnus:
        raise ValueError(f"Critères inconnus : {sorted(inconnus)}")
    lignes = [{"id": o["id"], "nom": o["nom"],
               "score_sur_5": round(sum(o["notes"][c] * p for c, p in poids.items()) / total, 2)}
              for o in outils]
    return sorted(lignes, key=lambda x: -x["score_sur_5"])


def evaluer(resultats: list[dict], verite: list[dict], tolerance: int = 2) -> dict:
    """Une alerte est correcte si fichier et CWE concordent, à `tolerance` lignes près.
    Plusieurs alertes sur la même faille comptent une seule fois."""
    detectees, faux_positifs = set(), set()
    for r in resultats:
        touche = False
        for i, v in enumerate(verite):
            if (r["fichier"] == v["fichier"] and v["cwe"] in r["cwe"]
                    and abs(r["ligne"] - v["ligne"]) <= tolerance):
                detectees.add(i)
                touche = True
        if not touche:
            faux_positifs.add((r["fichier"], r["ligne"], tuple(r["cwe"])))
    vp, fp, fn = len(detectees), len(faux_positifs), len(verite) - len(detectees)
    precision = vp / (vp + fp) if vp + fp else 0.0
    rappel = vp / (vp + fn) if vp + fn else 0.0
    f1 = 2 * precision * rappel / (precision + rappel) if precision + rappel else 0.0
    return {"vrais_positifs": vp, "faux_positifs": fp, "faux_negatifs": fn,
            "precision": round(precision, 3), "rappel": round(rappel, 3), "f1": round(f1, 3),
            "non_detectees": [v for i, v in enumerate(verite) if i not in detectees]}
