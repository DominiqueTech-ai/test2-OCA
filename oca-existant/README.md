# OCA : backend d'étude de l'existant des outils d'audit de code

Compare Semgrep, CodeQL, SonarQube, Snyk Code et Bandit : fiches, classement pondéré,
lancement de scans, mesure précision / rappel / F1, rapport Markdown.

## Installation (Python 3.10+)

    python -m venv .venv
    source .venv/bin/activate          # Windows : .venv\Scripts\activate
    pip install -r requirements.txt
    pip install pipx && pipx install semgrep
    uvicorn app.main:app --reload

Puis ouvrir http://127.0.0.1:8000/docs pour tout tester depuis le navigateur.

CodeQL (facultatif) : télécharger le « CodeQL bundle » (github/codeql-action, onglet Releases),
le décompresser et ajouter le dossier `codeql` au PATH. Lire sa licence avant usage.

## Routes

| Route | Rôle |
|---|---|
| GET /outils, /outils/{id} | Fiches des outils |
| GET /outils/disponibles | Outils installés |
| GET, POST /comparaison | Classement (poids modifiables en POST) |
| POST /scans | Zip + outil (semgrep, bandit, codeql), vérité terrain facultative |
| POST /imports | Importer un SARIF produit ailleurs (ex. Snyk Code) |
| GET /scans, /scans/{id} | Historique |
| GET /rapport | Rapport Markdown |

SonarQube et Snyk ne sont pas lancés par ce backend : fiche comparative, et import SARIF
si l'on dispose d'un rapport dans ce format.

## Essai rapide

    cd samples/vulnerable && zip ../demo.zip app.py && cd ../..
    curl -F outil=bandit -F archive=@samples/demo.zip -F verite=@samples/verite.json http://127.0.0.1:8000/scans

## Pour que l'étude soit valable

- Les `notes` (0 à 5) de `data/outils.json` sont une appréciation de départ, à discuter en équipe.
- `samples/` ne contient que 5 failles : c'est un test de fonctionnement, pas un benchmark.
  Les règles de `rules/semgrep.yml` ont été écrites pour ces failles, son score y est donc biaisé.
- Pour un vrai comparatif : mêmes projets pour tous les outils, avec des failles connues
  (ex. OWASP Benchmark, Juliet), et des règles standard.

## Sécurité

API sans authentification : à utiliser en local uniquement. Les scans ne sont pas isolés ;
n'analyser que du code de confiance, ou exécuter le tout dans un conteneur.

## Tests

    pytest
