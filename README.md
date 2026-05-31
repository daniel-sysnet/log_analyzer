# 🔍 Analyseur de Logs Réseau

Outil Python d'analyse de logs de sécurité qui détecte automatiquement les tentatives de brute-force, scans de ports et connexions suspectes.

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![pandas](https://img.shields.io/badge/pandas-2.0+-green)
![matplotlib](https://img.shields.io/badge/matplotlib-3.7+-orange)

---

## Fonctionnalités

- **Parsing multi-format** — SSH (`auth.log`), Apache (`access.log`), Nginx (`error.log`)
- **Détection de brute-force** — par IP, avec seuils configurables et niveaux de sévérité (LOW / MEDIUM / HIGH)
- **Détection de scans** — chemins sensibles (`/.env`, `/wp-admin`, `/phpmyadmin`...) et erreurs HTTP répétées
- **Visualisation** — 3 graphiques matplotlib (barres, groupés, timeline)
- **Export** — CSV, JSON, rapport consolidé

---

## Résultats sur logs de démonstration

### Brute-force SSH détecté
![Brute-force SSH](output/bruteforce_ssh.png)

### Erreurs HTTP 4xx par IP
![Erreurs HTTP](output/http_errors.png)

### Timeline des attaques
![Timeline](output/timeline_ssh.png)

---

## Installation

```bash
git clone https://github.com/TON_USERNAME/log_analyzer.git
cd log_analyzer
python -m venv venv
venv\Scripts\activate        # Windows
pip install pandas matplotlib
```

> Un fichier `.gitignore` est inclus pour exclure l'environnement virtuel, les caches Python et les fichiers générés.
> Les dossiers `detectors/` et `parsers/` contiennent des fichiers `__init__.py` pour permettre leur importation comme modules Python.

## Utilisation

```bash
# Lancer l'analyse sur les logs de démonstration
python main.py

# Lancer sur tes propres logs
python main.py /var/log/auth.log /var/log/apache2/access.log /var/log/nginx/error.log
```

## Résultat dans le terminal

```
╔══════════════════════════════════════════════════╗
║           ANALYSEUR DE LOGS RÉSEAU v1.0          ║
║     Détection : brute-force · scan · suspect     ║
╚══════════════════════════════════════════════════╝

  1 / 4  —  Parsing des logs
  2 / 4  —  Détection des menaces
  3 / 4  —  Génération des graphiques
  4 / 4  —  Export des résultats

  IPs suspectes uniques     : 3
  Alertes MEDIUM            : 2
  IPs à investiguer :
    ⚠  192.168.1.45
    ⚠  198.51.100.9
    ⚠  203.0.113.7
```

## Structure du projet

```
log_analyzer/
├── main.py              # Point d'entrée
├── config.py            # Seuils configurables
├── visualizer.py        # Graphiques matplotlib
├── exporter.py          # Export CSV/JSON
├── parsers/
│   ├── ssh_parser.py
│   ├── apache_parser.py
│   └── nginx_parser.py
├── detectors/
│   ├── bruteforce.py
│   ├── suspicious.py
│   └── port_scan.py
├── sample_logs/         # Logs de démonstration
└── output/              # Graphiques et exports générés
```

## Stack technique

| Outil | Usage |
|---|---|
| `pandas` | Manipulation des données, groupby, filtrage |
| `matplotlib` | Visualisation (barres, scatter, timeline) |
| `re` | Parsing des logs par expressions régulières |

## Auteur

**Ton Nom** — apprentissage en cybersécurité