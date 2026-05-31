# =============================================================
# Configuration centrale de l'analyseur de logs
# Modifie ces valeurs pour ajuster la sensibilité des alertes
# =============================================================

# --- Seuils brute-force SSH ---
# Nombre minimum d'échecs d'authentification pour déclencher une alerte
SSH_BRUTEFORCE_THRESHOLD = 5

# --- Seuils HTTP ---
# Nombre minimum d'erreurs 4xx depuis une même IP
HTTP_ERROR_THRESHOLD = 3

# --- Seuils Nginx ---
# Nombre minimum d'erreurs/warnings pour signaler une IP
NGINX_ERROR_THRESHOLD = 2

# --- Chemins sensibles à surveiller (Apache) ---
SENSITIVE_PATHS = [
    "/wp-admin",
    "/phpmyadmin",
    "/.env",
    "/config.php",
    "/admin",
    "/.git",
    "/backup",
    "/shell",
]

# --- Niveaux de sévérité brute-force SSH ---
# Format : liste de tuples (borne_min, borne_max, label)
# pd.cut() utilisera ces valeurs
SEVERITY_BINS   = [0, 5, 10, float("inf")]
SEVERITY_LABELS = ["LOW", "MEDIUM", "HIGH"]

# --- Export ---
OUTPUT_DIR = "output"   # dossier où seront sauvegardés CSV, JSON, graphiques