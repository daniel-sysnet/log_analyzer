def detect_suspicious_apache(df, error_threshold=3, scan_paths=None):
    """
    Détecte deux comportements suspects dans les logs Apache :

    1. Trop d'erreurs 4xx depuis la même IP
       → signe de brute-force HTTP ou d'énumération

    2. Accès à des chemins sensibles connus
       → signe de scan automatique (robots, pentest tools)

    Paramètres :
        df              : DataFrame issu du parser Apache
        error_threshold : nb d'erreurs 4xx avant alerte
        scan_paths      : liste de chemins suspects à surveiller
    """

    if scan_paths is None:
        # Chemins typiquement sondés par les scanners automatiques
        scan_paths = [
            "/wp-admin", "/phpmyadmin", "/.env",
            "/config.php", "/admin", "/.git"
        ]

    results = {}

    # --- Détection 1 : erreurs 4xx répétées ---
    # Les codes 4xx = erreurs côté client (401 non autorisé, 404 non trouvé...)
    errors = df[df["status"] >= 400]
    error_counts = (
        errors
        .groupby("ip")
        .size()
        .reset_index(name="error_count")
    )
    results["http_bruteforce"] = error_counts[
        error_counts["error_count"] >= error_threshold
    ].sort_values("error_count", ascending=False)

    # --- Détection 2 : accès à des chemins sensibles ---
    # .isin() vérifie si la valeur est dans une liste
    scan_hits = df[df["path"].isin(scan_paths)]
    scan_counts = (
        scan_hits
        .groupby(["ip", "path"])
        .size()
        .reset_index(name="hits")
    )
    results["path_scanning"] = scan_counts.sort_values("hits", ascending=False)

    return results


if __name__ == "__main__":
    from parsers.apache_parser import parse_apache_log
    from config import HTTP_ERROR_THRESHOLD, SENSITIVE_PATHS

    df = parse_apache_log("sample_logs/access.log")
    results = detect_suspicious_apache(
        df,
        error_threshold=HTTP_ERROR_THRESHOLD,
        scan_paths=SENSITIVE_PATHS
    )

    print("=== Brute-force HTTP (erreurs 4xx) ===")
    if results["http_bruteforce"].empty:
        print("Aucune détection.")
    else:
        print(results["http_bruteforce"].to_string(index=False))

    print("\n=== Scan de chemins sensibles ===")
    if results["path_scanning"].empty:
        print("Aucune détection.")
    else:
        print(results["path_scanning"].to_string(index=False))