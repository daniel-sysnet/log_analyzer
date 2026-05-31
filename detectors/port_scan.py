def detect_port_scan(df, port_threshold=3):
    """
    Détecte les scans de ports dans les logs Nginx.

    Logique : une IP qui génère beaucoup d'erreurs ou
    d'avertissements est probablement en train de sonder
    le serveur.

    Note : une vraie détection de port scan nécessiterait
    des logs firewall (iptables, ufw). Ici on approxime
    avec les erreurs Nginx répétées — c'est une limitation
    connue qu'on documente honnêtement.
    """

    # On cible les niveaux "error" et "warn" — pas les "info"
    suspicious_levels = ["error", "warn"]
    suspicious = df[df["level"].isin(suspicious_levels)]

    counts = (
        suspicious
        .groupby("ip")
        .size()
        .reset_index(name="error_count")
    )

    suspects = counts[counts["error_count"] >= port_threshold].copy()
    suspects = suspects.sort_values("error_count", ascending=False)

    return suspects


if __name__ == "__main__":
    from parsers.nginx_parser import parse_nginx_log

    df = parse_nginx_log("sample_logs/nginx.log")
    suspects = detect_port_scan(df, port_threshold=2)

    print("=== IPs avec activité réseau suspecte (Nginx) ===")
    if suspects.empty:
        print("Aucune détection.")
    else:
        print(suspects.to_string(index=False))