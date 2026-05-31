import os
import json
import pandas as pd
from config import OUTPUT_DIR


def export_csv(df, filename):
    """
    Exporte un DataFrame en CSV.
    CSV = universel, lisible dans Excel, importable partout.
    Utile pour partager les résultats avec des non-développeurs.
    """
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    path = os.path.join(OUTPUT_DIR, filename)
    df.to_csv(path, index=False)
    print(f"  → CSV exporté : {path}")
    return path


def export_json(data, filename):
    """
    Exporte un dict ou DataFrame en JSON.
    JSON = idéal pour intégrer les résultats dans un autre outil
    ou envoyer des alertes via une API (Slack, SIEM...).

    `data` peut être :
    - un DataFrame pandas  → on le convertit en liste de dicts
    - un dict Python       → on l'écrit directement
    """
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    path = os.path.join(OUTPUT_DIR, filename)

    # Si c'est un DataFrame, on le convertit d'abord
    if isinstance(data, pd.DataFrame):
        payload = data.to_dict(orient="records")
    else:
        payload = data

    with open(path, "w") as f:
        json.dump(payload, f, indent=2, default=str)
        # default=str gère les types non-sérialisables (datetime, Categorical...)

    print(f"  → JSON exporté : {path}")
    return path


def export_report(ssh_suspects, http_results, port_suspects):
    """
    Exporte un rapport JSON consolidé avec tous les résultats.
    C'est ce fichier qu'on enverrait à un SIEM ou une API d'alerte.
    """
    report = {
        "meta": {
            "tool"    : "log_analyzer",
            "version" : "1.0.0",
        },
        "detections": {
            "bruteforce_ssh": ssh_suspects.to_dict(orient="records"),
            "http_bruteforce": http_results["http_bruteforce"].to_dict(orient="records"),
            "path_scanning"  : http_results["path_scanning"].to_dict(orient="records"),
            "port_scanning"  : port_suspects.to_dict(orient="records"),
        },
        "summary": {
            "total_suspicious_ips": len(
                set(ssh_suspects["ip"].tolist() +
                    http_results["http_bruteforce"]["ip"].tolist())
            ),
            "high_severity_count": int(
                (ssh_suspects["severity"] == "HIGH").sum()
            ),
        }
    }
    return export_json(report, "report.json")


if __name__ == "__main__":
    from parsers.ssh_parser import parse_ssh_log
    from parsers.apache_parser import parse_apache_log
    from parsers.nginx_parser import parse_nginx_log
    from detectors.bruteforce import detect_bruteforce
    from detectors.suspicious import detect_suspicious_apache
    from detectors.port_scan import detect_port_scan
    from config import SSH_BRUTEFORCE_THRESHOLD, HTTP_ERROR_THRESHOLD, NGINX_ERROR_THRESHOLD

    print("Export des résultats...\n")

    ssh_df    = parse_ssh_log("sample_logs/auth.log")
    apache_df = parse_apache_log("sample_logs/access.log")
    nginx_df  = parse_nginx_log("sample_logs/nginx.log")

    ssh_suspects  = detect_bruteforce(ssh_df, threshold=SSH_BRUTEFORCE_THRESHOLD)
    http_results  = detect_suspicious_apache(apache_df, error_threshold=HTTP_ERROR_THRESHOLD)
    port_suspects = detect_port_scan(nginx_df, port_threshold=NGINX_ERROR_THRESHOLD)

    export_csv(ssh_df,       "ssh_logs.csv")
    export_csv(ssh_suspects, "ssh_suspects.csv")
    export_json(ssh_suspects, "ssh_suspects.json")
    export_report(ssh_suspects, http_results, port_suspects)

    print("\nContenu du dossier output/")
    for f in os.listdir(OUTPUT_DIR):
        size = os.path.getsize(os.path.join(OUTPUT_DIR, f))
        print(f"  {f:<30} {size:>6} octets")