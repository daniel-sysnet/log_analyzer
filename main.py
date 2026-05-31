import sys
import os
import pandas as pd

from parsers.ssh_parser    import parse_ssh_log
from parsers.apache_parser import parse_apache_log
from parsers.nginx_parser  import parse_nginx_log

from detectors.bruteforce  import detect_bruteforce
from detectors.suspicious  import detect_suspicious_apache
from detectors.port_scan   import detect_port_scan

from visualizer import plot_bruteforce, plot_http_errors, plot_timeline
from exporter   import export_csv, export_json, export_report

from config import (
    SSH_BRUTEFORCE_THRESHOLD,
    HTTP_ERROR_THRESHOLD,
    NGINX_ERROR_THRESHOLD,
    SENSITIVE_PATHS,
    OUTPUT_DIR,
)


def print_banner():
    print("""
╔══════════════════════════════════════════════════╗
║           ANALYSEUR DE LOGS RÉSEAU v1.0          ║
║     Détection : brute-force · scan · suspect     ║
╚══════════════════════════════════════════════════╝
    """)


def print_section(title):
    print(f"\n{'─' * 50}")
    print(f"  {title}")
    print(f"{'─' * 50}")


def print_summary(ssh_suspects, http_results, port_suspects):
    """
    Affiche un résumé exécutif dans le terminal.
    C'est ce qu'un analyste lit en premier.
    """
    all_ips = set(
        ssh_suspects["ip"].tolist() +
        http_results["http_bruteforce"]["ip"].tolist() +
        port_suspects["ip"].tolist()
    )

    high = (ssh_suspects["severity"] == "HIGH").sum()
    med  = (ssh_suspects["severity"] == "MEDIUM").sum()
    low  = (ssh_suspects["severity"] == "LOW").sum()

    print(f"""
  IPs suspectes uniques     : {len(all_ips)}
  Alertes HIGH              : {high}
  Alertes MEDIUM            : {med}
  Alertes LOW               : {low}
  Chemins sensibles sondés  : {len(http_results['path_scanning'])}
    """)

    if all_ips:
        print("  IPs à investiguer en priorité :")
        for ip in sorted(all_ips):
            print(f"    ⚠  {ip}")



def run(ssh_log, apache_log, nginx_log):

    print_banner()

    print_section("1 / 4  —  Parsing des logs")

    print("  Lecture SSH    :", ssh_log)
    ssh_df = parse_ssh_log(ssh_log)
    print(f"  {len(ssh_df)} événements SSH chargés")

    print("  Lecture Apache :", apache_log)
    apache_df = parse_apache_log(apache_log)
    print(f"  {len(apache_df)} événements Apache chargés")

    print("  Lecture Nginx  :", nginx_log)
    nginx_df = parse_nginx_log(nginx_log)
    print(f"  {len(nginx_df)} événements Nginx chargés")

    print_section("2 / 4  —  Détection des menaces")

    ssh_suspects = detect_bruteforce(
        ssh_df,
        threshold=SSH_BRUTEFORCE_THRESHOLD
    )
    print(f"  Brute-force SSH    : {len(ssh_suspects)} IP(s) suspecte(s)")

    http_results = detect_suspicious_apache(
        apache_df,
        error_threshold=HTTP_ERROR_THRESHOLD,
        scan_paths=SENSITIVE_PATHS
    )
    print(f"  Brute-force HTTP   : {len(http_results['http_bruteforce'])} IP(s)")
    print(f"  Scan de chemins    : {len(http_results['path_scanning'])} hit(s)")

    port_suspects = detect_port_scan(
        nginx_df,
        port_threshold=NGINX_ERROR_THRESHOLD
    )
    print(f"  Activité Nginx     : {len(port_suspects)} IP(s) suspecte(s)")

    print_section("3 / 4  —  Génération des graphiques")

    plot_bruteforce(ssh_suspects)
    plot_http_errors(apache_df)
    plot_timeline(ssh_df)

    print_section("4 / 4  —  Export des résultats")

    export_csv(ssh_df,       "ssh_logs.csv")
    export_csv(ssh_suspects, "ssh_suspects.csv")
    export_csv(apache_df,    "apache_logs.csv")
    export_json(ssh_suspects, "ssh_suspects.json")
    export_report(ssh_suspects, http_results, port_suspects)

    print_section("RÉSUMÉ DE L'ANALYSE")
    print_summary(ssh_suspects, http_results, port_suspects)

    print(f"\n  Tous les fichiers sont dans : {os.path.abspath(OUTPUT_DIR)}/")
    print("\n  Analyse terminée.\n")



if __name__ == "__main__":
    # Valeurs par défaut — les logs de test
    ssh_log    = "sample_logs/auth.log"
    apache_log = "sample_logs/access.log"
    nginx_log  = "sample_logs/nginx.log"

    # Optionnel : passer des chemins en arguments
    # python main.py /var/log/auth.log /var/log/apache2/access.log /var/log/nginx/error.log
    if len(sys.argv) == 4:
        ssh_log    = sys.argv[1]
        apache_log = sys.argv[2]
        nginx_log  = sys.argv[3]

    run(ssh_log, apache_log, nginx_log)