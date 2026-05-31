import re
import pandas as pd

# Format Apache "Combined Log Format" — le standard universel :
# 203.0.113.7 - - [28/May/2026:10:08:00 +0000] "POST /admin/login HTTP/1.1" 401 512
#     IP         user  date                       méthode  chemin    code  taille

PATTERN_APACHE = re.compile(
    r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"  # Groupe 1 : IP
    r"\s+-\s+\S+\s+"                           # tirets et username (on ignore)
    r"\[(.+?)\]"                               # Groupe 2 : timestamp entre [ ]
    r'\s+"(\w+)\s+(\S+)\s+HTTP/[\d\.]+"'      # Groupe 3 : méthode, Groupe 4 : chemin
    r"\s+(\d{3})"                              # Groupe 5 : code HTTP (200, 401, 404...)
    r"\s+(\d+)"                                # Groupe 6 : taille réponse en octets
)

def parse_apache_log(filepath):
    records = []

    with open(filepath, "r") as f:
        for line in f:
            match = PATTERN_APACHE.search(line)
            if match:
                records.append({
                    "timestamp" : match.group(2),
                    "ip"        : match.group(1),
                    "method"    : match.group(3),   # GET, POST, PUT...
                    "path"      : match.group(4),   # /admin, /index.html...
                    "status"    : int(match.group(5)),  # 200, 401, 404...
                    "size"      : int(match.group(6)),
                    "source"    : "apache"
                })

    df = pd.DataFrame(records)
    return df


if __name__ == "__main__":
    df = parse_apache_log("sample_logs/access.log")
    print(df.to_string())  # to_string() évite que pandas tronque les colonnes
    print(f"\n{len(df)} lignes parsées")

    # Petit bonus : afficher la distribution des codes HTTP
    print("\nDistribution des codes HTTP :")
    print(df["status"].value_counts())