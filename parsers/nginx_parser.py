import re
import pandas as pd

# Format Nginx error log :
# 2026/05/28 10:08:00 [error] 1235#0: *2 connect() failed, client: 203.0.113.7
# Format Nginx access/info log :
# 2026/05/28 10:01:00 [info] 1234#0: *1 client 192.168.1.45 connected to 0.0.0.0:80

PATTERN_NGINX = re.compile(
    r"(\d{4}/\d{2}/\d{2}\s+\d+:\d+:\d+)"     # Groupe 1 : timestamp
    r"\s+\[(\w+)\]"                            # Groupe 2 : niveau (info, error, warn)
    r".+"                                      # n'importe quoi au milieu
    r"client[:\s]+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"  # Groupe 3 : IP
)

def parse_nginx_log(filepath):
    records = []

    with open(filepath, "r") as f:
        for line in f:
            match = PATTERN_NGINX.search(line)
            if match:
                records.append({
                    "timestamp" : match.group(1),
                    "level"     : match.group(2),   # "info", "error", "warn"
                    "ip"        : match.group(3),
                    "source"    : "nginx"
                })

    df = pd.DataFrame(records)
    return df


if __name__ == "__main__":
    df = parse_nginx_log("sample_logs/nginx.log")
    print(df.to_string())
    print(f"\n{len(df)} lignes parsées")

    print("\nDistribution des niveaux de log :")
    print(df["level"].value_counts())