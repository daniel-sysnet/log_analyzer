import re
import pandas as pd

# Le pattern de chaque ligne SSH ressemble à :
# May 28 10:01:02 server sshd[1234]: Failed password for root from 192.168.1.45 port 22 ssh2
# On va extraire : date, statut, user, ip, port

PATTERN_SSH = re.compile(
    r"(\w+\s+\d+\s+\d+:\d+:\d+)"   # Groupe 1 : timestamp  → "May 28 10:01:02"
    r".+sshd\[\d+\]:\s+"            # Texte fixe (on ignore le PID entre crochets)
    r"(Failed|Accepted)\s+password" # Groupe 2 : statut     → "Failed" ou "Accepted"
    r"\s+for\s+(\w+)"               # Groupe 3 : username   → "root", "alice"...
    r"\s+from\s+"                   # Texte fixe
    r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"  # Groupe 4 : IP
    r"\s+port\s+(\d+)"              # Groupe 5 : port
)

def parse_ssh_log(filepath):
    """
    Lit un fichier auth.log et retourne un DataFrame pandas.
    Chaque ligne parsée devient une ligne du DataFrame.
    Les lignes qui ne matchent pas la regex sont ignorées.
    """
    records = []

    with open(filepath, "r") as f:
        for line in f:
            match = PATTERN_SSH.search(line)
            if match:
                records.append({
                    "timestamp" : match.group(1),
                    "status"    : match.group(2),  # "Failed" ou "Accepted"
                    "user"      : match.group(3),
                    "ip"        : match.group(4),
                    "port"      : int(match.group(5)),
                    "source"    : "ssh"
                })

    df = pd.DataFrame(records)
    return df


if __name__ == "__main__":
    # Ce bloc s'exécute UNIQUEMENT si on lance ce fichier directement
    # Très utile pour tester un module sans lancer tout le projet
    df = parse_ssh_log("sample_logs/auth.log")
    print(df)
    print(f"\n{len(df)} lignes parsées")
    print(f"Colonnes : {list(df.columns)}")