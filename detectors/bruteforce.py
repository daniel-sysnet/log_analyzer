import pandas as pd

def detect_bruteforce(df, threshold=5):
    """
    Détecte les tentatives de brute-force SSH.

    Logique : une IP qui échoue plus de `threshold` fois
    en authentification est considérée comme attaquante.

    Paramètres :
        df        : DataFrame issu du parser SSH
        threshold : nombre d'échecs avant alerte (défaut=5)

    Retourne :
        Un DataFrame avec uniquement les IPs suspectes,
        leur nombre de tentatives, et un niveau de sévérité.
    """

    failed = df[df["status"] == "Failed"]

    counts = (
        failed
        .groupby("ip")
        .size()
        .reset_index(name="attempts")
    )

    suspects = counts[counts["attempts"] >= threshold].copy()

    suspects["severity"] = pd.cut(
        suspects["attempts"],
        bins=[0, 5, 10, float("inf")],
        labels=["LOW", "MEDIUM", "HIGH"]
    )

    suspects = suspects.sort_values("attempts", ascending=False)

    return suspects


if __name__ == "__main__":
    from parsers.ssh_parser import parse_ssh_log
    from config import SSH_BRUTEFORCE_THRESHOLD, SEVERITY_BINS, SEVERITY_LABELS

    df = parse_ssh_log("sample_logs/auth.log")
    suspects = detect_bruteforce(df, threshold=SSH_BRUTEFORCE_THRESHOLD)

    if suspects.empty:
        print("Aucune tentative de brute-force détectée.")
    else:
        print(f"⚠️  {len(suspects)} IP(s) suspecte(s) détectée(s) :\n")
        print(suspects.to_string(index=False))