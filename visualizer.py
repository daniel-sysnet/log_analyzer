import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import os
from config import OUTPUT_DIR

# Palette de couleurs cohérente pour tous les graphiques
COLORS = {
    "HIGH"    : "#E24B4A",
    "MEDIUM"  : "#EF9F27",
    "LOW"     : "#1D9E75",
    "normal"  : "#378ADD",
    "suspect" : "#E24B4A",
    "bar"     : "#378ADD",
}

def _save(fig, filename):
    """
    Fonction utilitaire interne (le _ signifie 'privée').
    Crée le dossier output si besoin, sauvegarde et ferme la figure.
    Fermer la figure libère la mémoire — important si on génère beaucoup de graphs.
    """
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    path = os.path.join(OUTPUT_DIR, filename)
    fig.savefig(path, bbox_inches="tight", dpi=120)
    plt.close(fig)
    print(f"  → Graphique sauvegardé : {path}")
    return path


def plot_bruteforce(suspects_df):
    """
    Graphique en barres horizontales :
    chaque IP suspecte = une barre, colorée selon la sévérité.
    """
    if suspects_df.empty:
        print("  Aucune donnée à visualiser pour le brute-force.")
        return

    fig, ax = plt.subplots(figsize=(9, max(3, len(suspects_df) * 0.8)))

    # Couleur de chaque barre selon la sévérité
    bar_colors = [
        COLORS.get(str(sev), COLORS["bar"])
        for sev in suspects_df["severity"]
    ]

    # Graphique horizontal : IPs en Y, tentatives en X
    bars = ax.barh(
        suspects_df["ip"],
        suspects_df["attempts"],
        color=bar_colors,
        edgecolor="white",
        height=0.5
    )

    # Ajoute le nombre à la fin de chaque barre
    for bar, val in zip(bars, suspects_df["attempts"]):
        ax.text(
            bar.get_width() + 0.1,
            bar.get_y() + bar.get_height() / 2,
            str(val),
            va="center", fontsize=10
        )

    # Légende manuelle pour les couleurs de sévérité
    legend = [
        mpatches.Patch(color=COLORS["HIGH"],   label="HIGH"),
        mpatches.Patch(color=COLORS["MEDIUM"], label="MEDIUM"),
        mpatches.Patch(color=COLORS["LOW"],    label="LOW"),
    ]
    ax.legend(handles=legend, loc="lower right", fontsize=9)

    ax.set_xlabel("Nombre de tentatives")
    ax.set_title("Tentatives de brute-force SSH par IP", fontweight="bold", pad=12)
    ax.spines[["top", "right"]].set_visible(False)  # retire les bordures inutiles
    ax.invert_yaxis()  # IP avec le plus de tentatives en haut

    return _save(fig, "bruteforce_ssh.png")


def plot_http_errors(apache_df):
    """
    Graphique en barres groupées :
    pour chaque IP, on montre la répartition des codes HTTP.
    Utile pour distinguer les 401 (auth) des 404 (scan).
    """
    if apache_df.empty:
        print("  Aucune donnée Apache à visualiser.")
        return

    # On ne garde que les erreurs 4xx
    errors = apache_df[apache_df["status"] >= 400]

    if errors.empty:
        print("  Aucune erreur HTTP détectée.")
        return

    # pivot_table : IPs en lignes, codes HTTP en colonnes, comptage en valeurs
    # C'est l'équivalent d'un tableau croisé dynamique Excel
    pivot = errors.pivot_table(
        index="ip",
        columns="status",
        aggfunc="size",
        fill_value=0     # remplace les NaN par 0
    )

    fig, ax = plt.subplots(figsize=(9, 4))

    pivot.plot(
        kind="bar",
        ax=ax,
        colormap="Set2",
        edgecolor="white",
        width=0.6
    )

    ax.set_xlabel("Adresse IP")
    ax.set_ylabel("Nombre de requêtes")
    ax.set_title("Erreurs HTTP 4xx par IP et par code", fontweight="bold", pad=12)
    ax.legend(title="Code HTTP", fontsize=9)
    ax.spines[["top", "right"]].set_visible(False)
    plt.xticks(rotation=20, ha="right")

    return _save(fig, "http_errors.png")


def plot_timeline(ssh_df):
    """
    Graphique temporel : montre QUAND les tentatives ont eu lieu.
    Très utile pour détecter des bursts (rafales d'attaques).
    Chaque IP a sa propre couleur.
    """
    if ssh_df.empty:
        print("  Aucune donnée SSH à visualiser.")
        return

    failed = ssh_df[ssh_df["status"] == "Failed"].copy()

    # Convertir le timestamp texte en vrai objet datetime pandas
    # Ça permet de trier et d'afficher correctement sur un axe temporel
    failed["datetime"] = pd.to_datetime(
        failed["timestamp"],
        format="%b %d %H:%M:%S",    # "May 28 10:01:02"
    )

    fig, ax = plt.subplots(figsize=(11, 4))

    # Une couleur par IP attaquante
    ips = failed["ip"].unique()
    palette = plt.cm.Set1.colors  # Set1 = palette de couleurs bien distinctes

    for i, ip in enumerate(ips):
        ip_data = failed[failed["ip"] == ip]
        ax.scatter(
            ip_data["datetime"],
            [ip] * len(ip_data),    # toutes les tentatives de cette IP sur la même ligne
            color=palette[i % len(palette)],
            s=60,                   # taille des points
            zorder=3,
            label=ip
        )

    ax.set_xlabel("Heure")
    ax.set_title("Timeline des tentatives SSH échouées", fontweight="bold", pad=12)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="x", linestyle="--", alpha=0.4)
    plt.xticks(rotation=20, ha="right")
    plt.tight_layout()

    return _save(fig, "timeline_ssh.png")


if __name__ == "__main__":
    import pandas as pd
    from parsers.ssh_parser import parse_ssh_log
    from parsers.apache_parser import parse_apache_log
    from detectors.bruteforce import detect_bruteforce
    from config import SSH_BRUTEFORCE_THRESHOLD

    print("Génération des graphiques...\n")

    ssh_df    = parse_ssh_log("sample_logs/auth.log")
    apache_df = parse_apache_log("sample_logs/access.log")
    suspects  = detect_bruteforce(ssh_df, threshold=SSH_BRUTEFORCE_THRESHOLD)

    plot_bruteforce(suspects)
    plot_http_errors(apache_df)
    plot_timeline(ssh_df)

    print("\nTerminé. Ouvre le dossier output/ pour voir les graphiques.")