
import re
from pathlib import Path
import matplotlib.pyplot as plt

REPORT = Path(
    "data/results/final_terminal_eval_evidence_aware_20261127/"
    "final_evaluation_report.txt"
)

OUT = Path("data/results/final_demo_graphs")
OUT.mkdir(parents=True, exist_ok=True)

report = REPORT.read_text(encoding="utf-8")


def get_metric(name):
    match = re.search(
        rf"^{re.escape(name)}:\s*(.+)$",
        report,
        re.MULTILINE
    )
    return float(match.group(1)) if match else 0.0


# 1. Performance metrics
names = ["Accuracy", "Precision", "Recall", "F1 Score"]
values = [
    get_metric("Accuracy") * 100,
    get_metric("Precision") * 100,
    get_metric("Recall") * 100,
    get_metric("F1-score") * 100
]

plt.figure(figsize=(9, 5))
bars = plt.bar(names, values)
plt.ylim(0, 110)
plt.ylabel("Percentage")
plt.title("Agent Detection Performance")
plt.grid(axis="y", alpha=0.3)

for bar, value in zip(bars, values):
    plt.text(
        bar.get_x() + bar.get_width() / 2,
        value + 2,
        f"{value:.1f}%",
        ha="center"
    )

plt.tight_layout()
plt.savefig(OUT / "performance_metrics.png", dpi=160)
plt.close()


# 2. Confusion matrix
matrix = [[11, 9], [0, 5]]

plt.figure(figsize=(7, 5))
plt.imshow(matrix, cmap="Blues")
plt.colorbar(label="Number of agents")

plt.xticks([0, 1], ["Malicious", "Benign"])
plt.yticks([0, 1], ["Malicious", "Benign"])

plt.xlabel("Predicted class")
plt.ylabel("Actual class")
plt.title("Agent Classification Confusion Matrix")

for i in range(2):
    for j in range(2):
        plt.text(
            j, i, str(matrix[i][j]),
            ha="center", va="center", fontsize=16
        )

plt.tight_layout()
plt.savefig(OUT / "confusion_matrix.png", dpi=160)
plt.close()


# 3. Attack-category detection
pattern = re.compile(
    r"^([A-Z_]+_AGENT)\s+\|\s+(\d+)\s+\|\s+"
    r"(\d+)\s+\|\s+(\d+)\s+\|\s+(\d+)\s+\|\s+(\d+)$",
    re.MULTILINE
)

categories = []
rates = []

for category, total, detected, benign, inconclusive, alerts in pattern.findall(report):
    if category == "HONEST_AGENT":
        continue

    total = int(total)
    detected = int(detected)

    categories.append(category.replace("_AGENT", "").replace("_", " ").title())
    rates.append(detected / total * 100 if total else 0)

plt.figure(figsize=(10, 5))
bars = plt.barh(categories, rates)
plt.xlim(0, 110)
plt.xlabel("Malicious agents detected (%)")
plt.title("Detection Rate by Attack Category")
plt.grid(axis="x", alpha=0.3)

for bar, value in zip(bars, rates):
    plt.text(
        value + 1,
        bar.get_y() + bar.get_height() / 2,
        f"{value:.0f}%",
        va="center"
    )

plt.tight_layout()
plt.savefig(OUT / "attack_detection.png", dpi=160)
plt.close()


# 4. Agent classification distribution
labels = ["Malicious detected", "Malicious missed", "Honest detected", "False alarms"]
counts = [11, 9, 5, 0]

plt.figure(figsize=(9, 5))
bars = plt.bar(labels, counts)
plt.ylabel("Number of agents")
plt.title("Agent Classification Distribution")
plt.grid(axis="y", alpha=0.3)

for bar, value in zip(bars, counts):
    plt.text(
        bar.get_x() + bar.get_width() / 2,
        value + 0.2,
        str(value),
        ha="center"
    )

plt.tight_layout()
plt.savefig(OUT / "classification_distribution.png", dpi=160)
plt.close()

print("\nGraphs generated successfully:")
for file in sorted(OUT.glob("*.png")):
    print(file)
