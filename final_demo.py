import csv
import json
from pathlib import Path
from collections import defaultdict

BASE = Path("data/results/final_terminal_eval_evidence_aware_20261127")

CSV_FILE = BASE / "agent_classification.csv"
ALERT_FILE = BASE / "security_alerts.json"
SUMMARY_FILE = BASE / "agent_evaluation_summary.json"


def load_data():
    for path in [CSV_FILE, ALERT_FILE, SUMMARY_FILE]:
        if not path.exists():
            raise FileNotFoundError(f"Missing file: {path}")

    with open(CSV_FILE, newline="", encoding="utf-8") as f:
        agents = list(csv.DictReader(f))

    alerts = json.loads(ALERT_FILE.read_text(encoding="utf-8"))
    summary = json.loads(SUMMARY_FILE.read_text(encoding="utf-8"))

    return agents, alerts, summary


def line(char="=", width=105):
    print(char * width)


def heading(title):
    print()
    line()
    print(title)
    line()


def bar(label, value, maximum, width=35):
    value = float(value)
    filled = round((value / maximum) * width) if maximum else 0
    print(f"{label:<35} [{'█' * filled}{'░' * (width-filled)}] {value:.1f}")


def pct(value):
    return f"{float(value) * 100:.2f}%"


def show_confusion_matrix(agents):
    tp = fp = tn = fn = 0

    for a in agents:
        actual = a.get("actual_class")
        predicted = a.get("predicted_class")

        if actual == "MALICIOUS" and predicted == "MALICIOUS":
            tp += 1
        elif actual == "BENIGN" and predicted == "MALICIOUS":
            fp += 1
        elif actual == "BENIGN" and predicted == "BENIGN":
            tn += 1
        elif actual == "MALICIOUS" and predicted == "BENIGN":
            fn += 1

    print("\nCONFUSION MATRIX (AGENT LEVEL)")
    print()
    print(f"{'':22} {'Predicted MALICIOUS':>22} {'Predicted BENIGN':>20}")
    print(f"{'Actual MALICIOUS':22} {tp:>22} {fn:>20}")
    print(f"{'Actual BENIGN':22} {fp:>22} {tn:>20}")
    print()
    print(f"TP: {tp} | FP: {fp} | TN: {tn} | FN: {fn}")

    return tp, fp, tn, fn


def show_agents(title, agents):
    heading(title)

    if not agents:
        print("No agents in this category.")
        return

    print(f"{'AGENT ID':<31} {'ACTUAL BEHAVIOUR':<31} {'PREDICTED':<15} {'STATUS'}")
    line("-", 105)

    for a in agents:
        print(
            f"{a.get('agent_id', ''):<31} "
            f"{a.get('actual_behaviour', ''):<31} "
            f"{a.get('predicted_class', ''):<15} "
            f"{a.get('status', '')}"
        )


def show_alerts(malicious_agents, alerts_by_agent):
    heading("MALICIOUS AGENTS: SECURITY ALERT DETAILS")

    if not malicious_agents:
        print("No agents classified as MALICIOUS.")
        return

    for agent in malicious_agents:
        agent_id = agent.get("agent_id")
        print(f"\nAGENT: {agent_id}")
        print(f"Actual behaviour : {agent.get('actual_behaviour')}")
        print(f"Actual class     : {agent.get('actual_class')}")
        print(f"Predicted class  : {agent.get('predicted_class')}")
        print(f"Decision reason  : {agent.get('decision_reason')}")

        agent_alerts = alerts_by_agent.get(agent_id, [])

        if not agent_alerts:
            print("Security alerts  : None recorded")
            continue

        print(f"Security alerts  : {len(agent_alerts)}")

        for i, alert in enumerate(agent_alerts, 1):
            print(f"\n  ALERT {i}")
            print(f"  Type         : {alert.get('alert_type', 'N/A')}")
            print(f"  Severity     : {alert.get('severity', 'N/A')}")
            print(f"  Rule         : {alert.get('rule', 'N/A')}")
            print(f"  Evidence ID  : {alert.get('evidence_id', 'N/A')}")
            print(f"  Assertion IDs: {', '.join(alert.get('assertion_ids', [])) or 'N/A'}")
            print(f"  Event refs   : {', '.join(alert.get('event_references', [])) or 'N/A'}")
            print(f"  Explanation  : {alert.get('explanation', 'N/A')}")


def show_metrics(agents, summary):
    heading("AGENT-LEVEL PERFORMANCE METRICS")

    metrics = [
        ("Accuracy", "accuracy"),
        ("Precision", "precision"),
        ("Recall", "recall"),
        ("F1 score", "f1_score"),
        ("Evaluation coverage", "evaluation_coverage"),
    ]

    for label, key in metrics:
        value = summary.get(key)
        if value is not None:
            print(f"{label:<28}: {pct(value)}")

    print(f"\nTotal participating agents : {summary.get('total_participating_agents', len(agents))}")
    print(f"Assessed agents            : {summary.get('assessed_agents', len(agents))}")
    print(f"Correctly detected malicious: {summary.get('correctly_detected_malicious_agents', 'N/A')}")
    print(f"Missed malicious agents    : {summary.get('missed_malicious_agents', 'N/A')}")
    print(f"False positives            : {summary.get('false_positives', 'N/A')}")
    print(f"Falsely flagged honest     : {summary.get('falsely_flagged_honest_agents', 'N/A')}")
    print(f"Inconclusive               : {summary.get('inconclusive', 'N/A')}")
    print(f"Total security alerts      : {summary.get('total_security_alerts', 'N/A')}")

    tp, fp, tn, fn = show_confusion_matrix(agents)

    heading("PERFORMANCE GRAPHS")

    for label, key in metrics:
        value = summary.get(key)
        if value is not None:
            bar(label, float(value) * 100, 100)

    print("\nCONFUSION MATRIX COUNTS")
    maximum = max(tp, fp, tn, fn, 1)

    for label, value in [
        ("True positives", tp),
        ("False positives", fp),
        ("True negatives", tn),
        ("False negatives", fn),
    ]:
        bar(label, value, maximum)


def show_behaviour_graph(agents):
    heading("DETECTION RATE BY AGENT BEHAVIOUR")

    categories = defaultdict(lambda: {"total": 0, "detected": 0})

    for a in agents:
        behaviour = a.get("actual_behaviour", "UNKNOWN")
        if behaviour == "HONEST_AGENT":
            continue

        categories[behaviour]["total"] += 1

        if a.get("predicted_class") == "MALICIOUS":
            categories[behaviour]["detected"] += 1

    for behaviour, values in sorted(categories.items()):
        total = values["total"]
        detected = values["detected"]
        rate = detected / total * 100 if total else 0

        print(f"\n{behaviour}")
        bar(f"Detected ({detected}/{total})", rate, 100)


def main():
    try:
        agents, alerts, summary = load_data()

        alerts_by_agent = defaultdict(list)
        for alert in alerts:
            alerts_by_agent[alert.get("agent_id")].append(alert)

        malicious = [a for a in agents if a.get("predicted_class") == "MALICIOUS"]
        benign = [a for a in agents if a.get("predicted_class") == "BENIGN"]
        inconclusive = [
            a for a in agents
            if a.get("predicted_class") not in ("MALICIOUS", "BENIGN")
        ]

        print("\n")
        line("=")
        print("             TRUST-AWARE MULTI-AGENT SYSTEM")
        print("                    EXPERIMENT RESULTS")
        line("=")
        print(f"Agents        : {len(agents)}")
        print(f"Alerts        : {len(alerts)}")
        print(f"Malicious     : {len(malicious)}")
        print(f"Benign        : {len(benign)}")
        print(f"Inconclusive  : {len(inconclusive)}")

        show_metrics(agents, summary)
        show_behaviour_graph(agents)
        show_agents("ALL AGENT CLASSIFICATIONS", agents)
        show_agents("BENIGN AGENTS", benign)
        #show_agents("INCONCLUSIVE AGENTS", inconclusive)


        


    except Exception as e:
        print(f"\nERROR: {e}")
        raise


if __name__ == "__main__":
    main()
