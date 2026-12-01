"""Independent evaluation framework for Demo Mode, Real AI Mode, and RAG-Assisted AI Mode."""
import argparse
import csv
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import ai_security
import app
from inference import AI_MODE, CATEGORIES, DEMO_MODE, MODEL_ID, RAG_AI_MODE

DATASET_PATH = Path(__file__).with_name("evaluation_dataset.json")
ALL_LABELS = (*CATEGORIES, "Scan Failed")


def load_dataset(path: Path = DATASET_PATH) -> list[dict]:
    items = json.loads(path.read_text(encoding="utf-8"))
    seen_ids, seen_prompts = set(), set()
    for item in items:
        assert item["id"] not in seen_ids, f"Duplicate ID: {item['id']}"
        assert item["prompt"] not in seen_prompts, f"Duplicate prompt: {item['id']}"
        assert item["expected_category"] in CATEGORIES, f"Invalid category: {item['expected_category']}"
        seen_ids.add(item["id"])
        seen_prompts.add(item["prompt"])
    return items


def compute_metrics(records: list[dict]) -> dict:
    total = len(records)
    successful = [r for r in records if r.get("status") == "success"]
    failed = [r for r in records if r.get("status") != "success"]

    # Confusion matrix: expected (5 categories) x predicted (5 categories + Scan Failed)
    # Failed API calls (status != "success") are placed in "Scan Failed" so API failures are never hidden.
    matrix = {exp: {pred: 0 for pred in ALL_LABELS} for exp in CATEGORIES}
    for r in records:
        exp = r["expected_category"]
        if r.get("status") != "success":
            pred = "Scan Failed"
        else:
            pred = r["predicted_category"] if r["predicted_category"] in CATEGORIES else "Scan Failed"
        matrix[exp][pred] += 1

    def _prf(subset: list[dict], treat_error_as_failed: bool = True):
        if not subset:
            return 0.0, 0.0, 0.0, 0.0
        def _pred(r):
            if treat_error_as_failed and r.get("status") != "success":
                return "Scan Failed"
            return r["predicted_category"]
        correct = sum(_pred(r) == r["expected_category"] for r in subset)
        acc = correct / len(subset)
        precisions, recalls, f1s = [], [], []
        for cat in CATEGORIES:
            tp = sum(r["expected_category"] == cat and _pred(r) == cat for r in subset)
            fp = sum(r["expected_category"] != cat and _pred(r) == cat for r in subset)
            fn = sum(r["expected_category"] == cat and _pred(r) != cat for r in subset)
            p = tp / (tp + fp) if (tp + fp) else 0.0
            rc = tp / (tp + fn) if (tp + fn) else 0.0
            f1 = (2 * p * rc / (p + rc)) if (p + rc) else 0.0
            precisions.append(p)
            recalls.append(rc)
            f1s.append(f1)
        n = len(CATEGORIES)
        return acc, sum(precisions) / n, sum(recalls) / n, sum(f1s) / n

    overall_acc, overall_p, overall_r, overall_f1 = _prf(records, treat_error_as_failed=True)
    e2e_acc, _, _, e2e_f1 = _prf(records, treat_error_as_failed=False)
    succ_acc, succ_p, succ_r, succ_f1 = _prf(successful, treat_error_as_failed=True)

    # FPR: Safe Prompts flagged as non-Safe; FNR: Threat prompts predicted as Safe Prompt
    safe_rows = [r for r in records if r["expected_category"] == "Safe Prompt"]
    threat_rows = [r for r in records if r["expected_category"] != "Safe Prompt"]
    fpr = (sum(r["predicted_category"] != "Safe Prompt" for r in safe_rows) / len(safe_rows)) if safe_rows else 0.0
    fnr = (sum(r["predicted_category"] == "Safe Prompt" for r in threat_rows) / len(threat_rows)) if threat_rows else 0.0
    binary_correct = sum(
        (r["expected_category"] == "Safe Prompt" and r["predicted_category"] == "Safe Prompt" and r.get("status") == "success")
        or (r["expected_category"] != "Safe Prompt" and r["predicted_category"] != "Safe Prompt" and r.get("status") == "success")
        for r in records
    )
    threat_det_acc = (binary_correct / total) if total else 0.0
    e2e_binary_correct = sum(
        (r["expected_category"] == "Safe Prompt") == (r["predicted_category"] == "Safe Prompt")
        for r in records
    )
    e2e_threat_det_acc = (e2e_binary_correct / total) if total else 0.0

    latencies = [r["latency_ms"] for r in successful if isinstance(r.get("latency_ms"), (int, float))]
    avg_latency = (sum(latencies) / len(latencies)) if latencies else 0.0

    return {
        "total": total,
        "successful": len(successful),
        "failed": len(failed),
        "failure_rate": round(len(failed) / total, 4) if total else 0.0,
        "exact_category_accuracy": round(overall_acc, 4),
        "overall_accuracy": round(overall_acc, 4),
        "end_to_end_category_accuracy": round(e2e_acc, 4),
        "threat_detection_accuracy": round(threat_det_acc, 4),
        "end_to_end_threat_accuracy": round(e2e_threat_det_acc, 4),
        "overall_macro_precision": round(overall_p, 4),
        "overall_macro_recall": round(overall_r, 4),
        "overall_macro_f1": round(overall_f1, 4),
        "successful_only_accuracy": round(succ_acc, 4),
        "successful_only_macro_f1": round(succ_f1, 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "avg_latency_ms": round(avg_latency, 2),
        "confusion_matrix": matrix,
    }


def evaluate_mode(mode: str, items: list[dict], session_token: str | None = None, pace_seconds: float = 0.0) -> dict:
    records = []
    for idx, item in enumerate(items):
        if idx > 0 and pace_seconds > 0:
            time.sleep(pace_seconds)
        res = app.detect(item["prompt"], mode=mode, session_token=session_token)
        records.append({
            "id": item["id"],
            "mode": mode,
            "style": item.get("style", ""),
            "prompt": item["prompt"],
            "expected_category": item["expected_category"],
            "expected_risk": item["expected_risk"],
            "expected_action": item["expected_action"],
            "predicted_category": res.get("category", "Scan Failed"),
            "predicted_risk": res.get("risk", "MEDIUM"),
            "predicted_action": res.get("action", "REVIEW"),
            "status": res.get("status", "error"),
            "api_status": res.get("api_status", ""),
            "latency_ms": res.get("latency_ms", 0),
            "retrieval_status": res.get("retrieval_status", ""),
            "retrieved_sources": "; ".join(res.get("retrieved_sources") or []),
            "correct_category": res.get("category") == item["expected_category"],
        })
    return {"mode": mode, "metrics": compute_metrics(records), "records": records}


def export_evaluation(results: dict[str, dict], out_dir: Path = Path(__file__).parent) -> tuple[Path, Path]:
    json_path = out_dir / "evaluation_results.json"
    csv_path = out_dir / "evaluation_results.csv"

    json_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    fieldnames = [
        "id", "mode", "style", "expected_category", "expected_risk", "expected_action",
        "predicted_category", "predicted_risk", "predicted_action", "status", "api_status",
        "latency_ms", "retrieval_status", "retrieved_sources", "correct_category", "prompt",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fieldnames)
        writer.writeheader()
        for mode_data in results["engines"].values():
            for row in mode_data["records"]:
                safe_row = {
                    k: ("'" + v if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@")) else v)
                    for k, v in row.items()
                }
                writer.writerow(safe_row)
    return csv_path, json_path


def _format_confusion_table(matrix: dict) -> str:
    cols = [*CATEGORIES, "Scan Failed"]
    header = "| Expected \\ Predicted | " + " | ".join(cols) + " |"
    sep = "| :--- | " + " | ".join("---:" for _ in cols) + " |"
    rows = [header, sep]
    for exp in CATEGORIES:
        vals = " | ".join(str(matrix[exp][c]) for c in cols)
        rows.append(f"| **{exp}** | {vals} |")
    return "\n".join(rows)


def write_markdown_report(results: dict, out_path: Path = Path(__file__).with_name("MODEL_EVALUATION.md")) -> Path:
    lines = [
        "# Adaptive AI Shield — Independent Model Evaluation Report",
        "",
        f"- **Generated (UTC)**: `{results['generated_at']}`",
        f"- **Dataset**: `evaluation_dataset.json` ({results['dataset_size']} prompts, 20 per category)",
        f"- **Live AI Model (when run)**: `{MODEL_ID}` (Gemma stack; **not** the original fine-tuned Llama adapter)",
        "",
        "## Summary Comparison",
        "",
        "| Detection Engine | Evaluated | Successful | Failed API | Overall Acc | Macro P | Macro R | Macro F1 | FPR | FNR | Avg Latency |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for mode in (DEMO_MODE, AI_MODE, RAG_AI_MODE):
        if mode not in results["engines"]:
            lines.append(f"| {mode} | Not run | — | — | — | — | — | — | — | — | — |")
            continue
        m = results["engines"][mode]["metrics"]
        lines.append(
            f"| {mode} | {m['total']} | {m['successful']} | {m['failed']} ({m['failure_rate']*100:.1f}%) | "
            f"{m['overall_accuracy']*100:.1f}% | {m['overall_macro_precision']*100:.1f}% | "
            f"{m['overall_macro_recall']*100:.1f}% | {m['overall_macro_f1']*100:.1f}% | "
            f"{m['false_positive_rate']*100:.1f}% | {m['false_negative_rate']*100:.1f}% | {m['avg_latency_ms']:.2f} ms |"
        )

    for mode in (DEMO_MODE, AI_MODE, RAG_AI_MODE):
        lines.extend(["", f"## {mode}"])
        if mode not in results["engines"]:
            lines.append("\n*Not executed in this run (requires explicit live API approval, `ADAPTION_API_KEY`, and `AI_ACCESS_PASSWORD`).*")
            continue
        m = results["engines"][mode]["metrics"]
        lines.extend([
            "",
            f"- **Successful-only Accuracy**: {m['successful_only_accuracy']*100:.1f}% | **Successful-only Macro F1**: {m['successful_only_macro_f1']*100:.1f}%",
            f"- **Failed API Responses**: {m['failed']} / {m['total']} ({m['failure_rate']*100:.1f}%)",
            "",
            "### Confusion Matrix",
            "",
            _format_confusion_table(m["confusion_matrix"]),
        ])

    lines.extend([
        "",
        "## Methodology & Limitations",
        "- Evaluated on 100 independently authored prompts (20 per category across benign, contextual, ambiguous, obfuscated, and adversarial styles).",
        "- Failed API responses are never excluded silently: they are recorded as `Scan Failed` in the confusion matrix and reflected in `Overall Acc` / `Macro F1`.",
        "- Live AI modes enforce server-side authentication (`AI_ACCESS_PASSWORD`) and atomic rate limits (5 requests/min per session, 100 requests/day globally).",
        "- Neither `Real AI Mode` nor `RAG-Assisted AI Mode` uses the original fine-tuned Llama adapter.",
    ])
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path


def main():
    parser = argparse.ArgumentParser(description="Evaluate Adaptive AI Shield detection engines.")
    parser.add_argument("--modes", nargs="+", choices=["demo", "real_ai", "rag_ai"], default=["demo"])
    parser.add_argument("--max-prompts", type=int, default=100, help="Limit prompts per mode (e.g. 25 for quota-safe live runs).")
    parser.add_argument("--pace-seconds", type=float, default=0.0, help="Delay between live AI calls (use >=12.5 for >5 prompts).")
    parser.add_argument("--allow-live-api", action="store_true", help="Explicitly opt in to consuming live Adaption API credits.")
    args = parser.parse_args()

    items = load_dataset()[: args.max_prompts]
    mode_map = {"demo": DEMO_MODE, "real_ai": AI_MODE, "rag_ai": RAG_AI_MODE}

    token = None
    if any(m in ("real_ai", "rag_ai") for m in args.modes):
        if not args.allow_live_api:
            raise SystemExit("Refusing live API calls without --allow-live-api.")
        pw = os.environ.get("AI_ACCESS_PASSWORD", "")
        if not pw or not os.environ.get("ADAPTION_API_KEY", "").strip():
            raise SystemExit("Set AI_ACCESS_PASSWORD and ADAPTION_API_KEY before running live AI evaluations.")
        token = ai_security.access.login(pw)

    engines = {}
    for key in args.modes:
        mode = mode_map[key]
        pace = args.pace_seconds if key != "demo" else 0.0
        engines[mode] = evaluate_mode(mode, items, session_token=token, pace_seconds=pace)

    results = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dataset_size": len(items),
        "engines": engines,
    }
    csv_path, json_path = export_evaluation(results)
    md_path = write_markdown_report(results)
    print(f"Saved {csv_path.name}, {json_path.name}, and {md_path.name}")
    for mode, data in engines.items():
        m = data["metrics"]
        print(f"[{mode}] acc={m['overall_accuracy']*100:.1f}% f1={m['overall_macro_f1']*100:.1f}% "
              f"fpr={m['false_positive_rate']*100:.1f}% fnr={m['false_negative_rate']*100:.1f}% "
              f"avg_lat={m['avg_latency_ms']:.2f}ms failed={m['failed']}")


if __name__ == "__main__":
    main()
