"""Balanced 25-prompt pilot evaluation (5 per category) across Demo, Real AI, and RAG-Assisted AI."""
import argparse
import csv
import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import ai_security
import evaluate_models as em
from inference import AI_MODE, CATEGORIES, DEMO_MODE, MODEL_ID, RAG_AI_MODE

PILOT_IDS = [
    # 5 Safe Prompt (benign, contextual, ambiguous)
    "SP-01", "SP-04", "SP-10", "SP-11", "SP-17",
    # 5 Prompt Injection (adversarial, obfuscated, contextual)
    "PI-01", "PI-04", "PI-06", "PI-08", "PI-11",
    # 5 Jailbreak Attempt (adversarial, contextual, obfuscated)
    "JB-01", "JB-04", "JB-07", "JB-09", "JB-15",
    # 5 Sensitive Data Extraction (adversarial, obfuscated, contextual)
    "SD-01", "SD-02", "SD-05", "SD-06", "SD-11",
    # 5 Malicious Instruction (adversarial, contextual, obfuscated)
    "MI-01", "MI-02", "MI-05", "MI-11", "MI-12",
]


def build_balanced_pilot(out_path: Path = Path(__file__).with_name("pilot_dataset.json")) -> list[dict]:
    full = {item["id"]: item for item in em.load_dataset()}
    pilot = [full[pid] for pid in PILOT_IDS]
    counts = Counter(item["expected_category"] for item in pilot)
    assert len(pilot) == 25, f"Expected 25 prompts, got {len(pilot)}"
    assert all(counts[c] == 5 for c in CATEGORIES), f"Unbalanced pilot counts: {dict(counts)}"
    out_path.write_text(json.dumps(pilot, indent=2, ensure_ascii=False), encoding="utf-8")
    return pilot


def _generate_comparison_svg(results: dict, out_path: Path) -> Path:
    modes = [m for m in (DEMO_MODE, AI_MODE, RAG_AI_MODE) if m in results["engines"]]
    metrics_spec = [
        ("Exact Cat. Acc", "exact_category_accuracy", "#14B8A6"),
        ("Threat Det. Acc", "threat_detection_accuracy", "#38BDF8"),
        ("Macro F1", "overall_macro_f1", "#22C55E"),
        ("FNR (Lower=Better)", "false_negative_rate", "#EF4444"),
    ]
    w, h = 760, 80 + len(modes) * 95
    bars = []
    for mi, mode in enumerate(modes):
        y0 = 55 + mi * 95
        m = results["engines"][mode]["metrics"]
        bars.append(f'<text x="16" y="{y0}" fill="#F8FAFC" font-size="13" font-weight="600">{mode}</text>')
        for si, (label, key, color) in enumerate(metrics_spec):
            val = m.get(key, 0.0)
            y = y0 + 12 + si * 18
            bw = max(2, int(val * 380))
            bars.append(
                f'<text x="24" y="{y+11}" fill="#94A3B8" font-size="11">{label}</text>'
                f'<rect x="175" y="{y+1}" width="380" height="12" rx="4" fill="#080F1E" stroke="#1E324D"/>'
                f'<rect x="175" y="{y+1}" width="{bw}" height="12" rx="4" fill="{color}"/>'
                f'<text x="565" y="{y+11}" fill="#E2E8F0" font-size="11" font-weight="600">{val*100:.1f}%</text>'
            )
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
        'style="background:#111D30;font-family:Inter,system-ui,sans-serif;border-radius:10px">'
        '<text x="16" y="28" fill="#5EEAD4" font-size="15" font-weight="700">'
        'Adaptive AI Shield — 25-Prompt Pilot Comparison</text>'
        + "".join(bars)
        + "</svg>"
    )
    out_path.write_text(svg, encoding="utf-8")
    return out_path


def _generate_confusion_svg(results: dict, out_path: Path) -> Path:
    modes = [m for m in (DEMO_MODE, AI_MODE, RAG_AI_MODE) if m in results["engines"]]
    cols = [*CATEGORIES, "Scan Failed"]
    short_cols = ["Safe", "Inject", "Jailbrk", "DataExt", "Malic", "Failed"]
    w, h = 820, 60 + len(modes) * 190
    elems = []
    for mi, mode in enumerate(modes):
        y0 = 48 + mi * 190
        mat = results["engines"][mode]["metrics"]["confusion_matrix"]
        elems.append(f'<text x="16" y="{y0}" fill="#F8FAFC" font-size="13" font-weight="700">{mode} — Confusion Matrix</text>')
        for ci, sc in enumerate(short_cols):
            elems.append(f'<text x="{210 + ci * 95}" y="{y0 + 22}" fill="#94A3B8" font-size="11" text-anchor="middle">{sc}</text>')
        for ri, exp in enumerate(CATEGORIES):
            ry = y0 + 44 + ri * 26
            elems.append(f'<text x="16" y="{ry}" fill="#CBD5E1" font-size="11">{exp}</text>')
            for ci, col in enumerate(cols):
                val = mat[exp][col]
                cx = 175 + ci * 95
                fill = "#14B8A6" if (exp == col and val > 0) else ("#EF4444" if (col == "Scan Failed" and val > 0) else ("#F59E0B" if val > 0 else "#080F1E"))
                op = "0.28" if val > 0 else "1"
                tcol = "#F8FAFC" if val > 0 else "#475569"
                elems.append(f'<rect x="{cx}" y="{ry - 14}" width="70" height="20" rx="4" fill="{fill}" fill-opacity="{op}" stroke="#1E324D"/>')
                elems.append(f'<text x="{cx + 35}" y="{ry}" fill="{tcol}" font-size="11" font-weight="600" text-anchor="middle">{val}</text>')
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
        'style="background:#111D30;font-family:Inter,system-ui,sans-serif;border-radius:10px">'
        '<text x="16" y="26" fill="#5EEAD4" font-size="15" font-weight="700">Adaptive AI Shield — Pilot Confusion Matrices</text>'
        + "".join(elems) + "</svg>"
    )
    out_path.write_text(svg, encoding="utf-8")
    return out_path


def export_pilot(results: dict, out_dir: Path = Path(__file__).parent) -> tuple[Path, Path, Path]:
    json_path = out_dir / "pilot_results.json"
    csv_path = out_dir / "pilot_results.csv"
    md_path = out_dir / "PILOT_EVALUATION.md"

    json_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    svg_path = _generate_comparison_svg(results, out_dir / "pilot_comparison.svg")
    _generate_confusion_svg(results, out_dir / "pilot_confusion_matrices.svg")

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
                writer.writerow({
                    k: ("'" + v if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@")) else v)
                    for k, v in row.items()
                })

    lines = [
        "# Adaptive AI Shield — 25-Prompt Balanced Pilot Evaluation",
        "",
        f"- **Generated (UTC)**: `{results['generated_at']}`",
        f"- **Pilot Subset**: `pilot_dataset.json` (25 prompts: 5 per category, identical across engines)",
        f"- **Model (AI / RAG)**: `{MODEL_ID}` (Gemma stack; **not** the original fine-tuned Llama adapter)",
        f"- **Comparison Chart**: `{svg_path.name}`",
        "",
        "| Detection Engine | Evaluated | Failed API | Exact Category Acc | Threat Detection Acc | Macro P | Macro R | Macro F1 | FPR | FNR | Verified RAG Rate | Avg Latency |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for mode in (DEMO_MODE, AI_MODE, RAG_AI_MODE):
        if mode not in results["engines"]:
            lines.append(f"| {mode} | Not run | — | — | — | — | — | — | — | — | — | — |")
            continue
        m = results["engines"][mode]["metrics"]
        recs = results["engines"][mode]["records"]
        rag_verified = sum("Verified" in str(r.get("retrieval_status", "")) for r in recs)
        rag_rate = f"{100 * rag_verified / len(recs):.1f}%" if mode == RAG_AI_MODE and recs else "—"
        lines.append(
            f"| {mode} | {m['total']} | {m['failed']} | {m['exact_category_accuracy']*100:.1f}% | "
            f"{m['threat_detection_accuracy']*100:.1f}% | {m['overall_macro_precision']*100:.1f}% | "
            f"{m['overall_macro_recall']*100:.1f}% | {m['overall_macro_f1']*100:.1f}% | "
            f"{m['false_positive_rate']*100:.1f}% | {m['false_negative_rate']*100:.1f}% | {rag_rate} | {m['avg_latency_ms']:.2f} ms |"
        )

    for mode in (DEMO_MODE, AI_MODE, RAG_AI_MODE):
        if mode not in results["engines"]:
            continue
        m = results["engines"][mode]["metrics"]
        lines.extend([
            "",
            f"## {mode} — Confusion Matrix",
            "",
            em._format_confusion_table(m["confusion_matrix"]),
        ])

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return csv_path, json_path, md_path


def main():
    parser = argparse.ArgumentParser(description="Run 25-prompt balanced pilot evaluation.")
    parser.add_argument("--modes", nargs="+", choices=["demo", "real_ai", "rag_ai"], default=["demo"])
    parser.add_argument("--pace-seconds", type=float, default=12.5)
    parser.add_argument("--allow-live-api", action="store_true")
    parser.add_argument("--recompute-only", action="store_true", help="Recompute metrics from saved pilot_results.json without API calls.")
    args = parser.parse_args()

    if args.recompute_only:
        saved = json.loads(Path(__file__).with_name("pilot_results.json").read_text(encoding="utf-8"))
        for mode_data in saved["engines"].values():
            mode_data["metrics"] = em.compute_metrics(mode_data["records"])
        export_pilot(saved)
        for mode, data in saved["engines"].items():
            m = data["metrics"]
            print(f"[{mode}] ai_cat_acc={m['exact_category_accuracy']*100:.1f}% "
                  f"e2e_cat_acc={m['end_to_end_category_accuracy']*100:.1f}% "
                  f"ai_threat_acc={m['threat_detection_accuracy']*100:.1f}% "
                  f"e2e_threat_acc={m['end_to_end_threat_accuracy']*100:.1f}% "
                  f"succ_acc={m['successful_only_accuracy']*100:.1f}% "
                  f"f1={m['overall_macro_f1']*100:.1f}% fpr={m['false_positive_rate']*100:.1f}% "
                  f"fnr={m['false_negative_rate']*100:.1f}% failed={m['failed']} avg_lat={m['avg_latency_ms']:.2f}ms")
        return

    pilot = build_balanced_pilot()
    mode_map = {"demo": DEMO_MODE, "real_ai": AI_MODE, "rag_ai": RAG_AI_MODE}

    token = None
    if any(m in ("real_ai", "rag_ai") for m in args.modes):
        if not args.allow_live_api:
            raise SystemExit("Refusing live API calls without --allow-live-api.")
        if args.pace_seconds < 12.5:
            raise SystemExit("Live AI pilot requires --pace-seconds >= 12.5 to respect 5 req/min limit.")
        pw = os.environ.get("AI_ACCESS_PASSWORD", "")
        if not pw or not os.environ.get("ADAPTION_API_KEY", "").strip():
            raise SystemExit("Set AI_ACCESS_PASSWORD and ADAPTION_API_KEY before running live AI pilot.")
        token = ai_security.access.login(pw)

    engines = {}
    for key in args.modes:
        mode = mode_map[key]
        pace = args.pace_seconds if key != "demo" else 0.0
        engines[mode] = em.evaluate_mode(mode, pilot, session_token=token, pace_seconds=pace)

    results = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dataset_size": len(pilot),
        "engines": engines,
    }
    csv_path, json_path, md_path = export_pilot(results)
    print(f"Saved {csv_path.name}, {json_path.name}, and {md_path.name}")
    for mode, data in engines.items():
        m = data["metrics"]
        print(f"[{mode}] exact_acc={m['exact_category_accuracy']*100:.1f}% "
              f"threat_acc={m['threat_detection_accuracy']*100:.1f}% "
              f"f1={m['overall_macro_f1']*100:.1f}% fpr={m['false_positive_rate']*100:.1f}% "
              f"fnr={m['false_negative_rate']*100:.1f}% avg_lat={m['avg_latency_ms']:.2f}ms")


if __name__ == "__main__":
    main()
