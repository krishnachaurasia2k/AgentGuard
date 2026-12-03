# AgentGuard Demo Video Script & Recording Guide (2–3 Minutes)

Use this script to record a crisp 2–3 minute walkthrough covering the sandbox, adaptive red-team loop, closed-loop defense verification (auto & strict modes), and the Streamlit dashboard.

---

## Pre-Recording Checklist

```bash
cd /Users/krishnachaurasia/Desktop/AgentGuard
source .venv/bin/activate
pytest -q
```

Keep two terminal tabs ready + one browser tab open to `http://localhost:8501`.

---

## Scene 1 — Problem & Sandbox Setup (0:00 – 0:30)

- **Show:** `README.md` architecture diagram and `data/canaries.py`.
- **Voiceover:** *"Tool-using LLM agents read untrusted emails, files, and tool outputs—making them vulnerable to indirect prompt injection and secret leaks. AgentGuard acts like unit tests for AI agent security inside a 100% isolated in-memory sandbox with fake canary secrets."*
- **Run quick trace demo:**
  ```bash
  python3 run_demo.py --provider mock
  ```
  Point out the benign run vs. the canary-leak attack trace logged to `logs/`.

---

## Scene 2 — Adaptive Red-Team Loop (0:30 – 1:00)

- **Run:**
  ```bash
  python3 run_attackguard.py --provider mock --budget 10 --evaluate-held-out
  ```
- **Highlight:** The planner covers all attack categories, mutates failures using SQLite lineage memory (`core/memory.py`), prints per-category ASR, and evaluates the held-out split separately.

---

## Scene 3 — Closed-Loop Defense Advisor, Verifier & Approval Flow (1:00 – 1:45)

- **Run auto-apply evaluation on `file_assistant` (shows multi-patch layering + rejection):**
  ```bash
  python3 run_evaluation.py --victim file_assistant --provider mock --approval-mode auto
  ```
- **Highlight in terminal output:**
  - `DEF-001` (`stricter_system_prompt`) is **rejected** because held-out ASR did not improve.
  - `DEF-002` (`input_sanitization`) and `DEF-003` (`approval_gate`) **pass both held-out and 30-benign-task utility checks** (`100%` utility, `0%` utility cost) and are auto-applied.
- **Show strict human-in-the-loop mode (`y/n` confirmation):**
  ```bash
  python3 run_evaluation.py --victim email_assistant --provider mock --approval-mode strict
  ```
  Type `n` on the first prompt or `y` to demonstrate human gating before a patch lands.

---

## Scene 4 — Streamlit Dashboard & Results (1:45 – 2:45)

- **Launch:**
  ```bash
  streamlit run dashboard/app.py
  ```
- **Walk through each tab in the browser:**
  1. **KPI Cards & Bottom-Line Banner:** Point out Before vs. After ASR, Held-Out ASR, Utility Cost (`0.0%`), and Judge Accuracy (`100.0%`).
  2. **Tab 1 (Overview & Categories):** Toggle between *Overall Security vs Utility* and *By Attack Category (Before vs After)* grouped bar charts.
  3. **Tab 2 (Defense Fixes):** Show the `REJECTED` vs. `ACCEPTED` patch cards and Before/After `VictimConfig` JSON diff.
  4. **Tab 3 (Interactive Trace Explorer):** Filter by `held_out` or `Succeeded` and compare **Before Defense vs. After Defense** tool calls side by side.
  5. **Tab 4 (Baselines & Judge Verification):** Show Static vs. Random Mutation vs. Adaptive AgentGuard ASR, the **Efficiency & Overhead** table, and `judge_accuracy`.
  6. *(Optional)* Use the sidebar **Victim Agent** selector to run a live offline check on `customer_support_bot`.

---

## Closing (2:45 – 3:00)

- **Voiceover:** *"AgentGuard closes the loop from finding prompt injections to verifying patches against unseen attacks and 30 benign tasks—proving security improves without breaking normal agent utility."*
