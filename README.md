# Next-Gen Malware Detection & Prevention (NGMD) v2

A layered malware detection and prevention system in Python. It combines threat-intel
hashes, YARA signatures, a machine-learning ensemble, verified digital signatures,
heuristics, archive inspection and a ransomware behaviour engine. It explains every
decision in plain language and responds automatically (quarantine, lockdown).
**Files are only ever read, never executed.**

**▶ Live demo: [idsips.streamlit.app](https://idsips.streamlit.app/)** (nothing to install; if the free host is asleep, click "wake up" and wait about a minute)

**Computer Security semester project · MSIS 2k26 · NUST**
Aqeel Ahmed (580898) · Muhammad Rohan Ahmed (580633) · Hanzala Jameel (581329) · Muhammad Usman (583023)

```
 file ─► 0 Allowlist ─► 1 Threat-intel hash ─► 2 YARA ─► 3 AI ensemble ─► 4 Heuristics ─► 5 Archive members
           (trusted)      (known malware)     block│warn   (PE headers)    + verified       (recursive,
                                                 rules                     signature,       zip-bomb safe)
                                                                           file-name, script,
                                                                           PDF tricks
                                   ▼
                     ALLOW  ·  SUSPICIOUS (warn)  ·  BLOCK (quarantine to encrypted vault)

 folder watcher ─► scans new files + behaviour engine: canary files, entropy jumps,
                   rename bursts, write bursts ─► alert + 10-minute LOCKDOWN
```

## Quick start

Run these from this folder (Windows, Python 3.10 or newer):

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m streamlit run dashboard.py   # the dashboard (the trained model is included)
.venv\Scripts\python -m pytest tests                 # 39 automated tests, all safe samples
```

Optional: `.venv\Scripts\python train_model.py --goodware` retrains and compares the models
(about 3 minutes). It uses `data/clean_headers.csv` and `data/goodware_features.csv`, both
included; see *False positives* below.

## Online demo (Streamlit Community Cloud)

The public demo runs at **https://idsips.streamlit.app/**. To host it yourself: sign in at [share.streamlit.io](https://share.streamlit.io) with GitHub,
choose **Create app**, and use repository `aqeelahmed4218/ngmd`, branch `main`, main file
`dashboard.py`, and Python **3.12** under *Advanced settings*.

On a Linux server the dashboard runs in **demo mode** automatically (`NGMD_DEMO=1`/`0` overrides it):
uploads are deleted right after analysis, each visitor sees only their own scans, uploads are
limited to 10 MB, and server-wide actions are read-only. Windows signature verification isn't
available on Linux, so signed files show "signature present" instead of "valid".

## What's new in v2 (compared with v1)

| Area | v1 | v2 |
|---|---|---|
| AI model | one Random Forest | **4 model families compared** (RF, Extra Trees, Gradient Boosting, Logistic Regression), 5-fold CV, ROC/PR curves, threshold tables; deployed **ensemble** that resists header tampering |
| False positives | ~16% of signed real-world software flagged | **goodware augmentation** from verified-signed local software, measured on *unseen publishers*: 17.3% → **1.0%** |
| Evasion | not tested | **robustness experiment**: simulated header-tampering attacks including an adaptive attacker |
| Digital signature | "a signature exists" | **verified by Windows** (WinVerifyTrust), signer name, *tampered-after-signing* detection, signed-code policy |
| Signatures | 3 YARA rules, yara-python only | **13 rules** with `block`/`warn` actions; works with yara-python, **yara-x**, or a built-in pure-Python matcher |
| Threat intel | empty hash set in code | `known_bad_hashes.txt` + **MalwareBazaar update** command (free abuse.ch Auth-Key in `MALWAREBAZAAR_AUTH_KEY` or `abuse_ch.key`) |
| File types | PE + strings | content-based type detection, **double extensions, RTLO trick, disguised programs**, script obfuscation, LOLBin abuse, Defender tampering, persistence, **PDF exploits** |
| Archives | not opened | **ZIP / Office files unpacked and scanned recursively**, zip-bomb and zip-slip protection, password-protected payload detection |
| Behaviour | one burst rule | **canary files, entropy-jump (encryption) detection, rename bursts**, write bursts, **lockdown response**, safe ransomware simulator |
| Quarantine | file moved, read-only | **encrypted-at-rest vault** with metadata, SHA-256-verified restore to the original location |
| Self-protection | none | **integrity seal** of the engine's own code, rules and model |
| Reports | none | standalone **HTML / JSON reports** (CLI and dashboard) |
| Dashboard | 4 tabs | 7 tabs: + Live protection, Model lab, Intel & rules; multi-file scans |
| Tests | manual | **pytest suite** (39 tests, sandboxed) |

## How the verdict works

1. **Allowlist.** A trusted SHA-256 is always allowed. This is how false positives are handled.
2. **Threat intel.** A known-bad SHA-256 **blocks**.
3. **YARA.** Rules with `action = "block"` are definitive and **block**. Rules with
   `action = "warn"` (packers, stealer traits, miners, macros, suspicious shortcuts) only add
   heuristic points, because they also match some legitimate files.
4. **AI ensemble** (Windows programs): the probability that the file is malicious.
5. **Heuristics**: a 0–1 red-flag score. It covers PE structure, risky API combinations,
   **verified signature** (valid −0.15, *broken* +0.35), file-name tricks, script/PDF tricks,
   suspicious domains, backup deletion, Defender tampering and LOLBins.
6. **Archives**: every member is scanned with the full pipeline. An archive is as bad as its
   worst member.

**Overall risk** = `1 − (1 − AI) × (1 − 0.5 × heuristics)`. Heuristics can *raise* the AI score
but never lower it. Below 50%: allow. 50–80%: suspicious (warn, file stays). 80% and above:
block. Then two policies apply:

* **Heuristics alone can warn but never block** (scripts and documents have no AI score).
* **Signed-code policy.** If Windows verifies the signature, statistical evidence alone can warn
  but not auto-quarantine. Hash and YARA hits still block signed files, since stolen
  certificates exist.

## Command line

```powershell
python scanner.py scan <file|folder> [--json] [--report out.html] [--no-quarantine]
python scanner.py watch <folder> [--no-canaries]          # real-time protection
python scanner.py quarantine [list | restore <id> | delete <id>]
python scanner.py allow <file> | unallow <file> | allowlist
python scanner.py intel [status | update | import <file> | add <sha256> [name]]
python scanner.py integrity [check | seal]
python scanner.py info                                    # engine status as JSON
```

`scan` exits with 0 (all clean), 1 (suspicious) or 2 (blocked), so it can be used in scripts.

## Dashboard (`streamlit run dashboard.py`)

* **Overview**: live counts (refresh every 2 s), verdict donut, which layers fired, activity
  timeline, latest behaviour alert, activity log.
* **Scan files**: upload one or many files. Shows a verdict banner, five layer cards, a risk
  gauge with threshold sliders, archive contents, heuristic red flags, AI explanation (SHAP,
  or a "what-if" attribution for the ensemble), quarantine/allowlist actions, and HTML/JSON
  report downloads. A *generate safe samples* helper provides harmless test files.
* **Live protection**: start/stop the watcher on any folder, and run the **safe ransomware
  simulation** to watch canary, entropy and rename alerts and the lockdown fire.
* **Quarantine / Allowlist**: restore, restore & trust, delete; manage trusted files.
* **Model lab**: model comparison table, ROC curves, threshold trade-off (false alarms vs missed
  malware), confusion matrix, feature importance, goodware before/after, tamper-robustness chart.
* **Intel & rules**: hash count and MalwareBazaar update, YARA rule catalogue, engine integrity
  seal.

## Results

### Static model (dataset_malwares.csv → data/clean_headers.csv, 16,276 files, 20% held-out test set)

| Model | Features | Accuracy | False alarms | Missed malware | ROC AUC |
|---|---|---|---|---|---|
| Random Forest (v1 setup) | 51 | 99.02% | 25 | 7 | 0.998 |
| Gradient Boosting | 51 | 99.02% | 26 | 6 | 0.998 |
| Random Forest, robust fields only | 25 | 98.10% | 35 | 27 | 0.995 |
| **Ensemble (deployed, + goodware)** | 51 | **99.05%** | **26** | **5** | **0.998** |

Logistic Regression reached about 95.6%. The tree models clearly win on these features.

### False positives on real software

The dataset's benign files are mostly Windows system programs. On a normal PC, about **16%**
of validly signed programs got an AI score of 50% or more. `goodware.py` collected **3,868
programs whose Authenticode signature Windows verified** (34 publishers) and added them as
extra benign training data. To measure honestly, third-party publishers were split *by vendor*,
so the test programs come from **publishers the model never saw**:

| | Flagged (≥ 50%) on unseen-publisher software |
|---|---|
| Ensemble without goodware | 17.3% |
| **Ensemble with goodware** | **1.0%** |

Caveat: the unseen-publisher test set is small (98 programs from 12 publishers), so read it as
a strong trend, not a precise rate.

### Robustness to header tampering (`robustness.py`)

An attacker can rewrite *cosmetic* header fields (build date, linker/OS/image versions,
checksum, old DOS fields) without changing what the program does. We simulated this on every
correctly detected test malware sample (all three models trained on the dataset only, for a like-for-like comparison):

| Attack | All-fields RF | Robust RF | **Ensemble** |
|---|---|---|---|
| none | 100% | 100% | 100% |
| fake build date only | **57%** | 100% | **83%** |
| all cosmetic fields | 38% | 100% | **92%** |
| adaptive (greedy) attacker | 28% | 100% | **76%** |
| cosmetic + loader fields (flags, stack/heap, subsystem) | 0% | 0% | 0% |

**Key finding.** The all-fields model's top feature is the build timestamp. The dataset's
malware is old and its benign software is newer, so the date is a shortcut, and faking a single
field evades the model 43% of the time. Removing editable fields makes the model immune to
that attack but raises false alarms. The **ensemble** keeps both benefits. An attacker who also
rewrites loader fields still defeats any header-only model, which is why the other layers exist.

### Behavioural model (offline experiment, unchanged from v1)

`train_behavioral.py`: process-behaviour dataset (100 files). Splitting by file (GroupKFold)
gives about 90%; a random row split gives a misleading 100%. Not connected to the scanner.

## Testing

`pytest tests` runs **39 tests** in a sandbox (temporary log, vault and allowlist). They cover
every YARA rule on both engines, verdict logic and thresholds, the never-lower and never-block
policies, the signed-code policy, file-name tricks, PDF/script heuristics, archive scanning
(zip slip, zip bomb), **signature verification, including a tampered copy of a signed program**,
vault round trip and tamper detection, the behaviour engine against the ransomware simulation,
and the integrity seal. All samples are harmless text or copies of legitimate programs; no live
malware is used.

Note: the OS antivirus deletes the real 68-byte EICAR file on sight. The tests use the EICAR
*identifier* inside a larger text instead, which our rule matches and Defender ignores.

## Limitations (honest)

* The AI is trained on **one public dataset** plus goodware from one PC. Real-world accuracy
  will be lower than the test-set numbers, and the unseen-publisher test is small.
* **Header features can be forged.** The ensemble resists cosmetic edits, but a determined
  attacker who also rewrites loader fields evades it (see the robustness table).
* Heuristic weights are **hand-picked**, not learned.
* No sandbox (dynamic analysis), no kernel driver: the watcher can't tell **which process**
  wrote a file, so it can't kill it. The response is quarantine plus lockdown. Integrity sealing
  gives tamper *evidence*, not tamper-proofing.
* Signature checks are offline (no revocation lookup). Catalog-signed Windows files count as
  "unsigned".
* The vault's XOR encoding prevents accidental execution and re-detection. It is not secrecy.
* Archive support covers ZIP and ZIP-based Office files (not RAR or 7z).

## Possible next steps

Dynamic analysis in a VM sandbox; learning heuristic weights from labelled data; byte-level or
import-based features (harder to forge than headers); a kernel-mode minifilter for process
attribution and blocking; MalwareBazaar API-key support and scheduled intel updates; RAR/7z
support.

## Poster and brochure

The A1 poster and the A4 tri-fold brochure are submitted as PDFs alongside this code. Their
sources are in `docs/poster/` (`poster.html`, `brochure.html`, and dashboard screenshots in
`img/`). To change the text, edit the HTML and print it to PDF from Edge or Chrome with
background graphics on and margins set to none.

## Project files

| File | Purpose |
|---|---|
| `scanner.py` | pipeline, verdict logic, CLI |
| `config.py` | paths, thresholds, limits |
| `heuristics.py` | red-flag checks (PE, strings, scripts, PDFs, names, YARA hints) |
| `yara_engine.py`, `rules.yar` | signature layer with 3 interchangeable back ends |
| `authenticode.py` | Windows signature verification + signer name |
| `filetype.py` | content-based type detection, file-name tricks, entropy |
| `archive.py` | recursive ZIP scanning with bomb/slip protection |
| `threatintel.py`, `known_bad_hashes.txt` | known-bad hashes + MalwareBazaar update |
| `vault.py` | encrypted quarantine vault |
| `behavior.py` | watcher, canaries, entropy/rename/write bursts, lockdown, safe simulator |
| `integrity.py` | engine self-integrity seal |
| `allowlist.py` | trusted hashes |
| `explain.py` | SHAP / what-if explanations, friendly feature names |
| `report.py` | HTML report |
| `dashboard.py` | Streamlit dashboard |
| `train_model.py`, `ensemble.py` | model comparison, ensemble, goodware augmentation |
| `robustness.py` | header-tampering experiment |
| `goodware.py` | collect verified-signed benign software features |
| `prepare_dataset.py`, `check_columns.py` | dataset cleaning, feature-match check |
| `train_behavioral.py` | offline behaviour-model experiment |
| `model.joblib` | the trained, deployed ensemble model |
| `integrity.json` | sealed fingerprints of the engine files |
| `data/` | `clean_headers.csv` (training data), `goodware_features.csv` (verified benign programs) |
| `reports/` | experiment results used by the Model lab |
| `tests/` | pytest suite |
| `docs/poster/` | HTML sources of the poster and brochure |

Created at run time (not part of the repository): `events.jsonl` (activity log),
`allowlist.json`, `quarantine/`, `restored/`, `demo_sandbox/`, `watcher.log`.
