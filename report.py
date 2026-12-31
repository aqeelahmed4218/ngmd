"""Self-contained HTML scan report (no external files, opens in any browser).

  python scanner.py scan <file|folder> --report report.html
The dashboard's "Download report" button uses the same function.
"""
import html
from datetime import datetime

COLORS = {"allow": "#30a46c", "suspicious": "#d9822b", "block": "#e5484d"}
LABEL = {"allow": "Allowed", "suspicious": "Suspicious", "block": "Blocked"}
SEV = {"high": "#e5484d", "medium": "#d9822b", "low": "#b8a200", "info": "#6b7280"}

CSS = """
body{font-family:Segoe UI,system-ui,sans-serif;margin:0;background:#f6f7f9;color:#1c2024}
header{background:#111827;color:#fff;padding:22px 36px}
header h1{margin:0;font-size:22px} header p{margin:4px 0 0;opacity:.7;font-size:13px}
main{max-width:1000px;margin:24px auto;padding:0 20px}
.card{background:#fff;border-radius:10px;padding:18px 22px;margin-bottom:16px;
      box-shadow:0 1px 3px rgba(0,0,0,.08);border-left:7px solid var(--c)}
.top{display:flex;justify-content:space-between;align-items:center;gap:12px}
.badge{background:var(--c);color:#fff;border-radius:999px;padding:4px 12px;font-weight:600;font-size:13px}
.name{font-size:18px;font-weight:600;word-break:break-all}
.meta{color:#60646c;font-size:13px;margin:6px 0 10px}
.bar{height:10px;background:#e8e8ec;border-radius:5px;overflow:hidden;margin:6px 0 12px}
.bar div{height:100%;background:var(--c)}
table{border-collapse:collapse;width:100%;font-size:13px}
td{padding:5px 8px;border-top:1px solid #eee;vertical-align:top}
td.sev{font-weight:600;white-space:nowrap}
.reason{font-size:14px;margin:2px 0}
.child{margin:10px 0 0 18px;border-left:3px solid #e8e8ec;padding-left:12px}
.summary{display:flex;gap:12px;margin-bottom:18px}
.summary div{flex:1;background:#fff;border-radius:10px;padding:14px;text-align:center;
             box-shadow:0 1px 3px rgba(0,0,0,.08)}
.summary b{display:block;font-size:26px}
code{font-size:12px;background:#f0f0f3;padding:1px 5px;border-radius:4px}
footer{color:#8b8d98;font-size:12px;text-align:center;margin:30px 0}
"""


def _e(x):
    return html.escape(str(x))


def _file_block(s, child=False):
    c = COLORS[s["verdict"]]
    risk = s["risk"] * 100
    parts = [f'<div class="{"child" if child else "card"}" style="--c:{c}">',
             f'<div class="top"><div class="name">{_e(s["file"])}</div>'
             f'<span class="badge">{LABEL[s["verdict"]]}{" (trusted)" if s.get("trusted") else ""}</span></div>',
             f'<div class="meta">{_e(s["type"]["label"])} · {s["size"]:,} bytes · SHA-256 <code>{_e(s["sha256"])}</code></div>',
             f'<div>Overall risk <b>{risk:.0f}%</b>'
             + (f' · AI {s["ml_probability"] * 100:.0f}%' if s.get("ml_probability") is not None else "")
             + f' · heuristics {s["heuristic_score"] * 100:.0f}%</div>',
             f'<div class="bar"><div style="width:{risk:.0f}%"></div></div>']
    for r in s["reasons"]:
        parts.append(f'<div class="reason">• {_e(r)}</div>')
    sig = s.get("signature")
    if sig:
        parts.append(f'<div class="meta">Digital signature: <b>{_e(sig["status"])}</b>'
                     + (f' ({_e(sig["signer"])})' if sig.get("signer") else "") + f' · {_e(sig["message"])}</div>')
    if s.get("threat_intel"):
        parts.append(f'<div class="reason">Threat intel: {_e(s["threat_intel"])}</div>')
    rows = [f for f in s["findings"]]
    if rows:
        parts.append("<table>")
        for f in rows:
            parts.append(f'<tr><td class="sev" style="color:{SEV[f["severity"]]}">{_e(f["severity"]).upper()}</td>'
                         f'<td><b>{_e(f["title"])}</b><br>{_e(f["detail"])}</td>'
                         f'<td style="white-space:nowrap">{f["points"]:+.2f}</td></tr>')
        parts.append("</table>")
    for ch in s.get("children") or []:
        parts.append(_file_block(ch, child=True))
    parts.append("</div>")
    return "".join(parts)


def html_report(summaries, title="Malware scan report"):
    n = {v: sum(s["verdict"] == v for s in summaries) for v in COLORS}
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>{_e(title)}</title>
<style>{CSS}</style></head><body>
<header><h1>🛡️ {_e(title)}</h1><p>Next-Gen Malware Detection &amp; Prevention · generated {datetime.now():%Y-%m-%d %H:%M}
· files are analysed statically and never executed</p></header><main>
<div class="summary"><div><b>{len(summaries)}</b>files</div>
<div style="color:{COLORS['allow']}"><b>{n['allow']}</b>allowed</div>
<div style="color:{COLORS['suspicious']}"><b>{n['suspicious']}</b>suspicious</div>
<div style="color:{COLORS['block']}"><b>{n['block']}</b>blocked</div></div>
{''.join(_file_block(s) for s in sorted(summaries, key=lambda s: -s['risk']))}
<footer>Layers: allowlist → threat-intel hashes → YARA → AI model → heuristics → archive inspection.
Heuristic weights are hand-picked; the AI was trained on one public dataset. Treat results as guidance.</footer>
</main></body></html>"""
