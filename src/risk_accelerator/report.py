"""One self-contained HTML page. Autoescaping is on: log fields are attacker-controlled."""
from collections import Counter

from jinja2 import Environment

PAGE = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Agentic risk report</title><style>
:root{--bg:#f6f7f5;--card:#fff;--ink:#1c2321;--mute:#5d6966;--line:#dde2df;--P1:#a3262a;--P2:#a85a00;--P3:#2f6690;--P4:#5d6966}
@media(prefers-color-scheme:dark){:root{--bg:#141817;--card:#1c2221;--ink:#e8edeb;--mute:#9aa7a3;--line:#303937;--P1:#ff8a85;--P2:#f0ae5c;--P3:#8cc1e8;--P4:#9aa7a3}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
main{max-width:1080px;margin:auto;padding:32px 20px}h1{font-size:26px;margin:0}h2{font-size:18px;margin:36px 0 10px}h3{font-size:15px;margin:18px 0 6px}
p{margin:6px 0}.mute{color:var(--mute)}.box{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:14px 18px;margin:10px 0}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}th{text-align:left;color:var(--mute);font-weight:600}
td,th{padding:8px 10px 8px 0;border-bottom:1px solid var(--line);vertical-align:top}.num{font-variant-numeric:tabular-nums}
b.P1{color:var(--P1)}b.P2{color:var(--P2)}b.P3{color:var(--P3)}b.P4{color:var(--P4)}code{font-size:12.5px;overflow-wrap:anywhere}ul{margin:6px 0;padding-left:20px}
</style><main><h1>Agentic risk report</h1>
<p class="mute">Attack data: anonymised CloudTrail from a real intrusion, published by ThreatDefence. All scanner, cloud finding, web log, asset and crypto data: synthetic.</p>
<p><strong class="num">{{ r.events }}</strong> events became <strong class="num">{{ r.signals }}</strong> signals, then <strong class="num">{{ r.triage|length }}</strong>
high or critical campaign{{ '' if r.triage|length == 1 else 's' }}. <strong class="num">{{ counts.P1 }}</strong> of {{ r.backlog|length }} findings need fixing first.</p>
<h2>What to fix, in order</h2><div class="box scroll"><table><tr><th>Priority<th>Asset<th>Finding<th>CVSS<th>VPR<th>Source<th>Why</tr>
{% for b in r.backlog %}<tr><td><b class="{{ b.priority }}">{{ b.priority }}</b> <span class="mute">{{ b.sla_days }}d</span><td>{{ b.asset.name }}<br><span class="mute">{{ b.asset.environment }}</span>
<td>{{ b.finding.title }}<br><span class="mute">{{ b.finding.cve or 'no CVE' }}</span><td class="num">{{ b.finding.cvss }}{% if b.finding.estimated %} <span class="mute">est.</span>{% endif %}<td class="num">{{ b.finding.vpr if b.finding.vpr is not none else '–' }}
<td>{{ b.finding.sources|join(', ') }}<td>{{ b.reasons|join('; ') }}</tr>{% endfor %}</table></div>
<h2>Inventory disagreements</h2><div class="box"><ul>{% for d in r.drift %}<li>{{ d }}{% endfor %}</ul></div>
<h2>Attack campaigns</h2>{% for t in r.triage %}<div class="box"><h3>{{ t.campaign }}: {{ t.severity }}, score {{ t.score }}</h3><p>{{ t.summary or 'No usable model summary; see the evidence.' }}</p>
{% if t.prompt_injection_events %}<p><b class="P1">Log text tried to instruct the model</b> in {{ t.prompt_injection_events|length }} events.</p>{% endif %}
<ul>{% for c in t.claims %}<li>{{ c.text }} <code class="mute">{{ c.event_ids[0] }}</code>{% endfor %}</ul>
<div class="scroll"><table><tr><th>Proposed action<th>Target<th>Policy decision</tr>{% for a in t.actions %}<tr><td>{{ a.action }}<td><code>{{ a.target }}</code><td>{{ a.decision }}</tr>{% endfor %}</table></div>
{% if t.rejected %}<h3>Rejected model output</h3><ul>{% for x in t.rejected %}<li>{{ x }}{% endfor %}</ul>{% endif %}</div>{% endfor %}
<h2>ARTEX probes in web logs</h2><div class="box"><ul>{% for (h, rule), n in r.artex.items() %}<li>{{ h }}: {{ rule }} ({{ n }})</li>{% endfor %}</ul></div>
<h2>MITRE ATT&amp;CK techniques seen</h2><div class="box scroll"><table><tr><th>Technique<th>Name<th>Signals</tr>
{% for t in r.attack %}<tr><td>{{ t.id }}<td>{{ t.name }}<td class="num">{{ t.signals }}</tr>{% endfor %}</table></div>
<h2>Post-quantum migration order</h2><div class="box scroll"><table><tr><th>Service<th>Key exchange<th>Data stays sensitive<th>Status<th>Why<th>Signatures</tr>
{% for q in r.pqc %}<tr><td>{{ q.service }}<td>{{ q.key_exchange }}<td class="num">{{ q.data_retention_years }} years<td>{{ q.status }}<td>{{ q.why }}<td>{{ q.signature }}: {{ q.signature_plan }}</tr>{% endfor %}</table></div>
</main></html>"""


def render(result):
    counts = Counter(b["priority"] for b in result["backlog"])
    return Environment(autoescape=True).from_string(PAGE).render(r=result, counts={p: counts[p] for p in ("P1", "P2", "P3", "P4")})
