import json
from pathlib import Path
from html import escape

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "reports" / "diagnostics.json"

data = json.loads(REPORT.read_text())

total = data["total_packets"]
valid = data["packets_without_parsing_errors"]
malformed = data["malformed_packets"]

bars = ""

for protocol, count in data["protocol_counts"].items():
    percentage = count / total * 100 if total else 0

    bars += f"""
    <div class="protocol">
        <strong>{escape(protocol)}</strong>
        <span>{count} packets</span>
    </div>
    <div class="track">
        <div class="bar"
             style="width:{percentage}%"></div>
    </div>
    """

issues = ""

for issue, count in data["diagnostics"].items():
    issues += f"""
    <div class="warning">
        {escape(issue)} - {count} occurrence(s)
    </div>
    """

if not issues:
    issues = "<p>No parsing errors detected.</p>"

html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport"
      content="width=device-width, initial-scale=1">
<title>EtherScope Diagnostics</title>

<style>
* {{ box-sizing: border-box; }}

body {{
    font-family: Arial, sans-serif;
    background: #0f172a;
    color: #e2e8f0;
    margin: 0;
    padding: 40px;
}}

.container {{
    max-width: 1100px;
    margin: auto;
}}

h1 {{ color: #60a5fa; }}
h2 {{ margin-top: 0; }}

.grid {{
    display: grid;
    grid-template-columns: repeat(
        auto-fit, minmax(180px, 1fr)
    );
    gap: 18px;
}}

.card, .panel {{
    background: #1e293b;
    padding: 24px;
    border-radius: 12px;
    border: 1px solid #334155;
}}

.value {{
    font-size: 36px;
    font-weight: bold;
    margin: 12px 0 0;
}}

.green {{ color: #4ade80; }}
.red {{ color: #f87171; }}
.blue {{ color: #60a5fa; }}

.panel {{ margin-top: 24px; }}

.protocol {{
    display: flex;
    justify-content: space-between;
    margin-top: 18px;
}}

.track {{
    background: #334155;
    height: 12px;
    border-radius: 6px;
    margin-top: 8px;
}}

.bar {{
    background: #3b82f6;
    height: 100%;
    border-radius: 6px;
}}

.warning {{
    padding: 15px;
    background: #422006;
    color: #fbbf24;
    border-radius: 8px;
    margin-top: 10px;
}}

footer {{
    margin-top: 30px;
    color: #94a3b8;
    font-size: 13px;
}}
</style>
</head>

<body>
<div class="container">

<h1>EtherScope</h1>
<p>Ethernet Network Diagnostics &amp; Packet Analysis</p>

<p>Capture: {escape(data["capture"])}</p>

<div class="grid">

<div class="card">
Total Packets
<div class="value blue">{total}</div>
</div>

<div class="card">
No Parsing Errors
<div class="value green">{valid}</div>
</div>

<div class="card">
Malformed Packets
<div class="value red">{malformed}</div>
</div>

<div class="card">
Captured Bytes
<div class="value">{data["captured_bytes"]}</div>
</div>

<div class="card">
Parsing Error Rate
<div class="value red">{data["error_percentage"]}%</div>
</div>

</div>

<div class="panel">
<h2>Protocol Distribution</h2>
{bars}
<p>Protocol counts may overlap across network layers.</p>
</div>

<div class="panel">
<h2>Network Diagnostics</h2>
{issues}
</div>

<div class="panel">
<h2>VLAN Information</h2>
<pre>{escape(json.dumps(data["vlan_ids"], indent=2))}</pre>
</div>

<footer>
EtherScope | C | libpcap | Python | Network Engineering
<br>
Generated: {escape(data["generated_at"])}
</footer>

</div>
</body>
</html>
"""

output = ROOT / "reports" / "dashboard.html"
output.write_text(html)

print(f"Dashboard generated: {output}")
