from __future__ import annotations

import json
from pathlib import Path


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>ALPACE - Entitlement Graph Viewer</title>
<style>
  * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
  body { margin: 0; background: #f8fafc; color: #0f172a; }
  header { background: #0f172a; color: #f8fafc; padding: 14px 20px; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }
  header h1 { margin: 0; font-size: 18px; }
  header .sub { font-size: 12px; color: #94a3b8; }
  .kpis { display: flex; flex-wrap: wrap; gap: 10px; padding: 12px 20px; background: #ffffff; border-bottom: 1px solid #e2e8f0; }
  .kpi { background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 8px; padding: 8px 14px; min-width: 110px; }
  .kpi .val { font-size: 20px; font-weight: 700; color: #0f172a; }
  .kpi .val.danger { color: #dc2626; }
  .kpi .lbl { font-size: 11px; color: #475569; text-transform: uppercase; letter-spacing: 0.04em; }
  .controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding: 10px 20px; background: #ffffff; border-bottom: 1px solid #e2e8f0; }
  button { padding: 7px 14px; border: 1px solid #cbd5e1; border-radius: 6px; background: #ffffff; color: #0f172a; cursor: pointer; font-size: 13px; font-weight: 500; }
  button.active { background: #0f172a; color: #ffffff; border-color: #0f172a; }
  button.danger.active { background: #dc2626; border-color: #dc2626; }
  .legend { margin-left: auto; display: flex; gap: 14px; font-size: 12px; color: #334155; flex-wrap: wrap; }
  .dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 4px; vertical-align: middle; }
  .layout { display: grid; grid-template-columns: 1fr 310px; gap: 0; min-height: calc(100vh - 170px); }
  .canvas-wrap { overflow: auto; padding: 16px; background: #ffffff; }
  aside { background: #f8fafc; border-left: 1px solid #e2e8f0; padding: 16px; font-size: 13px; }
  aside h2 { margin: 0 0 10px; font-size: 15px; }
  .detail-box { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; color: #fff; }
  .kv { margin: 6px 0; word-break: break-all; }
  .kv span { color: #64748b; }
  ul.reasons { margin: 6px 0 0; padding-left: 18px; }
  svg text { user-select: none; }
  .node-group { cursor: pointer; }
  .edge-path { cursor: pointer; transition: opacity 0.15s; }
</style>
</head>
<body>
<header>
  <div>
    <h1>ALPACE Entitlement &amp; Remediation Graph</h1>
    <div class="sub" id="tenant-sub"></div>
  </div>
  <div class="sub">Click any node or edge to inspect risk score and reasons</div>
</header>
<div class="kpis" id="kpis"></div>
<div class="controls">
  <button id="btn-before" class="active">Before Remediation</button>
  <button id="btn-after">After Remediation</button>
  <button id="btn-quar" class="danger">Quarantined Only</button>
  <button id="btn-reset">Reset Selection</button>
  <div class="legend">
    <span><i class="dot" style="background:#dc2626"></i>Critical</span>
    <span><i class="dot" style="background:#d97706"></i>Medium</span>
    <span><i class="dot" style="background:#2563eb"></i>Group</span>
    <span><i class="dot" style="background:#4f46e5"></i>Role</span>
    <span><i class="dot" style="background:#0f766e"></i>Permission</span>
    <span><b style="color:#dc2626">- - -</b> Quarantined Edge</span>
  </div>
</div>
<div class="layout">
  <div class="canvas-wrap"><svg id="graph"></svg></div>
  <aside>
    <h2>Inspector</h2>
    <div class="detail-box" id="inspector">
      Click any node or edge on the graph to view its provider, risk score, 90-day usage, and remediation details.
    </div>
  </aside>
</div>
<script>
const DATA = __DATA_JSON__;
document.getElementById("tenant-sub").textContent = "Tenant: " + DATA.tenant_id;

const kpiDefs = [
  ["Nodes", DATA.summary.nodes, false],
  ["Edges Before", DATA.summary.edges_before, false],
  ["Edges After", DATA.summary.edges_after, false],
  ["Quarantined", DATA.summary.quarantined, true],
  ["High-Risk IDs", DATA.summary.high_risk_identities, true],
  ["Cycles", DATA.summary.cycles, false],
  ["Escalation Paths", DATA.summary.escalation_paths, true],
  ["Threshold", DATA.summary.threshold, false],
];
const kpiWrap = document.getElementById("kpis");
kpiDefs.forEach(([lbl, val, bad]) => {
  const el = document.createElement("div");
  el.className = "kpi";
  el.innerHTML = `<div class="val ${bad ? "danger" : ""}">${val}</div><div class="lbl">${lbl}</div>`;
  kpiWrap.appendChild(el);
});

const COL_TITLES = ["Identities (User / SP / OAuth)", "Groups", "Roles", "Permissions"];
function nodeCol(n) {
  const prefix = (n.id.split(":")[0] || "").toLowerCase();
  if (prefix === "user" || prefix === "sp" || prefix === "oauth") return 0;
  if (prefix === "group") return 1;
  if (prefix === "role") return 2;
  if (prefix === "perm") return 3;
  return 1;
}
function nodeColor(n) {
  if (n.severity === "CRITICAL") return "#dc2626";
  if (n.severity === "HIGH") return "#ea580c";
  if (n.severity === "MEDIUM") return "#d97706";
  const prefix = (n.id.split(":")[0] || "").toLowerCase();
  if (prefix === "group") return "#2563eb";
  if (prefix === "role") return "#4f46e5";
  if (prefix === "perm") return "#0f766e";
  return "#475569";
}
function shortLabel(s) {
  return s.length > 26 ? s.slice(0, 24) + ".." : s;
}

const cols = [[], [], [], []];
DATA.nodes.forEach(n => cols[nodeCol(n)].push(n));
cols.forEach(col => col.sort((a, b) => (b.risk_score - a.risk_score) || a.id.localeCompare(b.id)));

const maxRows = Math.max(1, ...cols.map(c => c.length));
const W = 1220;
const H = Math.max(660, maxRows * 74 + 130);
const colX = [140, 450, 760, 1070];
const nodeW = 200;
const nodeH = 44;

const pos = {};
cols.forEach((col, cIdx) => {
  const usableH = H - 110;
  const step = usableH / (col.length + 1);
  col.forEach((n, rIdx) => {
    pos[n.id] = { x: colX[cIdx], y: 65 + step * (rIdx + 1), col: cIdx };
  });
});

let mode = "before";
let selectedId = null;
const svg = document.getElementById("graph");
svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
svg.setAttribute("width", W);
svg.setAttribute("height", H);

function makeEl(tag, attrs = {}) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, String(v)));
  return el;
}

function showNode(n) {
  const badgeColor = nodeColor(n);
  const reasonsHtml = n.reasons && n.reasons.length
    ? `<ul class="reasons">${n.reasons.map(r => `<li>${r}</li>`).join("")}</ul>`
    : "<div>None flagged</div>";
  const usageTxt = n.usage_count_90d === null || n.usage_count_90d === undefined ? "n/a" : n.usage_count_90d;
  const ownerTxt = n.owner_active === null || n.owner_active === undefined ? "n/a" : (n.owner_active ? "Active" : "Inactive");
  document.getElementById("inspector").innerHTML = `
    <div style="margin-bottom:8px;"><span class="badge" style="background:${badgeColor}">${n.severity || n.node_type}</span></div>
    <div class="kv"><span>ID:</span> <b>${n.id}</b></div>
    <div class="kv"><span>Type:</span> ${n.node_type}</div>
    <div class="kv"><span>Provider:</span> ${n.provider}</div>
    <div class="kv"><span>Risk Score:</span> <b>${n.risk_score}</b> / 100</div>
    <div class="kv"><span>90d Usage:</span> ${usageTxt}</div>
    <div class="kv"><span>Owner:</span> ${ownerTxt}</div>
    <div class="kv"><span>Reasons:</span>${reasonsHtml}</div>
  `;
}

function showEdge(e) {
  const badgeColor = e.quarantined ? "#dc2626" : "#475569";
  const label = e.quarantined ? "QUARANTINED" : "ACTIVE / RETAINED";
  const reasonsHtml = e.reasons && e.reasons.length
    ? `<ul class="reasons">${e.reasons.map(r => `<li>${r}</li>`).join("")}</ul>`
    : "<div>No risk rule triggered</div>";
  const usageTxt = e.usage_count_90d === null || e.usage_count_90d === undefined ? "n/a" : e.usage_count_90d;
  document.getElementById("inspector").innerHTML = `
    <div style="margin-bottom:8px;"><span class="badge" style="background:${badgeColor}">${label}</span></div>
    <div class="kv"><span>Source:</span> <b>${e.source}</b></div>
    <div class="kv"><span>Target:</span> <b>${e.target}</b></div>
    <div class="kv"><span>Edge Type:</span> ${e.edge_type}</div>
    <div class="kv"><span>Provider:</span> ${e.provider}</div>
    <div class="kv"><span>Risk Score:</span> ${e.risk_score === null ? "below threshold" : e.risk_score}</div>
    <div class="kv"><span>90d Usage:</span> ${usageTxt}</div>
    <div class="kv"><span>Reasons:</span>${reasonsHtml}</div>
  `;
}

function render() {
  svg.innerHTML = "";
  const defs = makeEl("defs");
  const mkArrow = (id, color) => {
    const m = makeEl("marker", { id, markerWidth: 8, markerHeight: 8, refX: 7, refY: 3, orient: "auto" });
    m.appendChild(makeEl("path", { d: "M0,0 L0,6 L8,3 z", fill: color }));
    return m;
  };
  defs.appendChild(mkArrow("arrow-normal", "#64748b"));
  defs.appendChild(mkArrow("arrow-bad", "#dc2626"));
  svg.appendChild(defs);

  COL_TITLES.forEach((t, i) => {
    const lbl = makeEl("text", { x: colX[i], y: 34, "text-anchor": "middle", "font-size": 13, "font-weight": 700, fill: "#334155" });
    lbl.textContent = t;
    svg.appendChild(lbl);
  });

  const visibleEdges = DATA.edges.filter(e => {
    if (mode === "after") return !e.quarantined;
    if (mode === "quar") return e.quarantined;
    return true;
  });

  visibleEdges.forEach(e => {
    const a = pos[e.source];
    const b = pos[e.target];
    if (!a || !b) return;
    let d;
    if (a.col === b.col) {
      const side = (a.y < b.y) ? 1 : -1;
      const arcX = a.x + (nodeW / 2) + 46 * side;
      d = `M ${a.x + nodeW / 2 * side} ${a.y} Q ${arcX} ${(a.y + b.y) / 2} ${b.x + nodeW / 2 * side} ${b.y}`;
    } else if (a.col < b.col) {
      const x1 = a.x + nodeW / 2;
      const x2 = b.x - nodeW / 2;
      const mx = (x1 + x2) / 2;
      d = `M ${x1} ${a.y} C ${mx} ${a.y}, ${mx} ${b.y}, ${x2} ${b.y}`;
    } else {
      const x1 = a.x - nodeW / 2;
      const x2 = b.x + nodeW / 2;
      const mx = (x1 + x2) / 2;
      d = `M ${x1} ${a.y} C ${mx} ${a.y}, ${mx} ${b.y}, ${x2} ${b.y}`;
    }
    const connected = !selectedId || e.source === selectedId || e.target === selectedId;
    const p = makeEl("path", {
      d,
      fill: "none",
      stroke: e.quarantined ? "#dc2626" : "#64748b",
      "stroke-width": e.quarantined ? 2.6 : 1.6,
      "stroke-dasharray": e.quarantined ? "6,4" : "none",
      opacity: connected ? (e.quarantined ? 0.95 : 0.72) : 0.12,
      "marker-end": e.quarantined ? "url(#arrow-bad)" : "url(#arrow-normal)",
      class: "edge-path",
    });
    p.addEventListener("click", ev => { ev.stopPropagation(); showEdge(e); });
    svg.appendChild(p);
  });

  const activeSet = new Set();
  if (selectedId) {
    activeSet.add(selectedId);
    visibleEdges.forEach(e => {
      if (e.source === selectedId || e.target === selectedId) {
        activeSet.add(e.source);
        activeSet.add(e.target);
      }
    });
  }

  DATA.nodes.forEach(n => {
    const p = pos[n.id];
    const color = nodeColor(n);
    const dimmed = selectedId && !activeSet.has(n.id);
    const g = makeEl("g", { class: "node-group", opacity: dimmed ? 0.2 : 1 });
    g.appendChild(makeEl("rect", {
      x: p.x - nodeW / 2,
      y: p.y - nodeH / 2,
      width: nodeW,
      height: nodeH,
      rx: 8,
      fill: "#ffffff",
      stroke: color,
      "stroke-width": selectedId === n.id ? 3.2 : (n.severity === "CRITICAL" ? 2.6 : 1.8),
    }));
    const t1 = makeEl("text", { x: p.x, y: p.y - 3, "text-anchor": "middle", "font-size": 11.5, "font-weight": 600, fill: "#0f172a" });
    t1.textContent = shortLabel(n.id);
    g.appendChild(t1);
    const t2 = makeEl("text", { x: p.x, y: p.y + 13, "text-anchor": "middle", "font-size": 10, fill: color });
    t2.textContent = n.risk_score > 0 ? `${n.node_type} | risk ${n.risk_score}` : `${n.node_type} | ${n.provider}`;
    g.appendChild(t2);
    g.addEventListener("click", ev => {
      ev.stopPropagation();
      selectedId = n.id;
      showNode(n);
      render();
    });
    svg.appendChild(g);
  });
}

svg.addEventListener("click", () => { selectedId = null; render(); });
function setMode(m, btnId) {
  mode = m;
  ["btn-before", "btn-after", "btn-quar"].forEach(id => document.getElementById(id).classList.remove("active"));
  document.getElementById(btnId).classList.add("active");
  render();
}
document.getElementById("btn-before").addEventListener("click", () => setMode("before", "btn-before"));
document.getElementById("btn-after").addEventListener("click", () => setMode("after", "btn-after"));
document.getElementById("btn-quar").addEventListener("click", () => setMode("quar", "btn-quar"));
document.getElementById("btn-reset").addEventListener("click", () => { selectedId = null; render(); });
render();
</script>
</body>
</html>
"""


def main() -> None:
    root = Path(__file__).resolve().parent
    data_dir = root / "data"
    norm = json.loads((data_dir / "normalized_tenant.json").read_text(encoding="utf-8-sig"))
    scores = json.loads((data_dir / "risk_scores.json").read_text(encoding="utf-8-sig"))
    plan = json.loads((data_dir / "remediation_plan.json").read_text(encoding="utf-8-sig"))

    metrics_path = data_dir / "graph_metrics.json"
    metrics = json.loads(metrics_path.read_text(encoding="utf-8-sig")) if metrics_path.exists() else {}
    msum = metrics.get("summary", {})

    score_map = {row["identity_id"]: row for row in scores.get("identity_scores", [])}
    quar_map = {
        (a.get("source_id"), a.get("target_id"), a.get("edge_type")): a
        for a in plan.get("actions", [])
    }

    nodes = []
    for n in norm.get("nodes", []):
        nid = str(n.get("id", ""))
        sc = score_map.get(nid, {})
        prefix = nid.split(":")[0] if ":" in nid else "node"
        nodes.append(
            {
                "id": nid,
                "node_type": str(sc.get("node_type") or n.get("node_type") or n.get("kind") or n.get("type") or prefix),
                "provider": str(n.get("source_provider") or n.get("provider") or "cloud"),
                "risk_score": sc.get("risk_score", 0),
                "severity": sc.get("severity", ""),
                "reasons": sc.get("reasons", []),
                "usage_count_90d": sc.get("usage_count_90d"),
                "owner_active": sc.get("owner_active"),
            }
        )

    edges = []
    for e in norm.get("edges", []):
        key = (e.get("source_id"), e.get("target_id"), e.get("edge_type"))
        act = quar_map.get(key)
        cond = e.get("conditions") or {}
        edges.append(
            {
                "source": e.get("source_id"),
                "target": e.get("target_id"),
                "edge_type": e.get("edge_type", ""),
                "provider": e.get("source_provider", "cloud"),
                "quarantined": act is not None,
                "risk_score": act.get("risk_score") if act else None,
                "reasons": act.get("reasons", []) if act else [],
                "usage_count_90d": cond.get("usage_count_90d"),
            }
        )

    payload = {
        "tenant_id": norm.get("tenant_id", "unknown"),
        "summary": {
            "nodes": len(nodes),
            "edges_before": plan.get("total_edges_before", len(edges)),
            "edges_after": plan.get("total_edges_after", len(edges) - len(quar_map)),
            "quarantined": plan.get("actions_count", len(quar_map)),
            "high_risk_identities": scores.get("summary", {}).get("high_risk_identities", 0),
            "cycles": msum.get("cycle_count", len(metrics.get("group_cycles", []))),
            "escalation_paths": msum.get("escalation_path_count", len(metrics.get("escalation_paths", []))),
            "threshold": plan.get("risk_threshold", 60),
        },
        "nodes": nodes,
        "edges": edges,
    }

    safe_json = json.dumps(payload).replace("</", "<\\/")
    out_path = data_dir / "entitlement_graph.html"
    out_path.write_text(HTML_TEMPLATE.replace("__DATA_JSON__", safe_json), encoding="utf-8")
    print(f"Generated interactive graph viewer: {out_path}")


if __name__ == "__main__":
    main()
