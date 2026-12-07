"""Present the native catalog, decision and impact GETs in a local Decision Center."""
from base64 import b64encode
from hashlib import sha256
from html import escape
import json

from fastapi.responses import HTMLResponse


_STYLE = """
:root{color-scheme:light;font:16px/1.55 system-ui,sans-serif;color:#1d2422;background:#f5f7f4}
*{box-sizing:border-box}
body{margin:0}
header{background:#123d35;color:#fff}
header>div,main{max-width:1120px;margin:auto;padding:2rem clamp(1rem,5vw,3rem)}
h1{font-size:clamp(2rem,5vw,3.3rem);line-height:1.1;margin:.25rem 0 .65rem}
h2{margin:0 0 .8rem;font-size:1.45rem}
h3{margin:.6rem 0 .35rem}
p{margin:.3rem 0 .7rem}
a{color:inherit;text-underline-offset:.2em}
nav{display:flex;gap:.6rem 1.4rem;flex-wrap:wrap;padding-top:.7rem}
section,form{background:#fff;border:1px solid #dae3dc;border-radius:.7rem;padding:1.25rem;margin-bottom:1.1rem}
form{display:grid;align-items:end;gap:.8rem;grid-template-columns:1fr 1fr auto}
label{display:grid;gap:.25rem;font-weight:650}
input,button{width:100%;font:inherit;padding:.55rem .75rem;border:1px solid #759085;border-radius:.35rem}
button{background:#17624f;color:white;font-weight:650;cursor:pointer}
:focus-visible{outline:3px solid #ba781c;outline-offset:2px}
small,.meta{color:#475b52;font-size:.9rem}
.grid{display:grid;gap:.9rem;grid-template-columns:repeat(2,minmax(0,1fr))}
.card{padding:.9rem;border:1px solid #dce5df;border-radius:.5rem;min-width:0}
strong.good,strong.warn{display:inline-block;padding:.1rem .55rem;border-radius:.35rem}
strong.good{background:#def3e4;color:#124c32}strong.warn{background:#fff2d5;color:#713c12}
ul,ol{padding-left:1.5rem;margin:.4rem 0 .75rem}
details{margin-top:.55rem;overflow-wrap:anywhere}summary{cursor:pointer;font-weight:650}
#message{min-height:1.55em;margin-bottom:1rem;overflow-wrap:anywhere}
code{overflow-wrap:anywhere}footer{margin:1.3rem 0;color:#475b52}
@media(max-width:660px){form,.grid{grid-template-columns:1fr}}
"""

_SCRIPT = """
"use strict";
const byId = (id) => document.getElementById(id);
const navigation = JSON.parse(byId("inspection-navigation").content.textContent);
const message = byId("message");
const form = byId("capability-form");
const content = byId("inspection-results");
const usd = new Intl.NumberFormat("es-ES", {style: "currency", currency: "USD", currencyDisplay: "code"});

function add(parent, tag, text, style) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (style) node.className = style;
  parent.append(node);
  return node;
}

function items(parent, values) {
  if (!values.length) {
    add(parent, "p", "Ninguna registrada.", "meta");
    return;
  }
  const list = add(parent, "ul");
  for (const value of values) add(list, "li", value);
}

function paths(parent, records) {
  if (!records.length) {
    add(parent, "p", "No hay rutas de fuente corroboradas para esta lectura.", "meta");
    return;
  }
  const detail = add(parent, "details");
  add(detail, "summary", "Rutas corroboradas (" + records.length + ")");
  for (const record of records) {
    if (record.actionId) add(detail, "p", record.actionId);
    const list = add(detail, "ol");
    for (const edge of record.edges) {
      add(list, "li", edge.source_label + " " + edge.source_id + " " + edge.relation +
          " " + edge.target_label + " " + edge.target_id);
    }
  }
}

async function read(path, scope, session, capability) {
  const reply = await fetch(path + "?" + new URLSearchParams({scope_id: scope}), {
    credentials: "omit", cache: "no-store", redirect: "error",
    headers: {Accept: "application/json", Authorization: "Bearer " + capability, "X-ProofGate-Session": session},
  });
  const data = await reply.json();
  if (!reply.ok) throw Error(data.error?.code ?? "LECTURA_NO_DISPONIBLE");
  if (data.session_id !== session || data.scope_id !== scope) throw Error("RESPUESTA_FUERA_DE_CONTEXTO");
  return data;
}

function drawDecision(parent, body, phase) {
  const card = add(parent, "article", undefined, "card");
  add(card, "h3", phase);
  add(card, "strong", body.status, body.status === "VALIDATED" ? "good" : "warn");
  add(card, "p", "Corte " + body.knowledge_cutoff_sequence + " · Cobertura " + body.coverage.status, "meta");
  add(card, "code", body.decision_id);
  if (body.obligation_codes.length) items(card, body.obligation_codes);
  const checks = add(card, "details");
  add(checks, "summary", "Comprobaciones registradas (" + body.checks.length + ")");
  items(checks, body.checks.map((check) =>
    [check.outcome, ...check.reason_codes].join(" · ")));
  paths(card, body.evidence_paths.map((edges) => ({edges})));
}

function drawImpact(body, decisions) {
  const target = byId("impact");
  target.replaceChildren();
  add(target, "h2", "Impacto de una publicación documental");
  add(target, "p", body.target_path.source_version_id);
  add(target, "p", "Cobertura " + body.coverage + " · Corte " + body.knowledge_cutoff_sequence +
      " · Registro " + body.recorded_sequence, "meta");
  const names = new Map([
    [decisions["document-affected"].action_id, "Aviso de proyecto"],
    [decisions["document-independent"].action_id, "Aviso independiente"],
  ]);
  const groups = add(target, "div", undefined, "grid");
  for (const [label, values] of [
    ["Afectadas", body.affected_ids], ["Independientes acreditadas", body.independent_ids],
    ["Pendientes de revisión", body.uncertain_ids], ["Limitaciones", body.limitations],
  ]) {
    const card = add(groups, "div", undefined, "card");
    add(card, "h3", label);
    items(card, values.map((id) => names.has(id) ? names.get(id) + " · " + id : id));
  }
  paths(target, body.affected_paths.map((path) => ({actionId: names.get(path.action_id) ?? path.action_id,
                                                edges: path.edges})));
  for (const [key, title] of [["document-affected", "Aviso de proyecto"], ["document-independent", "Aviso independiente"]]) {
    const document = add(target, "details");
    add(document, "summary", "Decisión registrada · " + title);
    drawDecision(document, decisions[key], "Verificación de la revisión original");
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const session = byId("session").value.trim();
  const capability = byId("capability").value.trim();
  byId("capability").value = "";
  message.textContent = "Consultando el store de Relate…";
  content.hidden = true;
  form.querySelector("button").disabled = true;
  try {
    const query = (path, scope) => read(path, scope, session, capability);
    const [catalog, decisions, impact] = await Promise.all([
      query("/v2/action-types", "OPERACIONES"),
      Promise.all(Object.entries(navigation.actions).map(async ([key, id]) => {
        const decision = await query("/v2/actions/" + encodeURIComponent(id) + "/decision",
                                     key.startsWith("document-") ? "DOCUMENTS" : "OPERACIONES");
        if (decision.action_id !== id) throw Error("RESPUESTA_FUERA_DE_CONTEXTO");
        return [key, decision];
      })).then(Object.fromEntries),
      query("/v2/changes/" + encodeURIComponent(navigation.change) + "/impact", "DOCUMENTS"),
    ]);
    if (impact.change_id !== navigation.change) throw Error("RESPUESTA_FUERA_DE_CONTEXTO");
    for (const [order, cents] of Object.entries(navigation.purchase_amounts)) {
      byId(order + "-amount").textContent = usd.format(cents / 100);
    }
    const packs = byId("packs");
    packs.replaceChildren();
    items(packs, catalog.packs.map((pack) =>
      pack.pack_id + " v" + pack.version + " · " + pack.status + " · " + pack.action_types.join(", ")));
    for (const [subject, first, second] of [
      ["OC101", "Política V1", "Política V2"], ["OC102", "Política V1", "Política V2"],
      ["SEC-A", "Antes de la revocación", "Después de la revocación"],
      ["SEC-B", "Antes de la revocación", "Después de la revocación de SEC-A"],
    ]) {
      const grid = byId(subject);
      grid.replaceChildren();
      drawDecision(grid, decisions[subject + "-before"], first);
      drawDecision(grid, decisions[subject + "-after"], second);
    }
    drawImpact(impact, decisions);
    content.hidden = false;
    message.textContent = "Lecturas verificadas · Sesión " + session;
  } catch (error) {
    message.textContent = "Consulta rechazada o no disponible · " + error.message;
  } finally {
    form.querySelector("button").disabled = false;
  }
});
"""

_HTML = """<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Decision Center · ProofGate</title></head><body>
<header><div><span>ProofGate v2 A1</span><h1>Decision Center</h1>
<p>Inspección local de evidencia ficticia en Relate</p>
<nav aria-label="Recorrido"><a href="#catalog">Catálogo</a><a href="#purchases">Compras</a>
<a href="#devops">DevOps</a><a href="#impact">Impacto</a><a href="#revalidation">Revalidación</a></nav>
</div></header><main>
<form id="capability-form" autocomplete="off" aria-label="Acceso local">
<label>Sesión<input id="session" required spellcheck="false" maxlength="32"></label>
<label>Capacidad reviewer<input id="capability" type="password" required maxlength="128"></label>
<button type="submit">Abrir sesión</button>
</form>
<p class="meta">Use <code>session_id</code> y <code>capabilities.reviewer</code> del archivo privado
<code>.proofgate-api/credentials.json</code> del fixture.</p>
<p id="message" role="status" aria-live="polite"></p>
<div id="inspection-results" hidden>
<section id="catalog"><h2>Catálogo de operaciones</h2><div id="packs"></div></section>
<section id="purchases"><h2>Compras</h2>
<p>La política V2 cambia el umbral de segunda aprobación. Cada corte tiene su propia propuesta ficticia.</p>
<h3>OC101 <small id="OC101-amount"></small></h3><div class="grid" id="OC101"></div>
<h3>OC102 <small id="OC102-amount"></small></h3><div class="grid" id="OC102"></div></section>
<section id="devops"><h2>DevOps</h2>
<p>Revocación de la revisión SEC-A. Cada corte tiene su propia propuesta ficticia.</p>
<h3>SEC-A</h3><div class="grid" id="SEC-A"></div><h3>SEC-B</h3><div class="grid" id="SEC-B"></div></section>
<section id="impact" aria-label="Impacto"></section>
<section id="revalidation"><h2>Revalidación durable</h2>
<p>Pendiente de admisión operativa. Los checks reutilizados y recalculados requieren una lectura admitida y corroborada.</p>
</section>
<footer>Lecturas del servicio local · 127.0.0.1</footer>
</div></main></body></html>"""


def _policy_hash(raw):
    return "'sha256-" + b64encode(sha256(raw.encode()).digest()).decode() + "'"


def board_response(actions, change_id, amounts):
    metadata = {"actions": actions, "change": change_id, "purchase_amounts": amounts}
    navigation = escape(json.dumps(metadata, sort_keys=True), quote=False)
    html = _HTML.replace("</head>", f"<style>{_STYLE}</style></head>").replace(
        "</body>", f'<template id="inspection-navigation">{navigation}</template><script>{_SCRIPT}</script></body>',
    )
    return HTMLResponse(html, headers={
        "Content-Security-Policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
        f"form-action 'none'; connect-src 'self'; script-src {_policy_hash(_SCRIPT)}; style-src {_policy_hash(_STYLE)}",
        "Referrer-Policy": "no-referrer",
    })
