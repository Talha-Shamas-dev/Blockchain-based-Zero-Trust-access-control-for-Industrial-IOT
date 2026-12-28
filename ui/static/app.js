"use strict";
// Renders only text (textContent). No innerHTML, so no request field can inject markup.
const FEED_ROWS = 100;
const feed = [];
const seen = new Set();

function setText(id, value) {
  document.getElementById(id).textContent = String(value);
}

function fillTable(id, rows) {
  const body = document.querySelector("#" + id + " tbody");
  body.replaceChildren();
  for (const cells of rows) {
    const tr = document.createElement("tr");
    for (const cell of cells) {
      const td = document.createElement("td");
      td.textContent = cell === null || cell === undefined ? "-" : String(cell);
      tr.appendChild(td);
    }
    body.appendChild(tr);
  }
}

function clock(ts) {
  return ts ? new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 19) : "-";
}

function renderSummary(s) {
  setText("total", s.total);
  setText("allowed", s.allowed);
  setText("denied", s.denied);
  setText("active", s.gateways_active.length);
  setText("device", s.device.up === null ? "checking" : (s.device.up ? "online" : "offline"));
  fillTable("reasons", Object.entries(s.reasons).sort((a, b) => b[1] - a[1]));
  fillTable("gateways", Object.entries(s.gateways).map(([gw, v]) => [gw, v.requests, clock(v.last_verified)]));
  fillTable("claimed", Object.entries(s.claimed).sort((a, b) => b[1] - a[1]));
}

async function refreshSummary() {
  try {
    const r = await fetch("/api/summary", { cache: "no-store" });
    if (!r.ok) throw new Error("HTTP " + r.status);
    renderSummary(await r.json());
    setText("api", "data current");
  } catch (err) {
    setText("api", "error: " + err.message);
  }
}

function keyOf(ev) {
  return [ev.ts, ev.nonce_ref, ev.gateway, ev.reason].join("|");
}

function addEvent(ev) {
  const k = keyOf(ev);
  if (seen.has(k)) return;
  seen.add(k);
  feed.unshift(ev);
  if (feed.length > FEED_ROWS) seen.delete(keyOf(feed.pop()));
}

function renderFeed() {
  fillTable("feed", feed.map((ev) => [
    ev.iso,
    ev.gateway,
    ev.gateway_verified ? "verified" : "claimed (unverified)",
    ev.device, ev.op, ev.addr, ev.value, ev.decision, ev.reason, ev.nonce_ref,
  ]));
}

async function loadRecent() {
  const r = await fetch("/api/events?limit=50", { cache: "no-store" });
  if (!r.ok) throw new Error("HTTP " + r.status);
  const body = await r.json();
  for (const ev of body.events) addEvent(ev);   // oldest first in the reply, so the newest ends on top
  renderFeed();
}

function startStream() {
  const es = new EventSource("/api/stream");
  es.onopen = () => setText("stream", "live");
  es.onerror = () => setText("stream", "reconnecting");
  es.onmessage = (msg) => {
    let ev;
    try {
      ev = JSON.parse(msg.data);
    } catch (err) {
      return;                                   // malformed frame: ignore, the next one is still valid
    }
    addEvent(ev);
    renderFeed();
  };
}

(async function main() {
  await refreshSummary();
  try {
    await loadRecent();
  } catch (err) {
    setText("api", "error: " + err.message);
  }
  startStream();
  setInterval(refreshSummary, 2000);
})();
