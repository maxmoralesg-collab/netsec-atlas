"""Orquestacion del frontend de NetSec Atlas."""

import { getJson, postJson } from "./api.js";
import { AlertsPanel } from "./alerts.js";
import { CopilotDrawer } from "./copilot.js";
import { Inspector } from "./inspector.js";
import { buildLegend, NetworkMap } from "./map.js";

const state = {
  graph: null,
  selectedDevice: null,
  selectedLink: null,
};

const diagnostics = document.getElementById("diagnostics");
const statusPill = document.getElementById("topbar-status");

function setStatus(text, kind) {
  statusPill.textContent = text;
  statusPill.className = "status-pill" + (kind ? " status-" + kind : "");
}

function updateDiagnostics() {
  const graph = state.graph;
  diagnostics.dataset.nodes = String(graph ? graph.nodes.length : 0);
  diagnostics.dataset.links = String(graph ? graph.edges.length : 0);
  diagnostics.dataset.alerts = String(graph ? graph.findings.length : 0);
  diagnostics.dataset.errors = String(graph && graph.stats ? graph.stats.errors || 0 : 0);
  diagnostics.dataset.ready = graph ? "true" : "false";
}

const map = new NetworkMap(document.getElementById("cy"), {
  onSelectNode: (deviceId) => selectDevice(deviceId),
  onSelectEdge: (linkId) => selectLink(linkId),
});

const inspector = new Inspector({});
const copilot = new CopilotDrawer();

const alertsPanel = new AlertsPanel({
  onFilter: (category) => {
    map.applyFilter(category, document.getElementById("search-input").value);
  },
  onSelect: (finding) => {
    if (finding.link_id) {
      selectLink(finding.link_id);
    } else if (finding.devices && finding.devices.length) {
      selectDevice(finding.devices[0]);
    }
  },
});

document.getElementById("search-input").addEventListener("input", (event) => {
  map.applyFilter(alertsPanel.activeCategory, event.target.value);
});

async function selectDevice(deviceId) {
  state.selectedDevice = deviceId;
  state.selectedLink = null;
  copilot.setContext({ device_id: deviceId });
  try {
    const detail = await getJson("/api/devices/" + encodeURIComponent(deviceId));
    inspector.showDevice(detail);
    map.focusNode(deviceId);
  } catch (error) {
    setStatus("Error al cargar el equipo: " + error.message, "error");
  }
}

async function selectLink(linkId) {
  state.selectedLink = linkId;
  copilot.setContext({ link_id: linkId });
  const graph = state.graph;
  if (!graph) {
    return;
  }
  const link = (graph.edges || []).find((edge) => edge.id === linkId);
  if (!link) {
    return;
  }
  const interfacesA = {};
  const interfacesB = {};
  try {
    const [a, b] = await Promise.all([
      getJson("/api/devices/" + encodeURIComponent(link.a_device_id)),
      getJson("/api/devices/" + encodeURIComponent(link.b_device_id)),
    ]);
    (a.interfaces || []).forEach((item) => {
      interfacesA[item.name] = item;
    });
    (b.interfaces || []).forEach((item) => {
      interfacesB[item.name] = item;
    });
  } catch (error) {
    setStatus("Error al cargar el enlace: " + error.message, "error");
  }
  inspector.showLink(
    link,
    { nodes: graph.nodes, interfaces_a: interfacesA, interfaces_b: interfacesB },
    graph.findings
  );
}

async function loadGraph() {
  try {
    state.graph = await getJson("/api/topology");
  } catch (error) {
    if (error.status === 404) {
      setStatus("Ejecutando el escaneo del laboratorio…", "loading");
      await postJson("/api/scan", { mode: "mock_lab", force: true });
      state.graph = await getJson("/api/topology");
    } else {
      throw error;
    }
  }
  map.render(state.graph);
  alertsPanel.setFindings(state.graph.findings || []);
  updateDiagnostics();
  const critical = (state.graph.findings || []).filter((f) => f.severity === "CRITICAL").length;
  setStatus(
    state.graph.nodes.length + " nodos · " + state.graph.edges.length + " enlaces · " + critical + " criticas",
    "ok"
  );
}

async function bootstrap() {
  buildLegend(document.getElementById("map-legend"));
  try {
    await loadGraph();
  } catch (error) {
    setStatus("Error al cargar la topologia: " + error.message, "error");
    diagnostics.dataset.errors = "1";
    diagnostics.dataset.ready = "false";
    return;
  }
  const params = new URLSearchParams(window.location.search);
  const selected = params.get("select");
  if (selected) {
    await selectDevice(selected);
  }
  window.__NETSEC__ = {
    state: state,
    selectDevice: selectDevice,
    selectLink: selectLink,
    reload: loadGraph,
  };
}

bootstrap();
