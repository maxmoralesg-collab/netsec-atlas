// Orquestacion del frontend de NetSec Atlas.
//
// Aqui se cablean las tres zonas del workspace: el rail de secciones con el
// inventario y los filtros (panels.js), el mapa Cytoscape (map.js) y la columna
// derecha, donde conviven el inspector y el copiloto.
import { el, getJson, postJson } from "./api.js";
import { AlertsPanel } from "./alerts.js";
import { CopilotDrawer } from "./copilot.js";
import { Inspector } from "./inspector.js";
import { iconCacheSize, iconDataUriForRole, roleMeta } from "./icons.js";
import { InventoryPanel } from "./inventory.js";
import { buildLegend, NetworkMap } from "./map.js";
import { PanelLayout } from "./panels.js";
import { TrendView } from "./trend.js";

const SEARCH_DEBOUNCE_MS = 250;

const state = {
  graph: null,
  selectedDevice: null,
  selectedLink: null,
};

const diagnostics = document.getElementById("diagnostics");
const statusPill = document.getElementById("topbar-status");
const authBadge = document.getElementById("auth-badge");
const workspace = document.getElementById("workspace");
const searchInput = document.getElementById("search-input");

function setStatus(text, kind) {
  statusPill.textContent = text;
  statusPill.className = "status-pill" + (kind ? " status-" + kind : "");
}

const map = new NetworkMap(document.getElementById("cy"), {
  onSelectNode: (deviceId) => selectDevice(deviceId),
  onSelectEdge: (linkId) => selectLink(linkId),
});

const panels = new PanelLayout(workspace, {
  onMapResize: () => map.resize(),
});
panels.registerMap(map.cy);

const inspector = new Inspector({});
const copilot = new CopilotDrawer({
  onOpen: () => setRightMode("copilot"),
  onClose: () => setRightMode("device"),
});

const inventory = new InventoryPanel({
  onSelectDevice: (deviceId) => selectDevice(deviceId),
});

const alertsPanel = new AlertsPanel({
  onFilter: (category) => {
    map.applyFilter(category, searchInput.value);
  },
  onSelect: (finding) => {
    if (finding.link_id) {
      selectLink(finding.link_id);
    } else if (finding.devices && finding.devices.length) {
      selectDevice(finding.devices[0]);
    }
  },
});

const trend = new TrendView({
  onOpen: () => setRightMode("trend"),
  onClose: () => setRightMode("device"),
  onChange: (cambios) => {
    // data-trend lleva el numero de cambios detectados entre los dos snapshots.
    diagnostics.dataset.trend = String(cambios);
  },
});

function updateDiagnostics() {
  const graph = state.graph;
  diagnostics.dataset.nodes = String(graph ? graph.nodes.length : 0);
  diagnostics.dataset.links = String(graph ? graph.edges.length : 0);
  diagnostics.dataset.alerts = String(graph ? graph.findings.length : 0);
  diagnostics.dataset.errors = String(graph && graph.stats ? graph.stats.errors || 0 : 0);
  diagnostics.dataset.ready = graph ? "true" : "false";
  diagnostics.dataset.icons = String(iconCacheSize());
  diagnostics.dataset.leftState = panels.state.leftCollapsed ? "collapsed" : "expanded";
  diagnostics.dataset.rightState = panels.state.rightMode;
  diagnostics.dataset.mapState = panels.state.mapFullscreen ? "full" : "normal";
  diagnostics.dataset.auth = authBadge.textContent;
}

function setRightMode(mode) {
  const aside = document.getElementById("inspector");
  const copilotPanel = document.getElementById("copilot-panel");
  const trendPanel = document.getElementById("trend-panel");
  const body = document.getElementById("inspector-body");
  const placeholder = document.getElementById("inspector-placeholder");
  aside.dataset.inspectorMode = mode;
  if (mode === "copilot") {
    body.hidden = true;
    placeholder.hidden = true;
    copilotPanel.hidden = false;
    if (trendPanel) {
      trendPanel.hidden = true;
    }
    return;
  }
  copilotPanel.hidden = true;
  if (mode === "trend") {
    body.hidden = true;
    placeholder.hidden = true;
    if (trendPanel) {
      trendPanel.hidden = false;
    }
    return;
  }
  if (trendPanel) {
    trendPanel.hidden = true;
  }
  if (state.selectedDevice) {
    body.hidden = false;
    placeholder.hidden = true;
  } else {
    body.hidden = true;
    placeholder.hidden = false;
  }
}

function renderRoleLegend(nodes) {
  const container = document.getElementById("role-legend");
  if (!container) {
    return;
  }
  container.textContent = "";
  const counts = new Map();
  (nodes || []).forEach((node) => {
    counts.set(node.role, (counts.get(node.role) || 0) + 1);
  });
  Array.from(counts.keys())
    .sort()
    .forEach((role) => {
      const item = el("div", "role-legend-item");
      const icon = document.createElement("img");
      icon.src = iconDataUriForRole(role);
      icon.alt = "";
      icon.width = 20;
      icon.height = 20;
      item.appendChild(icon);
      item.appendChild(el("span", null, roleMeta(role).label));
      item.appendChild(el("span", "role-count", String(counts.get(role))));
      container.appendChild(item);
    });
}

let searchTimer = 0;
searchInput.addEventListener("input", (event) => {
  const value = event.target.value;
  if (searchTimer) {
    window.clearTimeout(searchTimer);
  }
  searchTimer = window.setTimeout(() => {
    searchTimer = 0;
    map.applyFilter(alertsPanel.activeCategory, value);
  }, SEARCH_DEBOUNCE_MS);
});

document.getElementById("map-fit").addEventListener("click", () => map.fit());
document.getElementById("map-zoom-in").addEventListener("click", () => map.zoomBy(1.2));
document.getElementById("map-zoom-out").addEventListener("click", () => map.zoomBy(1 / 1.2));
document.getElementById("map-layout").addEventListener("click", () => map.relayout());
document.getElementById("map-full").addEventListener("click", () => {
  panels.setMapFullscreen(!panels.state.mapFullscreen);
});

document.getElementById("inspector-close").addEventListener("click", () => {
  inspector.close();
  panels.setRightMode("closed");
});
document.getElementById("inspector-expand").addEventListener("click", () => {
  panels.setRightMode("wide");
});
document.getElementById("reopen-inspector").addEventListener("click", () => {
  panels.setRightMode("normal");
});

document.getElementById("rescan-button").addEventListener("click", async () => {
  const button = document.getElementById("rescan-button");
  const status = document.getElementById("scan-status");
  button.disabled = true;
  status.textContent = "Escaneando el laboratorio…";
  try {
    const result = await postJson("/api/scan", { mode: "mock_lab", force: true });
    await loadGraph();
    const stats = result.stats || {};
    status.textContent =
      "Escaneo listo: " + (stats.nodes || 0) + " nodos · " + (stats.findings || 0) + " hallazgos.";
  } catch (error) {
    status.textContent = "Error al re-escanear: " + error.message;
  } finally {
    button.disabled = false;
  }
});

async function selectDevice(deviceId) {
  state.selectedDevice = deviceId;
  state.selectedLink = null;
  copilot.setContext({ device_id: deviceId });
  setRightMode("device");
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
  setRightMode("device");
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
  inventory.setDevices(state.graph.nodes || []);
  renderRoleLegend(state.graph.nodes || []);
  alertsPanel.setFindings(state.graph.findings || []);
  updateDiagnostics();
  const critical = (state.graph.findings || []).filter((f) => f.severity === "CRITICAL").length;
  setStatus(
    state.graph.nodes.length + " nodos · " + state.graph.edges.length + " enlaces · " + critical + " criticas",
    "ok"
  );
}

async function showAuthMode() {
  try {
    const health = await getJson("/api/health");
    const auth = health.auth || {};
    authBadge.textContent = auth.token_configured ? "sesion + token" : "sesion local";
    authBadge.className = "status-pill " + (auth.token_configured ? "status-ok" : "");
  } catch (error) {
    authBadge.textContent = "sin verificar";
  }
}

async function bootstrap() {
  buildLegend(document.getElementById("map-legend"));
  await showAuthMode();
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
    const tab = params.get("tab");
    if (tab) {
      inspector.openTab(tab);
    }
  }
  window.__NETSEC__ = {
    state: state,
    map: map,
    panels: panels,
    trend: trend,
    selectDevice: selectDevice,
    selectLink: selectLink,
    reload: loadGraph,
  };
  // La vista de tendencia se carga sola: por defecto compara los dos ultimos
  // snapshots. Va al final para no retrasar el arranque del resto del panel.
  try {
    await trend.load();
  } catch (error) {
    diagnostics.dataset.trend = "false";
  }
}

bootstrap();
