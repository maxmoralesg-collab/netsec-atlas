"""Mapa interactivo de topologia sobre Cytoscape.js."""

const ROLE_STYLE = {
  firewall: { color: "#e05252", shape: "round-rectangle" },
  router: { color: "#e0a53a", shape: "ellipse" },
  core_switch: { color: "#3f8cff", shape: "round-rectangle" },
  distribution_switch: { color: "#7b61ff", shape: "round-rectangle" },
  access_switch: { color: "#35c48f", shape: "rectangle" },
  branch_router: { color: "#c08a3e", shape: "ellipse" },
  desconocido: { color: "#5b6b83", shape: "rectangle" },
};

const VENDOR_COLOR = {
  cisco: "#1e88e5",
  fortinet: "#e0453c",
  huawei: "#c0392b",
  aruba: "#00a7a7",
  mikrotik: "#8e44ad",
  paloalto: "#4a7fb5",
  desconocido: "#4b5a70",
};

const SEVERITY_ORDER = { none: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

function maxSeverity(current, candidate) {
  if (!candidate) {
    return current;
  }
  if ((SEVERITY_ORDER[candidate] || 0) > (SEVERITY_ORDER[current] || 0)) {
    return candidate;
  }
  return current;
}

export class NetworkMap {
  constructor(container, handlers) {
    this.handlers = handlers || {};
    this.graph = null;
    this.cy = cytoscape({
      container: container,
      elements: [],
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            "background-color": "data(color)",
            "shape": "data(shape)",
            width: 46,
            height: 46,
            color: "#dbe4f0",
            "font-size": 10,
            "text-valign": "bottom",
            "text-margin-y": 7,
            "text-wrap": "wrap",
            "text-max-width": "120px",
            "border-width": 3,
            "border-color": "data(border)",
            "transition-property": "opacity, border-width, border-color",
            "transition-duration": "150ms",
          },
        },
        {
          selector: "node[severity = 'CRITICAL']",
          style: { "border-color": "#ff3b30", "border-width": 6 },
        },
        {
          selector: "node[severity = 'HIGH']",
          style: { "border-color": "#ff9500", "border-width": 5 },
        },
        {
          selector: "node[severity = 'MEDIUM']",
          style: { "border-color": "#ffcc00", "border-width": 4 },
        },
        {
          selector: "node[unresolved = 'true']",
          style: { "border-style": "dashed", "border-color": "#8fa3bd" },
        },
        {
          selector: "edge",
          style: {
            width: 2,
            "line-color": "#3a4a60",
            "target-arrow-color": "#3a4a60",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(label)",
            "font-size": 8,
            color: "#8fa3bd",
            "text-rotation": "autorotate",
            "text-background-color": "#0d1420",
            "text-background-opacity": 0.85,
            "text-background-padding": "2px",
            "transition-property": "opacity, line-color, width",
            "transition-duration": "150ms",
          },
        },
        {
          selector: "edge[severity = 'CRITICAL']",
          style: { "line-color": "#ff3b30", "target-arrow-color": "#ff3b30", width: 5 },
        },
        {
          selector: "edge[severity = 'HIGH']",
          style: { "line-color": "#ff9500", "target-arrow-color": "#ff9500", width: 4 },
        },
        {
          selector: "edge[severity = 'MEDIUM']",
          style: { "line-color": "#ffcc00", "target-arrow-color": "#ffcc00", width: 3 },
        },
        { selector: ".dimmed", style: { opacity: 0.12 } },
        { selector: ".muted", style: { opacity: 0.25 } },
      ],
      layout: { name: "cose", animate: false, padding: 50, nodeRepulsion: 9000 },
      wheelSensitivity: 0.2,
    });
    this.cy.on("tap", "node", (event) => {
      if (this.handlers.onSelectNode) {
        this.handlers.onSelectNode(event.target.id());
      }
    });
    this.cy.on("tap", "edge", (event) => {
      if (this.handlers.onSelectEdge) {
        this.handlers.onSelectEdge(event.target.id());
      }
    });
  }

  render(graph) {
    this.graph = graph;
    const nodeSeverity = {};
    const nodeCategories = {};
    const edgeSeverity = {};
    const edgeCategories = {};

    (graph.findings || []).forEach((finding) => {
      if (finding.link_id) {
        edgeSeverity[finding.link_id] = maxSeverity(edgeSeverity[finding.link_id], finding.severity);
        edgeCategories[finding.link_id] = edgeCategories[finding.link_id] || [];
        edgeCategories[finding.link_id].push(finding.category);
      }
      (finding.devices || []).forEach((deviceId) => {
        nodeSeverity[deviceId] = maxSeverity(nodeSeverity[deviceId], finding.severity);
        nodeCategories[deviceId] = nodeCategories[deviceId] || [];
        nodeCategories[deviceId].push(finding.category);
      });
    });

    const elements = [];
    (graph.nodes || []).forEach((node) => {
      const role = ROLE_STYLE[node.role] || ROLE_STYLE.desconocido;
      const alerts = nodeSeverity[node.id] && nodeSeverity[node.id] !== "none" ? nodeSeverity[node.id] : "none";
      const badge = node.alert_count ? "\n" + node.alert_count + " alertas" : "";
      const vlanText = (node.vlans || []).join(",");
      elements.push({
        data: {
          id: node.id,
          label: (node.label || node.id) + badge,
          color: role.color,
          shape: role.shape,
          border: VENDOR_COLOR[node.vendor] || VENDOR_COLOR.desconocido,
          severity: alerts,
          unresolved: node.unresolved ? "true" : "false",
          categories: (nodeCategories[node.id] || []).join(","),
          searchText: [node.id, node.label, node.mgmt_ip, node.model, node.os_version, vlanText]
            .filter(Boolean)
            .join(" ")
            .toLowerCase(),
        },
      });
    });

    (graph.edges || []).forEach((edge) => {
      elements.push({
        data: {
          id: edge.id,
          source: edge.a_device_id,
          target: edge.b_device_id,
          label: edge.a_interface + " - " + edge.b_interface,
          severity: edgeSeverity[edge.id] || "none",
          categories: (edgeCategories[edge.id] || []).join(","),
          searchText: [edge.id, edge.a_device_id, edge.a_interface, edge.b_device_id, edge.b_interface]
            .join(" ")
            .toLowerCase(),
        },
      });
    });

    this.cy.elements().remove();
    this.cy.add(elements);
    this.cy.layout({ name: "cose", animate: false, padding: 50, nodeRepulsion: 9000 }).run();
    this.applyFilter("all", "");
  }

  applyFilter(mode, search) {
    if (!this.graph) {
      return;
    }
    const term = (search || "").trim().toLowerCase();
    this.cy.batch(() => {
      this.cy.elements().removeClass("dimmed muted");
      if (mode && mode !== "all") {
        this.cy.nodes().forEach((node) => {
          const categories = node.data("categories") || "";
          if (!categories.split(",").includes(mode)) {
            node.addClass("muted");
          }
        });
        this.cy.edges().forEach((edge) => {
          const categories = edge.data("categories") || "";
          const source = this.cy.getElementById(edge.data("source"));
          const target = this.cy.getElementById(edge.data("target"));
          const nodeCategories = [
            source.data("categories") || "",
            target.data("categories") || "",
          ].join(",");
          if (!categories.split(",").includes(mode) && !nodeCategories.split(",").includes(mode)) {
            edge.addClass("dimmed");
          }
        });
      }
      if (term) {
        this.cy.nodes().forEach((node) => {
          if (!(node.data("searchText") || "").includes(term)) {
            node.addClass("dimmed");
          }
        });
        this.cy.edges().forEach((edge) => {
          if (!(edge.data("searchText") || "").includes(term)) {
            edge.addClass("dimmed");
          }
        });
      }
    });
  }

  focusNode(deviceId) {
    const node = this.cy.getElementById(deviceId);
    if (node && node.length) {
      this.cy.animate({ center: { eles: node }, zoom: 1.2 }, { duration: 250 });
    }
  }
}

export function buildLegend(container) {
  container.textContent = "";
  const items = [
    { label: "Firewall", color: "#e05252" },
    { label: "Router", color: "#e0a53a" },
    { label: "Core", color: "#3f8cff" },
    { label: "Distribucion", color: "#7b61ff" },
    { label: "Acceso", color: "#35c48f" },
    { label: "Alerta critica", color: "#ff3b30" },
  ];
  items.forEach((item) => {
    const wrapper = document.createElement("span");
    wrapper.className = "legend-item";
    const dot = document.createElement("span");
    dot.className = "legend-dot";
    dot.style.background = item.color;
    const text = document.createElement("span");
    text.textContent = item.label;
    wrapper.appendChild(dot);
    wrapper.appendChild(text);
    container.appendChild(wrapper);
  });
}
