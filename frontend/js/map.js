// Mapa interactivo de topologia sobre Cytoscape.js.
//
// Los nodos no usan formas genericas: cada equipo pinta su icono SVG real (rol de
// red) con el badge del fabricante y el punto de severidad. El icono llega como
// Data URI en el dato del nodo y Cytoscape lo resuelve con el mapeo nativo
// "background-image": "data(icon)".
//
// El grafo se instancia una sola vez: filtrar, resaltar o cambiar de severidad
// solo agrega o quita clases dentro de un cy.batch(), nunca se re-instancia.
import { iconDataUri, iconDataUriForRole, vendorMeta } from "./icons.js";

const SEVERITY_ORDER = { none: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const SEVERITY_CLASS = {
  CRITICAL: "alert-critical",
  HIGH: "alert-high",
  MEDIUM: "alert-medium",
  LOW: "alert-low",
};
const LAYOUT = { name: "cose", animate: false, padding: 50, nodeRepulsion: 9000 };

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
    this.selectedId = null;
    this.cy = cytoscape({
      container: container,
      elements: [],
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            "background-color": "data(color)",
            "background-image": "data(icon)",
            "background-image-containment": "inside",
            "background-image-smoothing": "yes",
            "background-image-opacity": 1,
            shape: "round-rectangle",
            width: 54,
            height: 54,
            "border-width": 2,
            "border-color": "data(border)",
            color: "#dbe4f0",
            "font-size": 10,
            "text-valign": "bottom",
            "text-margin-y": 10,
            "text-wrap": "wrap",
            "text-max-width": "160px",
            "text-background-color": "#0d1420",
            "text-background-opacity": 0.82,
            "text-background-padding": "3px",
            "text-background-shape": "roundrectangle",
            "transition-property": "opacity",
            "transition-duration": "120ms",
          },
        },
        {
          selector: "node.alert-critical",
          style: { "border-color": "#ff3b30", "border-width": 4 },
        },
        {
          selector: "node.alert-high",
          style: { "border-color": "#ff9500", "border-width": 3 },
        },
        {
          selector: "node.alert-medium",
          style: { "border-color": "#ffcc00", "border-width": 3 },
        },
        {
          selector: "node.alert-low",
          style: { "border-color": "#35c48f", "border-width": 2 },
        },
        {
          selector: "node.highlighted",
          style: { "border-width": 5, "text-opacity": 1 },
        },
        {
          selector: "node.unresolved",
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
            "transition-property": "opacity",
            "transition-duration": "120ms",
          },
        },
        {
          selector: "edge.alert-critical",
          style: { "line-color": "#ff3b30", "target-arrow-color": "#ff3b30", width: 5 },
        },
        {
          selector: "edge.alert-high",
          style: { "line-color": "#ff9500", "target-arrow-color": "#ff9500", width: 4 },
        },
        {
          selector: "edge.alert-medium",
          style: { "line-color": "#ffcc00", "target-arrow-color": "#ffcc00", width: 3 },
        },
        {
          selector: "edge.filtered-out",
          style: { opacity: 0.12 },
        },
        { selector: "node.filtered-out", style: { opacity: 0.12 } },
        { selector: "edge.dimmed", style: { opacity: 0.18 } },
        { selector: "node.dimmed", style: { opacity: 0.18 } },
      ],
      layout: LAYOUT,
      wheelSensitivity: 0.2,
    });
    this.bind();
  }

  bind() {
    this.cy.on("tap", "node", (event) => {
      this.selectedId = event.target.id();
      this.highlight(this.cy.getElementById(this.selectedId));
      if (this.handlers.onSelectNode) {
        this.handlers.onSelectNode(event.target.id());
      }
    });
    this.cy.on("tap", "edge", (event) => {
      if (this.handlers.onSelectEdge) {
        this.handlers.onSelectEdge(event.target.id());
      }
    });
    this.cy.on("mouseover", "node", (event) => {
      if (!this.selectedId) {
        this.highlight(event.target);
      }
    });
    this.cy.on("mouseout", "node", () => {
      if (!this.selectedId) {
        this.highlight(null);
      }
    });
  }

  render(graph) {
    this.graph = graph;
    this.selectedId = null;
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
      const severity = nodeSeverity[node.id] && nodeSeverity[node.id] !== "none"
        ? nodeSeverity[node.id]
        : "none";
      const vendor = vendorMeta(node.vendor);
      const label = [(node.label || node.id), node.mgmt_ip]
        .concat(node.alert_count ? [node.alert_count + " alertas"] : [])
        .filter(Boolean)
        .join("\n");
      elements.push({
        data: {
          id: node.id,
          label: label,
          icon: iconDataUri(node.role, node.vendor, severity),
          color: "rgba(16,24,38,0.98)",
          border: vendor.color,
          severity: severity,
          role: node.role,
          vendor: node.vendor,
          unresolved: node.unresolved ? "true" : "false",
          categories: (nodeCategories[node.id] || []).join(","),
          searchText: [node.id, node.label, node.mgmt_ip, node.model, node.os_version]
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

    this.cy.batch(() => {
      this.cy.elements().remove();
      this.cy.add(elements);
    });
    this.cy.layout(LAYOUT).run();
    this.applyFilter("all", "");
    this.applySeverityClasses();
  }

  applySeverityClasses() {
    this.cy.batch(() => {
      this.cy.elements().removeClass(
        "alert-critical alert-high alert-medium alert-low",
      );
      this.cy.elements().forEach((element) => {
        const severity = element.data("severity");
        const className = SEVERITY_CLASS[severity];
        if (className) {
          element.addClass(className);
        }
      });
    });
  }

  applyFilter(mode, search) {
    if (!this.graph) {
      return;
    }
    const term = (search || "").trim().toLowerCase();
    this.cy.batch(() => {
      this.cy.elements().removeClass("filtered-out");
      if (mode && mode !== "all") {
        this.cy.nodes().forEach((node) => {
          const categories = node.data("categories") || "";
          if (!categories.split(",").includes(mode)) {
            node.addClass("filtered-out");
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
            edge.addClass("filtered-out");
          }
        });
      }
      if (term) {
        this.cy.nodes().forEach((node) => {
          if (!(node.data("searchText") || "").includes(term)) {
            node.addClass("filtered-out");
          }
        });
        this.cy.edges().forEach((edge) => {
          if (!(edge.data("searchText") || "").includes(term)) {
            edge.addClass("filtered-out");
          }
        });
      }
    });
  }

  highlight(node) {
    this.cy.batch(() => {
      this.cy.elements().removeClass("dimmed highlighted");
      if (!node || !node.length) {
        return;
      }
      const near = node.closedNeighborhood();
      this.cy.elements().difference(near).addClass("dimmed");
      near.addClass("highlighted");
    });
  }

  setHighlight(nodeId) {
    this.selectedId = nodeId || null;
    this.highlight(nodeId ? this.cy.getElementById(nodeId) : null);
  }

  focusNode(deviceId) {
    const node = this.cy.getElementById(deviceId);
    if (node && node.length) {
      this.cy.animate({ center: { eles: node }, zoom: 1.2 }, { duration: 250 });
    }
  }

  fit() {
    this.cy.fit(undefined, 40);
  }

  zoomBy(factor) {
    const container = this.cy.container();
    const level = Math.min(
      this.cy.maxZoom(),
      Math.max(this.cy.minZoom(), this.cy.zoom() * factor),
    );
    this.cy.zoom({
      level: level,
      renderedPosition: { x: container.clientWidth / 2, y: container.clientHeight / 2 },
    });
  }

  relayout() {
    this.cy.layout(LAYOUT).run();
  }

  resize() {
    this.cy.resize();
  }
}

export function buildLegend(container) {
  container.textContent = "";
  const items = [
    { role: "firewall", label: "Firewall" },
    { role: "router", label: "Router" },
    { role: "core_switch", label: "Core" },
    { role: "distribution_switch", label: "Distribucion" },
    { role: "access_switch", label: "Acceso" },
    { role: "server", label: "Servidor" },
    { role: "cloud", label: "Nube / ISP" },
  ];
  items.forEach((item) => {
    const wrapper = document.createElement("span");
    wrapper.className = "legend-item";
    const icon = document.createElement("img");
    icon.className = "legend-icon";
    icon.src = iconDataUriForRole(item.role);
    icon.alt = "";
    icon.width = 20;
    icon.height = 20;
    const text = document.createElement("span");
    text.textContent = item.label;
    wrapper.appendChild(icon);
    wrapper.appendChild(text);
    container.appendChild(wrapper);
  });
  const critical = document.createElement("span");
  critical.className = "legend-item";
  const dot = document.createElement("span");
  dot.className = "legend-dot";
  dot.style.background = "#ff3b30";
  const label = document.createElement("span");
  label.textContent = "Alerta critica";
  critical.appendChild(dot);
  critical.appendChild(label);
  container.appendChild(critical);
}
