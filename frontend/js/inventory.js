// Inventario de equipos del panel izquierdo.
//
// Cada fila pinta el icono SVG real del equipo (rol de red), el fabricante como
// punto de color y la IP de gestion. Al hacer clic se selecciona el equipo en el
// mapa y se abre su ficha en el panel derecho.
import { el } from "./api.js";
import { iconDataUri, roleMeta, vendorMeta } from "./icons.js";

export class InventoryPanel {
  constructor(handlers) {
    this.handlers = handlers || {};
    this.container = document.getElementById("device-list");
    this.count = document.getElementById("device-count");
    this.railCount = document.getElementById("rail-device-count");
  }

  setDevices(nodes) {
    const list = nodes || [];
    if (this.container) {
      this.container.textContent = "";
    }
    if (this.count) {
      this.count.textContent = String(list.length);
    }
    if (this.railCount) {
      this.railCount.textContent = String(list.length);
    }
    list.forEach((node) => {
      const item = el("button", "device-item");
      item.type = "button";
      item.dataset.deviceId = node.id;

      const icon = el("img", "device-icon");
      icon.src = iconDataUri(node.role, node.vendor, node.severity);
      icon.alt = roleMeta(node.role).label;
      icon.width = 28;
      icon.height = 28;

      const body = el("span", "device-body");
      body.appendChild(el("span", "device-name", node.label || node.id));
      const meta = [roleMeta(node.role).label, node.mgmt_ip || "sin IP"];
      if (node.services_count) {
        meta.push(node.services_count + (node.services_count === 1 ? " servicio" : " servicios"));
      }
      body.appendChild(el("span", "device-meta", meta.join(" · ")));

      const dot = el("span", "vendor-dot");
      dot.style.background = vendorMeta(node.vendor).color;
      dot.title = vendorMeta(node.vendor).label;

      item.appendChild(icon);
      item.appendChild(body);
      item.appendChild(dot);
      item.addEventListener("click", () => {
        if (this.handlers.onSelectDevice) {
          this.handlers.onSelectDevice(node.id);
        }
      });
      if (this.container) {
        this.container.appendChild(item);
      }
    });
  }
}
