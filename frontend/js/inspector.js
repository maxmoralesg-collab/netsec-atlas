// Inspector lateral de dispositivos y enlaces.
//
// La cabecera, la barra de pestañas y el panel de contenido viven en index.html:
// este modulo los rellena, no los destruye. Asi el boton de cerrar y el de
// expandir sobreviven a cada ficha abierta.
import { el } from "./api.js";
import { iconDataUri } from "./icons.js";

const TABS = [
  { id: "summary", label: "Resumen y Firmware" },
  { id: "config", label: "Configuracion CLI" },
  { id: "interfaces", label: "Interfaces y Vecinos" },
  { id: "alerts", label: "Alertas y CVEs" },
  { id: "remediation", label: "Remediacion" },
  { id: "services", label: "Servicios e Infraestructura" },
];

export class Inspector {
  constructor(handlers) {
    this.handlers = handlers || {};
    this.root = document.getElementById("inspector");
    this.placeholder = document.getElementById("inspector-placeholder");
    this.body = document.getElementById("inspector-body");
    this.icon = document.getElementById("inspector-icon");
    this.title = document.getElementById("inspector-title");
    this.subtitle = document.getElementById("inspector-sub");
    this.tabs = document.getElementById("inspector-tabs");
    this.panel = document.getElementById("tab-panel");
    this.currentTab = "summary";
  }

  close() {
    this.root.dataset.inspectorOpen = "false";
    this.body.hidden = true;
    this.placeholder.hidden = false;
    this.tabs.textContent = "";
    this.panel.textContent = "";
  }

  hide() {
    this.body.hidden = true;
    this.placeholder.hidden = true;
  }

  _shell(title, subtitle, iconSrc) {
    this.placeholder.hidden = true;
    this.body.hidden = false;
    this.root.dataset.inspectorOpen = "true";
    this.root.dataset.inspectorMode = "device";
    this.title.textContent = title;
    this.subtitle.textContent = subtitle;
    if (this.icon) {
      if (iconSrc) {
        this.icon.src = iconSrc;
        this.icon.alt = title;
        this.icon.hidden = false;
      } else {
        this.icon.removeAttribute("src");
        this.icon.hidden = true;
      }
    }
    this.tabs.textContent = "";
    this.panel.textContent = "";
    this.panel.setAttribute("aria-labelledby", "");
    this.tabBuilders = {};
    return { tabs: this.tabs, panels: this.panel };
  }

  openTab(id) {
    // Abre una pestaña concreta: permite verificar el inspector sin clics.
    const builder = this.tabBuilders ? this.tabBuilders[id] : null;
    if (!builder) {
      return false;
    }
    const button = this.tabs.querySelector('.tab[data-tab="' + id + '"]');
    if (button) {
      button.click();
      return true;
    }
    return false;
  }

  _addTab(tabs, panels, id, label, builder) {
    const button = el("button", "tab" + (id === this.currentTab ? " active" : ""), label);
    button.type = "button";
    button.dataset.tab = id;
    button.id = "tab-" + id;
    button.setAttribute("role", "tab");
    button.setAttribute("aria-selected", id === this.currentTab ? "true" : "false");
    button.setAttribute("aria-controls", "tab-panel");
    button.addEventListener("click", () => {
      this.currentTab = id;
      tabs.querySelectorAll(".tab").forEach((tab) => {
        tab.classList.remove("active");
        tab.setAttribute("aria-selected", "false");
      });
      button.classList.add("active");
      button.setAttribute("aria-selected", "true");
      this.root.dataset.inspectorTab = id;
      panels.setAttribute("aria-labelledby", button.id);
      panels.textContent = "";
      builder(panels);
    });
    tabs.appendChild(button);
    this.tabBuilders[id] = builder;
    if (id === this.currentTab) {
      panels.setAttribute("aria-labelledby", button.id);
      builder(panels);
    }
  }

  showDevice(detail) {
    const device = detail.device || {};
    const node = detail.node || {};
    const { tabs, panels } = this._shell(
      device.hostname || device.id || node.id,
      [device.vendor, device.model, device.os_name + " " + device.os_version, device.role]
        .filter(Boolean)
        .join(" · "),
      iconDataUri(device.role, device.vendor, node.severity)
    );

    this._addTab(tabs, panels, "summary", TABS[0].label, (target) => {
      const list = el("dl", "kv");
      const rows = [
        ["Identificador", device.id],
        ["Hostname", device.hostname],
        ["Fabricante", device.vendor],
        ["Modelo", device.model],
        ["Plataforma", device.os_name],
        ["Version", device.os_version],
        ["Rol", device.role],
        ["IP de gestion", device.mgmt_ip],
        ["Sitio", device.site],
        ["Serial", device.serial],
        ["Severidad", node.severity],
        ["Alertas", String(node.alert_count || 0)],
        ["CVEs", String(detail.cve_alerts ? detail.cve_alerts.length : 0)],
        ["Servicios declarados", String((device.services || []).length)],
        ["Origen", device.source_mode],
      ];
      rows.forEach(([key, value]) => {
        list.appendChild(el("dt", null, key));
        list.appendChild(el("dd", null, value === undefined || value === null || value === "" ? "—" : value));
      });
      target.appendChild(list);
    });

    this._addTab(tabs, panels, "config", TABS[1].label, (target) => {
      const search = el("input");
      search.type = "search";
      search.placeholder = "Buscar en la configuracion";
      search.className = "field-input";
      search.setAttribute("aria-label", "Buscar en la configuracion");
      const viewer = el("div", "config-viewer");
      viewer.id = "config-viewer";
      viewer.dataset.rendered = "true";
      const lines = (detail.config || "").split("\n");
      const flagged = new Set((detail.evidence_lines || []).map((entry) => entry.line_no));

      const paint = (term) => {
        viewer.textContent = "";
        const needle = (term || "").trim().toLowerCase();
        lines.forEach((line, index) => {
          const number = index + 1;
          if (needle && !line.toLowerCase().includes(needle)) {
            return;
          }
          const row = el("div", "config-line" + (flagged.has(number) ? " flagged" : ""));
          row.dataset.line = String(number);
          row.appendChild(el("span", "line-no", String(number).padStart(4, " ")));
          row.appendChild(document.createTextNode(line));
          viewer.appendChild(row);
        });
      };
      search.addEventListener("input", () => paint(search.value));
      paint("");
      target.appendChild(search);
      target.appendChild(viewer);
    });

    this._addTab(tabs, panels, "interfaces", TABS[2].label, (target) => {
      const table = el("table", "compare");
      const head = el("tr");
      ["Interfaz", "Modo", "VLAN", "IP", "MTU", "Vecino"].forEach((title) => {
        head.appendChild(el("th", null, title));
      });
      table.appendChild(head);
      (detail.interfaces || []).forEach((iface) => {
        const row = el("tr");
        row.appendChild(el("td", null, iface.name));
        row.appendChild(el("td", null, iface.mode));
        row.appendChild(
          el(
            "td",
            null,
            iface.native_vlan === null || iface.native_vlan === undefined
              ? "—"
              : String(iface.native_vlan)
          )
        );
        row.appendChild(
          el("td", null, iface.ip_address ? iface.ip_address + "/" + (iface.prefix_len || "") : "—")
        );
        row.appendChild(el("td", null, iface.mtu ? String(iface.mtu) : "—"));
        row.appendChild(el("td", null, iface.description || "—"));
        table.appendChild(row);
      });
      target.appendChild(table);

      const neighborsTitle = el("h3", null, "Vecinos descubiertos");
      neighborsTitle.style.fontSize = "12px";
      target.appendChild(neighborsTitle);
      const neighbors = el("table", "compare");
      const nhead = el("tr");
      ["Interfaz local", "Vecino", "Interfaz remota", "Protocolo"].forEach((title) => {
        nhead.appendChild(el("th", null, title));
      });
      neighbors.appendChild(nhead);
      (detail.neighbors || []).forEach((neighbor) => {
        const row = el("tr");
        row.appendChild(el("td", null, neighbor.local_interface));
        row.appendChild(el("td", null, neighbor.remote_hostname));
        row.appendChild(el("td", null, neighbor.remote_interface));
        row.appendChild(el("td", null, neighbor.protocol));
        neighbors.appendChild(row);
      });
      target.appendChild(neighbors);
    });

    this._addTab(tabs, panels, "alerts", TABS[3].label, (target) => {
      const findings = detail.findings || [];
      if (!findings.length) {
        target.appendChild(el("p", "empty", "Sin alertas para este equipo."));
      }
      findings.forEach((finding) => {
        const card = el("div", "alert-card sev-" + finding.severity);
        card.appendChild(el("div", "alert-title", finding.id + " · " + finding.title));
        card.appendChild(el("div", "alert-meta", finding.severity + " · " + finding.category));
        card.appendChild(el("div", "alert-meta", finding.description));
        target.appendChild(card);
      });
      const alerts = detail.cve_alerts || [];
      if (alerts.length) {
        target.appendChild(el("h3", null, "CVE y firmware"));
        alerts.forEach((alert) => {
          const card = el("div", "alert-card sev-" + alert.severity);
          card.appendChild(el("div", "alert-title", alert.cve_id));
          card.appendChild(el("div", "alert-meta", alert.severity + " · CVSS " + (alert.cvss || "—")));
          card.appendChild(el("div", "alert-meta", alert.summary));
          target.appendChild(card);
        });
      }
    });

    this._addTab(tabs, panels, "services", TABS[5].label, (target) => {
      const infra = device.infrastructure || {};
      const servicios = device.services || [];

      const tituloInfra = el("h3", null, "Infraestructura que lo sostiene");
      tituloInfra.style.fontSize = "12px";
      target.appendChild(tituloInfra);
      const infraLista = el("dl", "kv");
      [
        ["Tecnologia que lo hospeda", infra.platform],
        ["Detalle de la plataforma", infra.platform_detail],
        ["Sistema operativo declarado", infra.os],
        ["Version del sistema", infra.os_detail],
        ["Hosting", infra.hosting],
        ["Ubicacion fisica", infra.location],
        ["Proveedor", infra.provider],
        ["Notas", infra.notes],
      ].forEach(([clave, valor]) => {
        infraLista.appendChild(el("dt", null, clave));
        infraLista.appendChild(el("dd", null, valor ? String(valor) : "—"));
      });
      target.appendChild(infraLista);

      const tituloServicios = el("h3", null, "Servicios declarados");
      tituloServicios.style.fontSize = "12px";
      target.appendChild(tituloServicios);
      if (!servicios.length) {
        target.appendChild(
          el("p", "empty", "El inventario no declara servicios para este equipo.")
        );
      } else {
        const tabla = el("table", "compare");
        const head = el("tr");
        ["Servicio", "Puerto", "Protocolo", "Exposicion", "Critico", "Propietario", "Descripcion"].forEach(
          (titulo) => head.appendChild(el("th", null, titulo))
        );
        tabla.appendChild(head);
        servicios.forEach((servicio) => {
          const fila = el("tr");
          fila.appendChild(el("td", null, servicio.name || "—"));
          fila.appendChild(el("td", null, servicio.port ? String(servicio.port) : "—"));
          fila.appendChild(el("td", null, servicio.protocol || "—"));
          fila.appendChild(el("td", null, servicio.exposure || "—"));
          fila.appendChild(el("td", null, servicio.critical ? "si" : "no"));
          fila.appendChild(el("td", null, servicio.owner || "—"));
          fila.appendChild(el("td", null, servicio.description || "—"));
          tabla.appendChild(fila);
        });
        target.appendChild(tabla);
        target.appendChild(
          el(
            "p",
            "notice",
            "Los servicios son los que declara el inventario: NetSec Atlas no sondea puertos ni procesos."
          )
        );
      }
    });

    this._addTab(tabs, panels, "remediation", TABS[4].label, (target) => {
      target.appendChild(
        el(
          "div",
          "notice",
          "NetSec Atlas no ejecuta comandos: estas guias las aplica el operador con ventana de mantenimiento."
        )
      );
      (detail.remediation || []).forEach((text) => {
        const box = el("div", "remediation", text);
        const copy = el("button", "btn btn-small", "Copiar");
        copy.type = "button";
        copy.addEventListener("click", () => {
          navigator.clipboard
            .writeText(text)
            .then(() => {
              copy.textContent = "Copiado";
              setTimeout(() => {
                copy.textContent = "Copiar";
              }, 1500);
            })
            .catch(() => {
              copy.textContent = "Error";
            });
        });
        target.appendChild(box);
        target.appendChild(copy);
      });
    });
  }

  showLink(link, graph, findings) {
    const { tabs, panels } = this._shell(
      "Enlace " + link.a_device_id + " - " + link.b_device_id,
      link.a_interface + " <-> " + link.b_interface + " · " + link.layer + " · " + link.discovery_protocol
    );
    const aNode = (graph.nodes || []).find((node) => node.id === link.a_device_id) || {};
    const bNode = (graph.nodes || []).find((node) => node.id === link.b_device_id) || {};
    const aInterface = (graph.interfaces_a || {})[link.a_interface] || {};
    const bInterface = (graph.interfaces_b || {})[link.b_interface] || {};

    const rows = [
      ["Equipo", aNode.label || link.a_device_id, bNode.label || link.b_device_id],
      ["Interfaz", link.a_interface, link.b_interface],
      ["VLAN nativa", aInterface.native_vlan, bInterface.native_vlan],
      ["VLANs permitidas", (aInterface.allowed_vlans || []).join(","), (bInterface.allowed_vlans || []).join(",")],
      ["MTU", aInterface.mtu, bInterface.mtu],
      ["Velocidad/duplex", (aInterface.speed_mbps || "auto") + "/" + (aInterface.duplex || "auto"), (bInterface.speed_mbps || "auto") + "/" + (bInterface.duplex || "auto")],
      ["Modo STP", aInterface.stp_mode || "—", bInterface.stp_mode || "—"],
      ["IP", aInterface.ip_address || "—", bInterface.ip_address || "—"],
      ["Subred", link.subnet_a || "—", link.subnet_b || "—"],
    ];

    const table = el("table", "compare");
    const head = el("tr");
    head.appendChild(el("th", null, "Atributo"));
    head.appendChild(el("th", null, "Extremo A"));
    head.appendChild(el("th", null, "Extremo B"));
    table.appendChild(head);
    rows.forEach(([label, a, b]) => {
      const row = el("tr");
      if (String(a) !== String(b) && label !== "Equipo" && label !== "Interfaz") {
        row.className = "diff";
      }
      row.appendChild(el("td", null, label));
      row.appendChild(el("td", null, a === undefined || a === null || a === "" ? "—" : String(a)));
      row.appendChild(el("td", null, b === undefined || b === null || b === "" ? "—" : String(b)));
      table.appendChild(row);
    });
    panels.appendChild(table);

    const linkFindings = (findings || []).filter((finding) => finding.link_id === link.id);
    if (linkFindings.length) {
      panels.appendChild(el("h3", null, "Alertas del enlace"));
      linkFindings.forEach((finding) => {
        const card = el("div", "alert-card sev-" + finding.severity);
        card.appendChild(el("div", "alert-title", finding.id + " · " + finding.title));
        card.appendChild(el("div", "alert-meta", finding.description));
        panels.appendChild(card);
      });
    }
  }
}
