// Panel de alertas con filtros por categoria y por severidad.
//
// La categoria filtra tambien el mapa (callback onFilter); la severidad acota la
// lista de hallazgos y el conteo del rail.
import { el } from "./api.js";

const CATEGORIES = [
  { id: "all", label: "Todas" },
  { id: "incompatibility", label: "Incompatibilidades" },
  { id: "loop", label: "Bucles" },
  { id: "cli_hardening", label: "Hardening CLI" },
  { id: "firewall_policy", label: "Firewall" },
  { id: "cve_update", label: "CVE y Updates" },
];

const SEVERITIES = [
  { id: "all", label: "Todas" },
  { id: "CRITICAL", label: "Criticas" },
  { id: "HIGH", label: "Altas" },
  { id: "MEDIUM", label: "Medias" },
  { id: "LOW", label: "Bajas" },
];

export class AlertsPanel {
  constructor(handlers) {
    this.handlers = handlers || {};
    this.findings = [];
    this.activeCategory = "all";
    this.activeSeverity = "all";
    this.chipsContainer = document.getElementById("filter-chips");
    this.severityContainer = document.getElementById("severity-chips");
    this.listContainer = document.getElementById("alerts-list");
    this.countBadge = document.getElementById("alerts-count");
    this.railCount = document.getElementById("rail-alert-count");
    this.buildChips();
    this.buildSeverityChips();
  }

  buildChips() {
    this.chipsContainer.textContent = "";
    CATEGORIES.forEach((category) => {
      const chip = el("button", "chip" + (category.id === this.activeCategory ? " active" : ""), category.label);
      chip.type = "button";
      chip.dataset.category = category.id;
      chip.addEventListener("click", () => {
        this.activeCategory = category.id;
        this.buildChips();
        this.render();
        if (this.handlers.onFilter) {
          this.handlers.onFilter(category.id);
        }
      });
      this.chipsContainer.appendChild(chip);
    });
  }

  buildSeverityChips() {
    this.severityContainer.textContent = "";
    SEVERITIES.forEach((severity) => {
      const chip = el("button", "chip" + (severity.id === this.activeSeverity ? " active" : ""), severity.label);
      chip.type = "button";
      chip.dataset.severity = severity.id;
      chip.addEventListener("click", () => {
        this.setSeverity(severity.id);
      });
      this.severityContainer.appendChild(chip);
    });
  }

  setFindings(findings) {
    this.findings = findings || [];
    this.render();
  }

  setSeverity(severity) {
    this.activeSeverity = severity || "all";
    this.buildSeverityChips();
    this.render();
  }

  visibleFindings() {
    return this.findings.filter((finding) => {
      if (this.activeCategory !== "all" && finding.category !== this.activeCategory) {
        return false;
      }
      if (this.activeSeverity !== "all" && finding.severity !== this.activeSeverity) {
        return false;
      }
      return true;
    });
  }

  render() {
    this.listContainer.textContent = "";
    const findings = this.visibleFindings();
    this.countBadge.textContent = String(findings.length);
    if (this.railCount) {
      this.railCount.textContent = String(this.findings.length);
    }
    if (!findings.length) {
      this.listContainer.appendChild(el("p", "empty", "Sin alertas para este filtro."));
      return;
    }
    const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    findings
      .slice()
      .sort((a, b) => (order[a.severity] || 9) - (order[b.severity] || 9))
      .forEach((finding) => {
        const card = el("div", "alert-card sev-" + finding.severity);
        card.dataset.findingId = finding.id;
        card.appendChild(el("div", "alert-title", finding.id + " · " + finding.title));
        card.appendChild(
          el(
            "div",
            "alert-meta",
            finding.severity + " · " + finding.category + " · " + (finding.devices || []).join(", "),
          ),
        );
        card.setAttribute("role", "button");
        card.setAttribute("tabindex", "0");
        card.setAttribute(
          "aria-label",
          finding.severity + ": " + finding.title + " (" + finding.category + ")"
        );
        const select = () => {
          if (this.handlers.onSelect) {
            this.handlers.onSelect(finding);
          }
        };
        card.addEventListener("click", select);
        card.addEventListener("keydown", (event) => {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            select();
          }
        });
        this.listContainer.appendChild(card);
      });
  }
}
