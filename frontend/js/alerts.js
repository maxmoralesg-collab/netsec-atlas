"""Panel de alertas y filtros rapidos."""

import { el } from "./api.js";

const CATEGORIES = [
  { id: "all", label: "Todas" },
  { id: "incompatibility", label: "Incompatibilidades" },
  { id: "loop", label: "Bucles" },
  { id: "cli_hardening", label: "Hardening CLI" },
  { id: "firewall_policy", label: "Firewall" },
  { id: "cve_update", label: "CVE y Updates" },
];

export class AlertsPanel {
  constructor(handlers) {
    this.handlers = handlers || {};
    this.findings = [];
    this.activeCategory = "all";
    this.chipsContainer = document.getElementById("filter-chips");
    this.listContainer = document.getElementById("alerts-list");
    this.countBadge = document.getElementById("alerts-count");
    this.buildChips();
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

  setFindings(findings) {
    this.findings = findings || [];
    this.render();
  }

  visibleFindings() {
    if (this.activeCategory === "all") {
      return this.findings;
    }
    return this.findings.filter((finding) => finding.category === this.activeCategory);
  }

  render() {
    this.listContainer.textContent = "";
    const findings = this.visibleFindings();
    this.countBadge.textContent = String(findings.length);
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
            finding.severity + " · " + finding.category + " · " + (finding.devices || []).join(", ")
          )
        );
        card.addEventListener("click", () => {
          if (this.handlers.onSelect) {
            this.handlers.onSelect(finding);
          }
        });
        this.listContainer.appendChild(card);
      });
  }
}
