// Layout elastico del workspace: anchos, colapso, divisores arrastrables y
// persistencia.
//
// El workspace es un CSS Grid con variables (--left-w, --right-w). Este modulo es
// la unica fuente de verdad: nadie mas escribe esas variables. Cada cambio de
// tamano avisa al mapa con requestAnimationFrame y ResizeObserver para que
// Cytoscape se reajuste al nuevo viewport sin deformarse.
const STORAGE_KEY = "netsec.ui.v1";
const MIN_LEFT = 240;
const MAX_LEFT = 520;
const MIN_RIGHT = 320;
const MAX_RIGHT = 900;
const SECTIONS = ["topology", "inventory", "alerts", "lab"];

const DEFAULTS = {
  leftCollapsed: false,
  rightMode: "normal",
  mapFullscreen: false,
  leftWidth: 0,
  rightWidth: 0,
  leftSection: "inventory",
};

export class PanelLayout {
  constructor(root, options) {
    this.root = root;
    this.options = options || {};
    this.state = Object.assign({}, DEFAULTS);
    this.map = null;
    this.frame = 0;
    this.restore();
    this.apply();
    this.bindRail();
    this.bindDividers();
    this.observeMap();
  }

  registerMap(cy) {
    this.map = cy;
  }

  restore() {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (!raw) {
        return;
      }
      const saved = JSON.parse(raw);
      if (!saved || typeof saved !== "object") {
        return;
      }
      Object.assign(this.state, saved);
      if (SECTIONS.indexOf(this.state.leftSection) === -1) {
        this.state.leftSection = DEFAULTS.leftSection;
      }
      if (["closed", "normal", "wide"].indexOf(this.state.rightMode) === -1) {
        this.state.rightMode = DEFAULTS.rightMode;
      }
    } catch (error) {
      // Almacenamiento vacio o corrupto: se siguen usando los valores por defecto.
    }
  }

  save() {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(this.state));
    } catch (error) {
      // Sin persistencia: el layout sigue funcionando en memoria.
    }
  }

  apply() {
    const root = this.root;
    root.dataset.left = this.state.leftCollapsed ? "collapsed" : "expanded";
    root.dataset.right = this.state.rightMode;
    root.dataset.map = this.state.mapFullscreen ? "full" : "normal";
    if (this.state.leftWidth) {
      root.style.setProperty("--left-w", this.state.leftWidth + "px");
    }
    if (this.state.rightWidth) {
      root.style.setProperty("--right-w", this.state.rightWidth + "px");
    }
    this.paintSections();
  }

  paintSections() {
    const sections = document.querySelectorAll("#left-sections .section");
    sections.forEach((section) => {
      section.hidden = section.dataset.section !== this.state.leftSection;
    });
    const buttons = document.querySelectorAll("#left-rail .rail-btn[data-section]");
    buttons.forEach((button) => {
      button.classList.toggle("is-active", button.dataset.section === this.state.leftSection);
    });
  }

  setLeftCollapsed(collapsed) {
    this.state.leftCollapsed = Boolean(collapsed);
    this.apply();
    this.save();
    this.notifyResize();
  }

  setLeftSection(section) {
    if (SECTIONS.indexOf(section) === -1) {
      return;
    }
    this.state.leftSection = section;
    this.state.leftCollapsed = false;
    this.apply();
    this.save();
    this.notifyResize();
  }

  setRightMode(mode) {
    this.state.rightMode = mode;
    this.apply();
    this.save();
    this.notifyResize();
  }

  setMapFullscreen(active) {
    this.state.mapFullscreen = Boolean(active);
    this.apply();
    this.save();
    this.notifyResize();
  }

  notifyResize() {
    if (this.frame) {
      window.cancelAnimationFrame(this.frame);
    }
    this.frame = window.requestAnimationFrame(() => {
      this.frame = 0;
      if (this.map) {
        this.map.resize();
      }
      if (this.options.onMapResize) {
        this.options.onMapResize();
      }
    });
  }

  observeMap() {
    const area = document.getElementById("map-area");
    if (!area || typeof ResizeObserver === "undefined") {
      window.addEventListener("resize", () => this.notifyResize());
      return;
    }
    this.observer = new ResizeObserver(() => this.notifyResize());
    this.observer.observe(area);
  }

  bindRail() {
    const buttons = document.querySelectorAll("#left-rail .rail-btn[data-section]");
    buttons.forEach((button) => {
      button.addEventListener("click", () => {
        this.setLeftSection(button.dataset.section);
      });
    });
    const toggle = document.getElementById("left-toggle");
    if (toggle) {
      toggle.addEventListener("click", () => {
        this.setLeftCollapsed(!this.state.leftCollapsed);
      });
    }
  }

  bindDividers() {
    const bind = (element, variable, min, max) => {
      if (!element) {
        return;
      }
      element.addEventListener("pointerdown", (event) => {
        event.preventDefault();
        element.setPointerCapture(event.pointerId);
        const move = (moveEvent) => {
          const rect = this.root.getBoundingClientRect();
          const value = variable === "--left-w"
            ? moveEvent.clientX - rect.left
            : rect.right - moveEvent.clientX;
          const clamped = Math.min(max, Math.max(min, Math.round(value)));
          if (variable === "--left-w") {
            this.state.leftWidth = clamped;
          } else {
            this.state.rightWidth = clamped;
          }
          this.root.style.setProperty(variable, clamped + "px");
        };
        const up = () => {
          element.removeEventListener("pointermove", move);
          element.removeEventListener("pointerup", up);
          this.save();
          this.notifyResize();
        };
        element.addEventListener("pointermove", move);
        element.addEventListener("pointerup", up);
      });
    };
    bind(document.getElementById("divider-left"), "--left-w", MIN_LEFT, MAX_LEFT);
    bind(document.getElementById("divider-right"), "--right-w", MIN_RIGHT, MAX_RIGHT);
  }
}
