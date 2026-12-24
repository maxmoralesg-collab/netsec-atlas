// Panel del copiloto NetSec.
//
// Vive en la columna derecha del workspace, junto al inspector. El boton de la
// barra superior lo abre y el boton de cerrar lo devuelve al modo dispositivo.
import { el, postJson } from "./api.js";

const QUICK_QUESTIONS = [
  "Que alertas criticas hay en la red?",
  "Que CVEs pendientes hay por equipo?",
  "Que equipos no tienen ninguna alerta?",
];

export class CopilotDrawer {
  constructor(handlers) {
    this.handlers = handlers || {};
    this.root = document.getElementById("copilot-panel");
    this.messages = document.getElementById("copilot-messages");
    this.form = document.getElementById("copilot-form");
    this.input = document.getElementById("copilot-input");
    this.modeBadge = document.getElementById("copilot-mode");
    this.chips = document.getElementById("copilot-chips");
    this.context = {};
    this.bind();
  }

  bind() {
    const opener = document.getElementById("open-copilot");
    if (opener) {
      opener.addEventListener("click", () => this.open());
    }
    const closer = document.getElementById("copilot-close");
    if (closer) {
      closer.addEventListener("click", () => this.close());
    }
    if (this.form) {
      this.form.addEventListener("submit", (event) => {
        event.preventDefault();
        const question = this.input.value.trim();
        if (!question) {
          return;
        }
        this.input.value = "";
        this.submit(question);
      });
    }
    this.buildChips();
  }

  buildChips() {
    if (!this.chips) {
      return;
    }
    this.chips.textContent = "";
    QUICK_QUESTIONS.forEach((question) => {
      const chip = el("button", "chip", question);
      chip.type = "button";
      chip.addEventListener("click", () => this.submit(question));
      this.chips.appendChild(chip);
    });
  }

  open() {
    if (this.root) {
      this.root.hidden = false;
    }
    if (this.handlers.onOpen) {
      this.handlers.onOpen();
    }
    if (this.input) {
      this.input.focus();
    }
  }

  close() {
    if (this.root) {
      this.root.hidden = true;
    }
    if (this.handlers.onClose) {
      this.handlers.onClose();
    }
  }

  setContext(context) {
    this.context = context || {};
  }

  submit(question) {
    this.append("user", question);
    this.ask(question);
  }

  append(kind, text, meta) {
    const wrapper = el("div", "msg msg-" + kind, text);
    if (meta) {
      wrapper.appendChild(el("div", "msg-meta", meta));
    }
    this.messages.appendChild(wrapper);
    this.messages.scrollTop = this.messages.scrollHeight;
  }

  async ask(question) {
    this.append("bot", "Consultando al copiloto…");
    try {
      const payload = { question: question };
      if (this.context.device_id) {
        payload.device_id = this.context.device_id;
      }
      if (this.context.finding_id) {
        payload.finding_id = this.context.finding_id;
      }
      const answer = await postJson("/api/copilot/analyze", payload);
      const last = this.messages.lastElementChild;
      if (last && last.textContent.startsWith("Consultando")) {
        this.messages.removeChild(last);
      }
      this.modeBadge.textContent = answer.mode + (answer.degraded ? " (degradado)" : "");
      const meta =
        "modo: " + answer.mode + (answer.sources && answer.sources.length ? " · fuentes: " + answer.sources.join(", ") : "");
      this.append("bot", answer.answer, meta);
    } catch (error) {
      const last = this.messages.lastElementChild;
      if (last && last.textContent.startsWith("Consultando")) {
        this.messages.removeChild(last);
      }
      this.append("bot", "No se pudo consultar al copiloto: " + error.message);
    }
  }
}
