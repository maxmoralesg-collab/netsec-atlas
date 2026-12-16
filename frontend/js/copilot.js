"""Drawer del copiloto NetSec."""

import { el, postJson } from "./api.js";

export class CopilotDrawer {
  constructor() {
    this.root = document.getElementById("copilot");
    this.messages = document.getElementById("copilot-messages");
    this.form = document.getElementById("copilot-form");
    this.input = document.getElementById("copilot-input");
    this.modeBadge = document.getElementById("copilot-mode");
    this.context = {};
    this.bind();
  }

  bind() {
    document.getElementById("open-copilot").addEventListener("click", () => {
      this.root.hidden = !this.root.hidden;
      if (!this.root.hidden) {
        this.input.focus();
      }
    });
    document.getElementById("copilot-close").addEventListener("click", () => {
      this.root.hidden = true;
    });
    this.form.addEventListener("submit", (event) => {
      event.preventDefault();
      const question = this.input.value.trim();
      if (!question) {
        return;
      }
      this.input.value = "";
      this.append("user", question);
      this.ask(question);
    });
  }

  setContext(context) {
    this.context = context || {};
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
