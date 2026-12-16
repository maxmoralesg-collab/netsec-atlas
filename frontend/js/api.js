// Cliente HTTP del frontend y utilidades de escape.
// 
// Todo dato dinamico se inserta con textContent o con el helper escapeHtml: nunca se
// concatena HTML sin escapar (los scripts de los proveedores tampoco lo hacen).
export function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

async function parse(response) {
  const text = await response.text();
  let body = null;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch (error) {
      body = { detail: text };
    }
  }
  if (!response.ok) {
    const detail = body && body.detail ? body.detail : "Error " + response.status;
    const failure = new Error(detail);
    failure.status = response.status;
    failure.body = body;
    throw failure;
  }
  return body;
}

export async function getJson(path) {
  const response = await fetch(path, { headers: { Accept: "application/json" } });
  return parse(response);
}

export async function postJson(path, payload) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(payload || {}),
  });
  return parse(response);
}

export function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined && text !== null) {
    node.textContent = String(text);
  }
  return node;
}
