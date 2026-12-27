// Vista de tendencia (drift) entre dos snapshots.
//
// Vive en la columna derecha del workspace, junto al inspector y al copiloto.
// Compara por defecto los dos ultimos snapshots y muestra: equipos nuevos,
// equipos que desaparecieron, cambios de configuracion (hash), interfaces y
// enlaces que cambiaron y hallazgos nuevos o resueltos.
//
// La API expone el drift enriquecido en /api/report/trend. Si ese router no
// esta disponible, la vista cae en /api/drift, que ya existe y trae el grueso
// de la comparacion.
import { el, getJson } from "./api.js";

// Snapshots que se ofrecen para comparar: los mas recientes.
const MAX_SNAPSHOTS = 8;

function _texto(valor) {
  return valor === null || valor === undefined ? "" : String(valor);
}

// El drift plano de /api/drift trae ids sueltos: se normaliza a la misma forma
// que devuelve /api/report/trend para que el pintado sea uno solo.
function normalizarDrift(drift) {
  const datos = drift || {};
  const dispositivos = (lista) =>
    (lista || []).map((item) =>
      typeof item === "string" ? { device_id: item } : item || {}
    );
  const enlaces = (lista) =>
    (lista || []).map((item) => (typeof item === "string" ? { link_id: item } : item || {}));
  const hallazgos = (lista) =>
    (lista || []).map((item) =>
      typeof item === "string" ? { finding_id: item } : item || {}
    );
  return {
    devices_added: dispositivos(datos.devices_added),
    devices_removed: dispositivos(datos.devices_removed),
    config_changes: datos.config_changes || [],
    interface_changes: datos.interface_changes || [],
    links_added: enlaces(datos.links_added),
    links_removed: enlaces(datos.links_removed),
    links_changed: datos.links_changed || [],
    findings_new: hallazgos(datos.findings_new),
    findings_resolved: hallazgos(datos.findings_resolved),
    changes: datos.changes,
  };
}

function _fecha(snapshot) {
  const crudo = _texto(snapshot.finished_at || snapshot.started_at);
  if (crudo.length >= 16) {
    // La fecha del snapshot viene en ISO: se muestra como dd/mm hh:mm.
    return crudo.slice(8, 10) + "/" + crudo.slice(5, 7) + " " + crudo.slice(11, 16);
  }
  return crudo;
}

export class TrendView {
  constructor(handlers) {
    this.handlers = handlers || {};
    this.root = document.getElementById("trend-panel");
    this.baseChips = document.getElementById("trend-base-chips");
    this.targetChips = document.getElementById("trend-target-chips");
    this.body = document.getElementById("trend-body");
    this.counter = document.getElementById("trend-count");
    this.snapshots = [];
    this.baseId = null;
    this.targetId = null;
    this.changes = 0;
    this.bind();
  }

  bind() {
    const opener = document.getElementById("open-trend");
    if (opener) {
      opener.addEventListener("click", () => this.open());
    }
    const closer = document.getElementById("trend-close");
    if (closer) {
      closer.addEventListener("click", () => this.close());
    }
    const refresh = document.getElementById("trend-refresh");
    if (refresh) {
      refresh.addEventListener("click", () => this.load());
    }
  }

  open() {
    if (this.root) {
      this.root.hidden = false;
    }
    if (this.handlers.onOpen) {
      this.handlers.onOpen();
    }
    this.load();
  }

  close() {
    if (this.root) {
      this.root.hidden = true;
    }
    if (this.handlers.onClose) {
      this.handlers.onClose();
    }
  }

  setChanges(cambios) {
    this.changes = Number(cambios) || 0;
    if (this.counter) {
      this.counter.textContent =
        this.changes + (this.changes === 1 ? " cambio" : " cambios");
    }
    if (this.handlers.onChange) {
      this.handlers.onChange(this.changes);
    }
  }

  async load() {
    try {
      this.snapshots = await this.fetchSnapshots();
    } catch (error) {
      this.renderAviso("No se pudieron cargar los snapshots: " + error.message);
      return;
    }
    if (this.snapshots.length < 2) {
      this.renderAviso(
        "Hacen falta al menos dos snapshots para comparar; ahora hay " +
          this.snapshots.length +
          "."
      );
      this.setChanges(0);
      return;
    }
    const ids = this.snapshots.map((snapshot) => snapshot.id);
    if (ids.indexOf(this.targetId) === -1) {
      this.targetId = ids[0];
    }
    if (ids.indexOf(this.baseId) === -1 || this.baseId === this.targetId) {
      this.baseId = ids[1];
    }
    this.renderChips();
    await this.compare();
  }

  async fetchSnapshots() {
    try {
      const data = await getJson("/api/report/snapshots?limit=" + MAX_SNAPSHOTS);
      return (data && data.snapshots) || [];
    } catch (error) {
      if (error.status !== 404) {
        throw error;
      }
    }
    const filas = await getJson("/api/snapshots?limit=" + MAX_SNAPSHOTS);
    return Array.isArray(filas) ? filas : [];
  }

  async fetchTrend(fromId, toId) {
    const query = "?from_id=" + fromId + "&to_id=" + toId;
    try {
      return await getJson("/api/report/trend" + query);
    } catch (error) {
      if (error.status !== 404) {
        throw error;
      }
    }
    return normalizarDrift(await getJson("/api/drift" + query));
  }

  async compare() {
    if (this.body) {
      this.body.textContent = "";
      this.body.appendChild(
        el("p", "empty", "Comparando el snapshot " + this.baseId + " con el " + this.targetId + "…")
      );
    }
    let datos;
    try {
      datos = await this.fetchTrend(this.baseId, this.targetId);
    } catch (error) {
      this.renderAviso("No se pudo calcular la tendencia: " + error.message);
      return;
    }
    this.render(datos);
  }

  renderChips() {
    this.renderGrupoChips(this.baseChips, "base");
    this.renderGrupoChips(this.targetChips, "destino");
  }

  renderGrupoChips(contenedor, grupo) {
    if (!contenedor) {
      return;
    }
    contenedor.textContent = "";
    const etiqueta = el("span", "status-pill", grupo === "base" ? "Desde" : "Hasta");
    contenedor.appendChild(etiqueta);
    this.snapshots.forEach((snapshot) => {
      const seleccionado = grupo === "base" ? this.baseId === snapshot.id : this.targetId === snapshot.id;
      const chip = el(
        "button",
        "chip" + (seleccionado ? " active" : ""),
        "#" + snapshot.id + " · " + _fecha(snapshot)
      );
      chip.type = "button";
      chip.title = "Snapshot " + snapshot.id + " (" + _texto(snapshot.mode) + ")";
      chip.setAttribute("aria-pressed", seleccionado ? "true" : "false");
      chip.addEventListener("click", () => {
        if (grupo === "base") {
          this.baseId = snapshot.id;
        } else {
          this.targetId = snapshot.id;
        }
        if (this.baseId === this.targetId) {
          this.renderAviso("Elige dos snapshots distintos para compararlos.");
          return;
        }
        this.renderChips();
        this.compare();
      });
      contenedor.appendChild(chip);
    });
  }

  render(datos) {
    if (!this.body) {
      return;
    }
    this.body.textContent = "";
    const normalizado = normalizarDrift(datos);
    const total =
      normalizado.devices_added.length +
      normalizado.devices_removed.length +
      normalizado.config_changes.length +
      normalizado.interface_changes.length +
      normalizado.links_added.length +
      normalizado.links_removed.length +
      normalizado.links_changed.length +
      normalizado.findings_new.length +
      normalizado.findings_resolved.length;
    this.setChanges(total);

    this.body.appendChild(
      this.grupo(
        "Equipos nuevos",
        normalizado.devices_added,
        (item) => [
          _texto(item.device_id),
          [_texto(item.hostname), _texto(item.vendor), _texto(item.role)]
            .filter(Boolean)
            .join(" · "),
        ]
      )
    );
    this.body.appendChild(
      this.grupo(
        "Equipos que desaparecieron",
        normalizado.devices_removed,
        (item) => [
          _texto(item.device_id),
          [_texto(item.hostname), _texto(item.vendor), _texto(item.role)]
            .filter(Boolean)
            .join(" · "),
        ]
      )
    );
    this.body.appendChild(
      this.grupo(
        "Cambios de configuración",
        normalizado.config_changes,
        (item) => [
          _texto(item.device_id),
          "hash " +
            _texto(item.old_sha256).slice(0, 8) +
            " → " +
            _texto(item.new_sha256).slice(0, 8),
        ]
      )
    );
    this.body.appendChild(
      this.grupo(
        "Interfaces que cambiaron",
        normalizado.interface_changes,
        (item) => [
          _texto(item.device_id) + " · " + _texto(item.name),
          this.describirCambios(item.changes),
        ]
      )
    );
    this.body.appendChild(
      this.grupo("Enlaces nuevos", normalizado.links_added, (item) => [
        _texto(item.link_id),
        this.describirEnlace(item),
      ])
    );
    this.body.appendChild(
      this.grupo("Enlaces que desaparecieron", normalizado.links_removed, (item) => [
        _texto(item.link_id),
        this.describirEnlace(item),
      ])
    );
    this.body.appendChild(
      this.grupo("Enlaces que cambiaron", normalizado.links_changed, (item) => [
        _texto(item.link_id),
        this.describirCambios(item.changes),
      ])
    );
    this.body.appendChild(
      this.grupo("Hallazgos nuevos", normalizado.findings_new, (item) => [
        _texto(item.finding_id),
        [_texto(item.severity), _texto(item.title)].filter(Boolean).join(" · "),
      ])
    );
    this.body.appendChild(
      this.grupo("Hallazgos resueltos", normalizado.findings_resolved, (item) => [
        _texto(item.finding_id),
        [_texto(item.severity), _texto(item.title)].filter(Boolean).join(" · "),
      ])
    );
    if (total === 0) {
      this.body.appendChild(
        el(
          "p",
          "empty",
          "Los dos snapshots comparados no muestran diferencias: mismo equipment, misma configuración y mismos hallazgos."
        )
      );
    }
  }

  grupo(titulo, items, formatear) {
    const card = el("div", "compare-card" + (items.length ? " is-diff" : ""));
    card.appendChild(el("header", null, titulo + " (" + items.length + ")"));
    const lista = document.createElement("dl");
    (items || []).forEach((item) => {
      const partes = formatear(item);
      lista.appendChild(el("dt", null, partes[0]));
      lista.appendChild(el("dd", null, partes[1]));
    });
    card.appendChild(lista);
    return card;
  }

  describirCambios(cambios) {
    const partes = [];
    Object.keys(cambios || {}).forEach((campo) => {
      const valor = cambios[campo] || {};
      partes.push(campo + ": " + _texto(valor.from) + " → " + _texto(valor.to));
    });
    return partes.join(" · ");
  }

  describirEnlace(item) {
    return [
      _texto(item.a_device_id) + " " + _texto(item.a_interface),
      _texto(item.b_device_id) + " " + _texto(item.b_interface),
    ]
      .filter(Boolean)
      .join(" ↔ ");
  }

  renderAviso(texto) {
    if (!this.body) {
      return;
    }
    this.body.textContent = "";
    this.body.appendChild(el("p", "notice", texto));
  }
}
