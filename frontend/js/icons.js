// Iconografia vectorial de dispositivos de red.
//
// Cada rol tiene un SVG propio (silueta estandar de redes, trazo de 2 px sobre
// viewBox 0 0 48 48). En runtime se compone el icono del rol con el badge del
// fabricante y el punto de severidad, se compila a Data URI base64 y se cachea en
// un Map: la clave es "rol|vendor|severidad". Cytoscape pinta el resultado con
// "background-image": "data(icon)", que es un mapeo nativo y no obliga a
// re-instanciar el grafo.
//
// El SVG es ASCII puro a proposito: btoa solo acepta Latin-1 y Cytoscape trocea
// los valores "urls" por espacios en blanco antes de resolver la URL.
const SERVER_BODY =
  '<rect x="12" y="6" width="24" height="36" rx="4"/>' +
  '<path d="M17 15h14M17 24h14M17 33h9"/><circle cx="33" cy="33" r="2"/>';

const ICON_ROLE = {
  firewall: '<path d="M6 18h36M6 27h36M6 36h36M14 18v9M28 18v9M20 27v9M34 27v9M14 36v6M28 36v6"/>' +
    '<path d="M24 8l10 4v9c0 6-4 10-10 12-6-2-10-6-10-12v-9z"/>' +
    '<path d="M24 15c2 3 3 4 3 6a3 3 0 0 1-6 0c0-2 1-3 3-6z"/>',
  router: '<ellipse cx="24" cy="12" rx="13" ry="5"/>' +
    '<path d="M11 12v14c0 3 6 5 13 5s13-2 13-5V12"/>' +
    '<path d="M24 2v6M21 5l3 3 3-3M24 40v6M21 43l3-3 3 3M6 24h6M9 21l3 3-3 3M36 24h6M39 21l-3 3 3 3"/>',
  branch_router: '<ellipse cx="24" cy="11" rx="12" ry="4.5"/>' +
    '<path d="M12 11v13c0 3 5 4.5 12 4.5s12-1.5 12-4.5V11"/>' +
    '<path d="M24 29v6M24 35l-8 6M24 35l8 6M16 41h-4M32 41h4"/>',
  core_switch: '<path d="M24 6l16 8-16 8-16-8z"/><path d="M8 14v16l16 8 16-8V14"/>' +
    '<path d="M24 22v16"/><path d="M18 28l6-6 6 6"/><path d="M14 34h20"/>',
  distribution_switch: '<rect x="7" y="14" width="34" height="20" rx="4"/>' +
    '<path d="M12 20h6M12 25h6M12 30h6"/><path d="M28 24h8M28 24l3-3M28 24l3 3M36 24l-3-3M36 24l-3 3"/>',
  access_switch: '<rect x="6" y="17" width="36" height="14" rx="4"/>' +
    '<path d="M11 24h6M11 21v6M31 24h6"/><path d="M15 21l3 3-3 3M33 21l-3 3 3 3"/>',
  server: SERVER_BODY,
  host: SERVER_BODY,
  cloud: '<path d="M15 34a7 7 0 0 1 1-13 9 9 0 0 1 17-3 7 7 0 0 1 2 13z"/>',
  unknown: '<rect x="10" y="10" width="28" height="28" rx="6"/><path d="M20 19a4 4 0 1 1 5 4v4"/>',
};

export const ROLE_META = {
  firewall: { label: "Firewall", accent: "#e05252", icon: "firewall" },
  router: { label: "Router", accent: "#e0a53a", icon: "router" },
  branch_router: { label: "Router de sucursal", accent: "#c08a3e", icon: "branch_router" },
  core_switch: { label: "Switch core", accent: "#3f8cff", icon: "core_switch" },
  distribution_switch: { label: "Switch de distribucion", accent: "#7b61ff", icon: "distribution_switch" },
  access_switch: { label: "Switch de acceso", accent: "#35c48f", icon: "access_switch" },
  server: { label: "Servidor", accent: "#4fb3ff", icon: "server" },
  host: { label: "Host", accent: "#4fb3ff", icon: "server" },
  cloud: { label: "Nube / ISP", accent: "#9aa8bd", icon: "cloud" },
  desconocido: { label: "Desconocido", accent: "#5b6b83", icon: "unknown" },
};

export const VENDOR_META = {
  cisco: { label: "Cisco", short: "CS", color: "#1e88e5" },
  fortinet: { label: "Fortinet", short: "FT", color: "#e0453c" },
  huawei: { label: "Huawei", short: "HW", color: "#c0392b" },
  aruba: { label: "Aruba", short: "AR", color: "#00a7a7" },
  mikrotik: { label: "MikroTik", short: "MT", color: "#8e44ad" },
  paloalto: { label: "Palo Alto", short: "PA", color: "#4a7fb5" },
  linux: { label: "Linux", short: "LX", color: "#7c8db5" },
  desconocido: { label: "Desconocido", short: "??", color: "#4b5a70" },
};

export const SEVERITY_COLOR = {
  none: null,
  LOW: "#35c48f",
  MEDIUM: "#ffcc00",
  HIGH: "#ff9500",
  CRITICAL: "#ff3b30",
};

const CACHE = new Map();

function roleKey(role) {
  return Object.prototype.hasOwnProperty.call(ROLE_META, role) ? role : "desconocido";
}

function vendorKey(vendor) {
  return Object.prototype.hasOwnProperty.call(VENDOR_META, vendor) ? vendor : "desconocido";
}

export function roleMeta(role) {
  return ROLE_META[roleKey(role)];
}

export function vendorMeta(vendor) {
  return VENDOR_META[vendorKey(vendor)];
}

function roleBody(role) {
  const key = roleKey(role);
  const body = ICON_ROLE[key] || ICON_ROLE.unknown;
  return '<g fill="none" stroke="' + ROLE_META[key].accent +
    '" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' + body + "</g>";
}

function badge(vendor) {
  const meta = VENDOR_META[vendorKey(vendor)];
  return '<rect x="29" y="29" width="17" height="17" rx="5" fill="' + meta.color +
    '" stroke="#0b111c" stroke-width="1.5"/>' +
    '<text x="37.5" y="41" text-anchor="middle" font-family="Segoe UI, sans-serif" ' +
    'font-size="8.5" font-weight="700" fill="#0b111c">' + meta.short + "</text>";
}

function severityDot(severity) {
  const color = SEVERITY_COLOR[severity];
  if (!color) {
    return "";
  }
  return '<circle cx="39" cy="9" r="6" fill="#0b111c"/>' +
    '<circle cx="39" cy="9" r="4" fill="' + color + '"/>';
}

export function iconSvg(role, vendor, severity) {
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="48" height="48">' +
    roleBody(role) + badge(vendor) + severityDot(severity) + "</svg>";
}

function toBase64(text) {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function iconDataUri(role, vendor, severity) {
  const key = roleKey(role) + "|" + vendorKey(vendor) + "|" + (severity || "none");
  const cached = CACHE.get(key);
  if (cached) {
    return cached;
  }
  const uri = "data:image/svg+xml;base64," + toBase64(iconSvg(role, vendor, severity));
  CACHE.set(key, uri);
  return uri;
}

export function iconDataUriForRole(role) {
  return iconDataUri(role, "desconocido", "none");
}

export function iconCacheSize() {
  return CACHE.size;
}
