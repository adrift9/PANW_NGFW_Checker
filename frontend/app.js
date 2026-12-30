const state = {
  health: null,
  devices: [],
  session: { connected: false },
  inventory: null,
  job: null,
  exportData: null,
  exportStale: false,
  pendingEdits: {},
  lastContext: { context: "", rulebase: "", template: "" },
  view: "connections",
  inventoryRequest: 0,
};

const titles = {
  connections: ["Conexiones", "Elige cómo cargar la configuración: por SSH o desde un fichero."],
  inventory: ["Inventario", "Objetos, políticas, NAT y red. Puedes editar un borrador local y elegir qué exportar."],
  changes: ["Cambios", "Genera instrucciones CLI a partir de un formulario."],
  review: ["Revisión", "Aplica al candidate, haz commit y, en Panorama, push."],
  history: ["Historial", "Operaciones locales sin passwords."],
};

const fileSubtitles = {
  inventory: "Objetos, políticas, NAT y red leídos del fichero. El borrador no modifica el fichero original.",
  review: "Revisa y copia los comandos generados.",
  history: "El CLI generado en modo fichero solo se conserva mientras el fichero siga cargado.",
};

const EMPTY_INVENTORY = "Conecta un equipo o sube un fichero para ver el inventario.";

function isFileMode() {
  return Boolean(state.session.connected && state.session.source === "file");
}

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[char]);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: "include",
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
  });
  const text = await response.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    if (response.ok) throw new Error("Respuesta no válida del servidor");
  }
  if (!response.ok) {
    const detail = Array.isArray(data.detail) ? data.detail.map((item) => item.msg).join("; ") : data.detail;
    throw new Error(detail || `Error de API (${response.status})`);
  }
  return data;
}

function $(id) {
  return document.getElementById(id);
}

function updateSubtitle() {
  $("view-subtitle").textContent = (isFileMode() && fileSubtitles[state.view]) || titles[state.view][1];
}

function show(view) {
  state.view = view;
  document.querySelectorAll(".view").forEach((node) => node.classList.add("hidden"));
  document.querySelectorAll(".nav-btn").forEach((node) => node.classList.toggle("active", node.dataset.view === view));
  $(`view-${view}`).classList.remove("hidden");
  $("view-title").textContent = titles[view][0];
  updateSubtitle();
  if (view === "changes") renderChangeContext();
  if (view === "history") loadHistory();
  if (view === "inventory" && state.session.connected && !state.inventory) loadInventory();
}

function selectSource(source) {
  document.querySelectorAll(".source-tab").forEach((tab) => {
    const active = tab.dataset.source === source;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", String(active));
    $(`source-${tab.dataset.source}`).classList.toggle("hidden", !active);
  });
}

function describeContext(context) {
  if (context.device_kind === "panorama") {
    const scope = context.location === "shared" ? "shared" : `device-group ${context.device_group}`;
    return `${scope} · ${context.rulebase}`;
  }
  return `${context.vsys || "vsys1"} · rulebase local`;
}

function renderChangeContext() {
  const node = $("change-context");
  node.classList.toggle("hidden", !isFileMode());
  if (isFileMode()) {
    node.textContent = `Contexto: ${describeContext(currentContext())}. Puedes cambiarlo en Inventario.`;
  }
}

function renderUploadSummary() {
  const body = $("upload-summary-body");
  $("open-inventory").classList.toggle("hidden", !isFileMode());
  if (!isFileMode()) {
    body.textContent = "Todavía no has cargado ningún fichero.";
    return;
  }
  const session = state.session;
  const sys = session.system || {};
  const totals = session.totals || {};
  const scope = session.kind === "panorama"
    ? `shared y ${(session.device_groups || []).length} device-groups`
    : (session.vsys || []).join(", ");
  const details = [
    session.kind === "panorama" ? "Panorama" : "Firewall",
    session.format === "xml" ? "XML" : "comandos set",
    sys.hostname,
    sys["sw-version"] ? `PAN-OS ${sys["sw-version"]}` : "",
    scope,
  ].filter(Boolean).join(" · ");
  const labels = {
    addresses: "Direcciones",
    address_groups: "Grupos de direcciones",
    services: "Servicios",
    service_groups: "Grupos de servicios",
    security_rules: "Reglas de seguridad",
    nat_rules: "Reglas NAT",
  };
  body.innerHTML = `
    <strong>${esc(session.filename)}</strong>
    <div>${esc(details)}</div>
    <div class="totals">${Object.entries(labels)
      .map(([key, label]) => `<div><strong>${esc(totals[key] || 0)}</strong><span>${label}</span></div>`)
      .join("")}</div>
    ${(session.notices || []).map((notice) => `<p class="warning">${esc(notice)}</p>`).join("")}
  `;
}

function deviceIdentity(session) {
  const sys = session.system || {};
  return [
    sys.hostname,
    sys.model,
    sys.serial ? `serial ${sys.serial}` : "",
    sys["sw-version"] ? `PAN-OS ${sys["sw-version"]}` : "",
  ].filter(Boolean).join(" · ");
}

function isMockSession() {
  return Boolean(state.session.connected && state.session.mock);
}

function renderConnectionBanners() {
  const mock = isMockSession() || Boolean(state.health && state.health.mock_ssh && !isFileMode() && state.session.connected);
  $("mock-banner").classList.toggle("hidden", !isMockSession());
  $("connect-mock-warning").classList.toggle("hidden", !isMockSession());
  const info = $("connect-device-info");
  if (state.session.connected && !isFileMode()) {
    info.textContent = deviceIdentity(state.session);
    info.classList.toggle("hidden", !info.textContent);
  } else {
    info.textContent = "";
    info.classList.add("hidden");
  }
  if (state.health) {
    $("mode-pill").textContent = isFileMode()
      ? "Modo fichero · solo lectura"
      : (state.health.mock_ssh || isMockSession())
        ? "Modo simulado"
        : "SSH real";
  }
  void mock;
}

function setSessionLabel() {
  const fileMode = isFileMode();
  $("disconnect-btn").textContent = fileMode ? "Cerrar fichero" : "Desconectar";
  $("refresh-inventory").textContent = fileMode ? "Cargar contexto" : "Leer del equipo";
  renderConnectionBanners();
  updateSubtitle();
  renderUploadSummary();
  if (!state.session.connected) {
    $("session-label").textContent = "Sin configuración cargada";
    return;
  }
  const sys = state.session.system || {};
  if (fileMode) {
    $("session-label").textContent = [state.session.filename, state.session.kind, sys.hostname].filter(Boolean).join(" · ");
    return;
  }
  $("session-label").textContent = deviceIdentity(state.session) || `${state.session.device_name || state.session.host} · ${state.session.kind}`;
}

function resetWorkspace() {
  state.inventoryRequest += 1;
  state.inventory = null;
  state.job = null;
  state.exportData = null;
  $("inventory-search").value = "";
  $("system-box").textContent = EMPTY_INVENTORY;
  $("system-box").classList.remove("error");
  $("inventory-error").classList.add("hidden");
  $("inventory-error").textContent = "";
  $("export-panel").classList.add("hidden");
  $("export-preview").textContent = "";
  $("export-warnings").innerHTML = "";
  $("draft-banner").classList.add("hidden");
  $("draft-banner").textContent = "";
  $("undo-draft").disabled = true;
  state.pendingEdits = {};
  state.exportStale = false;
  [
    "table-addresses", "table-services", "table-security", "table-nat",
    "table-zones", "table-interfaces", "table-virtual-routers", "table-static-routes",
    "table-bgp", "table-ospf", "table-ipsec", "table-ike", "table-tunnel-ifaces",
    "table-profiles", "table-sdwan",
  ].forEach((id) => {
    $(id).innerHTML = "";
  });
  renderReview();
}

function fillDeviceSelects() {
  const options = state.devices
    .map((device) => `<option value="${esc(device.id)}">${esc(device.name)} (${esc(device.host)})</option>`)
    .join("");
  $("connect-device").innerHTML = options || `<option value="">No hay perfiles</option>`;
  $("device-list").innerHTML = state.devices
    .map(
      (device) => `
      <div class="row">
        <div>
          <strong>${esc(device.name)}</strong>
          <div class="muted">${esc(device.kind)} · ${esc(device.username)}@${esc(device.host)}:${esc(device.port)}</div>
        </div>
        <button class="ghost" data-delete="${esc(device.id)}" type="button">Borrar</button>
      </div>`
    )
    .join("") || `<p class="muted">Todavía no hay perfiles guardados.</p>`;
}

function fillContextSelects() {
  const session = state.session;
  const select = $("inventory-context");
  if (!session.connected) {
    select.innerHTML = `<option value="">Sin conexión</option>`;
    $("inventory-template-wrap").classList.add("hidden");
    return;
  }
  const templateWrap = $("inventory-template-wrap");
  const templateSelect = $("inventory-template");
  if (session.kind === "panorama") {
    const groups = (session.device_groups || []).map((name) => `<option value="dg:${esc(name)}">Device-group ${esc(name)}</option>`);
    select.innerHTML = [`<option value="shared">Shared</option>`, ...groups].join("");
    $("inventory-rulebase").disabled = false;
    $("inventory-rulebase").querySelector('option[value="rulebase"]').hidden = isFileMode();
    if (isFileMode()) {
      $("inventory-rulebase").value = "pre-rulebase";
      if (session.default_scope) select.value = session.default_scope;
    }
    const templates = session.templates || [];
    templateWrap.classList.toggle("hidden", !templates.length);
    templateSelect.innerHTML = templates.map((name) => `<option value="${esc(name)}">${esc(name)}</option>`).join("")
      || `<option value="">Sin templates</option>`;
    if (session.default_template) templateSelect.value = session.default_template;
    snapshotContext();
  } else {
    const vsys = session.vsys && session.vsys.length ? session.vsys : ["vsys1"];
    select.innerHTML = vsys.map((name) => `<option value="vsys:${esc(name)}">${esc(name)}</option>`).join("");
    $("inventory-rulebase").querySelector('option[value="rulebase"]').hidden = false;
    $("inventory-rulebase").value = "rulebase";
    $("inventory-rulebase").disabled = true;
    templateWrap.classList.add("hidden");
    templateSelect.innerHTML = "";
    snapshotContext();
  }
}

function currentContext() {
  const session = state.session;
  const raw = $("inventory-context").value;
  const context = {
    device_kind: session.kind || "firewall",
    vsys: null,
    multi_vsys: Boolean(session.multi_vsys),
    location: "local",
    device_group: null,
    rulebase: $("inventory-rulebase").value || "rulebase",
    template: $("inventory-template").value || null,
  };
  if (session.kind === "panorama") {
    if (raw === "shared") {
      context.location = "shared";
    } else if (raw.startsWith("dg:")) {
      context.location = "device-group";
      context.device_group = raw.slice(3);
    }
    if (context.rulebase === "rulebase") context.rulebase = "pre-rulebase";
  } else if (raw.startsWith("vsys:")) {
    context.vsys = raw.slice(5);
  }
  return context;
}

function matches(text, query) {
  return !query || String(text).toLowerCase().includes(query);
}

function draftState() {
  return (state.inventory && state.inventory.draft) || {
    selected: {}, modified: [], updated_by: {}, notice: "", dirty: false, warnings: [], can_undo: false,
  };
}

function draftDirty() {
  return Boolean(state.inventory && state.inventory.draft && state.inventory.draft.dirty);
}

function itemSelected(id) {
  const selected = draftState().selected || {};
  return selected[id] !== false;
}

function itemModified(id) {
  return (draftState().modified || []).includes(id);
}

function itemUpdatedBy(id) {
  return (draftState().updated_by || {})[id] || "";
}

function selectCell(id) {
  return `<input type="checkbox" data-select-id="${esc(id)}" ${itemSelected(id) ? "checked" : ""} aria-label="Incluir en el export SET" />`;
}

function modifiedMark(id) {
  if (itemModified(id)) return `<span class="modified-pill">Modificado</span>`;
  const by = itemUpdatedBy(id);
  return by ? `<span class="modified-pill updated-pill">Actualizado por ${esc(by)}</span>` : "";
}

function rowClass(id) {
  return `${itemSelected(id) ? "" : "excluded"} ${itemModified(id) || itemUpdatedBy(id) ? "modified" : ""}`.trim();
}

function pendingKey(input) {
  if (input.dataset.editName) return `name:${input.dataset.editName}:${input.dataset.original}`;
  if (input.dataset.editValue) return `value:address:${input.dataset.editValue}`;
  if (input.dataset.editMembers) return `members:${input.dataset.editMembers}:${input.dataset.original}`;
  if (input.dataset.editInterfaces) return `interfaces:zone:${input.dataset.editInterfaces}`;
  return "";
}

function rememberPendingFromDom() {
  document.querySelectorAll("#view-inventory .edit-input").forEach((input) => {
    const key = pendingKey(input);
    if (!key) return;
    if (input.value !== input.defaultValue) state.pendingEdits[key] = input.value;
    else delete state.pendingEdits[key];
  });
}

function restorePending() {
  document.querySelectorAll("#view-inventory .edit-input").forEach((input) => {
    const key = pendingKey(input);
    if (key && Object.prototype.hasOwnProperty.call(state.pendingEdits, key)) {
      input.value = state.pendingEdits[key];
    }
  });
}

function clearPendingFor(kind, name) {
  Object.keys(state.pendingEdits).forEach((key) => {
    if (key.endsWith(`:${kind}:${name}`) || key.endsWith(`:${name}`) && key.includes(`:${kind}:`)) {
      delete state.pendingEdits[key];
    }
  });
  delete state.pendingEdits[`name:${kind}:${name}`];
  delete state.pendingEdits[`value:address:${name}`];
  delete state.pendingEdits[`members:${kind}:${name}`];
  delete state.pendingEdits[`interfaces:zone:${name}`];
}

function confirmDiscardDraft(action) {
  return confirm(
    `Hay un borrador local con ediciones o cambios de selección. ${action} lo descarta sin escribir en el equipo. ¿Continuar?`
  );
}

function snapshotContext() {
  state.lastContext = {
    context: $("inventory-context").value,
    rulebase: $("inventory-rulebase").value,
    template: $("inventory-template").value,
  };
}

function restoreContextSnapshot() {
  $("inventory-context").value = state.lastContext.context;
  $("inventory-rulebase").value = state.lastContext.rulebase;
  $("inventory-template").value = state.lastContext.template;
}

function invalidateExport() {
  if (!state.exportData) return;
  state.exportStale = true;
  renderExport();
}

function clearExport() {
  state.exportData = null;
  state.exportStale = false;
  renderExport();
}

function renderDraftBanner() {
  const draft = draftState();
  const banner = $("draft-banner");
  if (!state.inventory) {
    banner.classList.add("hidden");
    banner.textContent = "";
    $("undo-draft").disabled = true;
    return;
  }
  const parts = [
    "Borrador local de la sesión: los cambios no se escriben en el firewall, Panorama ni el fichero original.",
    "Por defecto todo lo reconocido está seleccionado para el export SET.",
  ];
  if (draft.notice) parts.unshift(draft.notice);
  if ((draft.modified || []).length) parts.push(`Elementos modificados: ${draft.modified.length}.`);
  const updated = Object.keys(draft.updated_by || {}).length;
  if (updated) parts.push(`Dependencias marcadas: ${updated}.`);
  if ((draft.deselected || []).length) parts.push(`Elementos fuera del export: ${draft.deselected.length}.`);
  banner.textContent = parts.join(" ");
  banner.classList.remove("hidden");
  $("undo-draft").disabled = !draft.can_undo;
}

function renderTable(rows, columns) {
  if (!rows.length) return `<p class="muted">Sin datos.</p>`;
  const head = columns.map((col) => `<th>${col.label}</th>`).join("");
  const body = rows
    .map((row) => {
      const id = row._id || "";
      return `<tr class="${rowClass(id)}">${columns.map((col) => `<td>${col.html ? col.html(row) : esc(col.value(row))}</td>`).join("")}</tr>`;
    })
    .join("");
  return `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

function editNameCell(kind, name) {
  return `<input class="edit-input" data-edit-name="${esc(kind)}" data-original="${esc(name)}" value="${esc(name)}" />${modifiedMark(`${kind}:${name}`)}`;
}

function saveButton(kind, name) {
  return `<button class="secondary save-edit" type="button" data-save-kind="${esc(kind)}" data-save-name="${esc(name)}">Guardar</button>`;
}

function renderInventory(options = {}) {
  const inventory = state.inventory;
  if (!inventory) return;
  if (options.preservePending !== false) rememberPendingFromDom();
  const query = $("inventory-search").value.trim().toLowerCase();
  const sys = inventory.system || {};
  const zones = esc((inventory.zones || []).join(", ") || "n/d");
  if (inventory.source === "file") {
    const parts = [
      inventory.kind === "panorama" ? "Panorama" : "Firewall",
      sys["sw-version"] ? `PAN-OS ${sys["sw-version"]}` : "",
      describeContext({ ...inventory.context, device_kind: inventory.kind }),
      inventory.context && inventory.context.template ? `template ${inventory.context.template}` : "",
    ].filter(Boolean).join(" · ");
    $("system-box").innerHTML = `<div><strong>${esc(sys.hostname || state.session.filename || "fichero")}</strong> · ${esc(parts)} · zonas ${zones}</div>`;
  } else {
    $("system-box").innerHTML = `
    <strong>${esc(sys.hostname || "equipo")}</strong>
    · ${esc(sys.model || inventory.kind)}
    · PAN-OS ${esc(sys["sw-version"] || "?")}
    · serial ${esc(sys.serial || "?")}
    · running-config SSH
    · zonas ${zones}
  `;
  }

  renderDraftBanner();

  const addresses = Object.values(inventory.addresses || {}).filter((item) =>
    matches(`${item.name} ${item.value || ""} ${item.type || ""}`, query)
  ).map((item) => ({ ...item, _id: `address:${item.name}` }));
  $("table-addresses").innerHTML = renderTable(addresses, [
    { label: "Exportar", html: (row) => selectCell(row._id) },
    { label: "Nombre", html: (row) => editNameCell("address", row.name) },
    { label: "Tipo", value: (row) => row.type || "" },
    { label: "Valor", html: (row) => `<input class="edit-input" data-edit-value="${esc(row.name)}" value="${esc(row.value || "")}" />` },
    { label: "", html: (row) => saveButton("address", row.name) },
  ]);

  const extras = [
    ...Object.values(inventory.address_groups || {}).map((item) => ({ ...item, kind: "address-group", detail: (item.static || []).join(", ") || [].concat(item.dynamic || []).join(" "), _id: `address-group:${item.name}` })),
    ...Object.values(inventory.services || {}).map((item) => ({ ...item, kind: "service", detail: `${item.protocol || ""}/${item.port || ""}`, _id: `service:${item.name}` })),
    ...Object.values(inventory.service_groups || {}).map((item) => ({ ...item, kind: "service-group", detail: (item.members || []).join(", "), _id: `service-group:${item.name}` })),
  ].filter((item) => matches(`${item.name} ${item.kind} ${item.detail}`, query));
  $("table-services").innerHTML = renderTable(extras, [
    { label: "Exportar", html: (row) => `<input type="checkbox" data-select-id="${esc(row._id)}" ${itemSelected(row._id) ? "checked" : ""} aria-label="Incluir en el export SET" />` },
    { label: "Nombre", html: (row) => editNameCell(row.kind, row.name) },
    { label: "Tipo", value: (row) => row.kind },
    { label: "Detalle", html: (row) => row.kind === "service"
      ? esc(row.detail)
      : `<input class="edit-input" data-edit-members="${esc(row.kind)}" data-original="${esc(row.name)}" value="${esc(row.detail)}" />` },
    { label: "", html: (row) => saveButton(row.kind, row.name) },
  ]);

  const security = Object.values(inventory.security_rules || {}).filter((item) =>
    matches(JSON.stringify(item), query)
  ).map((item) => ({ ...item, _id: `security-rule:${item.name}` }));
  $("table-security").innerHTML = renderTable(security, [
    { label: "Exportar", html: (row) => `<input type="checkbox" data-select-id="${esc(row._id)}" ${itemSelected(row._id) ? "checked" : ""} aria-label="Incluir en el export SET" />` },
    { label: "Regla", html: (row) => `${esc(row.name)}${modifiedMark(row._id)}` },
    { label: "From", value: (row) => (row.from || []).join(", ") },
    { label: "To", value: (row) => (row.to || []).join(", ") },
    { label: "Source", value: (row) => (row.source || []).join(", ") },
    { label: "Destination", value: (row) => (row.destination || []).join(", ") },
    { label: "App / Service", value: (row) => `${(row.application || []).join(", ")} / ${(row.service || []).join(", ")}` },
    { label: "Action", value: (row) => row.action || "" },
  ]);

  const nat = Object.values(inventory.nat_rules || {}).filter((item) => matches(JSON.stringify(item), query))
    .map((item) => ({ ...item, _id: `nat-rule:${item.name}` }));
  $("table-nat").innerHTML = renderTable(nat, [
    { label: "Exportar", html: (row) => `<input type="checkbox" data-select-id="${esc(row._id)}" ${itemSelected(row._id) ? "checked" : ""} aria-label="Incluir en el export SET" />` },
    { label: "Regla", html: (row) => `${esc(row.name)}${modifiedMark(row._id)}` },
    { label: "From", value: (row) => (row.from || []).join(", ") },
    { label: "To", value: (row) => (row.to || []).join(", ") },
    { label: "Destination", value: (row) => (row.destination || []).join(", ") },
    { label: "Traducción", value: (row) => row["source-translation"] || row["destination-translation"] || "" },
  ]);

  const join = (value) => (Array.isArray(value) ? value.join(", ") : value || "");
  const zoneRows = Object.values(inventory.zone_details || {}).filter((item) =>
    matches(`${item.name} ${item.type || ""} ${join(item.interfaces)} ${item.zone_protection_profile || ""} ${item.log_setting || ""} ${item.user_id || ""}`, query)
  ).map((item) => ({ ...item, _id: `zone:${item.name}` }));
  $("table-zones").innerHTML = renderTable(zoneRows, [
    { label: "Exportar", html: (row) => `<input type="checkbox" data-select-id="${esc(row._id)}" ${itemSelected(row._id) ? "checked" : ""} aria-label="Incluir en el export SET" />` },
    { label: "Zona", html: (row) => editNameCell("zone", row.name) },
    { label: "Tipo", value: (row) => row.type || "" },
    { label: "Interfaces", html: (row) => `<input class="edit-input" data-edit-interfaces="${esc(row.name)}" value="${esc(join(row.interfaces))}" />` },
    { label: "Protección", value: (row) => row.zone_protection_profile || "" },
    { label: "Log", value: (row) => row.log_setting || "" },
    { label: "User-ID", value: (row) => row.user_id || "" },
    { label: "", html: (row) => saveButton("zone", row.name) },
  ]);

  const interfaces = Object.values(inventory.interfaces || {}).filter((item) =>
    matches(`${item.name} ${item.kind || ""} ${item.mode || ""} ${join(item.ip)} ${item.zone || ""} ${item.virtual_router || ""} ${item.comment || ""} ${item.aggregate || ""} ${join(item.members)}`, query)
  ).map((item) => ({ ...item, _id: `interface:${item.name}` }));
  $("table-interfaces").innerHTML = renderTable(interfaces, [
    { label: "Exportar", html: (row) => `<input type="checkbox" data-select-id="${esc(row._id)}" ${itemSelected(row._id) ? "checked" : ""} aria-label="Incluir en el export SET" />` },
    { label: "Interfaz", html: (row) => editNameCell("interface", row.name) },
    { label: "Tipo", value: (row) => row.kind || "" },
    { label: "Modo", value: (row) => row.mode || "" },
    { label: "IP", value: (row) => join(row.ip) },
    { label: "Zona", value: (row) => row.zone || "" },
    { label: "Virtual router", value: (row) => row.virtual_router || "" },
    { label: "Perfil mgmt", value: (row) => row.management_profile || "" },
    { label: "MTU", value: (row) => row.mtu || "" },
    { label: "Enlace", value: (row) => [row.link_speed, row.link_duplex, row.link_state].filter(Boolean).join(" / ") },
    { label: "Agregado", value: (row) => row.aggregate || join(row.members) },
    { label: "Comentario", value: (row) => row.comment || "" },
    { label: "", html: (row) => saveButton("interface", row.name) },
  ]);

  const routers = Object.values(inventory.virtual_routers || {}).filter((item) =>
    matches(`${item.name} ${join(item.interfaces)} ${(item.bgp && item.bgp.router_id) || ""} ${(item.ospf && item.ospf.router_id) || ""}`, query)
  ).map((item) => ({ ...item, _id: `virtual-router:${item.name}` }));
  $("table-virtual-routers").innerHTML = renderTable(routers, [
    { label: "Exportar", html: (row) => `<input type="checkbox" data-select-id="${esc(row._id)}" ${itemSelected(row._id) ? "checked" : ""} aria-label="Incluir en el export SET" />` },
    { label: "Virtual router", html: (row) => `${esc(row.name)}${modifiedMark(row._id)}` },
    { label: "Interfaces", value: (row) => join(row.interfaces) },
    { label: "BGP router-id / AS", value: (row) => row.bgp ? `${row.bgp.router_id || ""} / ${row.bgp.local_as || ""}` : "" },
    { label: "OSPF router-id", value: (row) => (row.ospf && row.ospf.router_id) || "" },
  ]);

  const routes = Object.values(inventory.static_routes || {}).filter((item) =>
    matches(`${item.name} ${item.virtual_router || ""} ${item.destination || ""} ${item.nexthop || ""} ${item.interface || ""}`, query)
  ).map((item) => ({ ...item, _id: `static-route:${item.virtual_router || ""}:${item.name}` }));
  $("table-static-routes").innerHTML = renderTable(routes, [
    { label: "Exportar", html: (row) => `<input type="checkbox" data-select-id="${esc(row._id)}" ${itemSelected(row._id) ? "checked" : ""} aria-label="Incluir en el export SET" />` },
    { label: "Ruta", html: (row) => `${esc(row.name)}${modifiedMark(row._id)}` },
    { label: "VR", value: (row) => row.virtual_router || "" },
    { label: "Destino", value: (row) => row.destination || "" },
    { label: "Next hop", value: (row) => [row.nexthop_type, row.nexthop].filter(Boolean).join(" ") },
    { label: "Interfaz", value: (row) => row.interface || "" },
    { label: "Métrica", value: (row) => row.metric || "" },
    { label: "Distancia", value: (row) => row.admin_dist || "" },
    { label: "Activa", value: (row) => row.enabled || "" },
  ]);

  const bgp = Object.values(inventory.bgp_peers || {}).filter((item) =>
    matches(`${item.name} ${item.peer_address || ""} ${item.remote_as || ""} ${item.virtual_router || ""} ${item.local_interface || ""}`, query)
  ).map((item) => ({ ...item, _id: `bgp:${item.virtual_router || ""}:${item.name}` }));
  $("table-bgp").innerHTML = renderTable(bgp, [
    { label: "Exportar", html: (row) => `<input type="checkbox" data-select-id="${esc(row._id)}" ${itemSelected(row._id) ? "checked" : ""} aria-label="Incluir en el export SET" />` },
    { label: "Peer", html: (row) => `${esc(row.name)}${modifiedMark(row._id)}` },
    { label: "VR", value: (row) => row.virtual_router || "" },
    { label: "Dirección", value: (row) => row.peer_address || "" },
    { label: "Interfaz local", value: (row) => row.local_interface || "" },
    { label: "AS remoto", value: (row) => row.remote_as || "" },
    { label: "Grupo", value: (row) => row.peer_group || "" },
  ]);

  const ospf = Object.values(inventory.ospf_areas || {}).filter((item) =>
    matches(`${item.name} ${item.virtual_router || ""} ${join(item.interfaces)}`, query)
  ).map((item) => ({ ...item, _id: `ospf:${item.virtual_router || ""}:${item.name}` }));
  $("table-ospf").innerHTML = renderTable(ospf, [
    { label: "Exportar", html: (row) => `<input type="checkbox" data-select-id="${esc(row._id)}" ${itemSelected(row._id) ? "checked" : ""} aria-label="Incluir en el export SET" />` },
    { label: "Área", value: (row) => row.name },
    { label: "VR", value: (row) => row.virtual_router || "" },
    { label: "Interfaces", value: (row) => join(row.interfaces) },
  ]);

  const ipsec = Object.values(inventory.ipsec_tunnels || {}).filter((item) =>
    matches(JSON.stringify(item), query)
  ).map((item) => ({ ...item, _id: `ipsec:${item.name}` }));
  $("table-ipsec").innerHTML = renderTable(ipsec, [
    { label: "Exportar", html: (row) => `<input type="checkbox" data-select-id="${esc(row._id)}" ${itemSelected(row._id) ? "checked" : ""} aria-label="Incluir en el export SET" />` },
    { label: "Túnel", html: (row) => `${esc(row.name)}${modifiedMark(row._id)}` },
    { label: "Interfaz", value: (row) => row.tunnel_interface || "" },
    { label: "Gateway IKE", value: (row) => row.ike_gateway || "" },
    { label: "Perfil crypto", value: (row) => row.crypto_profile || "" },
    { label: "Proxy IDs", value: (row) => Object.values(row.proxy_ids || {}).map((proxy) => `${proxy.name}: ${proxy.local || ""} → ${proxy.remote || ""}`).join("; ") },
    { label: "Monitor", value: (row) => [row.tunnel_monitor, row.tunnel_monitor_dest, row.tunnel_monitor_profile].filter(Boolean).join(" / ") },
  ]);

  const ike = Object.values(inventory.ike_gateways || {}).filter((item) =>
    matches(`${item.name} ${item.peer_address || ""} ${item.local_interface || ""} ${item.auth_type || ""}`, query)
  ).map((item) => ({ ...item, _id: `ike:${item.name}` }));
  $("table-ike").innerHTML = renderTable(ike, [
    { label: "Exportar", html: (row) => `<input type="checkbox" data-select-id="${esc(row._id)}" ${itemSelected(row._id) ? "checked" : ""} aria-label="Incluir en el export SET" />` },
    { label: "Gateway", html: (row) => `${esc(row.name)}${modifiedMark(row._id)}` },
    { label: "Peer", value: (row) => row.peer_address || "" },
    { label: "Interfaz local", value: (row) => row.local_interface || "" },
    { label: "IP local", value: (row) => row.local_ip || "" },
    { label: "Crypto IKE", value: (row) => row.ike_crypto_profile || "" },
    { label: "Autenticación", value: (row) => row.auth_type || "" },
  ]);

  const tunnelIfaces = Object.values(inventory.tunnel_interfaces || {}).filter((item) =>
    matches(`${item.name} ${join(item.ip)} ${item.zone || ""} ${item.comment || ""}`, query)
  ).map((item) => ({ ...item, _id: `interface:${item.name}` }));
  $("table-tunnel-ifaces").innerHTML = renderTable(tunnelIfaces, [
    { label: "Exportar", html: (row) => `<input type="checkbox" data-select-id="${esc(row._id)}" ${itemSelected(row._id) ? "checked" : ""} aria-label="Incluir en el export SET" />` },
    { label: "Interfaz", html: (row) => editNameCell("interface", row.name) },
    { label: "IP", value: (row) => join(row.ip) },
    { label: "Zona", value: (row) => row.zone || "" },
    { label: "VR", value: (row) => row.virtual_router || "" },
    { label: "Comentario", value: (row) => row.comment || "" },
    { label: "", html: (row) => saveButton("interface", row.name) },
  ]);

  const profiles = [
    ...Object.values(inventory.interface_mgmt_profiles || {}).map((item) => ({ ...item, kind: "interface-management", detail: join(item.services), _id: `profile:interface-management:${item.name}` })),
    ...Object.values(inventory.zone_protection_profiles || {}).map((item) => ({ ...item, kind: "zone-protection", detail: join(item.flood), _id: `profile:zone-protection:${item.name}` })),
    ...Object.values(inventory.monitor_profiles || {}).map((item) => ({ ...item, kind: "monitor", detail: [item.interval, item.threshold, item.action].filter(Boolean).join(" / "), _id: `profile:monitor:${item.name}` })),
    ...Object.values(inventory.ike_crypto_profiles || {}).map((item) => ({ ...item, kind: "ike-crypto", detail: `${join(item.encryption)} ${join(item.hash)} ${join(item.dh_group)}`.trim(), _id: `profile:ike-crypto:${item.name}` })),
    ...Object.values(inventory.ipsec_crypto_profiles || {}).map((item) => ({ ...item, kind: "ipsec-crypto", detail: `${join(item.encryption)} ${join(item.authentication)} ${join(item.dh_group)}`.trim(), _id: `profile:ipsec-crypto:${item.name}` })),
    ...Object.values(inventory.sdwan_path_quality_profiles || {}).map((item) => ({ ...item, kind: "sdwan-path-quality", detail: join(item.summary), _id: `profile:sdwan-path-quality:${item.name}` })),
    ...Object.values(inventory.sdwan_traffic_distribution_profiles || {}).map((item) => ({ ...item, kind: "sdwan-traffic-distribution", detail: join(item.summary), _id: `profile:sdwan-traffic-distribution:${item.name}` })),
    ...Object.values(inventory.sdwan_saas_quality_profiles || {}).map((item) => ({ ...item, kind: "sdwan-saas-quality", detail: join(item.summary), _id: `profile:sdwan-saas-quality:${item.name}` })),
    ...Object.values(inventory.sdwan_error_correction_profiles || {}).map((item) => ({ ...item, kind: "sdwan-error-correction", detail: join(item.summary), _id: `profile:sdwan-error-correction:${item.name}` })),
  ].filter((item) => matches(`${item.name} ${item.kind} ${item.detail}`, query));
  $("table-profiles").innerHTML = renderTable(profiles, [
    { label: "Exportar", html: (row) => `<input type="checkbox" data-select-id="${esc(row._id)}" ${itemSelected(row._id) ? "checked" : ""} aria-label="Incluir en el export SET" />` },
    { label: "Perfil", value: (row) => row.name },
    { label: "Tipo", value: (row) => row.kind },
    { label: "Detalle", value: (row) => row.detail },
  ]);

  const sdwan = [
    ...Object.values(inventory.sdwan_interfaces || {}).map((item) => ({ ...item, _id: `sdwan:${item.name}` })),
    ...Object.values(inventory.sdwan_interface_profiles || {}).map((item) => ({
      name: item.name, profile: item.name, link_tag: item.link_tag, link_type: item.link_type,
      upload: item.upload, download: item.download, enable: "perfil", _id: `sdwan-profile:${item.name}`,
    })),
  ].filter((item) => matches(`${item.name} ${item.profile || ""} ${item.link_tag || ""} ${item.link_type || ""}`, query));
  $("table-sdwan").innerHTML = renderTable(sdwan, [
    { label: "Exportar", html: (row) => `<input type="checkbox" data-select-id="${esc(row._id)}" ${itemSelected(row._id) ? "checked" : ""} aria-label="Incluir en el export SET" />` },
    { label: "Nombre", value: (row) => row.name },
    { label: "Perfil", value: (row) => row.profile || "" },
    { label: "Link tag", value: (row) => row.link_tag || "" },
    { label: "Link type", value: (row) => row.link_type || "" },
    { label: "Subida", value: (row) => row.upload || "" },
    { label: "Bajada", value: (row) => row.download || "" },
  ]);
  restorePending();
}

function payloadFields(kind, action) {
  if (action === "delete") return "";
  const fields = {
    address: `
      <label>Tipo
        <select name="type">
          <option value="ip-netmask">ip-netmask</option>
          <option value="ip-range">ip-range</option>
          <option value="fqdn">fqdn</option>
        </select>
      </label>
      <label>Valor <input name="value" placeholder="10.0.0.10/32" /></label>
      <label>Descripción <input name="description" /></label>
    `,
    "address-group": `
      <label>Miembros (static) <input name="members" placeholder="WEB-01, WEB-02" /></label>
      <label>Descripción <input name="description" /></label>
    `,
    service: `
      <label>Protocolo
        <select name="protocol"><option value="tcp">tcp</option><option value="udp">udp</option></select>
      </label>
      <label>Puerto <input name="port" placeholder="443" /></label>
    `,
    "service-group": `
      <label>Miembros <input name="members" placeholder="SVC-HTTPS, SVC-DNS" /></label>
    `,
    "security-rule": `
      <label>From <input name="from" value="trust" /></label>
      <label>To <input name="to" value="untrust" /></label>
      <label>Source <input name="source" value="any" /></label>
      <label>Destination <input name="destination" value="any" /></label>
      <label>Application <input name="application" value="any" /></label>
      <label>Service <input name="service" value="application-default" /></label>
      <label>Action
        <select name="rule_action">
          <option value="allow">allow</option>
          <option value="deny">deny</option>
          <option value="drop">drop</option>
        </select>
      </label>
      <label>Log end
        <select name="log_end"><option value="yes">yes</option><option value="no">no</option></select>
      </label>
    `,
    "nat-rule": `
      <label>From <input name="from" value="trust" /></label>
      <label>To <input name="to" value="untrust" /></label>
      <label>Source <input name="source" value="any" /></label>
      <label>Destination <input name="destination" value="any" /></label>
      <label>Service <input name="service" value="any" /></label>
      <label>Source translation <input name="source_translation" placeholder="dynamic-ip-and-port interface-address interface ethernet1/1" /></label>
      <label>Destination translation <input name="destination_translation" placeholder="translated-address 10.0.0.20" /></label>
    `,
  };
  return fields[kind] || "";
}

function refreshPayloadFields() {
  const form = $("change-form");
  $("payload-fields").innerHTML = payloadFields(form.object_kind.value, form.action.value);
}

function csv(value) {
  return String(value || "")
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function buildPayload(form) {
  const kind = form.object_kind.value;
  if (form.action.value === "delete") return {};
  if (kind === "address") {
    return { type: form.type.value, value: form.value.value, description: form.description.value };
  }
  if (kind === "address-group") {
    return { static: csv(form.members.value), description: form.description.value };
  }
  if (kind === "service") {
    return { protocol: form.protocol.value, port: form.port.value };
  }
  if (kind === "service-group") {
    return { members: csv(form.members.value) };
  }
  if (kind === "security-rule") {
    return {
      from: csv(form.from.value),
      to: csv(form.to.value),
      source: csv(form.source.value),
      destination: csv(form.destination.value),
      application: csv(form.application.value),
      service: csv(form.service.value),
      action: form.rule_action.value,
      "log-end": form.log_end.value,
    };
  }
  return {
    from: csv(form.from.value),
    to: csv(form.to.value),
    source: csv(form.source.value),
    destination: csv(form.destination.value),
    service: form.service.value,
    source_translation: form.source_translation.value,
    destination_translation: form.destination_translation.value,
  };
}

function renderReview() {
  if (!state.job) {
    $("review-empty").classList.remove("hidden");
    $("review-box").classList.add("hidden");
    return;
  }
  $("review-empty").classList.add("hidden");
  $("review-box").classList.remove("hidden");
  $("cli-preview").textContent = (state.job.commands || []).join("\n");
  $("warning-list").innerHTML = (state.job.warnings || [])
    .map((item) => `<p class="warning">${esc(item)}</p>`)
    .join("") || `<p class="ok">Sin avisos.</p>`;
  const readOnly = Boolean(state.job.read_only) || isFileMode();
  $("readonly-note").classList.toggle("hidden", !readOnly);
  $("actions-note").classList.toggle("hidden", readOnly);
  $("copy-cli").classList.toggle("hidden", !readOnly);
  $("copy-cli").textContent = "Copiar CLI";
  $("review-status").textContent = readOnly ? "Estado: solo CLI, sin aplicar" : `Estado: ${state.job.status}`;
  $("apply-btn").disabled = readOnly || !["preview", "failed"].includes(state.job.status);
  $("commit-btn").disabled = readOnly || state.job.status !== "applied";
  $("push-btn").disabled = readOnly || !(state.job.status === "committed" && state.session.kind === "panorama");
}

async function loadDevices() {
  state.devices = await api("/api/devices");
  fillDeviceSelects();
}

async function loadHistory() {
  const jobs = await api("/api/history");
  $("history-list").innerHTML = jobs
    .map(
      (job) => `
      <div class="row">
        <div>
          <strong>${job.read_only ? "" : `#${esc(job.id)} `}${esc(job.action)} ${esc(job.object_kind)} ${esc(job.object_name)}</strong>
          <div class="muted">${esc(job.device_name || job.host || "")} · ${job.read_only ? "solo CLI (fichero)" : esc(job.status)} · ${esc(job.created_at)}</div>
        </div>
      </div>`
    )
    .join("") || `<p class="muted">Aún no hay operaciones.</p>`;
}

async function boot() {
  state.health = await api("/api/health");
  $("mode-pill").textContent = state.health.mock_ssh ? "Modo simulado" : "SSH real";
  if (state.health.max_upload_bytes) {
    $("upload-limit").textContent = `Máximo ${Math.round(state.health.max_upload_bytes / 1048576)} MB.`;
  }
  if (state.health.auth_required) {
    try {
      await api("/api/devices");
    } catch {
      $("login-screen").classList.remove("hidden");
      return;
    }
  } else {
    await api("/api/login", { method: "POST", body: JSON.stringify({ password: "" }) });
  }
  $("app-shell").classList.remove("hidden");
  await loadDevices();
  try {
    state.session = await api("/api/session/status");
  } catch {
    state.session = { connected: false };
  }
  setSessionLabel();
  fillContextSelects();
  refreshPayloadFields();
  if (isFileMode()) {
    selectSource("file");
    await loadInventory();
  }
}

document.querySelectorAll(".nav-btn").forEach((button) => {
  button.addEventListener("click", () => show(button.dataset.view));
});

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("login-error").textContent = "";
  try {
    await api("/api/login", { method: "POST", body: JSON.stringify({ password: $("app-password").value }) });
    $("login-screen").classList.add("hidden");
    await boot();
  } catch (error) {
    $("login-error").textContent = error.message;
  }
});

$("device-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target;
  await api("/api/devices", {
    method: "POST",
    body: JSON.stringify({
      name: form.name.value,
      host: form.host.value,
      port: Number(form.port.value || 22),
      username: form.username.value,
      kind: form.kind.value,
    }),
  });
  form.reset();
  form.port.value = 22;
  form.username.value = "admin";
  await loadDevices();
});

$("device-list").addEventListener("click", async (event) => {
  const id = event.target.dataset.delete;
  if (!id) return;
  await api(`/api/devices/${id}`, { method: "DELETE" });
  await loadDevices();
});

$("connect-btn").addEventListener("click", async () => {
  if (state.session.connected && draftDirty() && !confirmDiscardDraft("Conectar a otro equipo")) return;
  $("connect-status").textContent = "Conectando...";
  try {
    state.session = await api("/api/session/connect", {
      method: "POST",
      body: JSON.stringify({
        device_id: Number($("connect-device").value),
        password: $("ssh-password").value,
      }),
    });
    state.session.connected = true;
    resetWorkspace();
    setUploadStatus("");
    $("ssh-password").value = "";
    $("connect-status").textContent = `Conectado a ${deviceIdentity(state.session) || state.session.host}. Importando running-config...`;
    setSessionLabel();
    fillContextSelects();
    await loadInventory();
    if (state.inventory) {
      const host = (state.session.system && state.session.system.hostname) || state.session.host;
      $("connect-status").textContent = `Conectado a ${deviceIdentity(state.session) || state.session.host}. Running-config de ${host} importada.`;
    } else {
      const detail = $("inventory-error").textContent || "No se pudo importar la running-config.";
      $("connect-status").textContent = detail;
    }
  } catch (error) {
    $("connect-status").textContent = error.message;
    $("connect-device-info").classList.add("hidden");
    $("connect-mock-warning").classList.add("hidden");
  }
});

$("disconnect-btn").addEventListener("click", async () => {
  if (draftDirty() && !confirmDiscardDraft("Desconectar")) return;
  await api("/api/session/disconnect", { method: "POST", body: "{}" });
  if (isFileMode()) $("upload-form").reset();
  state.session = { connected: false };
  resetWorkspace();
  setUploadStatus("");
  $("connect-status").textContent = "";
  $("connect-device-info").classList.add("hidden");
  $("connect-mock-warning").classList.add("hidden");
  $("mock-banner").classList.add("hidden");
  setSessionLabel();
  fillContextSelects();
});

document.querySelectorAll(".source-tab").forEach((tab) => {
  tab.addEventListener("click", () => selectSource(tab.dataset.source));
});

function setUploadStatus(message, kind = "muted") {
  $("upload-status").className = kind;
  $("upload-status").textContent = message;
}

$("dropzone").addEventListener("dragover", (event) => {
  event.preventDefault();
  $("dropzone").classList.add("dragging");
});
$("dropzone").addEventListener("dragleave", () => $("dropzone").classList.remove("dragging"));
$("dropzone").addEventListener("drop", (event) => {
  event.preventDefault();
  $("dropzone").classList.remove("dragging");
  if (event.dataTransfer.files.length) {
    $("config-file").files = event.dataTransfer.files;
    setUploadStatus("");
  }
});
$("config-file").addEventListener("change", () => setUploadStatus(""));

$("upload-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = $("config-file").files[0];
  if (!file) {
    setUploadStatus("Selecciona un fichero de configuración.", "error");
    return;
  }
  if (!file.size) {
    setUploadStatus("El fichero está vacío", "error");
    return;
  }
  const limit = state.health && state.health.max_upload_bytes;
  if (limit && file.size > limit) {
    setUploadStatus(`El fichero supera el tamaño máximo de ${Math.round(limit / 1048576)} MB`, "error");
    return;
  }
  if (state.session.connected && draftDirty() && !confirmDiscardDraft("Cargar otro origen")) return;
  if (state.session.connected && !isFileMode() && !confirm("Cargar el fichero cerrará la sesión SSH actual. ¿Continuar?")) {
    return;
  }
  $("upload-btn").disabled = true;
  setUploadStatus("Cargando fichero...");
  try {
    state.session = await api("/api/session/upload", {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        "X-Config-Filename": encodeURIComponent(file.name),
        "X-Config-Kind": $("config-kind").value,
      },
      body: file,
    });
    state.session.connected = true;
    resetWorkspace();
    $("connect-status").textContent = "";
    setSessionLabel();
    fillContextSelects();
    setUploadStatus("Configuración cargada.", "ok");
    await loadInventory();
  } catch (error) {
    setUploadStatus(error.message, "error");
  } finally {
    $("upload-btn").disabled = false;
  }
});

$("open-inventory").addEventListener("click", () => show("inventory"));

function contextPayload() {
  const context = currentContext();
  return {
    vsys: context.vsys,
    location: context.location,
    device_group: context.device_group,
    rulebase: context.rulebase,
    template: context.template,
  };
}

async function loadInventory(options = {}) {
  const request = ++state.inventoryRequest;
  const context = currentContext();
  const params = new URLSearchParams({
    location: context.location,
    rulebase: context.rulebase,
  });
  if (context.vsys) params.set("vsys", context.vsys);
  if (context.device_group) params.set("device_group", context.device_group);
  if (context.template) params.set("template", context.template);
  const dirty = draftDirty();
  if (options.reload && dirty && !options.discard) {
    const discard = confirm("Hay un borrador local con ediciones o cambios de selección. ¿Descartarlo y volver a cargar el inventario?");
    if (!discard) return;
    params.set("discard_draft", "true");
  } else if (options.discard) {
    params.set("discard_draft", "true");
  }
  if (options.reload && !options.discard) {
    params.set("reload", "true");
  }
  try {
    const inventory = await api(`/api/inventory?${params.toString()}`);
    if (request !== state.inventoryRequest) return;
    state.inventory = inventory;
    $("inventory-error").classList.add("hidden");
    $("inventory-error").textContent = "";
    $("system-box").classList.remove("error");
    snapshotContext();
    if (options.reload || options.discard) {
      state.pendingEdits = {};
      invalidateExport();
    }
    renderInventory({ preservePending: false });
  } catch (error) {
    if (request !== state.inventoryRequest) return;
    state.inventory = null;
    $("inventory-error").textContent = error.message;
    $("inventory-error").classList.remove("hidden");
    $("system-box").textContent = error.message;
    $("system-box").classList.add("error");
  }
}

async function saveInventoryEdit(kind, name, row) {
  const nameInput = row.querySelector(`[data-edit-name="${kind}"][data-original="${CSS.escape(name)}"]`);
  const payload = { ...contextPayload(), kind, name };
  if (nameInput) payload.new_name = nameInput.value.trim();
  if (kind === "address") {
    const valueInput = row.querySelector(`[data-edit-value="${CSS.escape(name)}"]`);
    if (valueInput) payload.value = valueInput.value.trim();
  }
  if (kind === "address-group" || kind === "service-group") {
    const membersInput = row.querySelector(`[data-edit-members="${kind}"][data-original="${CSS.escape(name)}"]`);
    if (membersInput) payload.members = csv(membersInput.value);
  }
  if (kind === "zone") {
    const ifaceInput = row.querySelector(`[data-edit-interfaces="${CSS.escape(name)}"]`);
    if (ifaceInput) payload.interfaces = csv(ifaceInput.value);
  }
  try {
    state.inventory = await api("/api/inventory/edit", { method: "POST", body: JSON.stringify(payload) });
    clearPendingFor(kind, name);
    $("inventory-error").classList.add("hidden");
    invalidateExport();
    renderInventory({ preservePending: false });
  } catch (error) {
    $("inventory-error").textContent = error.message;
    $("inventory-error").classList.remove("hidden");
  }
}

async function updateSelection(body) {
  rememberPendingFromDom();
  try {
    state.inventory = await api("/api/inventory/selection", {
      method: "POST",
      body: JSON.stringify({ ...contextPayload(), ...body }),
    });
    invalidateExport();
    renderInventory();
  } catch (error) {
    $("inventory-error").textContent = error.message;
    $("inventory-error").classList.remove("hidden");
  }
}

function exportQuery() {
  const context = currentContext();
  const params = new URLSearchParams({
    scope: $("export-scope").value || "context",
    location: context.location,
    rulebase: context.rulebase,
  });
  if (context.vsys) params.set("vsys", context.vsys);
  if (context.device_group) params.set("device_group", context.device_group);
  if (context.template) params.set("template", context.template);
  return params;
}

function renderExport() {
  const data = state.exportData;
  if (!data) {
    $("export-panel").classList.add("hidden");
    $("export-stale").classList.add("hidden");
    return;
  }
  $("export-panel").classList.remove("hidden");
  $("export-panel").classList.toggle("stale", Boolean(state.exportStale));
  $("export-stale").classList.toggle("hidden", !state.exportStale);
  $("export-preview").textContent = data.text || (data.commands || []).join("\n");
  $("copy-export").textContent = "Copiar";
  $("export-warnings").innerHTML = (data.warnings || [])
    .map((item) => `<p class="warning">${esc(item)}</p>`)
    .join("") || `<p class="ok">Sin avisos.</p>`;
}

async function exportSet() {
  if (!state.session.connected) {
    $("inventory-error").textContent = "Conecta un equipo o sube un fichero para exportar.";
    $("inventory-error").classList.remove("hidden");
    return;
  }
  $("export-set-btn").disabled = true;
  try {
    state.exportData = await api(`/api/export/set?${exportQuery().toString()}`);
    state.exportStale = false;
    renderExport();
  } catch (error) {
    state.exportData = null;
    $("export-panel").classList.add("hidden");
    $("inventory-error").textContent = error.message;
    $("inventory-error").classList.remove("hidden");
  } finally {
    $("export-set-btn").disabled = false;
  }
}

$("refresh-inventory").addEventListener("click", () => loadInventory({ reload: true }));
$("undo-draft").addEventListener("click", async () => {
  if (!state.session.connected) return;
  try {
    state.inventory = await api("/api/inventory/draft/undo", {
      method: "POST",
      body: JSON.stringify(contextPayload()),
    });
    state.pendingEdits = {};
    $("inventory-error").classList.add("hidden");
    invalidateExport();
    renderInventory({ preservePending: false });
  } catch (error) {
    $("inventory-error").textContent = error.message;
    $("inventory-error").classList.remove("hidden");
  }
});
$("discard-draft").addEventListener("click", async () => {
  if (!state.session.connected) return;
  if (draftDirty()) {
    if (!confirm("¿Descartar el borrador local y volver al inventario original?")) return;
  }
  state.pendingEdits = {};
  await loadInventory({ discard: true });
});
$("export-set-btn").addEventListener("click", exportSet);

$("view-inventory").addEventListener("keydown", async (event) => {
  if (event.key !== "Enter") return;
  const input = event.target.closest(".edit-input");
  if (!input) return;
  event.preventDefault();
  const row = input.closest("tr");
  const saveBtn = row && row.querySelector("[data-save-kind]");
  if (!saveBtn) return;
  await saveInventoryEdit(saveBtn.dataset.saveKind, saveBtn.dataset.saveName, row);
});

$("view-inventory").addEventListener("click", async (event) => {
  const sectionBtn = event.target.closest("[data-section]");
  if (sectionBtn) {
    await updateSelection({
      section: sectionBtn.dataset.section,
      selected: sectionBtn.dataset.selected === "true",
    });
    return;
  }
  const saveBtn = event.target.closest("[data-save-kind]");
  if (saveBtn) {
    await saveInventoryEdit(saveBtn.dataset.saveKind, saveBtn.dataset.saveName, saveBtn.closest("tr"));
  }
});

$("view-inventory").addEventListener("change", async (event) => {
  const box = event.target.closest("[data-select-id]");
  if (!box) return;
  await updateSelection({ ids: [box.dataset.selectId], selected: box.checked });
});

$("copy-export").addEventListener("click", async () => {
  if (state.exportStale) return;
  const text = $("export-preview").textContent;
  try {
    await navigator.clipboard.writeText(text);
    $("copy-export").textContent = "Copiado";
  } catch {
    const range = document.createRange();
    range.selectNodeContents($("export-preview"));
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    $("copy-export").textContent = document.execCommand("copy") ? "Copiado" : "Seleccionado: pulsa Ctrl+C";
  }
});

$("download-export").addEventListener("click", () => {
  if (state.exportStale) return;
  const text = $("export-preview").textContent;
  const name = (state.exportData && state.exportData.filename) || "export-set.txt";
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
});
["inventory-context", "inventory-rulebase", "inventory-template"].forEach((id) => {
  $(id).addEventListener("change", () => {
    if (!state.session.connected) return;
    if (draftDirty() && !confirm("Hay un borrador local. El borrador se conserva por contexto y no se escribe en el equipo. ¿Cambiar de contexto?")) {
      restoreContextSnapshot();
      return;
    }
    state.pendingEdits = {};
    invalidateExport();
    loadInventory();
  });
});

$("copy-cli").addEventListener("click", async () => {
  const text = $("cli-preview").textContent;
  try {
    await navigator.clipboard.writeText(text);
    $("copy-cli").textContent = "Copiado";
  } catch {
    // The Clipboard API is unavailable over plain HTTP outside localhost.
    const range = document.createRange();
    range.selectNodeContents($("cli-preview"));
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    $("copy-cli").textContent = document.execCommand("copy") ? "Copiado" : "Seleccionado: pulsa Ctrl+C";
  }
});

$("inventory-search").addEventListener("input", renderInventory);
$("object-kind").addEventListener("change", refreshPayloadFields);
$("change-form").elements.action.addEventListener("change", refreshPayloadFields);

$("change-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target;
  try {
    state.job = await api("/api/changes/preview", {
      method: "POST",
      body: JSON.stringify({
        action: form.action.value,
        object_kind: form.object_kind.value,
        name: form.name.value,
        context: currentContext(),
        payload: buildPayload(form),
      }),
    });
    renderReview();
    show("review");
  } catch (error) {
    alert(error.message);
  }
});

async function runJob(step) {
  if (!state.job || state.job.read_only || isFileMode()) return;
  const labels = {
    apply: "¿Aplicar estos comandos al candidate?",
    commit: "¿Hacer commit de la configuración candidate?",
    push: "¿Empujar la política shared al device-group?",
  };
  const discardLabels = { apply: "Aplicar", commit: "El commit", push: "El push" };
  if (draftDirty() && !confirmDiscardDraft(discardLabels[step])) return;
  if (!confirm(labels[step])) return;
  const body = { confirm: true };
  if (step === "push") body.device_group = currentContext().device_group;
  try {
    state.job = await api(`/api/changes/${state.job.id}/${step}`, {
      method: "POST",
      body: JSON.stringify(body),
    });
    renderReview();
    state.pendingEdits = {};
    clearExport();
    await loadInventory();
  } catch (error) {
    $("review-status").textContent = error.message;
  }
}

$("apply-btn").addEventListener("click", () => runJob("apply"));
$("commit-btn").addEventListener("click", () => runJob("commit"));
$("push-btn").addEventListener("click", () => runJob("push"));

boot().catch((error) => {
  document.body.innerHTML = `<pre>${error.message}</pre>`;
});
