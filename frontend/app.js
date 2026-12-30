const state = {
  health: null,
  devices: [],
  session: { connected: false },
  inventory: null,
  job: null,
};

const titles = {
  connections: ["Conexiones", "Guarda un firewall o Panorama y abre sesión SSH."],
  inventory: ["Inventario", "Objetos, políticas de seguridad y NAT leídos por SSH."],
  changes: ["Cambios", "Genera instrucciones CLI a partir de un formulario."],
  review: ["Revisión", "Aplica al candidate, haz commit y, en Panorama, push."],
  history: ["Historial", "Operaciones locales sin passwords."],
};

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: "include",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const text = await response.text();
  const data = text ? JSON.parse(text) : {};
  if (!response.ok) {
    throw new Error(data.detail || "Error de API");
  }
  return data;
}

function $(id) {
  return document.getElementById(id);
}

function show(view) {
  document.querySelectorAll(".view").forEach((node) => node.classList.add("hidden"));
  document.querySelectorAll(".nav-btn").forEach((node) => node.classList.toggle("active", node.dataset.view === view));
  $(`view-${view}`).classList.remove("hidden");
  $("view-title").textContent = titles[view][0];
  $("view-subtitle").textContent = titles[view][1];
  if (view === "history") loadHistory();
}

function setSessionLabel() {
  if (!state.session.connected) {
    $("session-label").textContent = "Sin conexión SSH";
    return;
  }
  const sys = state.session.system || {};
  $("session-label").textContent = `${state.session.device_name || state.session.host} · ${state.session.kind} · ${sys.hostname || ""}`;
}

function fillDeviceSelects() {
  const options = state.devices
    .map((device) => `<option value="${device.id}">${device.name} (${device.host})</option>`)
    .join("");
  $("connect-device").innerHTML = options || `<option value="">No hay perfiles</option>`;
  $("device-list").innerHTML = state.devices
    .map(
      (device) => `
      <div class="row">
        <div>
          <strong>${device.name}</strong>
          <div class="muted">${device.kind} · ${device.username}@${device.host}:${device.port}</div>
        </div>
        <button class="ghost" data-delete="${device.id}" type="button">Borrar</button>
      </div>`
    )
    .join("") || `<p class="muted">Todavía no hay perfiles guardados.</p>`;
}

function fillContextSelects() {
  const session = state.session;
  const select = $("inventory-context");
  if (!session.connected) {
    select.innerHTML = `<option value="">Sin conexión</option>`;
    return;
  }
  if (session.kind === "panorama") {
    const groups = (session.device_groups || []).map((name) => `<option value="dg:${name}">Device-group ${name}</option>`);
    select.innerHTML = [`<option value="shared">Shared</option>`, ...groups].join("");
    $("inventory-rulebase").disabled = false;
  } else {
    const vsys = session.vsys && session.vsys.length ? session.vsys : ["vsys1"];
    select.innerHTML = vsys.map((name) => `<option value="vsys:${name}">${name}</option>`).join("");
    $("inventory-rulebase").value = "rulebase";
    $("inventory-rulebase").disabled = true;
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

function renderTable(rows, columns) {
  if (!rows.length) return `<p class="muted">Sin datos.</p>`;
  const head = columns.map((col) => `<th>${col.label}</th>`).join("");
  const body = rows
    .map((row) => `<tr>${columns.map((col) => `<td>${col.value(row)}</td>`).join("")}</tr>`)
    .join("");
  return `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

function renderInventory() {
  const inventory = state.inventory;
  if (!inventory) return;
  const query = $("inventory-search").value.trim().toLowerCase();
  const sys = inventory.system || {};
  $("system-box").innerHTML = `
    <strong>${sys.hostname || "equipo"}</strong>
    · ${sys.model || inventory.kind}
    · PAN-OS ${sys["sw-version"] || "?"}
    · serial ${sys.serial || "?"}
    · zonas ${(inventory.zones || []).join(", ") || "n/d"}
  `;

  const addresses = Object.values(inventory.addresses || {}).filter((item) =>
    matches(`${item.name} ${item.value || ""} ${item.type || ""}`, query)
  );
  $("table-addresses").innerHTML = renderTable(addresses, [
    { label: "Nombre", value: (row) => row.name },
    { label: "Tipo", value: (row) => row.type || "" },
    { label: "Valor", value: (row) => row.value || "" },
  ]);

  const extras = [
    ...Object.values(inventory.address_groups || {}).map((item) => ({ ...item, kind: "address-group", detail: (item.static || []).join(", ") })),
    ...Object.values(inventory.services || {}).map((item) => ({ ...item, kind: "service", detail: `${item.protocol || ""}/${item.port || ""}` })),
    ...Object.values(inventory.service_groups || {}).map((item) => ({ ...item, kind: "service-group", detail: (item.members || []).join(", ") })),
  ].filter((item) => matches(`${item.name} ${item.kind} ${item.detail}`, query));
  $("table-services").innerHTML = renderTable(extras, [
    { label: "Nombre", value: (row) => row.name },
    { label: "Tipo", value: (row) => row.kind },
    { label: "Detalle", value: (row) => row.detail },
  ]);

  const security = Object.values(inventory.security_rules || {}).filter((item) =>
    matches(JSON.stringify(item), query)
  );
  $("table-security").innerHTML = renderTable(security, [
    { label: "Regla", value: (row) => row.name },
    { label: "From", value: (row) => (row.from || []).join(", ") },
    { label: "To", value: (row) => (row.to || []).join(", ") },
    { label: "Source", value: (row) => (row.source || []).join(", ") },
    { label: "Destination", value: (row) => (row.destination || []).join(", ") },
    { label: "App / Service", value: (row) => `${(row.application || []).join(", ")} / ${(row.service || []).join(", ")}` },
    { label: "Action", value: (row) => row.action || "" },
  ]);

  const nat = Object.values(inventory.nat_rules || {}).filter((item) => matches(JSON.stringify(item), query));
  $("table-nat").innerHTML = renderTable(nat, [
    { label: "Regla", value: (row) => row.name },
    { label: "From", value: (row) => (row.from || []).join(", ") },
    { label: "To", value: (row) => (row.to || []).join(", ") },
    { label: "Destination", value: (row) => (row.destination || []).join(", ") },
    { label: "Traducción", value: (row) => row["source-translation"] || row["destination-translation"] || "" },
  ]);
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
    .map((item) => `<p class="warning">${item}</p>`)
    .join("") || `<p class="ok">Sin avisos.</p>`;
  $("review-status").textContent = `Estado: ${state.job.status}`;
  $("apply-btn").disabled = !["preview", "failed"].includes(state.job.status);
  $("commit-btn").disabled = state.job.status !== "applied";
  $("push-btn").disabled = !(state.job.status === "committed" && state.session.kind === "panorama");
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
          <strong>#${job.id} ${job.action} ${job.object_kind} ${job.object_name}</strong>
          <div class="muted">${job.device_name || job.host || ""} · ${job.status} · ${job.created_at}</div>
        </div>
      </div>`
    )
    .join("") || `<p class="muted">Aún no hay operaciones.</p>`;
}

async function boot() {
  state.health = await api("/api/health");
  $("mode-pill").textContent = state.health.mock_ssh ? "Modo mock" : "SSH real";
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
    $("ssh-password").value = "";
    $("connect-status").textContent = `Conectado a ${state.session.system.hostname || state.session.host}`;
    setSessionLabel();
    fillContextSelects();
  } catch (error) {
    $("connect-status").textContent = error.message;
  }
});

$("disconnect-btn").addEventListener("click", async () => {
  await api("/api/session/disconnect", { method: "POST", body: "{}" });
  state.session = { connected: false };
  state.inventory = null;
  setSessionLabel();
});

$("refresh-inventory").addEventListener("click", async () => {
  const context = currentContext();
  const params = new URLSearchParams({
    location: context.location,
    rulebase: context.rulebase,
  });
  if (context.vsys) params.set("vsys", context.vsys);
  if (context.device_group) params.set("device_group", context.device_group);
  state.inventory = await api(`/api/inventory?${params.toString()}`);
  renderInventory();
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
  if (!state.job) return;
  const labels = {
    apply: "¿Aplicar estos comandos al candidate?",
    commit: "¿Hacer commit de la configuración candidate?",
    push: "¿Empujar la política shared al device-group?",
  };
  if (!confirm(labels[step])) return;
  const body = { confirm: true };
  if (step === "push") body.device_group = currentContext().device_group;
  try {
    state.job = await api(`/api/changes/${state.job.id}/${step}`, {
      method: "POST",
      body: JSON.stringify(body),
    });
    renderReview();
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
