const API = "";
let TOKEN = localStorage.getItem("supervision_token") || "";
let sites = [];
let machines = [];
let links = [];
let placingSite = false;
let linkMode = false;
let selectedLinkSiteId = null;
let selectedMachineSize = "medium";
let editingMachineId = null;
let editingSiteId = null;
let pendingSitePos = null;
let openDetailsId = null;
let isDragging = false;
let isRefreshing = false;
let forcedPasswordChange = false;
let logsMachineFilter = null;
let logsSiteFilter = null;
const localPos = {};
let eventSource = null;
let pollTimer = null;
let sseRetryTimer = null;

// --- Sélection multiple (sites et/ou équipements) -------------------------
// selectedNodes contient des clés du type "site:ID" ou "machine:ID". Elle
// permet de sélectionner plusieurs nœuds (Maj/Ctrl+clic ou rectangle de
// sélection glissé sur une zone vide du plan) puis de les déplacer tous
// ensemble en une seule fois.
let selectedNodes = new Set();

function nodeKey(type, id){ return type + ":" + id; }

function isNodeSelected(type, id){ return selectedNodes.has(nodeKey(type, id)); }

function toggleNodeSelection(type, id){
  const key = nodeKey(type, id);
  if(selectedNodes.has(key)) selectedNodes.delete(key);
  else selectedNodes.add(key);
  renderBoard();
}

function clearSelectionUI(){
  if(selectedNodes.size){
    selectedNodes.clear();
    renderBoard();
  }
}

function renderSelectionInfo(){
  const info = document.getElementById("selectionInfo");
  const countEl = document.getElementById("selectionCount");
  if(!info || !countEl) return;
  if(selectedNodes.size > 0){
    countEl.textContent = selectedNodes.size;
    info.style.display = "";
  } else {
    info.style.display = "none";
  }
}

function escapeHtml(str) {
  if (!str) return "";
  return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function anyModalOpen(){
  return !!document.querySelector(".overlay.active:not(#logsOverlay)");
}

function statusToLabel(s) {
  if (s === "CONNECTE") return "En ligne";
  if (s === "DECONNECTE") return "Hors ligne";
  return "Inconnu";
}

function linkExists(siteAId, siteBId) {
  return links.some(link =>
    (link.siteAId === siteAId && link.siteBId === siteBId) ||
    (link.siteAId === siteBId && link.siteBId === siteAId)
  );
}

function authHeaders(){ return { "Authorization": "Bearer " + TOKEN, "Content-Type": "application/json" }; }

async function doLogin(){
  const user = document.getElementById("loginUser").value;
  const pass = document.getElementById("loginPass").value;
  const errEl = document.getElementById("loginError");
  errEl.textContent = "";
  try{
    const r = await fetch(API + "/api/login", {
      method:"POST", headers:{"Content-Type":"application/json"},
      body: JSON.stringify({user, pass})
    });
    const data = await r.json();
    if(!r.ok){ errEl.textContent = data.error || "Échec de connexion"; return; }
    TOKEN = data.token;
    localStorage.setItem("supervision_token", TOKEN);
    if (data.mustChangePassword) {
      document.getElementById("loginScreen").style.display = "none";
      openChangePasswordModal(true);
    } else {
      enterApp();
    }
  }catch(e){ errEl.textContent = "Serveur injoignable."; }
}

async function enterApp(){
  document.getElementById("loginScreen").style.display = "none";
  document.getElementById("app").classList.add("active");
  restoreSidebarState();
  await refreshAll();
  startLiveUpdates();
}

// Met en place la synchronisation temps réel : dès qu'un autre poste modifie
// quelque chose (ou qu'un équipement change de statut), le serveur pousse un
// évènement via /api/events et on rafraîchit immédiatement, sans attendre.
// Un sondage de secours (beaucoup moins fréquent qu'avant) reste en place au
// cas où la connexion temps réel serait bloquée par le réseau (proxy, etc.).
// Le flux temps réel s'ouvre avec un TICKET à usage unique (valable 30 s) et non
// avec le jeton de session : l'API EventSource ne peut pas envoyer d'en-tête
// Authorization, et on évite ainsi de laisser le vrai jeton dans l'URL (journaux
// de proxys, historique...). Un ticket ne servant qu'une fois, en cas de coupure
// on en redemande un nouveau au lieu de laisser le navigateur rejouer l'ancien.
async function openEventStream(){
  if (!TOKEN) return;
  try{
    const r = await fetch(API + "/api/events-ticket", { method: "POST", headers: authHeaders() });
    if (r.status === 401) { logout(); return; }
    if (!r.ok) throw new Error("ticket");
    const data = await r.json();
    if (!TOKEN) return; // déconnecté pendant la requête
    if (eventSource) eventSource.close();
    eventSource = new EventSource(API + "/api/events?ticket=" + encodeURIComponent(data.ticket));
    eventSource.onmessage = () => { refreshAll(); };
    eventSource.onerror = () => {
      if (eventSource) { eventSource.close(); eventSource = null; }
      scheduleEventStreamRetry();
    };
  }catch(e){
    scheduleEventStreamRetry();
  }
}

function scheduleEventStreamRetry(){
  clearTimeout(sseRetryTimer);
  if (!TOKEN) return;
  sseRetryTimer = setTimeout(openEventStream, 5000);
}

// Met en place la synchronisation temps réel : dès qu'un autre poste modifie
// quelque chose (ou qu'un équipement change de statut), le serveur pousse un
// évènement via /api/events et on rafraîchit immédiatement, sans attendre.
// Un sondage de secours (beaucoup moins fréquent) reste en place au cas où la
// connexion temps réel serait bloquée par le réseau (proxy, etc.). Il sert aussi
// à détecter l'expiration de la session (401 -> retour à l'écran de connexion).
function startLiveUpdates(){
  stopLiveUpdates();
  openEventStream();
  pollTimer = setInterval(refreshAll, 15000);
}

function stopLiveUpdates(){
  if (eventSource){ eventSource.close(); eventSource = null; }
  clearTimeout(sseRetryTimer);
  sseRetryTimer = null;
  if (pollTimer){ clearInterval(pollTimer); pollTimer = null; }
}

function openChangePasswordModal(forced){
  forcedPasswordChange = !!forced;
  document.getElementById("cpCurrent").value = "";
  document.getElementById("cpNew").value = "";
  document.getElementById("cpConfirm").value = "";
  document.getElementById("changePasswordMsg").textContent = "";
  document.getElementById("changePasswordMsg").className = "settingsMsg";
  document.getElementById("changePasswordTitle").textContent =
    forced ? "Choisissez un nouveau mot de passe" : "Changer le mot de passe";
  document.getElementById("changePasswordHint").textContent = forced
    ? "C'est votre première connexion. Merci de définir un nouveau mot de passe avant de continuer."
    : "Saisissez votre mot de passe actuel puis le nouveau mot de passe souhaité.";
  document.getElementById("cpCancelBtn").style.display = forced ? "none" : "";
  document.getElementById("changePasswordOverlay").classList.add("active");
}

function closeChangePasswordModal(){
  if (forcedPasswordChange) return;
  document.getElementById("changePasswordOverlay").classList.remove("active");
}

async function submitChangePassword(){
  const currentPassword = document.getElementById("cpCurrent").value;
  const newPassword = document.getElementById("cpNew").value;
  const confirmPassword = document.getElementById("cpConfirm").value;
  const msgEl = document.getElementById("changePasswordMsg");

  if (!currentPassword || !newPassword || !confirmPassword){
    msgEl.textContent = "Tous les champs sont requis.";
    msgEl.className = "settingsMsg error";
    return;
  }
  if (newPassword.length < 8){
    msgEl.textContent = "Le nouveau mot de passe doit contenir au moins 8 caractères.";
    msgEl.className = "settingsMsg error";
    return;
  }
  if (newPassword !== confirmPassword){
    msgEl.textContent = "La confirmation ne correspond pas au nouveau mot de passe.";
    msgEl.className = "settingsMsg error";
    return;
  }

  try{
    const res = await fetch(API + "/api/change-password", {
      method: "POST", headers: authHeaders(),
      body: JSON.stringify({ currentPassword, newPassword })
    });
    const data = await res.json().catch(()=>({}));
    if (!res.ok){
      msgEl.textContent = data.error || "Erreur lors du changement de mot de passe.";
      msgEl.className = "settingsMsg error";
      return;
    }
    document.getElementById("changePasswordOverlay").classList.remove("active");
    const wasForced = forcedPasswordChange;
    forcedPasswordChange = false;
    if (wasForced) {
      enterApp();
    }
  }catch(e){
    msgEl.textContent = "Serveur injoignable.";
    msgEl.className = "settingsMsg error";
  }
}

function logout(){
  if (TOKEN) {
    fetch(API + "/api/logout", { method: "POST", headers: authHeaders() }).catch(()=>{});
  }
  stopLiveUpdates();
  TOKEN = "";
  localStorage.removeItem("supervision_token");
  document.getElementById("app").classList.remove("active");
  document.getElementById("changePasswordOverlay").classList.remove("active");
  forcedPasswordChange = false;
  document.getElementById("loginScreen").style.display = "flex";

  document.getElementById("loginUser").value = "";
  document.getElementById("loginPass").value = "";
  document.getElementById("loginError").textContent = "";
}

async function refreshAll(){
  if (isDragging) return;
  if (isRefreshing) return; // évite d'empiler les requêtes si une précédente traîne (connexion distante lente)
  if (anyModalOpen()) return; // ne jamais rafraîchir le plan pendant qu'un formulaire est ouvert : on ne veut jamais interrompre la saisie
  isRefreshing = true;
  try{
    const [sRes, mRes, lRes] = await Promise.all([
      fetch(API + "/api/sites", {headers: authHeaders()}),
      fetch(API + "/api/machines", {headers: authHeaders()}),
      fetch(API + "/api/links", {headers: authHeaders()})
    ]);
    if(sRes.status === 401 || mRes.status === 401 || lRes.status === 401){ logout(); return; }
    
    const fetchedSites = await sRes.json();
    const fetchedMachines = await mRes.json();
    const fetchedLinks = await lRes.json();

    sites = fetchedSites.map(s => {
      if (localPos[s.id]) { s.x = localPos[s.id].x; s.y = localPos[s.id].y; }
      else { localPos[s.id] = { x: s.x || 100, y: s.y || 100 }; }
      return s;
    });

    machines = fetchedMachines.map(m => {
      if (localPos[m.id]) { m.x = localPos[m.id].x; m.y = localPos[m.id].y; }
      else { localPos[m.id] = { x: m.x || 140, y: m.y || 140 }; }
      return {
        ...m,
        size: m.size || 'medium'
      };
    });

    links = Array.isArray(fetchedLinks) ? fetchedLinks : [];

    renderBoard();
    renderSiteList();
    renderSummary();

    if (document.getElementById("logsOverlay").classList.contains("active")) {
      refreshLogs();
    }
  }catch(e){}
  finally {
    isRefreshing = false;
  }
}

async function openLogsModal(filterId = null, titleName = null, isSite = false){
  logsMachineFilter = isSite ? null : filterId;
  logsSiteFilter = isSite ? filterId : null;
  document.getElementById("logsModalTitle").textContent = filterId
    ? `Journal — ${titleName || ""}`
    : "Journal des erreurs (tous équipements)";
  document.getElementById("logsOverlay").classList.add("active");
  await refreshLogs();
}

function closeLogsModal(){
  document.getElementById("logsOverlay").classList.remove("active");
  logsMachineFilter = null;
  logsSiteFilter = null;
}

async function refreshLogs(){
  const listEl = document.getElementById("logsList");
  try{
    let url = API + "/api/logs";
    if (logsMachineFilter) url += "?machineId=" + encodeURIComponent(logsMachineFilter);
    else if (logsSiteFilter) url += "?siteId=" + encodeURIComponent(logsSiteFilter);
    
    const r = await fetch(url, { headers: authHeaders() });
    if (r.status === 401){ logout(); return; }
    const logs = await r.json();
    if (!Array.isArray(logs) || logs.length === 0){
      listEl.innerHTML = "<div class='logsEmpty'>Aucune erreur enregistrée.</div>";
      return;
    }
    listEl.innerHTML = logs.map(l => `
      <div class="logEntry ${l.level === 'ERROR' ? 'logError' : 'logInfo'}">
        <div class="logTime">${escapeHtml(l.time)}</div>
        <div class="logMain">
          <b>${escapeHtml(l.machineName)}</b>
          <span class="logMsg">${escapeHtml(l.message)}</span>
        </div>
        <div class="logMeta">${escapeHtml(l.hostOrIp)}</div>
      </div>
    `).join("");
  }catch(e){
    listEl.innerHTML = "<div class='logsEmpty'>Serveur injoignable.</div>";
  }
}

function renderSummary(){
  document.getElementById("sumSites").textContent = sites.length;
  document.getElementById("sumMachines").textContent = machines.length;
  document.getElementById("sumOnline").textContent = machines.filter(m=>m.status==="CONNECTE").length;
  document.getElementById("sumOffline").textContent = machines.filter(m=>m.status==="DECONNECTE").length;
}

function renderSiteList(){
  const el = document.getElementById("siteList");
  el.innerHTML = "<h2>Récapitulatif</h2>" + sites.map(s=>{
    const count = machines.filter(m=>m.siteId===s.id).length;
    return `<div class="siteRow"><b>${escapeHtml(s.name)}</b><span>${count} équipement(s)</span></div>`;
  }).join("");
}

function machineIconSvg(type){
  const t = (type || "").toLowerCase();
  if (t.includes("site") || t.includes("web") || t.includes("http") || t.includes("www") || t.includes("url")) {
    return `<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M11.5 3a17 17 0 0 0 0 18M12.5 3a17 17 0 0 1 0 18"/>`;
  }
  if (t.includes("pare") || t.includes("firewall")) return `<path d="M12 2 4 5v6c0 5 3.4 8.7 8 10 4.6-1.3 8-5 8-10V5l-8-3z"/>`;
  if (t.includes("switch") || t.includes("commutateur")) return `<rect x="2.5" y="8" width="19" height="8" rx="1.4"/><path d="M6 12h.01M10 12h.01M14 12h.01M18 12h.01"/>`;
  if (t.includes("rout")) return `<rect x="3" y="11" width="18" height="7" rx="1.4"/><path d="M7 11V7a2 2 0 0 1 2-2M17 11V7a2 2 0 0 0-2-2M12 5V3"/><path d="M6 15h.01M10 15h.01"/>`;
  if (t.includes("copi") || t.includes("print") || t.includes("imprim")) return `<path d="M6 9V3h12v6M6 18H4a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1h16a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-2"/><rect x="6" y="14" width="12" height="7"/>`;
  if (t.includes("ondul") || t.includes("ups")) return `<rect x="4" y="6" width="14" height="12" rx="1.4"/><path d="M18 10h2v4h-2"/><path d="M11 9l-2.5 4H11l-1 3.5L13 12h-2.5z" fill="currentColor" stroke="none"/>`;
  if (t.includes("cam") || t.includes("vidéo") || t.includes("video") || t.includes("surveillance")) return `<path d="M3 8a2 2 0 0 1 2-2h9l2.5 2.5H21a1 1 0 0 1 1 1v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8z"/><circle cx="12" cy="13.5" r="3.3"/><path d="M7 8.5h.01"/>`;
  return `<rect x="3" y="4" width="18" height="7" rx="1.2"/><rect x="3" y="13" width="18" height="7" rx="1.2"/><path d="M7 7.5h.01M7 16.5h.01"/>`;
}

function siteIconSvg(type){
  const t = (type || "").toLowerCase();
  if (t.includes("ecole") || t.includes("école")) return `<path d="M22 10 12 5 2 10l10 5 10-5Z"/><path d="M6 12v5c0 1.5 2.5 3 6 3s6-1.5 6-3v-5"/>`;
  if (t.includes("mairie")) return `<path d="M3 21h18"/><path d="M5 21V10l7-5 7 5v11"/><path d="M9 21v-6h6v6"/><path d="M12 5V2"/><path d="M12 2h3l-1.5 1.5L15 5h-3"/>`;
  if (t.includes("usine") || t.includes("technique")) return `<path d="M2 20V10l5 3V10l5 3V10l5 3V6l5 4v10H2Z"/><path d="M2 20h20"/>`;
  return `<rect x="6" y="2" width="12" height="20" rx="1"/><path d="M9.5 6h1M13.5 6h1M9.5 10h1M13.5 10h1M9.5 14h1M13.5 14h1"/><path d="M10 22v-4h4v4"/>`;
}

function toggleDetails(id){
  openDetailsId = (openDetailsId === id) ? null : id;
  renderBoard();
}

function selectMachineType(card) {
  document.querySelectorAll('#typeGrid .type-card').forEach(c => c.classList.remove('selected'));
  card.classList.add('selected');
  document.getElementById('mType').value = card.getAttribute('data-type');
}

function selectMachineSize(card) {
  document.querySelectorAll('#sizeGrid .type-card').forEach(c => c.classList.remove('selected'));
  card.classList.add('selected');
  const size = card.getAttribute('data-size');
  selectedMachineSize = size || 'medium';
  document.getElementById('mSize').value = selectedMachineSize;
}

function selectSiteType(card) {
  card.parentElement.querySelectorAll('.type-card').forEach(c => c.classList.remove('selected'));
  card.classList.add('selected');
  document.getElementById('sType').value = card.getAttribute('data-type');
}

function toggleSidebar(){
  const app = document.getElementById("app");
  const collapsed = app.classList.toggle("sidebarCollapsed");
  localStorage.setItem("supervision_sidebar_collapsed", collapsed ? "1" : "0");
}

function restoreSidebarState(){
  const app = document.getElementById("app");
  if(localStorage.getItem("supervision_sidebar_collapsed") === "1"){
    app.classList.add("sidebarCollapsed");
  }
}

function toggleSiteMode(){
  placingSite = !placingSite;
  linkMode = false;
  selectedLinkSiteId = null;
  if(placingSite) clearSelectionUI();
  const btn = document.getElementById("btnAddSite");
  const linkBtn = document.getElementById("btnAddLink");
  const board = document.getElementById("board");
  if(placingSite){
    btn.classList.add("activeMode");
    if(linkBtn) linkBtn.classList.remove("activeMode");
    board.classList.add("placingSite");
    board.classList.remove("linkMode");
  } else {
    btn.classList.remove("activeMode");
    board.classList.remove("placingSite");
  }
}

function toggleLinkMode(){
  linkMode = !linkMode;
  placingSite = false;
  selectedLinkSiteId = null;
  if(linkMode) clearSelectionUI();
  const btn = document.getElementById("btnAddLink");
  const siteBtn = document.getElementById("btnAddSite");
  const board = document.getElementById("board");
  if(linkMode){
    if(btn) btn.classList.add("activeMode");
    if(siteBtn) siteBtn.classList.remove("activeMode");
    board.classList.add("linkMode");
    board.classList.remove("placingSite");
  } else {
    if(btn) btn.classList.remove("activeMode");
    board.classList.remove("linkMode");
  }
  renderBoard();
}

document.getElementById("board").addEventListener("click", async (ev)=>{
  if(linkMode){
    const siteEl = ev.target.closest(".siteNode");
    if(!siteEl){
      selectedLinkSiteId = null;
      renderBoard();
      return;
    }
    const siteId = siteEl.dataset.siteId;
    if(!siteId) return;
    if(!selectedLinkSiteId){
      selectedLinkSiteId = siteId;
      renderBoard();
      return;
    }
    if(selectedLinkSiteId === siteId){
      selectedLinkSiteId = null;
      renderBoard();
      return;
    }
    if(linkExists(selectedLinkSiteId, siteId)){
      alert("Ce lien existe déjà.");
      selectedLinkSiteId = null;
      renderBoard();
      return;
    }
    await createLink(selectedLinkSiteId, siteId);
    selectedLinkSiteId = null;
    renderBoard();
    return;
  }
  if(!placingSite) {
    if(!ev.target.closest(".machineNode") && !ev.target.closest(".siteNode")){
      openDetailsId = null;
      // Un clic simple (sans Maj/Ctrl) sur une zone vide du plan désélectionne
      // tout. Avec Maj/Ctrl on ne touche pas à la sélection en cours (utile
      // après un rectangle de sélection additif).
      if(!ev.shiftKey && !ev.ctrlKey && !ev.metaKey && selectedNodes.size){
        selectedNodes.clear();
      }
      renderBoard();
    }
    return;
  }
  const rect = ev.currentTarget.getBoundingClientRect();
  const x = Math.round(ev.clientX - rect.left + ev.currentTarget.scrollLeft);
  const y = Math.round(ev.clientY - rect.top + ev.currentTarget.scrollTop);

  pendingSitePos = { x, y };
  openSiteModal();
});

// Rectangle de sélection : cliquer-glisser depuis une zone vide du plan
// sélectionne tous les sites/équipements dont le point d'ancrage tombe dans
// le rectangle. Maj/Ctrl permet d'ajouter à la sélection existante au lieu
// de la remplacer.
document.getElementById("board").addEventListener("mousedown", (ev)=>{
  if(placingSite || linkMode) return;
  if(ev.button !== 0) return;
  if(ev.target.closest(".machineNode") || ev.target.closest(".siteNode")) return;
  if(ev.target.closest(".detailsPopover")) return;

  const boardEl = ev.currentTarget;
  const rect = boardEl.getBoundingClientRect();
  const startX = ev.clientX - rect.left + boardEl.scrollLeft;
  const startY = ev.clientY - rect.top + boardEl.scrollTop;
  const additive = ev.shiftKey || ev.ctrlKey || ev.metaKey;
  const baseSelection = additive ? new Set(selectedNodes) : new Set();

  let moved = false;
  const boxEl = document.createElement("div");
  boxEl.className = "selectionBox";
  boardEl.appendChild(boxEl);

  const applyBox = (x1, y1, x2, y2) => {
    const newSel = new Set(baseSelection);
    sites.forEach(s=>{
      if(s.x >= x1 && s.x <= x2 && s.y >= y1 && s.y <= y2) newSel.add(nodeKey("site", s.id));
    });
    machines.forEach(m=>{
      if(m.x >= x1 && m.x <= x2 && m.y >= y1 && m.y <= y2) newSel.add(nodeKey("machine", m.id));
    });
    selectedNodes = newSel;
    document.querySelectorAll('.siteNode, .machineNode').forEach(n=>{
      n.classList.toggle('multiSelected', selectedNodes.has(n.dataset.nodeKey));
    });
    renderSelectionInfo();
  };

  const onMouseMove = (mev) => {
    moved = true;
    const curX = mev.clientX - rect.left + boardEl.scrollLeft;
    const curY = mev.clientY - rect.top + boardEl.scrollTop;
    const x1 = Math.min(startX, curX), x2 = Math.max(startX, curX);
    const y1 = Math.min(startY, curY), y2 = Math.max(startY, curY);
    boxEl.style.left = x1 + "px";
    boxEl.style.top = y1 + "px";
    boxEl.style.width = (x2 - x1) + "px";
    boxEl.style.height = (y2 - y1) + "px";
    applyBox(x1, y1, x2, y2);
  };

  const onMouseUp = () => {
    document.removeEventListener("mousemove", onMouseMove);
    document.removeEventListener("mouseup", onMouseUp);
    boxEl.remove();
    if(moved) renderBoard();
  };

  document.addEventListener("mousemove", onMouseMove);
  document.addEventListener("mouseup", onMouseUp);
});

document.addEventListener("keydown", (ev)=>{
  if(ev.key === "Escape" && selectedNodes.size){
    clearSelectionUI();
  }
});

function openSiteModal(){
  editingSiteId = null;
  document.getElementById("siteModalTitle").textContent = "Nouveau site";
  document.getElementById("siteSubmitBtn").textContent = "Ajouter";
  document.getElementById("sName").value = "";
  document.getElementById("sType").value = "generique";
  document.querySelectorAll("#siteTypeGrid .type-card").forEach(c => c.classList.remove("selected"));
  document.querySelector('#siteTypeGrid .type-card[data-type="generique"]').classList.add("selected");
  document.getElementById("siteOverlay").classList.add("active");
}

function openEditSiteModal(siteId){
  const s = sites.find(x => x.id === siteId);
  if(!s) return;
  openDetailsId = null;
  editingSiteId = siteId;

  document.getElementById("siteModalTitle").textContent = "Modifier le site";
  document.getElementById("siteSubmitBtn").textContent = "Enregistrer";
  document.getElementById("sName").value = s.name || "";
  const type = s.logoUrl || "generique";
  document.getElementById("sType").value = type;
  selectCardByValue('siteTypeGrid', 'data-type', type);

  document.getElementById("siteOverlay").classList.add("active");
}

function closeSiteModal(){
  document.getElementById("siteOverlay").classList.remove("active");
  pendingSitePos = null;
  editingSiteId = null;
  if(placingSite) toggleSiteMode();
}

function openSettingsModal(){
  document.getElementById("settingsMsg").textContent = "";
  document.getElementById("settingsMsg").className = "settingsMsg";
  document.getElementById("stRelayHost").value = "";
  document.getElementById("stRelayPort").value = "25";
  document.getElementById("stFromEmail").value = "";
  document.getElementById("stToEmail").value = "";
  document.getElementById("settingsOverlay").classList.add("active");
  loadSettingsIntoForm();
}

function closeSettingsModal(){
  document.getElementById("settingsOverlay").classList.remove("active");
}

async function loadSettingsIntoForm(){
  try{
    const res = await fetch(API + "/api/settings", { headers: authHeaders() });
    if(!res.ok) return;
    const s = await res.json();
    document.getElementById("stRelayHost").value = s.relayHost || "";
    document.getElementById("stRelayPort").value = s.relayPort || 25;
    document.getElementById("stFromEmail").value = s.fromEmail || "";
    document.getElementById("stToEmail").value = s.toEmail || "";
  }catch(e){}
}

function showSettingsMessage(text, isError){
  const el = document.getElementById("settingsMsg");
  el.textContent = text;
  el.className = "settingsMsg " + (isError ? "error" : "success");
}

async function submitSettings(){
  const relayHost = document.getElementById("stRelayHost").value.trim();
  const relayPort = parseInt(document.getElementById("stRelayPort").value) || 25;
  const fromEmail = document.getElementById("stFromEmail").value.trim();
  const toEmail = document.getElementById("stToEmail").value.trim();

  if(!relayHost || !fromEmail || !toEmail){
    showSettingsMessage("Tous les champs sont requis.", true);
    return;
  }

  try{
    const res = await fetch(API + "/api/settings", {
      method: "PUT", headers: authHeaders(),
      body: JSON.stringify({ relayHost, relayPort, fromEmail, toEmail })
    });
    const data = await res.json().catch(()=>({}));
    if(!res.ok){
      showSettingsMessage(data.error || "Erreur lors de l'enregistrement.", true);
      return;
    }
    showSettingsMessage("Paramètres enregistrés.", false);
  }catch(e){
    showSettingsMessage("Serveur injoignable.", true);
  }
}

async function testSettings(){
  const btn = document.getElementById("settingsTestBtn");
  btn.disabled = true;
  showSettingsMessage("Envoi du mail de test en cours…", false);
  try{
    const res = await fetch(API + "/api/settings/test", {
      method: "POST", headers: authHeaders()
    });
    const data = await res.json().catch(()=>({}));
    if(!res.ok){
      showSettingsMessage(data.error || "Échec de l'envoi du mail de test.", true);
    } else if(data.warning){
      showSettingsMessage("Mail de test envoyé, mais : " + data.warning, true);
    } else {
      showSettingsMessage("Mail de test envoyé avec succès.", false);
    }
  }catch(e){
    showSettingsMessage("Serveur injoignable.", true);
  } finally {
    btn.disabled = false;
  }
}

async function submitSite(){
  const name = document.getElementById("sName").value.trim();
  const type = document.getElementById("sType").value;
  if(!name){ alert("Le nom du site est requis."); return; }

  if(editingSiteId){
    try {
      const res = await fetch(API + "/api/sites/details", {
        method: "PUT", headers: authHeaders(),
        body: JSON.stringify({ id: editingSiteId, name, logoUrl: type })
      });
      if(!res.ok){
        const err = await res.json().catch(()=>({}));
        alert(err.error || "Erreur lors de la modification du site.");
        return;
      }
    } catch(e){
      alert("Serveur injoignable.");
      return;
    }
  } else {
    const pos = pendingSitePos || { x: 100, y: 100 };
    try {
      const res = await fetch(API + "/api/sites", {
        method:"POST", headers: authHeaders(),
        body: JSON.stringify({ name, logoUrl: type, x: pos.x, y: pos.y })
      });
      if(!res.ok){
        const err = await res.json().catch(()=>({}));
        alert(err.error || "Erreur lors de la création du site.");
        return;
      }
    } catch(e){
      alert("Serveur injoignable.");
      return;
    }
  }

  closeSiteModal();
  await refreshAll();
}

function selectCardByValue(gridId, attr, value){
  document.querySelectorAll(`#${gridId} .type-card`).forEach(c => c.classList.remove('selected'));
  const card = document.querySelector(`#${gridId} .type-card[${attr}="${value}"]`);
  if(card) card.classList.add('selected');
}

function openMachineModal(){
  if(sites.length === 0){ alert("Créez au moins un site avant d'ajouter une machine."); return; }
  editingMachineId = null;
  document.getElementById('machineModalTitle').textContent = "Nouvel équipement";
  document.getElementById('machineSubmitBtn').textContent = "Ajouter";

  document.getElementById('mName').value = '';
  document.getElementById('mHost').value = '';
  document.getElementById('mType').value = 'Switch';
  selectCardByValue('typeGrid', 'data-type', 'Switch');

  selectedMachineSize = 'medium';
  document.getElementById('mSize').value = 'medium';
  selectCardByValue('sizeGrid', 'data-size', 'medium');

  document.getElementById('mInterval').value = '10';
  document.getElementById('mErrorThreshold').value = '1';
  document.getElementById('mGateway').checked = false;

  const sel = document.getElementById("mSite");
  sel.innerHTML = sites.map(s => `<option value="${s.id}">${escapeHtml(s.name)}</option>`).join("");

  const parentSel = document.getElementById("mParent");
  parentSel.innerHTML = '<option value="">Aucun (relié directement au site)</option>' +
    machines.map(m => `<option value="${m.id}">${escapeHtml(m.name)}</option>`).join("");
  parentSel.value = "";

  document.getElementById("machineOverlay").classList.add("active");
}

function openEditMachineModal(id){
  const m = machines.find(x => x.id === id);
  if(!m) return;
  openDetailsId = null;
  editingMachineId = id;

  document.getElementById('machineModalTitle').textContent = "Modifier l'équipement";
  document.getElementById('machineSubmitBtn').textContent = "Enregistrer";

  const sel = document.getElementById("mSite");
  sel.innerHTML = sites.map(s => `<option value="${s.id}">${escapeHtml(s.name)}</option>`).join("");
  sel.value = m.siteId;

  const parentSel = document.getElementById("mParent");
  parentSel.innerHTML = '<option value="">Aucun (relié directement au site)</option>' +
    machines.filter(x => x.id !== id).map(x => `<option value="${x.id}">${escapeHtml(x.name)}</option>`).join("");
  parentSel.value = m.parentMachineId || "";

  document.getElementById('mName').value = m.name || '';
  document.getElementById('mHost').value = m.hostOrIp || '';
  document.getElementById('mType').value = m.type || 'Switch';
  selectCardByValue('typeGrid', 'data-type', m.type || 'Switch');

  selectedMachineSize = m.size || 'medium';
  document.getElementById('mSize').value = selectedMachineSize;
  selectCardByValue('sizeGrid', 'data-size', selectedMachineSize);

  document.getElementById('mInterval').value = m.pingInterval || 10;
  document.getElementById('mErrorThreshold').value = m.errorThreshold || 1;
  document.getElementById('mGateway').checked = !!m.isGateway;

  document.getElementById("machineOverlay").classList.add("active");
}

function closeMachineModal(){
  document.getElementById("machineOverlay").classList.remove("active");
  editingMachineId = null;
}

async function submitMachine(){
  const siteId = document.getElementById("mSite").value;
  const name = document.getElementById("mName").value.trim();
  const type = document.getElementById("mType").value;
  const hostOrIp = document.getElementById("mHost").value.trim();
  const pingInterval = parseInt(document.getElementById("mInterval").value) || 10;
  const errorThreshold = Math.max(1, parseInt(document.getElementById("mErrorThreshold").value) || 1);
  const isGateway = document.getElementById("mGateway").checked;
  const size = document.getElementById('mSize').value || 'medium';
  const parentMachineId = document.getElementById("mParent").value || "";

  if(!name || !hostOrIp) { alert("Le nom et l'adresse IP sont requis."); return; }

  if(editingMachineId){
    try {
      const res = await fetch(API + "/api/machines/details", {
        method: "PUT", headers: authHeaders(),
        body: JSON.stringify({ id: editingMachineId, siteId, name, type, hostOrIp, pingInterval, errorThreshold, isGateway, size, parentMachineId })
      });
      if(!res.ok){
        const err = await res.json().catch(()=>({}));
        alert(err.error || "Impossible de modifier l'équipement.");
        return;
      }
    } catch(e){
      alert("Serveur injoignable.");
      return;
    }
  } else {
    const s = sites.find(x => x.id === siteId);
    const x = s ? s.x + 80 : 200;
    const y = s ? s.y + 80 : 200;

    await fetch(API + "/api/machines", {
      method:"POST", headers: authHeaders(),
      body: JSON.stringify({ siteId, name, type, hostOrIp, pingInterval, errorThreshold, isGateway, x, y, size, parentMachineId })
    });
  }

  closeMachineModal();
  await refreshAll();
}

async function updateMachineSize(id, size){
  const m = machines.find(x => x.id === id);
  if(m) { m.size = size; renderBoard(); }

  try {
    const res = await fetch(API + "/api/machines/size", {
      method: "PUT", headers: authHeaders(),
      body: JSON.stringify({ id, size })
    });
    if(!res.ok){
      const err = await res.json().catch(()=>({}));
      alert(err.error || "Impossible de modifier la taille.");
      await refreshAll();
      return;
    }
  } catch(e){
    alert("Serveur injoignable.");
  }
  await refreshAll();
}

async function deleteMachine(id){
  if(!confirm("Supprimer cette machine ?")) return;
  await fetch(API + "/api/machines?id=" + encodeURIComponent(id), {
    method: "DELETE", headers: authHeaders()
  });
  delete localPos[id];
  openDetailsId = null;
  await refreshAll();
}

async function deleteSite(id){
  if(!confirm("Supprimer ce site et toutes ses machines associées ?")) return;
  await fetch(API + "/api/sites?id=" + encodeURIComponent(id), {
    method: "DELETE", headers: authHeaders()
  });
  delete localPos[id];
  openDetailsId = null;
  await refreshAll();
}

// -------------------------------------------------------------
// Import / Export de la carte (sites, équipements, liens) au format JSON.
// Fonctionne entièrement côté client, via les endpoints existants
// (GET pour l'export, POST/PUT pour l'import) : aucune modification du
// serveur n'est nécessaire.
// -------------------------------------------------------------

async function exportMap(){
  try{
    const [sRes, mRes, lRes] = await Promise.all([
      fetch(API + "/api/sites", {headers: authHeaders()}),
      fetch(API + "/api/machines", {headers: authHeaders()}),
      fetch(API + "/api/links", {headers: authHeaders()})
    ]);
    if(sRes.status === 401 || mRes.status === 401 || lRes.status === 401){ logout(); return; }
    if(!sRes.ok || !mRes.ok || !lRes.ok){
      alert("Erreur lors de la récupération des données à exporter.");
      return;
    }

    const expSites = await sRes.json();
    const expMachines = await mRes.json();
    const expLinks = await lRes.json();

    // Les identifiants d'origine sont conservés dans le fichier exporté
    // uniquement pour reconstituer les relations (site d'un équipement,
    // chaînage parent/enfant, extrémités d'un lien) au moment de l'import :
    // le serveur génèrera toujours de nouveaux identifiants à la création.
    const payload = {
      format: "Checker_map",
      version: 1,
      exportedAt: new Date().toISOString(),
      sites: expSites.map(s => ({
        id: s.id, name: s.name, logoUrl: s.logoUrl, x: s.x, y: s.y
      })),
      machines: expMachines.map(m => ({
        id: m.id, siteId: m.siteId, name: m.name, type: m.type, hostOrIp: m.hostOrIp,
        port: m.port, pingInterval: m.pingInterval, errorThreshold: m.errorThreshold,
        isGateway: m.isGateway, size: m.size, x: m.x, y: m.y,
        parentMachineId: m.parentMachineId || ""
      })),
      links: expLinks.map(l => ({ siteAId: l.siteAId, siteBId: l.siteBId }))
    };

    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
    a.href = url;
    a.download = `Checker_carte_${stamp}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }catch(e){
    alert("Erreur lors de l'export de la carte.");
  }
}

function triggerImportMap(){
  document.getElementById("importFileInput").click();
}

async function handleImportFileSelected(ev){
  const file = ev.target.files && ev.target.files[0];
  ev.target.value = ""; // permet de resélectionner le même fichier une prochaine fois
  if(!file) return;

  let payload;
  try{
    const text = await file.text();
    payload = JSON.parse(text);
  }catch(e){
    alert("Fichier invalide : impossible de lire ce fichier JSON.");
    return;
  }

  if(!payload || !Array.isArray(payload.sites) || !Array.isArray(payload.machines) || !Array.isArray(payload.links)){
    alert("Fichier invalide : ce n'est pas un export de carte Checker reconnu.");
    return;
  }

  const confirmMsg =
    `Importer ${payload.sites.length} site(s), ${payload.machines.length} équipement(s) et ${payload.links.length} lien(s) ?\n\n` +
    `⚠️ La carte actuelle sera entièrement effacée avant l'import (tous les sites, équipements et liens existants seront supprimés).`;
  if(!confirm(confirmMsg)) return;

  await clearBoard();
  await importMap(payload);
}

// Supprime tous les sites existants (et donc, en cascade côté serveur, tous
// les équipements et liens qui leur sont rattachés) avant un import, pour
// repartir d'une carte vierge plutôt que d'ajouter les éléments importés
// à ceux déjà présents.
async function clearBoard(){
  try{
    const res = await fetch(API + "/api/sites", { headers: authHeaders() });
    if(!res.ok) return;
    const existingSites = await res.json();
    for (const s of existingSites){
      try{
        await fetch(API + "/api/sites?id=" + encodeURIComponent(s.id), {
          method: "DELETE", headers: authHeaders()
        });
        delete localPos[s.id];
      }catch(e){}
    }
    openDetailsId = null;
  }catch(e){}
}

async function importMap(payload){
  const siteIdMap = {};
  const machineIdMap = {};
  let siteErrors = 0, machineErrors = 0, linkErrors = 0;

  // 1) Sites d'abord : les équipements et les liens en dépendent.
  for (const s of payload.sites){
    try{
      const res = await fetch(API + "/api/sites", {
        method: "POST", headers: authHeaders(),
        body: JSON.stringify({ name: s.name, logoUrl: s.logoUrl || "generique", x: s.x || 100, y: s.y || 100 })
      });
      if(!res.ok){ siteErrors++; continue; }
      const created = await res.json();
      if(s.id) siteIdMap[s.id] = created.id;
    }catch(e){ siteErrors++; }
  }

  // 2) Équipements, sans le chaînage parent/enfant dans un premier temps
  // (un équipement parent peut apparaître plus loin dans le fichier).
  for (const m of payload.machines){
    const newSiteId = siteIdMap[m.siteId];
    if(!newSiteId){ machineErrors++; continue; }
    try{
      const res = await fetch(API + "/api/machines", {
        method: "POST", headers: authHeaders(),
        body: JSON.stringify({
          siteId: newSiteId, name: m.name, type: m.type, hostOrIp: m.hostOrIp,
          port: m.port, pingInterval: m.pingInterval, errorThreshold: m.errorThreshold,
          isGateway: m.isGateway, x: m.x || 150, y: m.y || 150, size: m.size || "medium",
          parentMachineId: ""
        })
      });
      if(!res.ok){ machineErrors++; continue; }
      const created = await res.json();
      if(m.id) machineIdMap[m.id] = created.id;
    }catch(e){ machineErrors++; }
  }

  // 3) Une fois tous les équipements créés, on rétablit le chaînage
  // parent/enfant en remappant les identifiants d'origine vers les nouveaux.
  for (const m of payload.machines){
    if(!m.parentMachineId) continue;
    const newId = machineIdMap[m.id];
    const newParentId = machineIdMap[m.parentMachineId];
    if(!newId || !newParentId) continue;
    try{
      await fetch(API + "/api/machines/details", {
        method: "PUT", headers: authHeaders(),
        body: JSON.stringify({
          id: newId, siteId: siteIdMap[m.siteId], name: m.name, type: m.type, hostOrIp: m.hostOrIp,
          port: m.port, pingInterval: m.pingInterval, errorThreshold: m.errorThreshold,
          isGateway: m.isGateway, size: m.size || "medium", parentMachineId: newParentId
        })
      });
    }catch(e){}
  }

  // 4) Liens entre sites.
  for (const l of payload.links){
    const a = siteIdMap[l.siteAId];
    const b = siteIdMap[l.siteBId];
    if(!a || !b || a === b) continue;
    try{
      const res = await fetch(API + "/api/links", {
        method: "POST", headers: authHeaders(),
        body: JSON.stringify({ siteAId: a, siteBId: b })
      });
      if(!res.ok) linkErrors++;
    }catch(e){ linkErrors++; }
  }

  await refreshAll();

  let summary = `Import terminé : ${Object.keys(siteIdMap).length} site(s) et ${Object.keys(machineIdMap).length} équipement(s) importés.`;
  if(siteErrors || machineErrors || linkErrors){
    summary += `\n${siteErrors} site(s), ${machineErrors} équipement(s) et ${linkErrors} lien(s) n'ont pas pu être importés.`;
  }
  alert(summary);
}

async function createLink(siteAId, siteBId){
  try {
    const res = await fetch(API + "/api/links", {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify({ siteAId, siteBId })
    });
    if(!res.ok){
      const err = await res.json().catch(()=>({}));
      alert(err.error || "Impossible de créer le lien.");
      return;
    }
    await refreshAll();
  } catch(e){
    alert("Serveur injoignable.");
  }
}

async function deleteLink(linkId){
  if(!confirm("Supprimer ce lien ?")) return;
  try {
    const res = await fetch(API + "/api/links?id=" + encodeURIComponent(linkId), {
      method: "DELETE",
      headers: authHeaders()
    });
    if(!res.ok){
      const err = await res.json().catch(()=>({}));
      alert(err.error || "Impossible de supprimer le lien.");
      return;
    }
    await refreshAll();
  } catch(e){
    alert("Serveur injoignable.");
  }
}

function makeDraggable(el, item, type){
  el.addEventListener("mousedown", (ev)=>{
    if(ev.target.closest(".detailsPopover")) return;
    if(placingSite || linkMode) return;
    if(ev.button !== 0) return;

    // Maj/Ctrl+clic sert uniquement à ajouter/retirer ce nœud de la
    // sélection (géré par le clic sur l'icône) : on ne démarre pas de
    // déplacement dans ce cas.
    if(ev.shiftKey || ev.ctrlKey || ev.metaKey) return;

    const key = nodeKey(type, item.id);
    let groupKeys;
    if(selectedNodes.has(key) && selectedNodes.size > 1){
      // Ce nœud fait déjà partie d'une sélection multiple : on déplace tout
      // le groupe, sans perturber la sélection en cours.
      groupKeys = new Set(selectedNodes);
    } else {
      // Clic simple sur un nœud non sélectionné (ou seul sélectionné) :
      // on redéfinit la sélection à ce seul nœud.
      selectedNodes.clear();
      selectedNodes.add(key);
      groupKeys = new Set(selectedNodes);
      document.querySelectorAll(".siteNode.multiSelected, .machineNode.multiSelected").forEach(n=>{
        n.classList.remove("multiSelected");
      });
      el.classList.add("multiSelected");
      renderSelectionInfo();
    }

    // On résout une fois pour toutes les éléments DOM + données de chaque
    // membre du groupe à déplacer, pour éviter de refaire un rendu complet
    // (donc de perdre les références DOM) pendant le glissement.
    const board = document.getElementById("board");
    const targets = [];
    groupKeys.forEach(k=>{
      const sep = k.indexOf(":");
      const tType = k.slice(0, sep);
      const tId = k.slice(sep + 1);
      const arr = tType === "site" ? sites : machines;
      const it = arr.find(x => String(x.id) === tId);
      const elNode = board.querySelector(`[data-node-key="${CSS.escape(k)}"]`);
      if(it && elNode) targets.push({ item: it, el: elNode, type: tType });
    });
    if(!targets.length) return;

    isDragging = true;
    let startX = ev.clientX;
    let startY = ev.clientY;

    const onMouseMove = (mev) => {
      const dx = mev.clientX - startX;
      const dy = mev.clientY - startY;
      startX = mev.clientX;
      startY = mev.clientY;

      targets.forEach(t=>{
        t.item.x += dx;
        t.item.y += dy;
        localPos[t.item.id] = { x: t.item.x, y: t.item.y };
        t.el.style.left = t.item.x + "px";
        t.el.style.top = t.item.y + "px";
      });

      renderBoardConnectionsOnly();
    };

    const onMouseUp = async () => {
      document.removeEventListener("mousemove", onMouseMove);
      document.removeEventListener("mouseup", onMouseUp);
      isDragging = false;

      await Promise.all(targets.map(t=>{
        const endpoint = (t.type === "site") ? "/api/sites/position" : "/api/machines/position";
        return fetch(API + endpoint, {
          method: "PUT", headers: authHeaders(),
          body: JSON.stringify({ id: t.item.id, x: t.item.x, y: t.item.y })
        }).catch(()=>{});
      }));
    };

    document.addEventListener("mousemove", onMouseMove);
    document.addEventListener("mouseup", onMouseUp);
  });
}

function renderBoardConnectionsOnly() {
  const svg = document.getElementById("svgLayer");
  svg.innerHTML = "";
  links.forEach(link => {
    const a = sites.find(site => site.id === link.siteAId);
    const b = sites.find(site => site.id === link.siteBId);
    if(a && b){
      const line = document.createElementNS("http://www.w3.org/2000/svg","line");
      line.setAttribute("x1", a.x);
      line.setAttribute("y1", a.y);
      line.setAttribute("x2", b.x);
      line.setAttribute("y2", b.y);
      line.setAttribute("stroke", "#6b7280");
      line.setAttribute("stroke-width", "2");
      line.setAttribute("stroke-dasharray", "6,4");
      line.setAttribute("opacity", "0.65");
      line.setAttribute("class", "siteLinkLine");
      svg.appendChild(line);

      const hitLine = document.createElementNS("http://www.w3.org/2000/svg","line");
      hitLine.setAttribute("x1", a.x);
      hitLine.setAttribute("y1", a.y);
      hitLine.setAttribute("x2", b.x);
      hitLine.setAttribute("y2", b.y);
      hitLine.setAttribute("stroke", "transparent");
      hitLine.setAttribute("stroke-width", "16");
      hitLine.setAttribute("pointer-events", "stroke");
      hitLine.setAttribute("cursor", "pointer");
      const title = document.createElementNS("http://www.w3.org/2000/svg","title");
      title.textContent = "Cliquez pour supprimer le lien";
      hitLine.appendChild(title);
      hitLine.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        await deleteLink(link.id);
      });
      svg.appendChild(hitLine);
    }
  });
  machines.forEach(m => {
    // Si l'équipement est relié visuellement à un autre équipement (chaînage), on
    // dessine ce lien-là ; sinon on garde le lien classique vers son site.
    let anchor = null;
    if (m.parentMachineId) {
      anchor = machines.find(other => other.id === m.parentMachineId);
    }
    if (!anchor) {
      anchor = sites.find(site => site.id === m.siteId);
    }
    if(anchor) {
      const line = document.createElementNS("http://www.w3.org/2000/svg","line");
      line.setAttribute("x1", anchor.x); line.setAttribute("y1", anchor.y);
      line.setAttribute("x2", m.x); line.setAttribute("y2", m.y);
      line.setAttribute("stroke", m.status==="DECONNECTE" ? "#ef4444" : "#1e3a8a");
      line.setAttribute("stroke-width", m.isGateway ? 2.5 : 1.5);
      if(m.status==="DECONNECTE") line.setAttribute("stroke-dasharray", "4,3");
      svg.appendChild(line);
    }
  });
}

function renderBoard(){
  const board = document.getElementById("board");
  const svg = document.getElementById("svgLayer");

  const maxX = Math.max(1400, ...sites.map(s => (s.x || 0) + 400), ...machines.map(m => (m.x || 0) + 400));
  const maxY = Math.max(900, ...sites.map(s => (s.y || 0) + 400), ...machines.map(m => (m.y || 0) + 400));

  svg.setAttribute("width", maxX);
  svg.setAttribute("height", maxY);
  board.querySelectorAll(".siteNode, .machineNode").forEach(n=>n.remove());
  
  renderBoardConnectionsOnly();

  machines.forEach(m => {
    const node = document.createElement("div");
    const nodeWidth = m.size === 'small' ? 80 : m.size === 'large' ? 120 : 100;
    const iconDim = m.size === 'small' ? 36 : m.size === 'large' ? 56 : 46;
    node.className = "machineNode" + (isNodeSelected("machine", m.id) ? " multiSelected" : "");
    node.dataset.nodeKey = nodeKey("machine", m.id);
    node.style.width = nodeWidth + "px";
    node.style.left = m.x + "px";
    node.style.top = m.y + "px";
    const statusClass = m.status==="CONNECTE" ? "ok" : (m.status==="DECONNECTE" ? "down" : "");

    node.innerHTML = `
      <div class="mIconWrap ${statusClass}" style="width:${iconDim}px;height:${iconDim}px;">
        ${m.isGateway ? '<div class="gwRing"></div>' : ''}
        <svg viewBox="0 0 24 24" fill="none" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${machineIconSvg(m.type)}</svg>
        <div class="statusPip ${statusClass}"></div>
      </div>
      <div class="mLabel">${escapeHtml(m.name)}</div>
    `;

    node.querySelector(".mIconWrap").addEventListener("click", (ev)=>{
      ev.stopPropagation();
      if(ev.shiftKey || ev.ctrlKey || ev.metaKey){
        toggleNodeSelection("machine", m.id);
        return;
      }
      toggleDetails("m_" + m.id);
    });

    if (openDetailsId === "m_" + m.id) {
      node.classList.add("hasOpenPopover");
      const pop = document.createElement("div");
      pop.className = "detailsPopover";
      pop.addEventListener("mousedown", ev => ev.stopPropagation());
      pop.addEventListener("click", ev => ev.stopPropagation());
      pop.innerHTML = `
        <div class="dName">${escapeHtml(m.name)}${m.isGateway ? ' · Passerelle' : ''}</div>
        <div class="dRow">Type : ${escapeHtml(m.type)}</div>
        <div class="dRow">Statut : ${statusToLabel(m.status)}</div>
        ${m.parentMachineId ? `<div class="dRow">Relié à : ${escapeHtml((machines.find(x=>x.id===m.parentMachineId)||{}).name || '?')}</div>` : ''}
        <div class="dRow">Test : ${escapeHtml(m.lastCheck)}</div>
        <div class="dRow">Seuil d'erreurs : ${m.errorThreshold ?? 1} (échecs actuels : ${m.failCount ?? 0})</div>
        <div class="dSizeRow">
          <span class="dSizeLabel">Taille</span>
          <div class="dSizeBtns">
            <button type="button" class="dSizeBtn ${m.size === 'small' ? 'active' : ''}" data-size="small">P</button>
            <button type="button" class="dSizeBtn ${m.size === 'medium' ? 'active' : ''}" data-size="medium">M</button>
            <button type="button" class="dSizeBtn ${m.size === 'large' ? 'active' : ''}" data-size="large">G</button>
          </div>
        </div>
        <div class="dActions">
          <button class="dEdit">Modifier</button>
          <button class="dLogs">🗒 Voir le journal</button>
          <button class="dDelete">Supprimer</button>
        </div>
      `;
      pop.querySelectorAll(".dSizeBtn").forEach(btn => {
        btn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          updateMachineSize(m.id, btn.getAttribute("data-size"));
        });
      });
      pop.querySelector(".dEdit").addEventListener("click", (ev) => {
        ev.stopPropagation();
        openEditMachineModal(m.id);
      });
      pop.querySelector(".dLogs").addEventListener("click", (ev) => {
        ev.stopPropagation();
        openLogsModal(m.id, m.name, false);
      });
      pop.querySelector(".dDelete").addEventListener("click", (ev) => {
        ev.stopPropagation();
        deleteMachine(m.id);
      });
      node.appendChild(pop);
    }

    makeDraggable(node, m, "machine");
    board.appendChild(node);
  });

  sites.forEach(site=>{
    const siteMachines = machines.filter(m=>m.siteId===site.id);
    const gwDown = siteMachines.some(m=>m.isGateway && m.status==="DECONNECTE");
    const selectedClass = linkMode && selectedLinkSiteId === site.id ? 'selectedSite' : '';

    const siteNode = document.createElement("div");
    siteNode.className = "siteNode " + selectedClass + (isNodeSelected("site", site.id) ? " multiSelected" : "");
    siteNode.dataset.siteId = site.id;
    siteNode.dataset.nodeKey = nodeKey("site", site.id);
    siteNode.style.left = site.x + "px";
    siteNode.style.top = site.y + "px";
    siteNode.innerHTML = `
      <div class="sIconWrap ${gwDown ? 'down' : ''}">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${siteIconSvg(site.logoUrl)}</svg>
      </div>
      <div class="siteName">${escapeHtml(site.name)}</div>
      <div class="siteMeta">${siteMachines.length} équipement(s)</div>
    `;

    siteNode.querySelector(".sIconWrap").addEventListener("click", (ev)=>{
      ev.stopPropagation();
      if(ev.shiftKey || ev.ctrlKey || ev.metaKey){
        toggleNodeSelection("site", site.id);
        return;
      }
      toggleDetails("s_" + site.id);
    });

if (openDetailsId === "s_" + site.id) {
  siteNode.classList.add("hasOpenPopover");
  const pop = document.createElement("div");
  pop.className = "detailsPopover";

  pop.addEventListener("mousedown", ev => ev.stopPropagation());

  pop.innerHTML = `
    <div class="dName">${escapeHtml(site.name)}</div>
    <div class="dRow">Équipements : ${siteMachines.length}</div>
    <div class="dActions">
      <button class="dEdit">Modifier le site</button>
      <button class="dDelete">Supprimer le site</button>
    </div>
  `;

  pop.querySelector(".dEdit").addEventListener("click", (ev) => {
    ev.stopPropagation();
    openEditSiteModal(site.id);
  });

  pop.querySelector(".dDelete").addEventListener("click", (ev) => {
    ev.stopPropagation();
    deleteSite(site.id);
  });

  siteNode.appendChild(pop);
}
    makeDraggable(siteNode, site, "site");
    board.appendChild(siteNode);
  });

  renderSelectionInfo();
}
// Au chargement de la page : si un token de session est déjà enregistré
// (connexion précédente), on rentre directement dans l'application sans
// redemander de mot de passe. Si ce token n'est plus valide (expiré ou
// serveur redémarré), le premier appel à refreshAll() dans enterApp()
// recevra une 401 et rappellera logout() automatiquement, ce qui réaffiche
// l'écran de connexion proprement.
if (TOKEN) {
  enterApp();
} else {
  document.getElementById("loginScreen").style.display = "flex";
}