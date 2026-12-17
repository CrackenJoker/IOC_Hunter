const $ = (id) => document.getElementById(id);
const state = { observations: [], analytics: null, overview: null };
const fmt = (n) => new Intl.NumberFormat("pt-PT").format(Number(n || 0));
const dateFmt = (v) => v ? new Date(v).toLocaleString("pt-PT", {day:"2-digit",month:"short",hour:"2-digit",minute:"2-digit"}) : "—";
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function api(path) {
  const response = await fetch(path);
  if (!response.ok) throw new Error("API respondeu " + response.status);
  return response.json();
}
function toast(message) {
  const node = $("toast"); node.textContent = message; node.classList.add("show");
  clearTimeout(toast.timer); toast.timer = setTimeout(() => node.classList.remove("show"), 2800);
}
function navigate(page) {
  document.querySelectorAll(".page").forEach(p => p.classList.toggle("active", p.id === "page-" + page));
  document.querySelectorAll(".nav-item").forEach(b => b.classList.toggle("active", b.dataset.page === page));
  const active = document.querySelector('.nav-item[data-page="' + page + '"]');
  $("pageCrumb").textContent = active ? active.textContent.trim() : page;
  $("sidebar").classList.remove("open");
  if (page === "indicators") loadObservations();
  if (page === "sources") loadSources();
  if (page === "collections") loadCollections();
  if (page === "analytics") loadAnalytics(true);
}
document.addEventListener("click", e => {
  const target = e.target.closest("[data-page]");
  if (target) { e.preventDefault(); navigate(target.dataset.page); }
});
$("mobileMenu").addEventListener("click", () => $("sidebar").classList.toggle("open"));
$("refreshBtn").addEventListener("click", () => refreshAll().then(() => toast("Dados actualizados")).catch(showError));
function showError(err) { console.error(err); toast("Não foi possível carregar os dados. Verifica a API."); }

function severityBadge(value) {
  const s = String(value || "info").toLowerCase();
  return '<span class="severity sev-' + esc(s) + '">' + esc(s) + '</span>';
}
function confidence(value) {
  const n = Math.max(0, Math.min(100, Number(value || 0)));
  return '<span class="confidence"><span class="confidence-track"><span style="width:' + n + '%"></span></span>' + n + '%</span>';
}
function renderObservations(rows, targetId, compact=false) {
  const target = $(targetId);
  if (!rows.length) { target.innerHTML = '<tr><td colspan="' + (compact ? 4 : 8) + '" class="empty">Sem observações para os filtros seleccionados.</td></tr>'; return; }
  target.innerHTML = rows.map(r => compact
    ? '<tr><td class="indicator-cell">' + esc(r.indicator_value) + '</td><td><span class="type-pill">' + esc(r.indicator_type) + '</span></td><td>' + severityBadge(r.severity) + '</td><td>' + confidence(r.confidence) + '</td></tr>'
    : '<tr><td class="indicator-cell">' + esc(r.indicator_value) + '</td><td><span class="type-pill">' + esc(r.indicator_type) + '</span></td><td>' + esc(r.threat_type) + '</td><td>' + esc(r.source_name) + '</td><td>' + dateFmt(r.observed_at) + '</td><td>' + confidence(r.confidence) + '</td><td>' + severityBadge(r.severity) + '</td><td>' + (r.is_synthetic ? '<span class="status-planned">SYNTHETIC</span>' : '<span class="type-pill">IMPORTED</span>') + '</td></tr>'
  ).join("");
}
async function loadObservations() {
  const params = new URLSearchParams({q:$("searchInput").value,kind:$("typeFilter").value,severity:$("severityFilter").value});
  state.observations = await api("/api/observations?" + params.toString());
  renderObservations(state.observations,"indicatorRows");
  $("resultCount").textContent = fmt(state.observations.length) + " resultados";
}
async function loadSources() {
  const rows = await api("/api/sources");
  $("sourceGrid").innerHTML = rows.map(s => '<article class="source-card"><h3>' + esc(s.source_name) + '</h3><p>' + esc(s.description || "Fonte registada no Data Warehouse.") + '</p><div class="source-meta"><span>' + esc(s.source_category) + '</span><b>' + fmt(s.observations) + ' observations</b></div></article>').join("");
}
async function loadCollections() {
  const rows = await api("/api/collections");
  $("collectionRows").innerHTML = rows.length ? rows.map(r => '<tr><td>#' + r.collection_run_id + '</td><td>' + esc(r.source_name || "Manual import") + '</td><td>' + dateFmt(r.started_at) + '</td><td><span class="status-planned">' + esc(r.status) + '</span></td><td>' + fmt(r.records_received) + '</td><td>' + fmt(r.records_loaded) + '</td><td>' + fmt(r.records_rejected) + '</td><td>' + (r.is_synthetic ? "SYNTHETIC" : "IMPORTED") + '</td></tr>').join("") : '<tr><td colspan="8" class="empty">Ainda não existem execuções de recolha.</td></tr>';
}
function drawLine(canvasId, rows) {
  const canvas = $(canvasId); if (!canvas) return;
  const rect = canvas.getBoundingClientRect(); const ratio = window.devicePixelRatio || 1;
  const w = Math.max(280, rect.width), h = canvasId === "trendChart" ? 145 : 180;
  canvas.width = w * ratio; canvas.height = h * ratio; canvas.style.height = h + "px";
  const ctx = canvas.getContext("2d"); ctx.scale(ratio,ratio); ctx.clearRect(0,0,w,h);
  const pad = {l:28,r:10,t:10,b:25}, values = rows.map(r => Number(r.observations));
  const max = Math.max(1,...values) * 1.18, innerW = w-pad.l-pad.r, innerH = h-pad.t-pad.b;
  ctx.font = "9px DM Sans"; ctx.fillStyle = "#71809a"; ctx.strokeStyle = "#26344b"; ctx.lineWidth = 1;
  for(let i=0;i<4;i++){const y=pad.t+innerH*i/3;ctx.beginPath();ctx.moveTo(pad.l,y);ctx.lineTo(w-pad.r,y);ctx.stroke();ctx.fillText(Math.round(max*(1-i/3)),2,y+3);}
  if(!rows.length){ctx.fillText("Sem dados temporais",pad.l,h/2);return;}
  const points = values.map((v,i)=>({x:pad.l+(rows.length===1?innerW/2:i*innerW/(rows.length-1)),y:pad.t+innerH-(v/max)*innerH}));
  const gradient=ctx.createLinearGradient(0,pad.t,0,h);gradient.addColorStop(0,"rgba(139,124,255,.28)");gradient.addColorStop(1,"rgba(139,124,255,0)");
  ctx.beginPath();points.forEach((p,i)=>i?ctx.lineTo(p.x,p.y):ctx.moveTo(p.x,p.y));ctx.lineTo(points.at(-1).x,pad.t+innerH);ctx.lineTo(points[0].x,pad.t+innerH);ctx.closePath();ctx.fillStyle=gradient;ctx.fill();
  ctx.beginPath();points.forEach((p,i)=>i?ctx.lineTo(p.x,p.y):ctx.moveTo(p.x,p.y));ctx.strokeStyle="#988cff";ctx.lineWidth=2;ctx.stroke();
  points.forEach(p=>{ctx.beginPath();ctx.arc(p.x,p.y,2.8,0,Math.PI*2);ctx.fillStyle="#c4bdff";ctx.fill();});
  rows.forEach((r,i)=>{if(i%Math.ceil(rows.length/5)===0||i===rows.length-1){ctx.fillStyle="#71809a";ctx.fillText(new Date(r.date).toLocaleDateString("pt-PT",{day:"2-digit",month:"short"}),points[i].x-14,h-6);}});
}
function drawDonut(rows) {
  const canvas=$("distributionChart"),ctx=canvas.getContext("2d"),colors=["#8b7cff","#4dc9d9","#5599f4","#f5a65b","#42d6a0","#7786a2"];
  const total=rows.reduce((a,r)=>a+Number(r.total),0)||1;let start=-Math.PI/2;
  ctx.clearRect(0,0,180,180);
  rows.forEach((r,i)=>{const end=start+Number(r.total)/total*Math.PI*2;ctx.beginPath();ctx.arc(90,90,65,start,end);ctx.strokeStyle=colors[i%colors.length];ctx.lineWidth=17;ctx.stroke();start=end;});
  ctx.fillStyle="#e8edf7";ctx.font="600 21px Space Grotesk";ctx.textAlign="center";ctx.fillText(fmt(total),90,88);
  ctx.fillStyle="#8290a9";ctx.font="9px DM Sans";ctx.fillText("OBSERVATIONS",90,104);
  $("distributionLegend").innerHTML=rows.map((r,i)=>'<div class="legend-item"><span class="legend-dot" style="background:' + colors[i%colors.length] + '"></span>' + esc(r.threat_type) + '<b style="margin-left:auto;color:#dce4f2">' + fmt(r.total) + '</b></div>').join("");
}
function renderTlds(rows,targetId) {
  const target=$(targetId);if(!rows.length){target.innerHTML='<p class="empty">Sem métricas TLD disponíveis.</p>';return;}
  const max=Math.max(...rows.map(r=>Number(r.observed_abuse_rate||0)),.00001);
  target.innerHTML=rows.map(r=>'<div class="tld-row"><span class="tld-name">.' + esc(r.tld) + '</span><div class="tld-track"><span style="width:' + Math.max(2,Number(r.observed_abuse_rate||0)/max*100) + '%"></span></div><span class="tld-rate">' + Number(r.observed_abuse_rate||0).toFixed(4) + '%</span></div>').join("");
}
async function loadAnalytics(full=false) {
  const data=await api("/api/analytics");state.analytics=data;
  if(full)drawLine("trendChartFull",data.trend);
  renderTlds(data.tlds,"tldAnalytics");
  $("anomalyList").innerHTML=data.anomalies.length?data.anomalies.map(a=>'<div class="anomaly-item"><div><b>' + dateFmt(a.date) + '</b><small>' + fmt(a.observations) + ' observations · ' + esc(a.interpretation) + '</small></div><span class="z-score">z ' + a.z_score + '</span></div>').join(""):'<p class="empty">Não foram encontrados desvios relevantes na série actual.</p>';
}
async function refreshAll() {
  const [overview, observations, analytics] = await Promise.all([api("/api/overview"),api("/api/observations?limit=6"),api("/api/analytics")]);
  state.overview=overview;state.analytics=analytics;
  $("kpiIndicators").textContent=fmt(overview.total_indicators);
  $("kpiObservations").textContent=fmt(overview.total_observations);
  $("kpiSources").textContent=fmt(overview.active_sources);
  $("kpiPriority").textContent=fmt(overview.high_priority);
  $("todayLabel").textContent=new Date().toLocaleDateString("pt-PT",{day:"2-digit",month:"long",year:"numeric"});
  renderObservations(observations,"latestRows",true);
  drawLine("trendChart",analytics.trend);drawDonut(analytics.distribution);renderTlds(analytics.tlds,"tldList");
}
$("searchInput").addEventListener("input", debounce(() => loadObservations().catch(showError),300));
$("typeFilter").addEventListener("change", () => loadObservations().catch(showError));
$("severityFilter").addEventListener("change", () => loadObservations().catch(showError));
$("csvInput").addEventListener("change", async e => {
  const file=e.target.files[0];if(!file)return;
  const form=new FormData();form.append("file",file);
  $("uploadFeedback").textContent="A importar e validar registos...";
  try{const res=await fetch("/api/ingest/csv",{method:"POST",body:form});const body=await res.json();if(!res.ok)throw new Error(body.detail||"Falha na importação");
    $("uploadFeedback").textContent="Importação concluída: " + body.loaded + " carregados, " + body.rejected + " rejeitados.";
    toast("Importação concluída");await refreshAll();await loadObservations();
  }catch(err){$("uploadFeedback").textContent="Erro: "+err.message;toast("Falha na importação");}
  e.target.value="";
});
function debounce(fn,wait){let timer;return(...args)=>{clearTimeout(timer);timer=setTimeout(()=>fn(...args),wait);};}
refreshAll().catch(showError);
