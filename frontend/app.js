const $ = (id) => document.getElementById(id);
const fmt = (n) => new Intl.NumberFormat("pt-PT").format(Number(n || 0));
const dateFmt = (v) => v ? new Date(v).toLocaleString("pt-PT", {day:"2-digit",month:"short",hour:"2-digit",minute:"2-digit"}) : "—";
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function api(path) { const r=await fetch(path); if(!r.ok)throw new Error("API respondeu "+r.status); return r.json(); }
function toast(message){const n=$("toast");n.textContent=message;n.classList.add("show");clearTimeout(toast.timer);toast.timer=setTimeout(()=>n.classList.remove("show"),2800);}
function showError(err){console.error(err);toast("Não foi possível carregar os dados. Verifica a API.");}
function navigate(page){document.querySelectorAll(".page").forEach(p=>p.classList.toggle("active",p.id==="page-"+page));document.querySelectorAll(".nav-item").forEach(b=>b.classList.toggle("active",b.dataset.page===page));const a=document.querySelector('.nav-item[data-page="'+page+'"]');$("pageCrumb").textContent=a?a.textContent.trim():page;$("sidebar").classList.remove("open");if(page==="indicators"){loadObservations();loadSiteObservations();}if(page==="lookup")$("lookupValue").focus();if(page==="sources")loadSources();if(page==="collections")loadCollections();if(page==="analytics")loadAnalytics(true);if(page==="site-analytics")loadSiteAnalytics().catch(showError);if(page==="mining")loadMining();}
document.addEventListener("change",e=>{
  const selector=e.target.closest("[data-site-chart-type]");if(!selector)return;
  const chartId=selector.dataset.siteChartType;siteChartTypes[chartId]=selector.value;refreshSiteChart(chartId);
});
document.addEventListener("click",e=>{const t=e.target.closest("[data-page]");if(t){e.preventDefault();navigate(t.dataset.page);}});
$("mobileMenu").addEventListener("click",()=>$("sidebar").classList.toggle("open"));
$("refreshBtn").addEventListener("click",()=>refreshAll().then(()=>toast("Dados actualizados")).catch(showError));
function severityBadge(v){const s=String(v||"info").toLowerCase();return '<span class="severity sev-'+esc(s)+'">'+esc(s)+'</span>';}
function confidence(v){const n=Math.max(0,Math.min(100,Number(v||0)));return '<span class="confidence"><span class="confidence-track"><span style="width:'+n+'%"></span></span>'+n+'%</span>';}
function renderObservations(rows,targetId,compact=false){const t=$(targetId);if(!rows.length){t.innerHTML='<tr><td colspan="'+(compact?4:8)+'" class="empty">Sem observações para os filtros seleccionados.</td></tr>';return;}t.innerHTML=rows.map(r=>compact?'<tr><td class="indicator-cell">'+esc(r.indicator_value)+'</td><td><span class="type-pill">'+esc(r.indicator_type)+'</span></td><td>'+severityBadge(r.severity)+'</td><td>'+confidence(r.confidence)+'</td></tr>':'<tr><td class="indicator-cell">'+esc(r.indicator_value)+'</td><td><span class="type-pill">'+esc(r.indicator_type)+'</span></td><td>'+esc(r.threat_type)+'</td><td>'+esc(r.source_name)+'</td><td>'+dateFmt(r.observed_at)+'</td><td>'+confidence(r.confidence)+'</td><td>'+severityBadge(r.severity)+'</td><td>'+(r.is_synthetic?'<span class="status-planned">SYNTHETIC</span>':'<span class="type-pill">IMPORTED</span>')+'</td></tr>').join("");}
async function loadObservations(){const p=new URLSearchParams({q:$("searchInput").value,kind:$("typeFilter").value,severity:$("severityFilter").value});const rows=await api("/api/observations?"+p);renderObservations(rows,"indicatorRows");$("resultCount").textContent=fmt(rows.length)+" resultados";}
async function loadSiteObservations(){const p=new URLSearchParams({q:$("siteSearch").value,classification:$("siteClassification").value,limit:200});const rows=await api("/api/site-observations?"+p);$("siteResultCount").textContent=fmt(rows.length)+" REGISTOS";const target=$("siteObservationRows");if(!rows.length){target.innerHTML='<tr><td colspan="7" class="empty">Ainda não existem dados Excel ou nenhum registo corresponde aos filtros.</td></tr>';return;}target.innerHTML=rows.map(r=>'<tr><td class="indicator-cell">'+esc(r.domain_name)+'</td><td>'+esc(r.classification)+'</td><td>'+esc(r.ip_address)+'</td><td>'+esc(r.tld)+'</td><td>'+esc(r.provider_name)+'</td><td>'+fmt(r.virustotal_alert_count)+' <small>'+esc(r.virustotal_alert_band)+'</small></td><td>'+esc(r.login_detected)+'</td></tr>').join("");}
const siteAnalyticsFilters = { classification:"", domain:"", vt_band:"", login_form:"" };
function currentSiteAnalyticsParams(){
  const p=new URLSearchParams();
  if($("siteStartDate").value)p.set("start_date",$("siteStartDate").value);
  if($("siteEndDate").value)p.set("end_date",$("siteEndDate").value);
  Object.entries(siteAnalyticsFilters).forEach(([k,v])=>{if(v!=="")p.set(k,v);});
  return p;
}
function renderSiteActiveFilters(){
  const labels=[];
  if($("siteStartDate").value)labels.push("De "+$("siteStartDate").value);
  if($("siteEndDate").value)labels.push("Até "+$("siteEndDate").value);
  if(siteAnalyticsFilters.classification)labels.push("Classificação: "+siteAnalyticsFilters.classification);
  if(siteAnalyticsFilters.domain)labels.push("Domínio: "+siteAnalyticsFilters.domain);
  if(siteAnalyticsFilters.vt_band)labels.push("Banda VT: "+siteAnalyticsFilters.vt_band);
  if(siteAnalyticsFilters.login_form!=="")labels.push(siteAnalyticsFilters.login_form==="true"?"Com formulário de login":"Sem formulário de login");
  $("siteActiveFilters").textContent=labels.length?"Filtros activos · "+labels.join("  |  "):"Sem filtros adicionais. A visualizar todo o histórico.";
}
const siteChartTypes = {trend:"line",classification:"donut",domains:"bar",vt:"bar",login:"bar"};
const siteChartData = {};
const siteChartColors = ["#8b7cff","#4dc9d9","#5599f4","#f5a65b","#42d6a0","#e879a9","#91a5c7","#d7b56d"];
function renderSiteChart(chartId, targetId, rows, labelKey, valueKey, filterKey, detailFn, kind){
  const target=$(targetId); if(!target)return;
  siteChartData[chartId]={targetId,rows,labelKey,valueKey,filterKey,detailFn,kind};
  const type=siteChartTypes[chartId]||"bar";
  if(!rows.length){target.innerHTML='<p class="empty">Sem dados para os filtros seleccionados.</p>';return;}
  const total=rows.reduce((sum,r)=>sum+Number(r[valueKey]||0),0);
  if(type==="table"){
    target.innerHTML='<div class="table-wrap site-chart-table"><table><thead><tr><th>CATEGORIA</th><th>VALOR</th><th>DETALHES</th></tr></thead><tbody>'+rows.map(r=>{
      const label=String(r[labelKey]??"Não informado"),value=Number(r[valueKey]||0),detail=detailFn?detailFn(r):"";
      const filterValue=filterKey==="login_form"?String(r.value):label;
      return '<tr><td>'+(filterKey?'<button type="button" class="site-table-filter" data-site-filter="'+esc(filterKey)+'" data-site-value="'+esc(filterValue)+'">'+esc(label)+'</button>':esc(label))+'</td><td>'+fmt(value)+'</td><td>'+esc(detail)+'</td></tr>';
    }).join("")+'</tbody></table></div>';
    return;
  }
  if(type==="pie"||type==="donut"){
    let offset=0;
    const stops=rows.map((r,i)=>{
      const value=Number(r[valueKey]||0),start=offset;offset+=total?value/total*100:0;
      return siteChartColors[i%siteChartColors.length]+' '+start.toFixed(2)+'% '+offset.toFixed(2)+'%';
    });
    const filterButtons=rows.map((r,i)=>{
      const label=String(r[labelKey]??"Não informado"),filterValue=filterKey==="login_form"?String(r.value):label;
      const active=filterKey&&String(siteAnalyticsFilters[filterKey])===filterValue&&siteAnalyticsFilters[filterKey]!=="";
      return '<button type="button" class="site-pie-legend-item'+(active?' is-selected':'')+'" '+(filterKey?'data-site-filter="'+esc(filterKey)+'" data-site-value="'+esc(filterValue)+'"':'')+'><span class="site-pie-dot" style="background:'+siteChartColors[i%siteChartColors.length]+'"></span><span>'+esc(label)+'</span><b>'+fmt(r[valueKey])+'</b><small>'+(total?(Number(r[valueKey]||0)/total*100).toFixed(1):"0.0")+'%</small></button>';
    }).join("");
    target.innerHTML='<div class="site-pie-layout"><div class="site-pie '+(type==="donut"?'is-donut':'')+'" style="background:conic-gradient('+stops.join(",")+')">'+(type==="donut"?'<div class="site-pie-hole"><b>'+fmt(total)+'</b><small>Total</small></div>':'')+'</div><div class="site-pie-legend">'+filterButtons+'</div></div>';
    return;
  }
  if(kind==="trend"&&type==="line"){
    target.innerHTML='<canvas id="'+targetId+'Canvas" class="site-trend-canvas"></canvas>';
    drawLine(targetId+"Canvas",rows);
    return;
  }
  const max=Math.max(1,...rows.map(r=>Number(r[valueKey]||0)));
  target.innerHTML=rows.map(r=>{
    const value=Number(r[valueKey]||0),detail=detailFn?detailFn(r):"";
    const label=String(r[labelKey]??"Não informado"),filterValue=filterKey==="login_form"?String(r.value):label;
    const active=filterKey&&String(siteAnalyticsFilters[filterKey])===filterValue&&siteAnalyticsFilters[filterKey]!=="";
    return '<button type="button" class="site-bar-row site-filter-btn'+(active?' is-selected':'')+'" '+(filterKey?'data-site-filter="'+esc(filterKey)+'" data-site-value="'+esc(filterValue)+'"':'')+' title="'+(filterKey?'Seleccionar para filtrar todos os gráficos':'')+'"><span class="site-bar-label"><span>'+esc(label)+'</span><b>'+fmt(value)+'</b></span><span class="site-bar-track"><span style="width:'+Math.max(value>0?1:0,value/max*100)+'%"></span></span>'+(detail?'<small>'+esc(detail)+'</small>':'')+'</button>';
  }).join("");
}
function refreshSiteChart(chartId){
  const d=siteChartData[chartId];if(d)renderSiteChart(chartId,d.targetId,d.rows,d.labelKey,d.valueKey,d.filterKey,d.detailFn,d.kind);
}
async function loadSiteAnalytics(){
  const params=currentSiteAnalyticsParams();
  const d=await api("/api/site-analytics?"+params.toString());
  const k=d.summary||{};
  $("siteKpiObservations").textContent=fmt(k.total_observations);
  $("siteKpiDomains").textContent=fmt(k.unique_domains);
  $("siteKpiFraud").textContent=fmt(k.fraudulent_domains);
  $("siteKpiVT").textContent=fmt(k.virustotal_alerts);
  renderSiteChart("trend","siteTrendChart",d.trend||[],"date","observations",null,r=>"Observações registadas","trend");
  renderSiteChart("classification","siteClassificationBars",d.classifications||[],"classification","total","classification",null,"category");
  renderSiteChart("domains","siteTopDomains",d.top_domains||[],"domain_name","observations","domain",r=>"Classificação: "+r.classification+" · Máx. alertas VT: "+fmt(r.max_vt_alerts),"category");
  renderSiteChart("vt","siteVTBars",d.vt_bands||[],"band","total","vt_band",null,"category");
  renderSiteChart("login","siteLoginBars",d.login||[],"category","total","login_form",null,"category");
  renderSiteActiveFilters();
}
function applySiteDateFilters(){
  const start=$("siteStartDate").value,end=$("siteEndDate").value;
  if(start&&end&&start>end){toast("A data inicial não pode ser posterior à data final.");return;}
  loadSiteAnalytics().catch(showError);
}
$("applySiteFilters").addEventListener("click",applySiteDateFilters);
$("resetSiteFilters").addEventListener("click",()=>{
  $("siteStartDate").value="";$("siteEndDate").value="";
  Object.keys(siteAnalyticsFilters).forEach(k=>siteAnalyticsFilters[k]="");
  loadSiteAnalytics().catch(showError);
});
document.addEventListener("click",e=>{
  const bar=e.target.closest("[data-site-filter]");
  if(!bar)return;
  const key=bar.dataset.siteFilter,value=bar.dataset.siteValue;
  if(!key)return;
  siteAnalyticsFilters[key]=siteAnalyticsFilters[key]===value?"":value;
  loadSiteAnalytics().catch(showError);
});
async function loadSources(){const rows=await api("/api/sources");$("sourceGrid").innerHTML=rows.map(s=>'<article class="source-card"><h3>'+esc(s.source_name)+'</h3><p>'+esc(s.description||"Fonte registada no Data Warehouse.")+'</p><div class="source-meta"><span>'+esc(s.source_category)+'</span><b>'+fmt(s.observations)+' observations</b></div></article>').join("");}
async function loadCollections(){const rows=await api("/api/collections");$("collectionRows").innerHTML=rows.length?rows.map(r=>'<tr><td>#'+r.collection_run_id+'</td><td>'+esc(r.source_name||"Manual import")+'</td><td>'+dateFmt(r.started_at)+'</td><td><span class="status-planned">'+esc(r.status)+'</span></td><td>'+fmt(r.records_received)+'</td><td>'+fmt(r.records_loaded)+'</td><td>'+fmt(r.records_rejected)+'</td><td>'+(r.is_synthetic?"SYNTHETIC":"IMPORTED")+'</td></tr>').join(""):'<tr><td colspan="8" class="empty">Ainda não existem execuções de recolha.</td></tr>';}
function drawLine(id,rows){const c=$(id);if(!c)return;const rect=c.getBoundingClientRect(),ratio=window.devicePixelRatio||1,w=Math.max(280,rect.width),h=id==="trendChart"?145:180;c.width=w*ratio;c.height=h*ratio;c.style.height=h+"px";const x=c.getContext("2d");x.scale(ratio,ratio);x.clearRect(0,0,w,h);const pad={l:28,r:10,t:10,b:25},v=rows.map(r=>Number(r.observations)),max=Math.max(1,...v)*1.18,iw=w-pad.l-pad.r,ih=h-pad.t-pad.b;x.font="9px DM Sans";x.fillStyle="#71809a";x.strokeStyle="#26344b";for(let i=0;i<4;i++){const y=pad.t+ih*i/3;x.beginPath();x.moveTo(pad.l,y);x.lineTo(w-pad.r,y);x.stroke();x.fillText(Math.round(max*(1-i/3)),2,y+3);}if(!rows.length){x.fillText("Sem dados temporais",pad.l,h/2);return;}const pts=v.map((n,i)=>({x:pad.l+(rows.length===1?iw/2:i*iw/(rows.length-1)),y:pad.t+ih-(n/max)*ih}));const g=x.createLinearGradient(0,pad.t,0,h);g.addColorStop(0,"rgba(139,124,255,.28)");g.addColorStop(1,"rgba(139,124,255,0)");x.beginPath();pts.forEach((p,i)=>i?x.lineTo(p.x,p.y):x.moveTo(p.x,p.y));x.lineTo(pts.at(-1).x,pad.t+ih);x.lineTo(pts[0].x,pad.t+ih);x.closePath();x.fillStyle=g;x.fill();x.beginPath();pts.forEach((p,i)=>i?x.lineTo(p.x,p.y):x.moveTo(p.x,p.y));x.strokeStyle="#988cff";x.lineWidth=2;x.stroke();pts.forEach(p=>{x.beginPath();x.arc(p.x,p.y,2.8,0,Math.PI*2);x.fillStyle="#c4bdff";x.fill();});rows.forEach((r,i)=>{if(i%Math.ceil(rows.length/5)===0||i===rows.length-1){x.fillStyle="#71809a";x.fillText(new Date(r.date).toLocaleDateString("pt-PT",{day:"2-digit",month:"short"}),pts[i].x-14,h-6);}});}
function drawDonut(rows){const c=$("distributionChart"),x=c.getContext("2d"),colors=["#8b7cff","#4dc9d9","#5599f4","#f5a65b","#42d6a0","#7786a2"],total=rows.reduce((a,r)=>a+Number(r.total),0)||1;let start=-Math.PI/2;x.clearRect(0,0,180,180);rows.forEach((r,i)=>{const end=start+Number(r.total)/total*Math.PI*2;x.beginPath();x.arc(90,90,65,start,end);x.strokeStyle=colors[i%colors.length];x.lineWidth=17;x.stroke();start=end;});x.fillStyle="#e8edf7";x.font="600 21px Space Grotesk";x.textAlign="center";x.fillText(fmt(total),90,88);x.fillStyle="#8290a9";x.font="9px DM Sans";x.fillText("OBSERVATIONS",90,104);$("distributionLegend").innerHTML=rows.map((r,i)=>'<div class="legend-item"><span class="legend-dot" style="background:'+colors[i%colors.length]+'"></span>'+esc(r.threat_type)+'<b style="margin-left:auto;color:#dce4f2">'+fmt(r.total)+'</b></div>').join("");}
function renderTlds(rows,id){const t=$(id);if(!rows.length){t.innerHTML='<p class="empty">Sem métricas TLD disponíveis.</p>';return;}const max=Math.max(...rows.map(r=>Number(r.observed_abuse_rate||0)),.00001);t.innerHTML=rows.map(r=>'<div class="tld-row"><span class="tld-name">.'+esc(r.tld)+'</span><div class="tld-track"><span style="width:'+Math.max(2,Number(r.observed_abuse_rate||0)/max*100)+'%"></span></div><span class="tld-rate">'+Number(r.observed_abuse_rate||0).toFixed(4)+'%</span></div>').join("");}
async function loadAnalytics(full=false){const d=await api("/api/analytics");if(full)drawLine("trendChartFull",d.trend);renderTlds(d.tlds,"tldAnalytics");$("anomalyList").innerHTML=d.anomalies.length?d.anomalies.map(a=>'<div class="anomaly-item"><div><b>'+dateFmt(a.date)+'</b><small>'+fmt(a.observations)+' observations · '+esc(a.interpretation)+'</small></div><span class="z-score">z '+a.z_score+'</span></div>').join(""):'<p class="empty">Não foram encontrados desvios relevantes na série actual.</p>';return d;}
async function loadMining(){const d=await api("/api/analytics");$("clusterResults").innerHTML=d.clusters.length?d.clusters.map(c=>'<div class="anomaly-item"><div><b>Cluster '+c.cluster+' · '+fmt(c.indicators)+' indicadores</b><small>Confiança média '+c.avg_confidence+'% · '+fmt(c.total_reports)+' reports · '+esc(c.types.join(", "))+'<br>Exemplos: '+esc(c.examples.join(", "))+'</small></div><span class="z-score">K '+c.cluster+'</span></div>').join(""):'<p class="empty">Dados insuficientes para agrupamento.</p>';$("associationRows").innerHTML=d.associations.length?d.associations.map(a=>'<tr><td>'+esc(a.indicator_type)+'</td><td>'+esc(a.threat_type)+'</td><td>'+a.support+'</td><td>'+a.confidence+'</td><td>'+a.lift+'</td></tr>').join(""):'<tr><td colspan="5" class="empty">Sem associações calculáveis.</td></tr>';}
async function refreshAll(){
  const results=await Promise.allSettled([
    api("/api/overview"),
    api("/api/observations?limit=6"),
    api("/api/analytics")
  ]);
  const errors=[];
  const [overviewResult,latestResult,analyticsResult]=results;
  if(overviewResult.status==="fulfilled"){
    const o=overviewResult.value||{};
    $("kpiIndicators").textContent=fmt(o.total_indicators);
    $("kpiObservations").textContent=fmt(o.total_observations);
    $("kpiSources").textContent=fmt(o.active_sources);
    $("kpiPriority").textContent=fmt(o.high_priority);
  }else errors.push("overview: "+overviewResult.reason.message);
  $("todayLabel").textContent=new Date().toLocaleDateString("pt-PT",{day:"2-digit",month:"long",year:"numeric"});
  if(latestResult.status==="fulfilled")renderObservations(latestResult.value||[],"latestRows",true);
  else errors.push("observations: "+latestResult.reason.message);
  if(analyticsResult.status==="fulfilled"){
    const d=analyticsResult.value||{};
    drawLine("trendChart",d.trend||[]);
    drawDonut(d.distribution||[]);
    renderTlds(d.tlds||[],"tldList");
  }else errors.push("analytics: "+analyticsResult.reason.message);
  if(errors.length)throw new Error("Falha parcial no Dashboard — "+errors.join(" | "));
}
$("searchInput").addEventListener("input",debounce(()=>loadObservations().catch(showError),300));$("typeFilter").addEventListener("change",()=>loadObservations().catch(showError));$("severityFilter").addEventListener("change",()=>loadObservations().catch(showError));$("siteSearch").addEventListener("input",debounce(()=>loadSiteObservations().catch(showError),300));$("siteClassification").addEventListener("change",()=>loadSiteObservations().catch(showError));
$("csvInput").addEventListener("change",async e=>{const f=e.target.files[0];if(!f)return;const isExcel=f.name.toLowerCase().endsWith(".xlsx");const endpoint=isExcel?"/api/ingest/excel":"/api/ingest/csv";const form=new FormData();form.append("file",f);$("uploadFeedback").textContent="A validar folhas, dimensões e relações do ficheiro...";try{const r=await fetch(endpoint,{method:"POST",body:form}),b=await r.json();if(!r.ok)throw new Error(b.detail||"Falha na importação");$("uploadFeedback").textContent=(b.already_imported?"Ficheiro já importado anteriormente. ":"Importação concluída. ")+b.loaded+" registos carregados, "+(b.rejected??b.skipped??0)+" rejeitados/ignorados. "+(b.message||"");toast(b.already_imported?"Ficheiro já existente":"Importação concluída");await refreshAll();await loadObservations();if(isExcel)await loadSiteObservations();}catch(err){$("uploadFeedback").textContent="Erro: "+err.message;toast("Falha na importação");}e.target.value="";});

function providerStatusLabel(status){return ({found:"REGISTO ENCONTRADO",not_found:"SEM REGISTO",not_configured:"NÃO CONFIGURADO",not_applicable:"NÃO APLICÁVEL",rate_limited:"LIMITE ATINGIDO",auth_error:"ERRO DE AUTENTICAÇÃO",timeout:"TEMPO ESGOTADO",unavailable:"INDISPONÍVEL",invalid_response:"RESPOSTA INVÁLIDA"})[status]||String(status||"desconhecido").toUpperCase();}
function renderProviderCard(title,data){
  const rows=[];
  const add=(label,value)=>{if(value!==null&&value!==undefined&&value!=="")rows.push('<div class="lookup-metric"><span>'+esc(label)+'</span><b>'+esc(value)+'</b></div>');};
  if(data.status==="found"&&title==="VirusTotal"){
    const s=data.analysis||{};add("Detecções maliciosas",s.malicious);add("Suspeitas",s.suspicious);add("Inofensivas",s.harmless);add("Não detectadas",s.undetected);add("Motores com resultado",s.total_engines);add("Reputação",data.reputation);add("País",data.country);add("Organização / ASN",data.as_owner);add("Nome associado",data.meaningful_name);
  }else if(data.status==="found"){
    add("Abuse confidence",String(data.abuse_confidence_score)+"%");add("Total de denúncias",data.total_reports);add("Utilizadores distintos",data.distinct_users);add("País",data.country_code);add("ISP",data.isp);add("Domínio",data.domain);add("Tipo de utilização",data.usage_type);add("Última denúncia",data.last_reported_at);add("Período",String(data.query_period_days)+" dias");
  }
  return '<article class="panel provider-card"><div class="provider-heading"><h2>'+esc(title)+'</h2><span class="provider-status status-'+esc(data.status)+'">'+esc(providerStatusLabel(data.status))+'</span></div>'+(data.message?'<p class="provider-message">'+esc(data.message)+'</p>':'')+(rows.length?'<div class="lookup-metrics">'+rows.join("")+'</div>':'')+(data.categories&&data.categories.length?'<div class="lookup-tags">'+data.categories.map(x=>'<span>'+esc(x)+'</span>').join("")+'</div>':'')+(data.tags&&data.tags.length?'<div class="lookup-tags">'+data.tags.map(x=>'<span>'+esc(x)+'</span>').join("")+'</div>':'')+(data.permalink?'<a class="lookup-link" href="'+esc(data.permalink)+'" target="_blank" rel="noopener noreferrer">Abrir no VirusTotal ↗</a>':'')+'</article>';
}
function renderLookupResult(result){
  const i=result.indicator, p=result.providers, a=result.interpretation;
  $("lookupResults").innerHTML='<div class="lookup-result-heading"><div><div class="eyebrow">RESULTADO DA CONSULTA</div><h2>'+esc(i.value)+'</h2><span class="type-pill">'+esc(i.type)+'</span></div><span class="lookup-verdict">'+esc(a.title)+'</span></div><div class="provider-grid">'+renderProviderCard("VirusTotal",p.virustotal)+renderProviderCard("AbuseIPDB",p.abuseipdb)+'</div><article class="panel interpretation lookup-interpretation"><div class="interpret-icon">i</div><div><h2>Interpretação</h2><ul>'+a.notes.map(n=>'<li>'+esc(n)+'</li>').join("")+'</ul><p>'+esc(a.warning)+'</p></div></article>';
}
$("lookupForm").addEventListener("submit",async e=>{
  e.preventDefault();
  if(!$("lookupConsent").checked){$("lookupFeedback").textContent="Confirma o aviso de privacidade antes de continuar.";return;}
  const button=$("lookupSubmit");button.disabled=true;button.textContent="A consultar...";$("lookupFeedback").textContent="A consultar VirusTotal e AbuseIPDB. Isto pode demorar alguns segundos.";$("lookupResults").innerHTML="";
  try{
    const response=await fetch("/api/enrich",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({indicator_type:$("lookupType").value,indicator_value:$("lookupValue").value})});
    const body=await response.json();if(!response.ok)throw new Error(body.detail||"Falha na consulta.");
    renderLookupResult(body);$("lookupFeedback").textContent="Consulta concluída. Os resultados são sinais de investigação, não uma decisão automática.";
  }catch(err){$("lookupFeedback").textContent="Erro: "+err.message;}
  finally{button.disabled=false;button.textContent="Analisar indicador ↗";}
});

function debounce(fn,wait){let timer;return(...args)=>{clearTimeout(timer);timer=setTimeout(()=>fn(...args),wait);};}
refreshAll().catch(showError);
