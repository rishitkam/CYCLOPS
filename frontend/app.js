const $ = id => document.getElementById(id);
const fmt = n => (n ?? 0).toLocaleString();
// Everything below comes off the wire, and attackers choose what goes on the wire.
// A hostile domain name must arrive on screen as text, never as markup.
const ESC = {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"};
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ESC[c]);

async function j(url, opts){ const r = await fetch(url, opts); if(!r.ok) throw new Error(url+" "+r.status); return r.json(); }

async function refreshStatus(){
  try{
    const s = await j("/api/status");
    $("engine").textContent = "engine " + (s.engine_version||"—");
    $("sensor").textContent = "sensor " + (s.sensor_id||"—");
    const intact = s.ledger && s.ledger.chain_intact;
    $("ledger").innerHTML = '<span class="dot '+(intact?'on':'')+'"></span>ledger '+(intact?'intact':'—');
    const m = s.metrics||{};
    $("m-packets").textContent = fmt(m.packets_processed);
    $("m-flows").textContent = fmt(m.flows_created);
    $("m-alerts").textContent = fmt(m.alerts_generated);
    $("m-incidents").textContent = fmt(m.incidents_created);
    $("m-pps").textContent = fmt((m.processing||{}).packets_per_second);
    const d = s.detectors||{};
    $("detectors").innerHTML = Object.keys(d).length
      ? Object.entries(d).map(([k,v])=>'<span class="chip '+(v==="online"?"on":"")+'">'+esc(k)+'</span>').join("")
      : '<span class="muted">—</span>';
  }catch(e){ /* backend not ready yet */ }
}

function sevClass(s){ s=(s||"").toLowerCase(); return ["critical","high","medium","low"].includes(s)?s:"low"; }

async function refreshAlerts(){
  try{
    const p = await j("/api/alerts?limit=100");
    const items = p.items||[];
    if(!items.length){ $("alerts-wrap").innerHTML = '<div class="empty">No alerts yet — upload a capture.</div>'; return; }
    const rows = items.map(a=>{
      const conf = a.confidence!=null ? (a.confidence*100).toFixed(1)+"%" : "—";
      return `<tr>
        <td><span class="sev ${sevClass(a.severity)}">${esc(a.severity).toUpperCase()}</span></td>
        <td class="mono">${esc(a.detector)}</td>
        <td>${esc(a.threat)}<div class="muted mono">${esc(a.title)}</div></td>
        <td class="mono">${conf}</td>
        <td class="mono">${esc(a.source)}</td>
        <td><button class="btn-v" data-ev="${esc(a.evidence_id)}">verify</button><span class="verdict" id="v-${esc(a.evidence_id)}"></span></td>
      </tr>`;
    }).join("");
    $("alerts-wrap").innerHTML = `<table><thead><tr>
      <th>Severity</th><th>Detector</th><th>Threat</th><th>Conf.</th><th>Source</th><th>Evidence</th>
      </tr></thead><tbody>${rows}</tbody></table>`;
    $("alerts-wrap").querySelectorAll("button[data-ev]").forEach(b=>b.onclick=()=>verify(b.dataset.ev));
  }catch(e){}
}

async function verify(id){
  if(!id) return;
  const el = $("v-"+id); el.textContent="…"; el.className="verdict";
  try{
    const r = await j("/api/evidence/"+encodeURIComponent(id)+"/verify");
    el.textContent = r.verified ? "✓ sealed" : "✗ TAMPER";
    el.className = "verdict "+(r.verified?"ok":"bad");
  }catch(e){ el.textContent="error"; el.className="verdict bad"; }
}

$("upload").onclick = async ()=>{
  const f = $("pcap").files[0];
  if(!f){ $("job").textContent="choose a .pcap first"; return; }
  $("upload").disabled=true; $("job").textContent="uploading "+f.name+"…";
  try{
    const fd = new FormData(); fd.append("file", f);
    const r = await j("/api/pcap/upload",{method:"POST",body:fd});
    const jobId = r.job_id; $("job").textContent="queued "+jobId;
    const poll = setInterval(async ()=>{
      try{
        const job = await j("/api/jobs/"+jobId);
        $("job").textContent = jobId+" — "+job.status;
        if(job.status==="completed"||job.status==="failed"){
          clearInterval(poll); $("upload").disabled=false;
          refreshStatus(); refreshAlerts();
        }
      }catch(e){ clearInterval(poll); $("upload").disabled=false; }
    }, 900);
  }catch(e){ $("job").textContent="upload failed: "+e.message; $("upload").disabled=false; }
};
$("refresh").onclick = ()=>{ refreshStatus(); refreshAlerts(); };

function pushFeed(ev){
  const feed = $("feed");
  if(feed.querySelector(".muted")) feed.innerHTML="";
  const t = new Date().toLocaleTimeString();
  const name = ev.event || ev.type || "EVENT";
  const extra = ev.count!=null?(" ×"+ev.count):(ev.status?(" "+ev.status):"");
  const div = document.createElement("div");
  div.innerHTML = `<span class="muted">${t}</span> <span class="ev">${esc(name)}</span><span class="muted">${esc(extra)}</span>`;
  feed.prepend(div);
  while(feed.childElementCount>60) feed.lastChild.remove();
}

function connectWS(){
  const proto = location.protocol==="https:"?"wss":"ws";
  const ws = new WebSocket(proto+"://"+location.host+"/api/live");
  ws.onopen = ()=>{ $("live-dot").className="dot on"; $("live-txt").textContent="live"; };
  ws.onclose = ()=>{ $("live-dot").className="dot"; $("live-txt").textContent="reconnecting…"; setTimeout(connectWS,2000); };
  ws.onmessage = e=>{
    let m; try{ m=JSON.parse(e.data);}catch{ return; }
    if(m.type==="ready"||m.type==="health") return;
    pushFeed(m);
    if(["alerts_updated","job_completed"].includes(m.type)){ refreshStatus(); refreshAlerts(); }
  };
}

refreshStatus(); refreshAlerts(); connectWS();
setInterval(refreshStatus, 5000);
