use crate::{db, log_path, sysdns, trigger_reload};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const HTML: &str = r#"<!doctype html><html><head><meta charset="utf-8">
<title>IMMOTA-GATE // CONTROL</title><style>
body{background:#0b0d10;color:#e2e8f0;font-family:monospace;padding:1.5rem;max-width:820px;margin:auto}
.card{border:1px solid #1e293b;background:#11151c;padding:1.1rem;margin-bottom:1rem}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:0.75rem;margin-bottom:1rem}
.stat{border:1px solid #1e293b;background:#11151c;padding:0.8rem;text-align:center}
.stat b{font-size:1.3rem;color:#10b981;display:block}
.stat.blk b{color:#ef4444}
h2{margin:0 0 1rem;color:#10b981;font-size:1.1rem}
input,button{background:#0b0d10;color:#e2e8f0;border:1px solid #334155;padding:0.4rem 0.7rem;font-family:monospace}
button{cursor:pointer;border-color:#10b981;color:#10b981}
button:hover{background:#10b981;color:#0b0d10}
.del{border-color:#ef4444;color:#ef4444;padding:0.15rem 0.45rem}
.del:hover{background:#ef4444;color:#0b0d10}
.row{display:flex;justify-content:space-between;align-items:center;padding:0.35rem 0;border-bottom:1px solid #1e293b;font-size:0.85rem}
.badge{display:inline-block;margin:0.2rem;padding:0.25rem 0.55rem;border:1px solid #334155;cursor:pointer}
.on{border-color:#10b981;color:#10b981}.off{border-color:#ef4444;color:#ef4444}
</style></head><body>
<h2>[SYS] IMMOTA-GATE // SOVEREIGN EGRESS CONTROL</h2>
<div class="grid">
  <div class="stat"><b id="s_tot">0</b>TOTAL QUERIES</div>
  <div class="stat"><b id="s_ok">0</b>ALLOWED</div>
  <div class="stat blk"><b id="s_blk">0</b>BLOCKED</div>
  <div class="stat"><b id="s_rules">0</b>ACTIVE RULES</div>
</div>
<div class="card"><b>CATEGORIES (CLICK TO TOGGLE)</b><div id="cats" style="margin-top:0.6rem"></div></div>
<div class="card"><b>QUICK DOMAIN OVERRIDE</b><br><br>
<input id="odom" placeholder="example.com" style="width:260px">
<button onclick="ov('block')">Block Domain</button>
<button onclick="ov('allow')">Allow (Whitelist)</button></div>
<div class="card"><b>RECENT BLOCKED EVENTS (LIVE)</b><div id="recent" style="margin-top:0.6rem"></div></div>
<div class="card"><b>BLOCKLIST SUBSCRIPTIONS</b><br><br>
<input id="ncat" placeholder="category" style="width:120px">
<input id="nurl" placeholder="https://..." style="width:360px">
<button onclick="addList()">Add</button>
<button onclick="updLists()">Pull & Reload</button>
<div id="lists" style="margin-top:0.6rem"></div></div>
<div class="card"><b>FALLBACK / RESTORE DNS</b><br><br>
<input id="fb" placeholder="auto or 1.1.1.1">
<button onclick="saveFb()">Save DNS</button></div>
<script>
async function load(init){
  const r=await(await fetch('/api/state')).json();
  document.getElementById('s_tot').innerText=r.tot;
  document.getElementById('s_ok').innerText=r.ok;
  document.getElementById('s_blk').innerText=r.blk;
  document.getElementById('s_rules').innerText=r.rules;
  if(init)document.getElementById('fb').value=r.fallback;
  document.getElementById('cats').innerHTML=r.cats.map(c=>
    `<span class="badge ${c.blk?'on':'off'}" onclick="tog('${c.name}')">${c.blk?'[BLK]':'[OK ]'} ${c.name}</span>`
  ).join('');
  document.getElementById('recent').innerHTML=r.recent.map(x=>
    `<div class="row"><span><b style="color:#ef4444">[${x.cat}]</b> ${x.host}</span><button onclick="ovDom('${x.host}','allow')">Allow</button></div>`
  ).join('')||'<div style="color:#64748b">No blocked events yet.</div>';
  document.getElementById('lists').innerHTML=r.lists.map(l=>
    `<div class="row"><span><b>[${l.cat}]</b> ${l.url}</span><button class="del" onclick="rmList(${l.id})">X</button></div>`
  ).join('');
}
async function saveFb(){await fetch('/api/fb',{method:'POST',body:document.getElementById('fb').value});load(true);}
async function tog(c){await fetch('/api/tog',{method:'POST',body:c});load(false);}
async function ov(act){const d=document.getElementById('odom').value;if(!d)return;await ovDom(d,act);document.getElementById('odom').value='';}
async function ovDom(d,act){await fetch('/api/ov',{method:'POST',body:act+'\n'+d});load(false);}
async function addList(){
  const c=document.getElementById('ncat').value,u=document.getElementById('nurl').value;
  if(!c||!u)return;
  await fetch('/api/add',{method:'POST',body:c+'\n'+u});
  document.getElementById('ncat').value='';document.getElementById('nurl').value='';load(false);
}
async function rmList(id){await fetch('/api/rm',{method:'POST',body:String(id)});load(false);}
async function updLists(){alert('Pulling lists in background...');await fetch('/api/upd',{method:'POST'});load(false);}
load(true);setInterval(()=>load(false),2500);
</script></body></html>"#;

pub async fn run_ui(bind: &str, dbp: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind(bind).await?;
    println!("[SYS] Settings UI active at http://{}", bind);

    loop {
        let (mut sock, _) = listener.accept().await?;
        let p = dbp.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let Ok(n) = sock.read(&mut buf).await else { return };
            if n == 0 { return; }
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let body = req.split("\r\n\r\n").nth(1).unwrap_or("").trim();

            let (ctype, resp_body) = match first {
                s if s.starts_with("GET / ") => ("text/html", HTML.to_string()),
                s if s.starts_with("GET /api/state") => ("application/json", get_state(&p)),
                s if s.starts_with("POST /api/fb") => {
                    if let Ok(c) = db::open_db(&p) { sysdns::save_upstream(&c, body); }
                    ("text/plain", "ok".into())
                }
                s if s.starts_with("POST /api/tog") => {
                    if let Ok(c) = db::open_db(&p) {
                        let _ = c.execute("UPDATE categories SET blocked=1-blocked WHERE name=?1", [body]);
                        trigger_reload();
                    }
                    ("text/plain", "ok".into())
                }
                s if s.starts_with("POST /api/ov") => {
                    if let Some((act, dom)) = body.split_once('\n') {
                        apply_override(&p, act.trim(), dom.trim());
                    }
                    ("text/plain", "ok".into())
                }
                s if s.starts_with("POST /api/add") => {
                    if let Some((cat, url)) = body.split_once('\n') {
                        if let Ok(c) = db::open_db(&p) { let _ = db::add_source(&c, cat.trim(), url.trim()); }
                    }
                    ("text/plain", "ok".into())
                }
                s if s.starts_with("POST /api/rm") => {
                    if let Ok(c) = db::open_db(&p) {
                        let _ = c.execute("DELETE FROM list_sources WHERE id=?1", [body]);
                    }
                    ("text/plain", "ok".into())
                }
                s if s.starts_with("POST /api/upd") => {
                    let _ = std::process::Command::new("immota-gate").arg("update").status();
                    ("text/plain", "ok".into())
                }
                _ => ("text/plain", "not found".into()),
            };

            let res = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                ctype, resp_body.len(), resp_body
            );
            let _ = sock.write_all(res.as_bytes()).await;
        });
    }
}

pub fn apply_override(dbp: &PathBuf, act: &str, raw_dom: &str) {
    let dom = raw_dom.split(':').next().unwrap_or(raw_dom).trim().to_lowercase();
    if dom.is_empty() { return; }
    let Ok(conn) = db::open_db(dbp) else { return };
    if act == "block" {
        let _ = conn.execute("INSERT OR IGNORE INTO categories (name, blocked) VALUES ('manual', 1)", []);
        let _ = conn.execute("INSERT OR REPLACE INTO domains (domain, category) VALUES (?1, 'manual')", [&dom]);
    } else {
        let _ = conn.execute("INSERT OR REPLACE INTO domains (domain, category) VALUES (?1, 'allow')", [&dom]);
    }
    trigger_reload();
}

fn get_state(dbp: &PathBuf) -> String {
    let Ok(conn) = db::open_db(dbp) else { return "{}".into() };
    let fb = sysdns::get_upstream(&conn);
    let rules: i64 = conn.query_row("SELECT COUNT(*) FROM domains", [], |r| r.get(0)).unwrap_or(0);

    let mut cats = Vec::new();
    if let Ok(mut st) = conn.prepare("SELECT name, blocked FROM categories ORDER BY name") {
        if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))) {
            for (n, b) in rows.flatten() {
                cats.push(format!(r#"{{"name":"{}","blk":{}}}"#, n, b));
            }
        }
    }
    let mut lists = Vec::new();
    if let Ok(mut st) = conn.prepare("SELECT id, category, url FROM list_sources ORDER BY category") {
        if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))) {
            for (id, c, u) in rows.flatten() {
                lists.push(format!(r#"{{"id":{},"cat":"{}","url":"{}"}}"#, id, c, u));
            }
        }
    }

    let (mut ok, mut blk) = (0usize, 0usize);
    let mut recent = Vec::new();
    if let Ok(raw) = fs::read_to_string(log_path()) {
        for line in raw.lines() {
            if let Ok(v) = serde_json::from_str::<HashMap<String, String>>(line) {
                if v.get("act").map(|s| s.as_str()) == Some("BLOCK") {
                    blk += 1;
                    let h = v.get("host").cloned().unwrap_or_default();
                    let host = h.split(':').next().unwrap_or(&h).to_string();
                    let cat = v.get("cat").cloned().unwrap_or_default();
                    recent.push(format!(r#"{{"host":"{}","cat":"{}"}}"#, host, cat));
                } else {
                    ok += 1;
                }
            }
        }
    }
    let last10: Vec<_> = recent.into_iter().rev().take(10).collect();
    format!(
        r#"{{"fallback":"{}","rules":{},"tot":{},"ok":{},"blk":{},"cats":[{}],"lists":[{}],"recent":[{}]}}"#,
        fb, rules, ok + blk, ok, blk, cats.join(","), lists.join(","), last10.join(",")
    )
}
