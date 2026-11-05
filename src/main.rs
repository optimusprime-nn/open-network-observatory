//! Dependency-free read-only network telemetry prototype.
//! Linux: /proc/net/dev, ip neigh. FreeBSD: netstat -ib, arp -an.
//! Binds to loopback by default; not an authenticated public-facing service.
use std::{env, io::{Read, Write}, net::{TcpListener, TcpStream}, process::Command, sync::{Arc, Mutex}, thread, time::{Duration, Instant}};

#[derive(Clone)]
struct Sample { at: Instant, interfaces: Vec<(String,u64,u64)> }
fn interfaces() -> Vec<(String,u64,u64)> {
    #[cfg(target_os="linux")]
    {
        let text=std::fs::read_to_string("/proc/net/dev").unwrap_or_default();
        return text.lines().skip(2).filter_map(|line| {
            let (name,values)=line.split_once(':')?;
            let v:Vec<u64>=values.split_whitespace().filter_map(|x|x.parse().ok()).collect();
            if v.len()>=9 { Some((name.trim().to_string(),v[0],v[8])) } else { None }
        }).collect();
    }
    #[cfg(not(target_os="linux"))]
    { Vec::new() }
}
fn neighbors() -> String {
    let (program,args):(&str,&[&str])=if cfg!(target_os="linux") { ("ip", &["neigh","show"]) } else { ("arp", &["-an"]) };
    Command::new(program).args(args).output().ok().filter(|o|o.status.success())
        .map(|o|String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
}
fn esc(s:&str)->String { s.replace('\\',"\\\\").replace('"',"\\\"").replace('\n',"\\n").replace('\r',"\\r") }
fn json(sample:&Sample)->String {
    let age=sample.at.elapsed().as_secs();
    let ifaces=sample.interfaces.iter().map(|(name,rx,tx)|format!("{{\"name\":\"{}\",\"rx_bytes\":{},\"tx_bytes\":{}}}",esc(name),rx,tx)).collect::<Vec<_>>().join(",");
    let peers=neighbors().lines().filter(|s|!s.trim().is_empty()).map(|s|format!("\"{}\"",esc(s))).collect::<Vec<_>>().join(",");
    format!("{{\"sample_age_seconds\":{},\"interfaces\":[{}],\"neighbors\":[{}]}}",age,ifaces,peers)
}
const HTML:&str=r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Open Network Observatory</title><style>body{font:16px system-ui;background:#101722;color:#e8edf5;margin:3rem auto;max-width:1050px;padding:0 1rem}h1{color:#7cc9ff}.card{background:#1b2736;border-radius:12px;padding:1.2rem;margin:1rem 0}table{width:100%;border-collapse:collapse}td,th{padding:.65rem;text-align:left;border-bottom:1px solid #344052}small{color:#b8c5d6}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style><h1>Open Network Observatory</h1><small>Read-only local telemetry prototype · refreshes every 3 seconds</small><div class="card"><h2>Interfaces</h2><table><thead><tr><th>Name</th><th>Received</th><th>Transmitted</th></tr></thead><tbody id="interfaces"></tbody></table></div><div class="card"><h2>Neighbor cache</h2><small>Previously observed neighbors; this is not a complete subnet discovery scan.</small><pre id="neighbors"></pre></div><script>async function update(){try{const r=await fetch('/api/status');if(!r.ok)throw Error(r.status);const d=await r.json();document.getElementById('interfaces').replaceChildren(...d.interfaces.map(x=>{let tr=document.createElement('tr');[x.name,(x.rx_bytes/1048576).toFixed(2)+' MiB',(x.tx_bytes/1048576).toFixed(2)+' MiB'].forEach(v=>{let td=document.createElement('td');td.textContent=v;tr.append(td)});return tr}));document.getElementById('neighbors').textContent=d.neighbors.join('\n')||'No cached neighbors';}catch(e){document.getElementById('neighbors').textContent='Telemetry unavailable: '+e}}update();setInterval(update,3000)</script></html>"#;
fn handle(mut stream:TcpStream, sample:Arc<Mutex<Sample>>) {
    let _=stream.set_read_timeout(Some(Duration::from_secs(3)));
    let mut buf=[0u8;4096]; let n=match stream.read(&mut buf){Ok(n)=>n,Err(_)=>return};
    let request=String::from_utf8_lossy(&buf[..n]);
    let (status,kind,body)=if request.starts_with("GET /api/status ") {
        ("200 OK","application/json",json(&sample.lock().unwrap()))
    } else if request.starts_with("GET / ") { ("200 OK","text/html; charset=utf-8",HTML.to_string()) }
      else { ("404 Not Found","text/plain","Not found".to_string()) };
    let header=format!("HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",status,kind,body.len());
    let _=stream.write_all(header.as_bytes()); let _=stream.write_all(body.as_bytes());
}
fn main()->std::io::Result<()> {
    let address=env::var("ONO_LISTEN").unwrap_or_else(|_|"127.0.0.1:8787".into());
    let sample=Arc::new(Mutex::new(Sample{at:Instant::now(),interfaces:interfaces()}));
    let updater=sample.clone(); thread::spawn(move||loop {thread::sleep(Duration::from_secs(3));if let Ok(mut s)=updater.lock(){*s=Sample{at:Instant::now(),interfaces:interfaces()}}});
    let listener=TcpListener::bind(&address)?;
    println!("Open Network Observatory: http://{}",address);
    println!("WARNING: No authentication. Keep bound to loopback.");
    for conn in listener.incoming(){if let Ok(stream)=conn {let s=sample.clone();thread::spawn(move||handle(stream,s));}}
    Ok(())
}
