//! Kestrel detection engine.
//!
//! A small, fast analysis service. The Go core sends it one event at a time
//! and gets back a 0..1 risk score plus tags explaining why. Three detectors:
//!   1. Signature scan   - SQLi, XSS, traversal, command injection, web shells
//!   2. Entropy analysis - algorithmically generated / tunnelling DNS names
//!   3. Volume baseline  - per-source EWMA with z-score for exfiltration spikes

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use tiny_http::{Header, Method, Response, Server};

#[derive(Deserialize, Default)]
struct Input {
    #[serde(default)]
    src_ip: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    bytes: i64,
}

#[derive(Serialize, Default, Debug)]
struct Output {
    score: f64,
    tags: Vec<String>,
    reasons: Vec<String>,
}

struct Finding {
    tag: &'static str,
    score: f64,
    reason: String,
}

/// (tag, score, description, lowercase patterns)
const SIGNATURES: &[(&str, f64, &str, &[&str])] = &[
    ("sqli", 0.85, "SQL injection pattern", &[
        "union select", "' or '1'='1", "or 1=1", "' or 1=1", "; drop table",
        "sleep(", "information_schema", "xp_cmdshell",
    ]),
    ("xss", 0.70, "Cross-site scripting pattern", &[
        "<script", "javascript:", "onerror=", "onload=",
    ]),
    ("traversal", 0.75, "Path traversal pattern", &[
        "../", "..\\", "/etc/passwd", "boot.ini",
    ]),
    ("cmdi", 0.95, "Command injection / reverse shell pattern", &[
        "; cat /", "| nc ", "$(curl", "`wget", "/bin/sh -i", "bash -i >&",
    ]),
    ("webshell", 0.90, "Web shell access pattern", &[
        "cmd.php", "c99.php", "eval(base64_decode", "?cmd=",
    ]),
    ("scanner", 0.60, "Known attack-tool signature", &[
        "sqlmap", "nikto", "nmap scripting", "masscan",
    ]),
];

pub struct Baseline {
    mean: f64,
    var: f64,
    n: u32,
}

pub struct Engine {
    baselines: Mutex<HashMap<String, Baseline>>,
}

/// Decode %XX escapes and '+' so encoded payloads cannot dodge the signatures.
fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_lowercase()
}

fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

impl Engine {
    pub fn new() -> Self {
        Engine { baselines: Mutex::new(HashMap::new()) }
    }

    fn scan_signatures(&self, inp: &Input, out: &mut Vec<Finding>) {
        if inp.message.is_empty() {
            return;
        }
        // Decode twice to catch double-encoded payloads.
        let text = url_decode(&url_decode(&inp.message));
        for (tag, score, desc, patterns) in SIGNATURES {
            if let Some(p) = patterns.iter().find(|p| text.contains(**p)) {
                out.push(Finding { tag, score: *score, reason: format!("{desc}: matched `{p}`") });
            }
        }
    }

    fn check_dns(&self, inp: &Input, out: &mut Vec<Finding>) {
        if inp.kind != "dns_query" || inp.host.is_empty() {
            return;
        }
        let labels: Vec<&str> = inp.host.trim_end_matches('.').split('.').collect();
        if labels.len() < 3 {
            return;
        }
        // Everything left of the registrable domain is attacker-controlled.
        let sub: String = labels[..labels.len() - 2].concat().to_lowercase();
        let h = entropy(&sub);
        if sub.len() >= 40 {
            out.push(Finding {
                tag: "dns_tunnel",
                score: 0.85,
                reason: format!("Very long DNS subdomain ({} chars), entropy {:.2}", sub.len(), h),
            });
        } else if sub.len() >= 20 && h >= 3.8 {
            out.push(Finding {
                tag: "dga",
                score: 0.80,
                reason: format!("High-entropy DNS name ({:.2} bits/char over {} chars)", h, sub.len()),
            });
        }
    }

    fn check_volume(&self, inp: &Input, out: &mut Vec<Finding>) {
        if inp.kind != "transfer" || inp.bytes <= 0 {
            return;
        }
        let x = inp.bytes as f64;
        let mut map = self.baselines.lock().unwrap();
        let b = map
            .entry(inp.src_ip.clone())
            .or_insert(Baseline { mean: x, var: 0.0, n: 0 });
        let std = b.var.sqrt().max(b.mean * 0.1).max(1.0);
        let z = (x - b.mean) / std;
        if b.n >= 10 && z > 4.0 && x > 1_000_000.0 {
            out.push(Finding {
                tag: "exfil",
                score: (0.65 + z / 100.0).min(0.97),
                reason: format!(
                    "Transfer of {:.1} MB is {:.0} sigma above this host's baseline ({:.0} KB)",
                    x / 1e6, z, b.mean / 1e3
                ),
            });
            return; // keep anomalies out of the baseline
        }
        let a = 0.1;
        let d = x - b.mean;
        b.mean += a * d;
        b.var = (1.0 - a) * (b.var + a * d * d);
        b.n += 1;
    }

    fn analyze(&self, inp: &Input) -> Output {
        let mut f = Vec::new();
        self.scan_signatures(inp, &mut f);
        self.check_dns(inp, &mut f);
        self.check_volume(inp, &mut f);
        if f.is_empty() {
            return Output::default();
        }
        let top = f.iter().map(|x| x.score).fold(0.0, f64::max);
        let score = (top + 0.05 * (f.len() as f64 - 1.0)).min(1.0);
        Output {
            score,
            tags: f.iter().map(|x| x.tag.to_string()).collect(),
            reasons: f.into_iter().map(|x| x.reason).collect(),
        }
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

fn json_header() -> Header {
    Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap()
}

fn main() {
    let addr = std::env::var("ENGINE_ADDR").unwrap_or_else(|_| "127.0.0.1:7070".into());
    let server = Server::http(&addr).expect("failed to bind engine address");
    let engine = Engine::new();
    eprintln!("kestrel-engine listening on http://{addr}");

    for mut req in server.incoming_requests() {
        let (status, body) = match (req.method().clone(), req.url().to_string().as_str()) {
            (Method::Get, "/health") => (200, r#"{"status":"ok"}"#.to_string()),
            (Method::Post, "/analyze") => {
                let mut raw = String::new();
                if req.as_reader().read_to_string(&mut raw).is_err() {
                    (400, r#"{"error":"unreadable body"}"#.to_string())
                } else {
                    match serde_json::from_str::<Input>(&raw) {
                        Ok(inp) => (200, serde_json::to_string(&engine.analyze(&inp)).unwrap()),
                        Err(e) => (400, format!(r#"{{"error":"{}"}}"#, e.to_string().replace('"', "'"))),
                    }
                }
            }
            _ => (404, r#"{"error":"not found"}"#.to_string()),
        };
        let _ = req.respond(Response::from_string(body).with_status_code(status).with_header(json_header()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: &str, msg: &str, host: &str, bytes: i64) -> Input {
        Input { src_ip: "10.0.0.5".into(), kind: kind.into(), message: msg.into(), host: host.into(), bytes }
    }

    #[test]
    fn catches_encoded_sqli() {
        let e = Engine::new();
        let out = e.analyze(&ev("request", "GET /p?id=1%27%20UNION%20SELECT%20pw%20FROM%20users--", "", 0));
        assert!(out.tags.contains(&"sqli".to_string()));
        assert!(out.score >= 0.85);
    }

    #[test]
    fn benign_request_is_clean() {
        let e = Engine::new();
        let out = e.analyze(&ev("request", "GET /index.html HTTP/1.1", "", 0));
        assert_eq!(out.score, 0.0);
    }

    #[test]
    fn flags_high_entropy_dns_only() {
        let e = Engine::new();
        assert_eq!(e.analyze(&ev("dns_query", "", "www.example.com", 0)).score, 0.0);
        let bad = e.analyze(&ev("dns_query", "", "mfrggzdfmztwq2lknnwg23tpobyxe43uov3ho6dzpe.evil-cdn.net", 0));
        assert!(bad.tags.contains(&"dns_tunnel".to_string()));
    }

    #[test]
    fn detects_exfil_spike_after_baseline() {
        let e = Engine::new();
        for i in 0..15 {
            assert_eq!(e.analyze(&ev("transfer", "", "", 200_000 + i * 5_000)).score, 0.0);
        }
        let out = e.analyze(&ev("transfer", "", "", 480_000_000));
        assert!(out.tags.contains(&"exfil".to_string()));
    }
}
