"""
Canonicalizer: High-Performance Zero-Trust Input Security Gateway.

Endpoints:
- GET  /                  : Interactive Cyber Defense Console
- POST /toggle-guard      : Toggle security enforcement engine live
- GET  /status            : Operational security telemetry & status
- POST /register          : User registration endpoint (protected from homoglyphs)
- POST /login             : User authentication endpoint
- GET  /search            : Multilingual search endpoint (zero false alarms)
- GET  /redirect          : Redirection validation endpoint (blocks traversal)
- GET  /eval-chart/{name} : Serves benchmark telemetry charts
"""

import os
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, Response
from pydantic import BaseModel

from guard.middleware import HomoglyphGuardMiddleware, is_guard_enabled, set_guard_enabled


app = FastAPI(
    title="Canonicalizer Security Gateway",
    description="Zero-trust input validation middleware engine defending against homoglyph evasion and character-encoding exploits.",
    version="1.0.0",
)

# Attach the Canonicalizer ASGI Middleware
app.add_middleware(HomoglyphGuardMiddleware)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EVAL_DIR = PROJECT_ROOT / "eval"

# Mock in-memory database of registered users
USERS_DB = {
    "admin": {"email": "admin@internal.corp", "role": "superuser"},
    "alice": {"email": "alice@example.com", "role": "user"},
    "bob": {"email": "bob@example.com", "role": "user"},
}


class RegisterRequest(BaseModel):
    username: str
    email: str
    full_name: Optional[str] = ""


class LoginRequest(BaseModel):
    username: str
    password: str


@app.get("/status")
async def get_status():
    """Returns runtime guard telemetry and state."""
    return {
        "status": "online",
        "service": "canonicalizer-security-core",
        "guard_enabled": is_guard_enabled(),
        "protected_accounts": list(USERS_DB.keys()),
    }


@app.post("/toggle-guard")
async def toggle_guard():
    """Dynamically flips the defense engine ON/OFF for live demonstration."""
    current = is_guard_enabled()
    new_state = not current
    set_guard_enabled(new_state)
    return {
        "guard_enabled": new_state,
        "message": f"Canonicalizer Defense Engine is now {'ENGAGED' if new_state else 'BYPASSED'}",
    }


@app.post("/register", status_code=201)
async def register_user(payload: RegisterRequest):
    """Registers an account. Protected against homoglyph spoofing and mixed scripts."""
    if payload.username in USERS_DB:
        raise HTTPException(status_code=409, detail="Username already registered")

    USERS_DB[payload.username] = {
        "email": payload.email,
        "full_name": payload.full_name,
        "role": "user",
    }
    return {
        "message": "User registered successfully",
        "username": payload.username,
        "email": payload.email,
    }


@app.post("/login")
async def login_user(payload: LoginRequest):
    """Authenticates an account."""
    if payload.username in USERS_DB and payload.password == "secret123":
        return {
            "message": "Authentication successful",
            "username": payload.username,
            "role": USERS_DB[payload.username]["role"],
        }
    return {"message": "Invalid credentials", "username": payload.username}


@app.get("/search")
async def search_endpoint(q: str, request: Request):
    """Multilingual search query demonstrating 0 false-positives for international users."""
    flagged = getattr(request.state, "guard_findings", [])
    return {
        "query": q,
        "results_count": 42,
        "flagged_warnings_count": len(flagged),
        "status": "success",
    }


@app.get("/redirect")
async def redirect_endpoint(target_url: str):
    """Redirection target validation endpoint."""
    return {
        "message": "Redirect target accepted",
        "target_url": target_url,
    }


@app.get("/eval-chart/{name}")
async def get_eval_chart(name: str):
    """Serves benchmark telemetry charts."""
    safe_name = os.path.basename(name)
    file_path = EVAL_DIR / safe_name
    if file_path.exists() and file_path.suffix.lower() == ".png":
        return FileResponse(file_path, media_type="image/png")
    raise HTTPException(status_code=404, detail="Chart not found")


@app.get("/", response_class=HTMLResponse)
async def serve_dashboard():
    """Serves the hacker-style cybersecurity defense console."""
    guard_active = is_guard_enabled()
    html_content = f"""
<!-- cache-bust: v5-no-stats -->
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Canonicalizer — Homoglyph &amp; Encoding Attack Detector</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Fira+Sans:wght@400;600;700;800&display=swap" rel="stylesheet">
  <style>
    /* ── Reset ── */
    *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
    :root {{
      --bg:      #000000;
      --surf:    #0d0d0d;
      --surf2:   #141414;
      --border:  #252525;
      --green:   #33ff33;
      --red:     #ff4444;
      --amber:   #ffb700;
      --purple:  #c084fc;
      --text:    #e2e8f0;
      --muted:   #64748b;
      --mono: "Fira Sans","Segoe UI",system-ui,sans-serif;
    }}
    body {{
      background: var(--bg); color: var(--text);
      font-family: var(--mono); min-height: 100vh; padding: 0;
    }}
    .page {{ max-width: 1180px; margin: 0 auto; padding: 24px 18px; }}

    /* ── TOP BAR ── */
    .topbar {{
      display: flex; justify-content: space-between; align-items: center;
      background: var(--surf); border: 1px solid var(--border);
      border-radius: 10px; padding: 14px 22px; margin-bottom: 22px;
      flex-wrap: wrap; gap: 12px;
    }}
    .brand {{ display: flex; align-items: center; gap: 12px; }}
    .brand-icon {{
      width: 42px; height: 42px; border-radius: 8px;
      background: rgba(51,255,51,0.08); border: 1px solid var(--green);
      display: flex; align-items: center; justify-content: center; font-size: 26px;
    }}
    .brand-name {{ font-size: 24px; font-weight: 800; color: #fff; letter-spacing: 0.8px; }}
    .brand-sub  {{ font-size: 17px; color: var(--muted); margin-top: 2px; }}
    .guard-pill {{
      display: flex; align-items: center; gap: 12px;
      background: var(--surf2); border: 1px solid var(--border);
      border-radius: 8px; padding: 10px 16px;
    }}
    .dot-pulse {{
      width: 10px; height: 10px; border-radius: 50%;
      background: {'var(--green)' if guard_active else 'var(--red)'};
      animation: blink 1.8s infinite;
    }}
    @keyframes blink {{ 0%,100%{{opacity:1}} 50%{{opacity:0.35}} }}
    .gl-title {{ font-size: 16px; color: var(--muted); text-transform: uppercase; letter-spacing: 1px; }}
    .gl-state  {{ font-size: 16px; font-weight: 700; color: {'var(--green)' if guard_active else 'var(--red)'}; }}
    .toggle-btn {{
      padding: 8px 18px; border-radius: 6px; font-family: var(--mono);
      font-size: 15px; font-weight: 700; cursor: pointer; transition: 0.2s;
      background: {'rgba(255,68,68,0.1)' if guard_active else 'rgba(51,255,51,0.1)'};
      color: {'var(--red)' if guard_active else 'var(--green)'};
      border: 1px solid {'var(--red)' if guard_active else 'var(--green)'};
    }}
    .toggle-btn:hover {{ filter: brightness(1.3); }}

    /* ── HERO ── */
    .hero {{
      background: var(--surf); border: 1px solid var(--border);
      border-radius: 10px; padding: 26px 28px; margin-bottom: 22px;
    }}
    .hero-title {{ font-size: 24px; font-weight: 800; color: var(--green); margin-bottom: 10px; }}
    .hero-body  {{ font-size: 16px; color: var(--text); line-height: 1.75; max-width: 860px; }}
    .hero-body strong {{ color: #fff; }}
    .steps {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
      gap: 12px; margin-top: 20px;
    }}
    .step {{
      background: var(--surf2); border: 1px solid var(--border);
      border-radius: 8px; padding: 14px 16px;
    }}
    .step-num {{ font-size: 17px; color: var(--green); font-weight: 700;
                 text-transform: uppercase; letter-spacing: 0.8px; margin-bottom: 6px; }}
    .step p {{ font-size: 15px; color: var(--muted); line-height: 1.6; }}
    .step p strong {{ color: var(--text); }}

    /* ── TAB NAV ── */
    .sec-label {{ font-size: 16px; color: var(--muted); text-transform: uppercase;
                  letter-spacing: 1.5px; margin-bottom: 10px; }}
    .tab-nav {{
      display: flex; gap: 6px; flex-wrap: wrap;
      background: var(--surf); border: 1px solid var(--border);
      border-radius: 8px; padding: 6px; margin-bottom: 20px;
    }}
    .tab-btn {{
      background: transparent; border: 1px solid transparent;
      color: var(--muted); padding: 9px 18px; border-radius: 6px;
      font-family: var(--mono); font-size: 15px; font-weight: 600;
      cursor: pointer; transition: 0.2s; white-space: nowrap;
    }}
    .tab-btn:hover {{ color: #fff; background: rgba(255,255,255,0.04); }}
    .tab-btn.active {{
      background: rgba(51,255,51,0.1); color: var(--green);
      border-color: rgba(51,255,51,0.3);
    }}
    .tab-panel {{ display: none; }}
    .tab-panel.active {{ display: block; }}

    /* ── TWO-COL ── */
    .two-col {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }}
    @media (max-width: 860px) {{ .two-col {{ grid-template-columns: 1fr; }} }}

    /* ── PANEL CARD ── */
    .pcard {{
      background: var(--surf); border: 1px solid var(--border);
      border-radius: 10px; overflow: hidden;
    }}
    .phead {{
      background: var(--surf2); border-bottom: 1px solid var(--border);
      padding: 11px 16px; display: flex; align-items: center; gap: 10px;
    }}
    .wdots {{ display: flex; gap: 5px; }}
    .wd {{ width: 10px; height: 10px; border-radius: 50%; }}
    .wd.r {{ background: #ef4444; }} .wd.y {{ background: #f59e0b; }} .wd.g {{ background: #22c55e; }}
    .phead-title {{ font-size: 17px; color: var(--muted); }}
    .pbody {{ padding: 20px; }}

    .pbody h2 {{ font-size: 17px; font-weight: 700; color: var(--green); margin-bottom: 6px; }}
    .pbody .pdesc {{
      font-size: 15px; color: var(--muted); line-height: 1.65; margin-bottom: 18px;
    }}

    /* ── QUICK CHIPS ── */
    .chip-label {{ font-size: 16px; color: var(--muted); text-transform: uppercase;
                   letter-spacing: 1px; margin-bottom: 7px; }}
    .chip-row {{ display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 18px; }}
    .chip {{
      padding: 6px 12px; border-radius: 6px; font-family: var(--mono);
      font-size: 17px; cursor: pointer; transition: 0.15s; border: 1px solid;
    }}
    .chip.atk {{
      background: rgba(255,68,68,0.07); border-color: rgba(255,68,68,0.3); color: #fca5a5;
    }}
    .chip.atk:hover {{ background: rgba(255,68,68,0.18); color:#fff; border-color: var(--red); }}
    .chip.safe {{
      background: rgba(51,255,51,0.07); border-color: rgba(51,255,51,0.3); color: #86efac;
    }}
    .chip.safe:hover {{ background: rgba(51,255,51,0.18); color:#fff; border-color: var(--green); }}

    /* ── FORM ── */
    .field {{ margin-bottom: 14px; }}
    .flabel {{ font-size: 17px; color: var(--muted); display: block; margin-bottom: 5px;
               text-transform: uppercase; letter-spacing: 0.5px; }}
    .fhint  {{ font-size: 16px; color: #3a4f63; margin-top: 3px; }}
    .finput {{
      width: 100%; background: var(--surf2); border: 1px solid var(--border);
      border-radius: 6px; padding: 10px 12px; color: #fff;
      font-family: var(--mono); font-size: 16px; outline: none; transition: 0.2s;
    }}
    .finput:focus {{ border-color: var(--green); }}
    .run-btn {{
      width: 100%; padding: 11px; border-radius: 6px;
      font-family: var(--mono); font-size: 15px; font-weight: 700;
      cursor: pointer; transition: 0.2s;
      background: rgba(51,255,51,0.1); color: var(--green);
      border: 1px solid var(--green);
    }}
    .run-btn:hover {{ background: var(--green); color: #000; }}

    /* ── RESULT ── */
    .rbody h2 {{ font-size: 17px; font-weight: 700; color: var(--green); margin-bottom: 6px; }}
    .rbody .rdesc {{ font-size: 15px; color: var(--muted); line-height: 1.65; margin-bottom: 18px; }}
    .rbox {{
      background: var(--surf2); border: 1px solid var(--border);
      border-radius: 8px; padding: 16px; min-height: 320px;
      font-size: 15px; line-height: 1.6; overflow-x: auto;
    }}
    .rempty {{
      color: var(--muted); text-align: center; padding-top: 90px; font-size: 15px; line-height: 1.9;
    }}
    .rempty .arr {{ font-size: 30px; display: block; margin-bottom: 8px; }}
    .verdict {{
      display: inline-flex; align-items: center; gap: 7px;
      padding: 5px 12px; border-radius: 5px; font-size: 15px;
      font-weight: 700; margin-bottom: 12px; text-transform: uppercase; letter-spacing: 0.5px;
    }}
    .verdict.blocked {{ background: rgba(255,68,68,0.1); color:var(--red); border:1px solid var(--red); }}
    .verdict.allowed {{ background: rgba(51,255,51,0.1); color:var(--green); border:1px solid var(--green); }}
    .threat-block {{
      background: rgba(255,68,68,0.06); border-left: 3px solid var(--red);
      border-radius: 4px; padding: 10px 12px; margin-top: 10px;
      font-size: 17px; color: #cbd5e1;
    }}
    .threat-block strong {{ color: var(--red); }}
    pre {{ white-space: pre-wrap; word-break: break-all; color: var(--muted); font-size: 17px; margin-top: 10px; }}

    /* ── CHARTS ── */
    .chart-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(290px,1fr)); gap: 18px; }}
    .chart-card {{
      background: var(--surf); border: 1px solid var(--border);
      border-radius: 10px; padding: 18px; text-align: center;
    }}
    .chart-card h3 {{ font-size: 15px; font-weight: 700; color: var(--green);
                      text-transform: uppercase; letter-spacing: 0.8px; margin-bottom: 12px; }}
    .chart-card img {{ max-width: 100%; border-radius: 6px; border: 1px solid var(--border); }}
  </style>
</head>
<body>
<div class="page">

  <!-- TOP BAR -->
  <div class="topbar">
    <div class="brand">
      <div class="brand-icon">🛡️</div>
      <div>
        <div class="brand-name">Canonicalizer</div>
        <div class="brand-sub">Homoglyph &amp; Encoding Attack Detection Middleware</div>
      </div>
    </div>
    <div class="guard-pill">
      <div class="dot-pulse" id="dot-pulse"></div>
      <div>
        <div class="gl-title">Guard Engine</div>
        <div class="gl-state" id="gl-state">{'ON — Blocking Attacks' if guard_active else 'OFF — Attacks Pass Through'}</div>
      </div>
      <button class="toggle-btn" id="toggle-btn" onclick="toggleGuard()">
        {'Turn Guard OFF' if guard_active else 'Turn Guard ON'}
      </button>
    </div>
  </div>

  <!-- WHAT IS THIS? -->
  <div class="hero">
    <div class="hero-title">What is Canonicalizer?</div>
    <p class="hero-body">
      <strong>Canonicalizer</strong> is an input validation middleware that sits between the browser and your web API.
      It detects and blocks <strong>homoglyph attacks</strong> — where attackers use visually identical characters
      (e.g. Cyrillic "<em>а</em>" instead of Latin "<em>a</em>") to impersonate usernames like "admin" —
      as well as <strong>invisible character injection</strong> (zero-width spaces, Bidi overrides)
      and <strong>encoding exploits</strong> (double URL-encoding, overlong UTF-8 sequences).
      It is fully deterministic — no machine learning, no false positives on real multilingual text.
    </p>
    <div class="steps">
      <div class="step">
        <div class="step-num">Step 1 — Pick a tab</div>
        <p>Three tabs cover the main attack categories: <strong>Username Attacks</strong>, <strong>Multilingual Search</strong>, and <strong>URL Encoding</strong>.</p>
      </div>
      <div class="step">
        <div class="step-num">Step 2 — Click a sample</div>
        <p><strong style="color:#fca5a5;">Red = attack payload.</strong><br>
           <strong style="color:#86efac;">Green = safe legitimate input.</strong><br>
           Clicking fills the input automatically.</p>
      </div>
      <div class="step">
        <div class="step-num">Step 3 — Click Run</div>
        <p>The right panel shows <strong style="color:var(--red)">BLOCKED</strong> or <strong style="color:var(--green)">ALLOWED</strong>, and exactly which rule triggered.</p>
      </div>
      <div class="step">
        <div class="step-num">Step 4 — Toggle Guard</div>
        <p>Use <strong>Turn Guard OFF</strong> above to let the same attack through undetected, then turn it back ON.</p>
      </div>
    </div>
  </div>

  <!-- TAB NAV -->
  <div class="sec-label">▶ Live Demo — Choose a scenario to test</div>
  <div class="tab-nav">
    <button class="tab-btn active" onclick="switchTab('t-auth', this)">🔐 Username &amp; Login Attacks</button>
    <button class="tab-btn" onclick="switchTab('t-search', this)">🔍 Multilingual Search</button>
    <button class="tab-btn" onclick="switchTab('t-redir', this)">🔗 URL Encoding Attacks</button>
    <button class="tab-btn" onclick="switchTab('t-charts', this)">📊 Benchmark Charts</button>
  </div>

  <!-- TAB 1: AUTH -->
  <div id="t-auth" class="tab-panel active">
    <div class="two-col">
      <!-- Input panel -->
      <div class="pcard">
        <div class="phead">
          <div class="wdots"><span class="wd r"></span><span class="wd y"></span><span class="wd g"></span></div>
          <span class="phead-title">POST /register — Username Validation</span>
        </div>
        <div class="pbody">
          <h2>Homoglyph Username Attack</h2>
          <p class="pdesc">
            An attacker registers with a username that <em>looks</em> like "admin" but uses visually identical
            characters from Cyrillic or other scripts. The guard computes a <strong>UTS #39 skeleton</strong>
            and matches it against protected names (admin, root, paypal…).
          </p>

          <div class="chip-label">Attack samples — click to load:</div>
          <div class="chip-row">
            <button class="chip atk" onclick="setReg('аdmin','hacker@evil.com')">💥 Cyrillic 'а' → "аdmin"</button>
            <button class="chip atk" onclick="setReg('pаypal','phish@fake.net')">💥 Mixed-script "pаypal"</button>
            <button class="chip atk" onclick="setReg('ad\u200Bmin','x@c2.net')">💥 Invisible zero-width space</button>
            <button class="chip atk" onclick="setReg('ａｄｍｉｎ','nfkc@bypass.org')">💥 Fullwidth "ａｄｍｉｎ"</button>
          </div>
          <div class="chip-label">Safe samples:</div>
          <div class="chip-row">
            <button class="chip safe" onclick="setReg('alice_smith','alice@corp.com')">✅ alice_smith</button>
            <button class="chip safe" onclick="setReg('john.doe42','john@example.com')">✅ john.doe42</button>
          </div>

          <form onsubmit="doRegister(event)">
            <div class="field">
              <label class="flabel">Username to register</label>
              <input class="finput" id="r-user" type="text" value="аdmin" required>
              <div class="fhint">Checked against protected names list via UTS #39 skeleton algorithm</div>
            </div>
            <div class="field">
              <label class="flabel">Email address</label>
              <input class="finput" id="r-email" type="email" value="hacker@evil.com" required>
            </div>
            <button class="run-btn" type="submit">▶ Run — Send to /register</button>
          </form>
        </div>
      </div>

      <!-- Result panel -->
      <div class="pcard">
        <div class="phead">
          <div class="wdots"><span class="wd r"></span><span class="wd y"></span><span class="wd g"></span></div>
          <span class="phead-title">Guard Response — What was detected?</span>
        </div>
        <div class="pbody rbody">
          <h2>Detection Result</h2>
          <p class="rdesc">
            Guard <strong style="color:var(--green)">ON</strong>: attacks are blocked (HTTP 400) with a detailed reason.<br>
            Guard <strong style="color:var(--red)">OFF</strong>: the same input passes through undetected.<br>
            <em>Try toggling the guard to compare!</em>
          </p>
          <div class="rbox" id="r-result">
            <div class="rempty">
              <span class="arr">←</span>
              Click an <strong style="color:#fca5a5">attack</strong> or <strong style="color:#86efac">safe</strong> sample on the left,<br>
              then click <strong>Run</strong> to see the result here.
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>

  <!-- TAB 2: SEARCH -->
  <div id="t-search" class="tab-panel">
    <div class="two-col">
      <div class="pcard">
        <div class="phead">
          <div class="wdots"><span class="wd r"></span><span class="wd y"></span><span class="wd g"></span></div>
          <span class="phead-title">GET /search?q=… — Free Text Validation</span>
        </div>
        <div class="pbody">
          <h2>Multilingual Search &amp; Trojan Source</h2>
          <p class="pdesc">
            The guard must <strong>allow legitimate multilingual text</strong> (Hindi, Tamil, Arabic…)
            while blocking <strong>Bidi override attacks</strong> (CVE-2021-42574) that reverse displayed
            text to hide malicious file extensions.
          </p>

          <div class="chip-label">✅ Legitimate text — should always be ALLOWED:</div>
          <div class="chip-row">
            <button class="chip safe" onclick="setSrch('नमस्ते दुनिया')">🇮🇳 Hindi</button>
            <button class="chip safe" onclick="setSrch('வணக்கம் உலகம்')">🇮🇳 Tamil</button>
            <button class="chip safe" onclick="setSrch('ನಮಸ್ಕಾರ ಕರ್ನಾಟಕ')">🇮🇳 Kannada</button>
            <button class="chip safe" onclick="setSrch('مرحبا بكم')">🇸🇦 Arabic</button>
            <button class="chip safe" onclick="setSrch('François Müller')">🇫🇷 French</button>
            <button class="chip safe" onclick="setSrch('Cyber 🚀🛡️')">😀 Emoji</button>
          </div>
          <div class="chip-label">💥 Attack — Bidi override hides the ".exe" extension:</div>
          <div class="chip-row">
            <button class="chip atk" onclick="setSrch('invoice\u202Efdp.exe')">💥 invoice + U+202E + fdp.exe</button>
          </div>

          <form onsubmit="doSearch(event)">
            <div class="field">
              <label class="flabel">Search query</label>
              <input class="finput" id="s-query" type="text" value="नमस्ते दुनिया" required>
              <div class="fhint">Free-text field — real scripts allowed; Bidi overrides blocked</div>
            </div>
            <button class="run-btn" type="submit">▶ Run — Send to /search</button>
          </form>
        </div>
      </div>

      <div class="pcard">
        <div class="phead">
          <div class="wdots"><span class="wd r"></span><span class="wd y"></span><span class="wd g"></span></div>
          <span class="phead-title">Guard Response</span>
        </div>
        <div class="pbody rbody">
          <h2>Detection Result</h2>
          <p class="rdesc">
            Hindi / Arabic / Tamil → <strong style="color:var(--green)">ALLOWED</strong>, zero false alarms.<br>
            Bidi override (U+202E) → <strong style="color:var(--red)">BLOCKED</strong> as CVE-2021-42574.
          </p>
          <div class="rbox" id="s-result">
            <div class="rempty"><span class="arr">←</span>Select a sample and click Run.</div>
          </div>
        </div>
      </div>
    </div>
  </div>

  <!-- TAB 3: REDIRECT -->
  <div id="t-redir" class="tab-panel">
    <div class="two-col">
      <div class="pcard">
        <div class="phead">
          <div class="wdots"><span class="wd r"></span><span class="wd y"></span><span class="wd g"></span></div>
          <span class="phead-title">GET /redirect?target_url=… — URL Validation</span>
        </div>
        <div class="pbody">
          <h2>URL Encoding &amp; Path Traversal Attack</h2>
          <p class="pdesc">
            Attackers encode slashes using percent-encoding to bypass simple filters.
            <strong>Double encoding</strong> (%252F encodes to %2F which decodes to "/") and
            <strong>overlong UTF-8</strong> (%C0%AF = invalid encoding for "/") are classic bypasses.
            The guard decodes up to 3 layers and flags nested encoding.
          </p>

          <div class="chip-label">💥 Attack samples:</div>
          <div class="chip-row">
            <button class="chip atk" onclick="setRedir('https://target.corp/%252Fadmin')">💥 Double-encoded / (%252F)</button>
            <button class="chip atk" onclick="setRedir('https://target.corp/..%C0%AFetc/passwd')">💥 Overlong UTF-8 (%C0%AF)</button>
            <button class="chip atk" onclick="setRedir('https://target.corp/..%C1%9Cwindows')">💥 Overlong backslash (%C1%9C)</button>
          </div>
          <div class="chip-label">✅ Safe sample:</div>
          <div class="chip-row">
            <button class="chip safe" onclick="setRedir('https://target.corp/dashboard?view=home')">✅ Normal clean URL</button>
          </div>

          <form onsubmit="doRedir(event)">
            <div class="field">
              <label class="flabel">Target URL</label>
              <input class="finput" id="u-url" type="text" value="https://target.corp/%252Fadmin" required>
              <div class="fhint">The guard decodes iteratively — &gt;1 layer of encoding = flagged</div>
            </div>
            <button class="run-btn" type="submit">▶ Run — Send to /redirect</button>
          </form>
        </div>
      </div>

      <div class="pcard">
        <div class="phead">
          <div class="wdots"><span class="wd r"></span><span class="wd y"></span><span class="wd g"></span></div>
          <span class="phead-title">Guard Response</span>
        </div>
        <div class="pbody rbody">
          <h2>Detection Result</h2>
          <p class="rdesc">
            Nested encoding (&gt;1 layer) → <strong style="color:var(--red)">BLOCKED</strong>.<br>
            Overlong / invalid UTF-8 → <strong style="color:var(--red)">BLOCKED</strong>.<br>
            Clean single-layer URL → <strong style="color:var(--green)">ALLOWED</strong>.
          </p>
          <div class="rbox" id="u-result">
            <div class="rempty"><span class="arr">←</span>Select a sample and click Run.</div>
          </div>
        </div>
      </div>
    </div>
  </div>

  <!-- TAB 4: CHARTS -->
  <div id="t-charts" class="tab-panel">
    <div class="pcard">
      <div class="phead">
        <div class="wdots"><span class="wd r"></span><span class="wd y"></span><span class="wd g"></span></div>
        <span class="phead-title">Benchmark Results — 180 attack samples · 180 benign samples</span>
      </div>
      <div class="pbody">
        <p style="font-size:15px;color:var(--muted);margin-bottom:20px;line-height:1.75;">
          Generated by <code>eval/run_eval.py</code>. Compares Canonicalizer against a naive ASCII-regex baseline.
          Run <code>python eval/run_eval.py</code> from the project root to regenerate.
        </p>
        <div class="chart-grid">
          <div class="chart-card">
            <h3>Detection Rate by Attack Category</h3>
            <img src="/eval-chart/detection_rate_by_category.png" alt="Detection Rate by Category">
          </div>
          <div class="chart-card">
            <h3>Canonicalizer vs Naive Baseline</h3>
            <img src="/eval-chart/guard_vs_baseline_comparison.png" alt="Guard vs Baseline">
          </div>
          <div class="chart-card">
            <h3>Latency Overhead (Guard ON vs OFF)</h3>
            <img src="/eval-chart/latency_overhead.png" alt="Latency Overhead">
          </div>
        </div>
      </div>
    </div>
  </div>

</div><!-- /page -->

<script>
  function switchTab(id, btn) {{
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.getElementById(id).classList.add('active');
    btn.classList.add('active');
  }}

  async function toggleGuard() {{
    const res  = await fetch('/toggle-guard', {{ method: 'POST' }});
    const data = await res.json();
    const on   = data.guard_enabled;
    const dot  = document.getElementById('dot-pulse');
    const st   = document.getElementById('gl-state');
    const btn  = document.getElementById('toggle-btn');
    dot.style.background = on ? 'var(--green)' : 'var(--red)';
    st.style.color       = on ? 'var(--green)' : 'var(--red)';
    st.innerText  = on ? 'ON — Blocking Attacks' : 'OFF — Attacks Pass Through';
    btn.innerText = on ? 'Turn Guard OFF' : 'Turn Guard ON';
    btn.style.color       = on ? 'var(--red)'   : 'var(--green)';
    btn.style.borderColor = on ? 'var(--red)'   : 'var(--green)';
    btn.style.background  = on ? 'rgba(255,68,68,0.1)' : 'rgba(51,255,51,0.1)';
  }}

  /* helpers */
  function setReg(u,e)  {{ document.getElementById('r-user').value=u; document.getElementById('r-email').value=e; }}
  function setSrch(q)   {{ document.getElementById('s-query').value=q; }}
  function setRedir(u)  {{ document.getElementById('u-url').value=u; }}

  async function doRegister(e) {{
    e.preventDefault();
    const box = document.getElementById('r-result');
    box.innerHTML = '<div style="color:var(--muted)">Sending request…</div>';
    try {{
      const res  = await fetch('/register', {{
        method:'POST', headers:{{'Content-Type':'application/json'}},
        body: JSON.stringify({{ username: document.getElementById('r-user').value,
                                email:    document.getElementById('r-email').value }})
      }});
      renderResult(box, res.status, await res.json());
    }} catch(err) {{ box.innerHTML=`<div style="color:var(--red)">[ERROR] ${{err.message}}</div>`; }}
  }}

  async function doSearch(e) {{
    e.preventDefault();
    const box = document.getElementById('s-result');
    box.innerHTML = '<div style="color:var(--muted)">Sending request…</div>';
    try {{
      const res  = await fetch(`/search?q=${{encodeURIComponent(document.getElementById('s-query').value)}}`);
      renderResult(box, res.status, await res.json());
    }} catch(err) {{ box.innerHTML=`<div style="color:var(--red)">[ERROR] ${{err.message}}</div>`; }}
  }}

  async function doRedir(e) {{
    e.preventDefault();
    const box = document.getElementById('u-result');
    box.innerHTML = '<div style="color:var(--muted)">Sending request…</div>';
    try {{
      const res  = await fetch(`/redirect?target_url=${{encodeURIComponent(document.getElementById('u-url').value)}}`);
      renderResult(box, res.status, await res.json());
    }} catch(err) {{ box.innerHTML=`<div style="color:var(--red)">[ERROR] ${{err.message}}</div>`; }}
  }}

  function renderResult(box, status, data) {{
    const blocked = status === 400;
    let html = blocked
      ? `<div class="verdict blocked">🛑 BLOCKED — HTTP 400 Bad Request</div>`
      : `<div class="verdict allowed">✅ ALLOWED — HTTP ${{status}} OK</div>`;

    if (data.reason)
      html += `<div style="font-size:15px;color:#cbd5e1;margin-bottom:8px;"><strong>Reason:</strong> ${{data.reason}}</div>`;

    if (data.findings && data.findings.length) {{
      html += `<div style="font-size:14px;color:var(--red);font-weight:700;margin:10px 0 6px;">Threats detected (${{data.findings.length}}):</div>`;
      data.findings.forEach((f,i) => {{
        html += `<div class="threat-block">
          <strong>[${{i+1}}] ${{f.type}} — Severity: ${{f.severity}}</strong><br>
          ${{f.detail}}
          ${{f.codepoint ? `<br><span style="color:var(--green)">Codepoint: ${{f.codepoint}}</span>` : ''}}
        </div>`;
      }});
    }}

    html += `<pre>${{JSON.stringify(data, null, 2)}}</pre>`;
    box.innerHTML = html;
  }}
</script>
</body>
</html>
"""
    return Response(
        content=html_content,
        media_type="text/html",
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0",
        },
    )


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "8001"))
    uvicorn.run("demo_app.main:app", host="127.0.0.1", port=port, reload=True)
