# 🛡️ Project Argus — Remote Demo Setup Guide

This guide walks you through running Argus as a live demo where:
- **Your laptop** runs the dashboard (monitoring)
- **Your friend's laptop** runs the exploit script (attacking)
- **The API** lives on Netlify (the target being monitored)

---

## 📦 What's Changed

| File | What changed |
|------|-------------|
| `dashboard/app.py` | Now shows a URL input screen on first launch. You enter the Netlify URL and it connects to that API. |
| `argus_exploit.py` | **New standalone script.** Asks for the target URL, shows a menu of attacks, sends them to any remote Argus API. Give this file to your friend. |

---

## 🗺️ Architecture

```
[Your friend's laptop]          [Netlify / any server]        [Your laptop]
  argus_exploit.py   ──HTTP──▶  Argus FastAPI  ──polling──▶  Dashboard
  (sends attacks)               (api/main.py)                 (dashboard/app.py)
```

---

## 🚀 Step-by-Step Setup

### Part 1 — Deploy the API to Netlify (or any server)

> ⚠️ **Important:** Netlify is designed for static sites. To run a Python FastAPI server, you need a platform that supports Python backends. The recommended free options are listed below.

#### ✅ Recommended: Deploy to Railway or Render (free tier)

**Option A — Railway (easiest, 1-click)**

1. Create a free account at [railway.app](https://railway.app)
2. Click **New Project → Deploy from GitHub Repo**
3. Push your Argus project folder to a GitHub repo first (or use Railway's CLI)
4. Set the **Start Command** to:
   ```
   uvicorn api.main:app --host 0.0.0.0 --port $PORT
   ```
5. Railway gives you a public URL like `https://argus-demo-production.up.railway.app`

**Option B — Render (also free)**

1. Create a free account at [render.com](https://render.com)
2. Click **New → Web Service**
3. Connect your GitHub repo
4. Set:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn api.main:app --host 0.0.0.0 --port $PORT`
5. Render gives you a URL like `https://argus-demo.onrender.com`

**Option C — ngrok (if you want to keep it local but expose it)**

Run the API locally, then expose it with ngrok:
```bash
# Terminal 1 — run API
python -m uvicorn api.main:app --host 0.0.0.0 --port 8000

# Terminal 2 — expose it
ngrok http 8000
```
ngrok gives you a public URL like `https://abc123.ngrok.io` — use that.

---

#### ❓ What about Netlify?

Netlify Functions can run serverless Python, but the Argus API relies on **in-memory state** (request logs, tarpit sessions, threat scores) that resets between function invocations. This means tarpit data and threat scores won't persist between requests — the dashboard will always show 0.

For a demo that actually works visually, use Railway, Render, or ngrok instead.

---

### Part 2 — Run the Dashboard (Your Laptop)

1. Make sure you have the dependencies installed:
   ```bash
   pip install -r requirements.txt
   ```

2. Start the dashboard:
   ```bash
   streamlit run dashboard/app.py
   ```

3. The browser opens to a **URL connection screen**.

4. Paste in the public API URL (Railway/Render/ngrok):
   ```
   https://argus-demo-production.up.railway.app
   ```

5. Click **▶ Connect**. If it says ✅ Connected, you're live.

6. The dashboard will now poll that remote API every 10 seconds.

---

### Part 3 — Give Your Friend the Exploit Script

Hand your friend the single file: **`argus_exploit.py`**

They only need Python and the `requests` library:
```bash
pip install requests
python argus_exploit.py
```

The script will:
1. Ask: `Enter the target API URL:`
2. Show an attack menu
3. Send the chosen attack to the remote API

Your dashboard on your laptop will light up as the attacks come in.

---

### Part 4 — Run the Demo

1. ✅ You have the dashboard open, connected to the remote URL
2. ✅ Your friend runs `python argus_exploit.py`
3. ✅ Friend enters the same URL you deployed to
4. ✅ Friend picks an attack mode (recommend **5 — full** for max visual impact)

**What you should see on your dashboard:**
- Threat Score climbing from 0 → 50 → 70 → 90+
- Mode switching: 🟢 Normal → 🔴 Deception
- Security Council agents commenting in real time
- Tarpit sessions appearing with fake data served
- Attack narrative auto-generating

---

## 🎬 Recommended Demo Flow

For the best demo experience, have your friend run attacks in this order:

```
1. python argus_exploit.py → Enter URL → Choose "2" (recon)
   Wait ~30 seconds, let audience see the dashboard react

2. python argus_exploit.py → Enter URL → Choose "1" (sql)
   Watch the threat score spike, deception mode kick in

3. python argus_exploit.py → Enter URL → Choose "5" (full)
   The grand finale — all attack types in sequence
```

---

## 🔧 Troubleshooting

| Problem | Solution |
|---------|----------|
| Dashboard says OFFLINE | The API server isn't running or URL is wrong |
| Threat score stays at 0 | Using Netlify (stateless) — switch to Railway/Render |
| Friend can't connect | Firewall or URL typo — test with `curl <url>/` |
| "Module not found" | Run `pip install -r requirements.txt` |
| Port already in use | `lsof -i :8000` then `kill -9 <PID>` |

---

## 📁 File Structure Reference

```
Argus V2/
├── api/main.py            ← FastAPI server (deploy this)
├── dashboard/app.py       ← Streamlit dashboard (run locally, modified)
├── argus_exploit.py       ← NEW: standalone attack script (give to friend)
├── simulate_attack.py     ← Original local-only attack script (still works)
├── requirements.txt       ← Python dependencies
├── engine/                ← Threat scoring & deception logic
├── agents/                ← Security Council AI agents
└── utils/                 ← Detection helpers & data models
```

---

## ⚡ Quick Command Reference

**Your laptop (dashboard):**
```bash
streamlit run dashboard/app.py
```

**Friend's laptop (attack):**
```bash
python argus_exploit.py
# OR with flags:
python argus_exploit.py --url https://your-api.up.railway.app --mode full
```

**Deploy API (Railway CLI):**
```bash
npm install -g @railway/cli
railway login
railway init
railway up
```

---

*Good luck with the demo! 🎯🛡️*
