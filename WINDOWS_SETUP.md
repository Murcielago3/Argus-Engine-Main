# 🪟 Project Argus - Windows Setup Guide

## Quick Start for Windows

### Option 1: One-Click Start (Recommended)

**Double-click:** `start_argus.bat`

This will:
1. Install all dependencies
2. Start the API server
3. Start the dashboard
4. Run the attack simulation

---

### Option 2: Manual Start (3 Commands)

**Step 1: Install Dependencies**
```powershell
pip install -r requirements.txt
```

**Step 2: Start API Server** (PowerShell Window 1)
```powershell
python -m uvicorn api.main:app --host 0.0.0.0 --port 8000
```

**Step 3: Start Dashboard** (PowerShell Window 2 - NEW WINDOW)
```powershell
streamlit run dashboard/app.py
```

**Step 4: Run Attack** (PowerShell Window 3 - NEW WINDOW)
```powershell
python simulate_attack.py
```

---

## What You'll See

1. **API Server starts** - You'll see "Application startup complete"
2. **Dashboard opens in browser** - http://localhost:8501
3. **Attack simulation runs** - Watch the terminal output
4. **Dashboard updates live** - See threat scores climb in real-time

---

## Troubleshooting

### "pip is not recognized"
**Solution**: Install Python from python.org (make sure to check "Add Python to PATH")

### Port already in use
**Solution**: Kill existing processes
```powershell
# Find process on port 8000
netstat -ano | findstr :8000
# Kill it (replace PID with actual number)
taskkill /PID <PID> /F

# Same for port 8501
netstat -ano | findstr :8501
taskkill /PID <PID> /F
```

### Module not found errors
**Solution**: Install dependencies
```powershell
pip install fastapi uvicorn streamlit faker requests plotly pandas
```

---

## Different Attack Modes

```powershell
# SQL Injection only
python simulate_attack.py sql

# Reconnaissance only
python simulate_attack.py recon

# Rapid-fire only  
python simulate_attack.py rapid

# Full attack sequence
python simulate_attack.py full

# Default demo (everything)
python simulate_attack.py
```

---

## System Requirements

- **Python**: 3.8 or higher
- **RAM**: 500 MB minimum
- **Disk**: 100 MB
- **OS**: Windows 10/11

---

## Quick Test

After starting, verify everything works:

**Test 1: API is running**
```powershell
curl http://localhost:8000/
```
Expected: `{"status":"Project Argus Active","mode":"defensive"}`

**Test 2: Dashboard is running**
Open browser: http://localhost:8501

**Test 3: Trigger an attack**
```powershell
curl -X POST http://localhost:8000/api/auth/login -H "Content-Type: application/json" -d "{\"password\":\"admin' OR '1'='1\"}"
```

Check dashboard - you should see threat score increasing!

---

## File Structure

```
project_argus/
├── start_argus.bat         ← Double-click this!
├── requirements.txt        ← Dependencies
├── simulate_attack.py      ← Attack simulator
│
├── api/
│   └── main.py            ← FastAPI server
│
├── dashboard/
│   └── app.py             ← Streamlit dashboard
│
├── engine/
│   ├── router.py          ← Request routing
│   ├── threat_scoring.py  ← Threat calculation
│   └── deception.py       ← Fake data generator
│
├── agents/
│   ├── detection.py       ← Detection agent
│   ├── strategy.py        ← Strategy agent
│   ├── deception.py       ← Deception agent
│   └── analyst.py         ← Analyst agent
│
└── utils/
    ├── models.py          ← Data models
    └── detection.py       ← Detection patterns
```

---

## What to Watch in the Demo

1. **Threat Score** climbing from 0 to 90+
2. **Mode Switch** from Normal (🟢) to Deception (🔴)
3. **Security Council** messages appearing
4. **Tarpit Sessions** showing time wasted
5. **Attack Narratives** being generated

---

## Next Steps

1. ✅ Run `start_argus.bat`
2. ✅ Watch the dashboard at http://localhost:8501
3. ✅ See attacks being trapped
4. 📖 Read `README.md` for full documentation
5. 🎬 Read `DEMO_PITCH.md` for presentation script

---

## Getting Help

- **Full Documentation**: README.md
- **Demo Script**: DEMO_PITCH.md  
- **Testing Guide**: TESTING.md
- **Quick Reference**: QUICK_REFERENCE.md
- **Architecture**: ARCHITECTURE.md

---

## Common Questions

**Q: Do I need admin rights?**
A: No, just Python installed

**Q: Can I run this on a server?**
A: Yes! Change `0.0.0.0` to your IP address

**Q: How do I stop it?**
A: Press Ctrl+C in each PowerShell window

**Q: The dashboard won't update?**
A: Make sure the API is running first

---

**You're all set! Double-click `start_argus.bat` and watch attackers get trapped!** 🛡️
