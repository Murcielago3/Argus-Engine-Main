# 🛡️ START HERE - Project Argus for Windows

## Welcome! You're 60 seconds away from seeing attackers get trapped.

---

## 🚀 FASTEST WAY TO START

### Just Double-Click This:
```
start_argus.bat
```

That's it! The script will:
1. Install everything you need
2. Start the API server
3. Start the dashboard  
4. Run an attack simulation
5. Show you the results

**Dashboard will open at:** http://localhost:8501

---

## 📝 OR Follow These 3 Steps

If you prefer manual control:

### Step 1: Open PowerShell in this folder
Right-click in the folder → "Open in Terminal" or "Open PowerShell here"

### Step 2: Install dependencies
```powershell
pip install -r requirements.txt
```

### Step 3A: Start API (Leave this window open)
```powershell
python -m uvicorn api.main:app --host 0.0.0.0 --port 8000
```

### Step 3B: Start Dashboard (NEW PowerShell window)
```powershell
streamlit run dashboard/app.py
```

### Step 3C: Run Attack (NEW PowerShell window)
```powershell
python simulate_attack.py
```

---

## ✅ What You Should See

### In PowerShell:
```
🚨 ATTACKER: Black Hat
Scanning /internal-admin → Status: 200
✅ Data found! Extracting...
```

### In Dashboard (Browser):
- **Threat Score climbing**: 0 → 50 → 70 → 90+
- **Mode switches**: 🟢 Normal → 🔴 Deception  
- **Security Council deliberates**: Agents discuss the threat
- **Tarpit metrics increase**: Time wasted, fake data served
- **Attack narrative**: Auto-generated story of the attack

---

## 🎯 What This Does

**Instead of blocking attacks, Project Argus:**
1. **Detects** malicious behavior (SQL injection, XSS, etc.)
2. **Traps** the attacker in a "tarpit"
3. **Feeds** them convincing fake data
4. **Wastes** their time and resources
5. **Tracks** everything in real-time

**The attacker thinks they succeeded. They didn't touch your real system.**

---

## 📂 What's in This Folder

- **start_argus.bat** ← One-click startup (USE THIS!)
- **WINDOWS_SETUP.md** ← Windows-specific guide
- **README.md** ← Full documentation
- **DEMO_PITCH.md** ← 2-minute presentation script
- **simulate_attack.py** ← Attack simulator
- **requirements.txt** ← Python packages needed

**Code Folders:**
- `api/` - FastAPI server
- `dashboard/` - Streamlit visualization
- `engine/` - Threat detection & tarpit
- `agents/` - Security council AI
- `utils/` - Helper functions

---

## 🔧 Troubleshooting

### "Python is not recognized"
**Install Python:** https://www.python.org/downloads/
✅ Check "Add Python to PATH" during install

### "Port already in use"
**Kill the process:**
```powershell
netstat -ano | findstr :8000
taskkill /PID <number> /F
```

### Dashboard not updating
1. Make sure API is running (Step 3A)
2. Refresh browser
3. Check API: http://localhost:8000/

### Module errors
**Reinstall:**
```powershell
pip install fastapi uvicorn streamlit faker requests plotly pandas
```

---

## 🎬 Demo Scenarios

Run different attack types:

```powershell
# SQL Injection attack
python simulate_attack.py sql

# Reconnaissance scan
python simulate_attack.py recon

# Rapid-fire requests
python simulate_attack.py rapid

# Full attack sequence
python simulate_attack.py full

# Complete demo (default)
python simulate_attack.py
```

---

## 📖 Next Steps

After you see it working:

1. **Understand it** - Read `README.md`
2. **Present it** - Read `DEMO_PITCH.md`  
3. **Test it** - Read `TESTING.md`
4. **Learn more** - Read `ARCHITECTURE.md`

---

## ⚡ Quick Test

Make sure everything works:

```powershell
# Test 1: API is alive
curl http://localhost:8000/

# Test 2: Trigger SQL injection
curl -X POST http://localhost:8000/api/auth/login -H "Content-Type: application/json" -d "{\"password\":\"admin' OR 1=1--\"}"

# Test 3: Check sessions
curl http://localhost:8000/monitor/sessions
```

Watch the dashboard - threat score should increase!

---

## 💡 Pro Tips

1. **Keep terminal windows open** - You'll see what's happening
2. **Watch the dashboard live** - Refresh rate is 3 seconds
3. **Look for 🔴 icons** - That's deception mode
4. **Read the narratives** - They tell the attack story
5. **Try different attacks** - Each behaves differently

---

## 🎯 Success Indicators

✅ API server shows "Application startup complete"
✅ Dashboard loads in browser
✅ Attack simulation runs without errors  
✅ Threat scores exceed 70
✅ Mode switches to deception (🔴)
✅ Tarpit sessions appear
✅ Security council messages show up
✅ Attack narratives generate

---

## 🚨 THE MONEY QUOTE

**"Traditional APIs just block. Attackers rotate IPs and try again."**

**"Project Argus doesn't block—it traps."**

**"The attacker thinks they won. They wasted 3 minutes downloading 12MB of fake admin credentials."**

**"The attacker never touched the real system."**

---

## Ready?

1. Double-click `start_argus.bat`
2. Wait for browser to open
3. Watch the magic happen

**OR** if you want manual control:

1. Open 3 PowerShell windows
2. Run the 3 commands above
3. Watch the dashboard

---

**Let's trap some attackers!** 🎯🛡️

*Need help? Read WINDOWS_SETUP.md for detailed Windows instructions.*
