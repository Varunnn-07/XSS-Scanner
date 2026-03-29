# XSS Detection & Sanitization Dashboard

A clean, production-ready web application that detects and prevents Cross-Site Scripting (XSS) attacks using rule-based logic. Built with **Flask** (backend) and **React + Vite** (frontend).

![Tech Stack](https://img.shields.io/badge/Backend-Flask-blue)
![Tech Stack](https://img.shields.io/badge/Frontend-React-61DAFB)
![Tech Stack](https://img.shields.io/badge/Storage-JSON-green)
![License](https://img.shields.io/badge/License-MIT-yellow)

---

## Features

- **Real-time XSS Detection** — Pattern-based analysis of user input for script injection, event handlers, HTML injection, encoding evasion, and dangerous JS functions
- **Attack Classification** — Classifies detected threats as Reflected XSS, DOM-based XSS, Stored XSS, or Obfuscated XSS
- **Input Sanitization** — Uses Python's `bleach` library to strip dangerous HTML and escape special characters
- **Risk Assessment** — Rates threats from Low to Critical based on matched patterns
- **Analytics Dashboard** — Real-time statistics showing total scans, safe/malicious ratio, and attack type breakdown
- **Analysis Logs** — Complete history of all analyzed inputs with timestamps and results

---

## Project Structure

```
XSS-Dashboard/
├── backend/
│   ├── app.py              # Flask API server
│   ├── detector.py          # XSS detection engine (rule-based)
│   ├── sanitizer.py         # Input sanitization using bleach
│   ├── logger.py            # JSON-based logging system
│   ├── requirements.txt     # Python dependencies
│   └── data/
│       └── logs.json        # Auto-generated log storage
│
├── frontend/
│   ├── index.html           # Entry HTML
│   ├── vite.config.js       # Vite configuration
│   ├── package.json         # Node dependencies
│   └── src/
│       ├── main.jsx         # React entry point
│       ├── App.jsx          # Main app with tab navigation
│       ├── App.css          # App layout styles
│       ├── index.css        # Global design system
│       ├── api.js           # API service layer
│       └── components/
│           ├── InputForm.jsx      # Text input & example payloads
│           ├── InputForm.css
│           ├── ResultDisplay.jsx  # Analysis result display
│           ├── ResultDisplay.css
│           ├── Dashboard.jsx      # Stats & charts
│           ├── Dashboard.css
│           ├── LogsTable.jsx      # Analysis log table
│           └── LogsTable.css
│
└── README.md
```

---

## Prerequisites

- **Python 3.8+**
- **Node.js 18+** and npm

---

## Quick Start

### 1. Clone the repository

```bash
git clone <repo-url>
cd XSS-Dashboard
```

### 2. Start the Backend

```bash
cd backend

# Create virtual environment (recommended)
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # macOS/Linux

# Install dependencies
pip install -r requirements.txt

# Start the server
python app.py
```

The Flask API will start at **http://localhost:5000**

### 3. Start the Frontend

```bash
cd frontend

# Install dependencies
npm install

# Start dev server
npm run dev
```

The React app will start at **http://localhost:5173**

---

## API Endpoints

| Method | Endpoint       | Description                    |
|--------|---------------|--------------------------------|
| POST   | `/api/analyze` | Analyze text for XSS patterns  |
| GET    | `/api/logs`    | Get recent analysis logs       |
| GET    | `/api/stats`   | Get aggregate statistics       |
| DELETE | `/api/logs`    | Clear all logs                 |
| GET    | `/api/health`  | Health check                   |

### Example: Analyze Input

```bash
curl -X POST http://localhost:5000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"text": "<script>alert(1)</script>"}'
```

**Response:**
```json
{
  "status": "malicious",
  "attack_type": "Reflected XSS",
  "risk_level": "critical",
  "matched_patterns": ["<script", "</script"],
  "sanitized_output": "alert(1)",
  "changes_made": ["Stripped dangerous HTML tags and attributes"],
  "original_input": "<script>alert(1)</script>"
}
```

---

## Detection Rules

| Category            | Examples                                      |
|---------------------|-----------------------------------------------|
| Script Injection    | `<script>`, `javascript:`, `vbscript:`        |
| Event Handlers      | `onerror=`, `onclick=`, `onload=`             |
| HTML Injection      | `<img`, `<iframe`, `<svg`, `<form`            |
| Encoding Evasion    | `&#60;`, `%3C`, `\u003c`                      |
| Dangerous Functions | `eval()`, `alert()`, `document.cookie`        |

---

## Tech Stack

- **Backend:** Python, Flask, Flask-CORS, Bleach
- **Frontend:** React 19, Vite 8
- **Storage:** JSON file-based (no database required)
- **Styling:** Custom CSS with glassmorphism design

---

## License

MIT License — free for personal and educational use.
