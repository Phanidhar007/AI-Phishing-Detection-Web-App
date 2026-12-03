# AI Phishing Detection Web App

A professional, enterprise-grade multi-layer URL scanner and AI-powered phishing detection platform. The system combines local **Machine Learning predictions**, **lexical heuristic heuristics**, **third-party threat intelligence blacklists**, and **Llama 3 AI security analysis** to deliver explainable, real-time threat verdicts.

**🌐 Live Demo:** [aishield-scan.vercel.app](https://aishield-scan.vercel.app)

---

##  Key Features

*   **Multi-Stage Pipeline**: Real-time pipeline visualizer showing progress across the URL Parser, local ML Engine, and Threat DB.
*   **Local Machine Learning Classifier**: A Random Forest model trained on balanced clean/phishing datasets using character n-gram TF-IDF vectorization.
*   **Third-Party Threat Intel**:
    *   **VirusTotal API (v3)**: Queries global security engine detection flags.
    *   **AbuseIPDB API**: Resolves URL hostname to IP addresses and queries the IP abuse confidence score.
*   **Deep AI security explanations**: Integrated with **Groq Cloud (Llama 3.3)** to produce factual, structured JSON explanations with inline highlighted key metrics.
*   **Digital Highlighter UI**: Custom React parser that automatically renders critical threat words and findings in glowing emerald badges.

---

## Architecture

```mermaid
graph TD
    A[Frontend: Next.js 15 App] -->|POST /api/scan| B[Next.js Server Route]
    B -->|Local Predict| C[Backend Flask Server: Port 5000]
    C -->|Random Forest| D[Saved Model: phish_model.pkl]
    B -->|Hostname DNS Resolve| E[IP Address]
    B -->|API Request| F[VirusTotal v3 API]
    B -->|API Request| G[AbuseIPDB API]
    B -->|POST /api/analyze| H[Groq Llama 3.3 JSON API]
    H -->|Markdown Explanations| A
```

---

## ⚙️ Project Setup

### 1. Prerequisites
Ensure you have the following installed:
*   **Node.js** (v18+)
*   **Python** (3.8+)
*   **Package Managers**: `npm` and `pip`

---

### 2. Backend Setup (Flask & ML Engine)

1. Navigate to the `backend` directory:
   ```bash
   cd backend
   ```
2. Install Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Start the Flask server:
   ```bash
   python app.py
   ```
   *The server runs locally at `http://127.0.0.1:5000` and works from either the
   `backend/` directory or the repository root. Check it with
   `curl http://127.0.0.1:5000/health`.*

   If the frontend shows **ML ENGINE — OFFLINE (LOCAL FALLBACK)**, the Flask
   process is not reachable. Start it as above, confirm `/health` returns
   `{"status":"ok"}`, and make sure `ML_BACKEND_URL` (frontend env) points at
   it. On Vercel, `localhost` is not your machine — deploy the backend
   separately (e.g. Render) and set `ML_BACKEND_URL` to that public URL.

---

### 3. Frontend Setup (Next.js App)

1. Navigate to the `frontend` directory:
   ```bash
   cd frontend
   ```
2. Install npm dependencies:
   ```bash
   npm install
   ```
3. Create a `.env.local` file in the `frontend` root directory:
   ```env
   GROQ_API_KEY=your_groq_api_key
   VIRUSTOTAL_API_KEY=your_virustotal_api_key
   ABUSEIPDB_API_KEY=your_abuseipdb_api_key
   ```
4. Start the development server:
   ```bash
   npm run dev
   ```
   *Open `http://localhost:3000` in your web browser.*

---

### 4. Deployment (Vercel frontend + Render backend)

Vercel cannot reach `localhost:5000`, so the ML backend must be hosted somewhere
public. This repo includes a Render Blueprint (`render.yaml`) for it.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Phanidhar007/AI-Phishing-Detection-Web-App)

Or do it manually:

1. Push the repository to GitHub.
2. In Render: **New → Blueprint**, select the repo, and apply. Render creates the
   `ai-shield-ml-backend` web service from `backend/` and runs it with gunicorn.
3. Confirm `https://<your-service>.onrender.com/health` returns
   `{"status":"ok","model_loaded":true,"vectorizer_loaded":true}`.
4. In Vercel: **Project → Settings → Environment Variables**, add
   `ML_BACKEND_URL=https://<your-service>.onrender.com`, then redeploy.
5. Keep `GROQ_API_KEY`, `VIRUSTOTAL_API_KEY`, and `ABUSEIPDB_API_KEY` in the
   Vercel project (they are used by the Next.js routes, not the Flask backend).

> If `/health` returns **404** with the response header
> `x-render-routing: no-server`, the Render service does not exist yet (or its
> name is different). Open the Render dashboard, create the Blueprint, and copy
> the exact `onrender.com` URL it assigns — Render adds a suffix when the name
> is already taken.

---

##  Model Training Pipeline

You can retrain or update the classifier model at any time with custom URL lists:

1. **Place Data**: Put a Kaggle-format dataset at `backend/data/phishing_site_urls.csv`
   (`URL`, `Label` with `good`/`bad`), or a `url`/`label` CSV at
   `backend/data/all_urls.csv`.
2. **Run Training Script** (uses the larger Kaggle corpus when present):
   ```bash
   cd backend
   python train_kaggle.py   # or: python train.py
   ```
3. **What this does**:
   *   Processes input data and automatically balances dataset classes.
   *   Adds ~10% synthetic modern legitimate URLs (Google, PayPal, GitHub, …) so common safe
       sites are not misclassified. The Kaggle "good" corpus predates most of them.
   *   Fits a `TfidfVectorizer` (capturing character n-grams from length 3 to 5).
   *   Trains a `RandomForestClassifier` (100–150 estimators, max depth 30–35).
   *   Evaluates accuracy (current balanced test accuracy: **~86.7%**, with safe-domain
       sanity checks printed at the end).
   *   Overwrites `backend/models/phish_model.pkl` and `backend/data/vectorizer.pkl`.
4. **Deploy**: Restart the Flask server (`python app.py`) to load the newly trained weights.

---
