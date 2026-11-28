# ScamShield AI — Streamlit Deployment Playbook & Options

This guide provides step-by-step instructions for deploying ScamShield AI across all modern deployment targets.

---

## 🚀 Option 1: Streamlit Community Cloud (Recommended & Free)
Streamlit Community Cloud is the official, 100% free hosting platform for Streamlit applications. It automatically rebuilds on every `git push` and provides a permanent global HTTPS URL (`https://<your-app>.streamlit.app`).

### Prerequisites Included in Project:
- ✅ `streamlit_app.py` (Default cloud root entrypoint)
- ✅ `requirements.txt` (All dependencies including scikit-learn, pillow, pydantic)
- ✅ `packages.txt` (Debian Linux system packages: `tesseract-ocr`, `tesseract-ocr-eng`)
- ✅ `.streamlit/config.toml` (White/Cream theme tokens & server settings)

### Step-by-Step Deployment:
1. **Initialize Git and Commit**:
   ```powershell
   git init
   git add .
   git commit -m "Deploy ScamShield AI with Zero-Trust Security & White Theme"
   ```
2. **Push to your GitHub Account**:
   - Create a new public or private repository on [github.com/new](https://github.com/new) (e.g. `scamshield-ai`).
   - Link and push:
     ```powershell
     git remote add origin https://github.com/<your-username>/scamshield-ai.git
     git branch -M main
     git push -u origin main
     ```
3. **Launch on Streamlit Cloud**:
   - Visit **[share.streamlit.io](https://share.streamlit.io)** and log in with GitHub.
   - Click **"Create app"** -> **"Yup, I have an app"**.
   - Select your repository: `<your-username>/scamshield-ai`.
   - Branch: `main`.
   - Main file path: `streamlit_app.py` (or `src/main.py`).
   - App URL: Choose your custom subdomain (e.g. `scamshield-defense.streamlit.app`).
4. **Configure Secrets (Optional)**:
   - Click **"Advanced settings"** -> **"Secrets"**.
   - Paste any optional production variables:
     ```toml
     GEMINI_API_KEY = "your-api-key"
     SECRET_KEY = "your-production-secret-key"
     ENVIRONMENT = "production"
     ```
5. Click **"Deploy!"** — Your app goes live globally in ~2 minutes!

---

## 🌐 Option 2: Instant Worldwide Public HTTPS Tunnel (No Git Required)
Instantly share your running local ScamShield AI app with judges, professors, or mobile test devices anywhere in the world:

1. Ensure the local application is running on port 8501.
2. In the project folder, double-click:
   📁 **`Share_Online_Public_Link.bat`**  
   Or run in PowerShell:
   ```powershell
   npx localtunnel --port 8501
   ```
3. It will generate a live public HTTPS URL: `https://<random-subdomain>.loca.lt`.
4. Anyone on any mobile device or external laptop can open that link immediately!

---

## 🐳 Option 3: Production Docker & Docker Compose
Deploy to AWS ECS, Google Cloud Run, Azure Container Apps, DigitalOcean, or Render.

### Included Production Docker Assets:
- `Dockerfile` (Multi-stage Python 3.10 slim, Tesseract OCR, non-root security user `appuser`, healthcheck).
- `docker-compose.yml` (Runs both Streamlit Web Console on 8501 and FastAPI REST API on 8000 with persistent data volume).

### Build & Run Commands:
```powershell
# Build and launch in detached mode
docker-compose up --build -d

# Check running status
docker-compose ps

# View live container logs
docker-compose logs -f scamshield-web
```
- **Web Console**: `http://localhost:8501`
- **FastAPI Documentation**: `http://localhost:8000/docs`

---

## 🤗 Option 4: Hugging Face Spaces (Streamlit SDK)
1. Go to **[huggingface.co/spaces](https://huggingface.co/spaces)** and click **"Create new Space"**.
2. Name your Space (e.g. `scamshield-ai`).
3. Select **"Streamlit"** as the Space SDK.
4. License: `MIT` or `Apache 2.0`.
5. Clone the space repository locally and copy project files into it, or connect to your GitHub repository.
6. Hugging Face will automatically detect `requirements.txt` and `packages.txt`, building the live application container.
