
# 🛡️ SERC — AI Security Event Response Copilot

An AI-powered Security Operations Center (SOC) assistant that analyzes security alerts from Wazuh and generates contextual explanations and mitigation recommendations using Retrieval-Augmented Generation (RAG).

## 🚀 Overview

SERC combines security monitoring, vector-based knowledge retrieval, and Large Language Models to assist security analysts in understanding and responding to security events.

## ✨ Features

- Retrieves the latest security alerts from Wazuh.
- Analyzes alerts using an AI-powered RAG pipeline.
- Retrieves relevant cybersecurity knowledge using Qdrant.
- Generates contextual security explanations.
- Provides mitigation recommendations.
- Offers a web-based interface for security analysis.

## 🏗️ Architecture

```text
Wazuh Agent
    ↓
Wazuh Manager
    ↓
Wazuh Indexer
    ↓
FastAPI Backend
    ↓
Alert Processing
    ↓
BGE Embeddings + Qdrant
    ↓
Groq LLM
    ↓
AI Security Analysis
    ↓
Web Dashboard
```

## 🧰 Tech Stack

- Python
- FastAPI
- Wazuh
- Qdrant
- RAG
- BAAI BGE Embeddings
- Groq API
- Docker
- HTML, CSS, JavaScript

## 📸 Screenshots

### SERC Dashboard
![Dashboard](screenshots/serc-dashboard.png)

### FastAPI Backend
![Backend](screenshots/backend-api.png)

### Docker Infrastructure
![Docker](screenshots/docker-containers.png)

## ⚙️ Local Setup

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/SERC-AI-Security-Copilot.git
cd SERC-AI-Security-Copilot
```

### 2. Create virtual environment

```bash
python -m venv .venv
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment

Create a `.env` file using `.env.example` as a reference.

Add your own API keys and service credentials. Never upload `.env` to GitHub.

### 5. Run the application

```bash
python -m uvicorn serc_app.main:app --host 127.0.0.1 --port 8000
```

Open: `http://127.0.0.1:8000/copilot`

## 🔮 Future Improvements

- Cloud deployment
- Real-time alert monitoring
- Expanded threat intelligence integration
- Analyst feedback and response tracking

## 👨‍💻 Author

**E. Charan**

GitHub: https://github.com/eslawathsaicharan
