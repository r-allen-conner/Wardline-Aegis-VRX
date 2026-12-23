# Wardline Aegis VRX — Start Guide

## Prerequisites
- Windows 11 with Git Bash (or WSL)
- Python 3.12+
- Git

## First-time setup

1. Clone or copy the project:
   cd /d/Projects
   git clone <your-repo-url> Wardline-Aegis-VRX
   cd Wardline-Aegis-VRX

2. Create and activate the virtual environment:
   python -m venv venv
   source venv/Scripts/activate

3. Install dependencies:
   pip install -r requirements.txt

4. Initialize the database (creates admin user):
   python scripts/init_db.py

5. Start the server:
   uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

6. Open http://localhost:8000 and log in:
   Username: admin
   Password: changeme

7. Change the admin password and set a strong SECRET_KEY in .env

## Daily start

source venv/Scripts/activate
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

## AI Setup
1. Go to AI Settings
2. Choose OpenRouter or Ollama
3. Enter Base URL, Model, and API Key
4. Save and test

## Stopping the server
Press Ctrl+C in the terminal.
