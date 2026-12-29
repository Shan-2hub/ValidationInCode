# Deploying the Validation in Code demo

The repository keeps its original CLI workflow and adds a Streamlit interface
for interactive demonstrations of the existing validation chain.

## Run locally

```bash
python -m pip install -r requirements-web.txt
streamlit run web_app.py
```

## Render Web Service

- Runtime: Python
- Python version: 3.11.11 (pinned in `.python-version`)
- Plan: Free
- Region: Frankfurt
- Build command: `pip install -r requirements-web.txt`
- Start command: `streamlit run web_app.py --server.address 0.0.0.0 --server.port $PORT --server.headless true`
- Health check path: `/_stcore/health`

The application does not require API keys or external model calls. Runtime
quarantine records created by interactive submissions are stored in a
temporary directory and are not persisted. The committed assessment evidence
under `traces/` and `evidence/` remains in GitHub.

Render Free web services sleep after inactivity and their filesystems are
ephemeral. The app is intended as a demonstration/assessment interface, not a
persistent production service.
