# Financial Due Diligence Assistant

Turns a folder of client documents into a populated PowerPoint
due-diligence report. Upload .xlsx/.pdf/.docx in the browser.

## Requirements
- runtime: python 3.12, managed with uv
- install: uv sync
- secrets:
  - ANTHROPIC_API_KEY (required) — get one at console.anthropic.com;
    used for the extraction agents
- network: api.anthropic.com    # plus package registries during install
- data: jobs/                   # user uploads and generated reports

## Run
uv run uvicorn app.server:app --port 8000
open: http://localhost:8000
