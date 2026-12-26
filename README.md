# IBPS PDF Recovery & Source Finder — Android-friendly deployment

This is a small FastAPI web app. It can be opened in Android Chrome after deployment.
It includes a basic web-app manifest so Chrome can offer **Add to Home screen**.

## Deploy using Render
1. Create a GitHub repository and upload `main.py`, `requirements.txt`, `Dockerfile`, and `render.yaml`.
2. Sign in to Render and choose **New → Blueprint**.
3. Connect the GitHub repository and deploy the `render.yaml` blueprint.
4. Open the generated HTTPS URL on your Android phone.
5. In Chrome, open the menu and choose **Add to Home screen**.

Render's free-plan availability, limits, and sleep behaviour may change. Review the current plan terms before deploying.

## Local run
```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# Android Termux: python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000
```

## Scope and restrictions
The backend only requests HTTPS resources on `ibps.in` and redirects that remain on that domain. It inspects publicly exposed PDF links and downloads original bytes only when the server returns a real PDF. It does not bypass authentication, encryption, DRM, anti-bot controls, or other access restrictions.

The service is a diagnostic utility, not a guarantee that IBPS will expose the document. It does not currently search the wider public web for mirrored copies.
