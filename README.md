# SecureVault-AI

SecureVault-AI is a secure file-vault application with a React web interface and a Python API. Its modular security agents support file validation, encryption recommendations, key management, authentication, activity monitoring, encrypted storage, and notifications.

## Features

- Authenticated encryption with AES-256-GCM and ChaCha20-Poly1305, RSA-OAEP key wrapping, and hybrid AES/RSA encryption.
- FastAPI backend with versioned `/api/v1` routes and interactive API documentation in non-production environments.
- Firebase Authentication and Firestore integration for identity and metadata.
- Multi-factor authentication support, including email OTP and TOTP.
- Encrypted local vault storage, security activity monitoring, and notifications.
- React dashboard for file management, security activity, agent monitoring, notifications, and settings.

The agent-based anomaly detection and file sensitivity analysis use rules and heuristics; they are not machine-learning models.

## Technology

- **Frontend:** React 18, Vite, Tailwind CSS, Axios, React Router, Firebase Web SDK
- **Backend:** Python, FastAPI, Uvicorn, Pydantic Settings, PyCryptodome
- **Identity and metadata:** Firebase Authentication and Cloud Firestore
- **Tests and quality:** pytest, ESLint, Vite production build

## Project layout

```text
backend/
  .env.example
  app/             FastAPI application, configuration, and logging
  agents/          Security agent modules and orchestrator
  api/v1/          Versioned REST endpoints
  authentication/  Firebase token and vault session verification
  database/        Firestore client and metadata stores
  encryption/      Cipher suite, encryption engine, and key protection
  models/          API data models
  notifications/   Email and notification delivery
  storage/         Encrypted vault file storage
  tests/           Backend tests
frontend/
  .env.example
  src/
    components/    Shared UI components
    context/       Authentication and toast contexts
    hooks/         Shared React hooks
    pages/         Application pages
    services/      API client, Firebase, and vault services
```

## Requirements

- Python 3.11 or newer
- Node.js and npm
- A Firebase project for Firebase Authentication and Firestore-backed use

## Getting started

### 1. Configure the backend

From the repository root, create a 32-byte master key for local development:

```powershell
python -c "import secrets, base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"
```

Create a virtual environment and install the backend dependencies:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Set `VAULT_MASTER_KEY` in `backend/.env` to the generated value. Configure Firebase when you want to use Firebase Authentication and Firestore. For a Firebase Admin service account, keep the JSON file outside version control and set `FIREBASE_PROJECT_ID` and `FIREBASE_CREDENTIALS_PATH` in the backend environment.

Run the API from the `backend` directory:

```powershell
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- API health: <http://127.0.0.1:8000/api/v1/health>
- API documentation: <http://127.0.0.1:8000/docs> (not enabled in production)

Run backend tests from the `backend` directory:

```powershell
pytest -v
```

### 2. Configure the frontend

In another terminal, from the repository root:

```powershell
cd frontend
npm ci
Copy-Item .env.example .env
```

Set `VITE_API_BASE_URL` and the `VITE_FIREBASE_*` values in `frontend/.env` using your Firebase web app configuration. Start the development server:

```powershell
npm run dev
```

The frontend is served at <http://localhost:5173>. To lint and create a production build:

```powershell
npm run lint
npm run build
```

## Configuration

The backend reads settings from environment variables or `backend/.env`. See [`backend/.env.example`](backend/.env.example) for the available options, including:

- `VAULT_MASTER_KEY`: base64-encoded 32-byte key used to protect stored key material. Back it up securely; losing it can make protected keys unrecoverable.
- `FIREBASE_PROJECT_ID` and `FIREBASE_CREDENTIALS_PATH`: Firebase Admin settings. Production startup requires valid Firebase configuration.
- `LOCAL_VAULT_STORAGE_DIR`: location for encrypted vault files.
- `CORS_ORIGINS`: allowed frontend origins.
- `EMAIL_DELIVERY_ENABLED` and `SMTP_*`: optional email delivery configuration.

See [`frontend/.env.example`](frontend/.env.example) for the frontend API URL and Firebase client settings.

## Security notes

- Never commit real environment files, Firebase service-account credentials, private keys, or vault master keys.
- Production mode requires `DEBUG=false`, an explicit non-wildcard `CORS_ORIGINS` list, a valid `VAULT_MASTER_KEY`, and Firebase Admin configuration. Review all production settings and deployment controls before exposing the service.
- The current vault repository stores encrypted file blobs on the local filesystem. Configure durable, access-restricted storage and backups for deployment.
- The built-in rate limiter is process-local; multi-instance deployments need suitable shared or edge rate limiting.

## License

No license file is currently included. All rights reserved unless a license is added to this repository.
