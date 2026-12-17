# Render deployment

This repository defines two Render web services in `render.yaml`: a FastAPI API and a Streamlit dashboard. Both are built from the repository root using their own Dockerfiles. The dashboard connects to the API over Render's private network.

## Deploy

1. Push this repository to GitHub.
2. In the Render dashboard, choose **New > Blueprint** and connect `Y45h026/SIH26106-AegisMail` (or your fork).
3. Review and deploy the `aegismail-api` and `aegismail-dashboard` services.
4. Open the dashboard service's public URL. The API has a `/health` endpoint for a basic health check.

The deployment exposes the dashboard publicly. Uploaded `.eml` data is sent to the API for analysis and is not persisted by the API, but it is still transmitted over the network. Do not use this public demo with confidential evidence without authentication, access controls, and an appropriate privacy/deployment review.

The content classifier model is optional and intentionally not copied into the container image. A deployment from a clean clone can still analyze emails; the UI will report the classifier unavailable unless a model artifact is separately provided through an approved deployment process.
