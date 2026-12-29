# CyberShield AI — Backup & Incident Recovery Runbook

## 1. Critical Runtime Data Stores
All server-side runtime state persists inside `./data/` using atomic temp-file writes:
- `data/users_roles.json` — Verified RBAC role assignments (`ADMIN`, `SOC_ANALYST`, `SECURITY_VIEWER`).
- `data/audit_logs.json` — Security and authorization audit log trail.
- `data/soc_alerts_store.json` — Encrypted/masked alert webhook settings & delivery logs.
- `data/scan_history.json` — User phishing, malware, and email scan records.
- `data/false_positives.json` — Quarantined phishing false-positive reports (isolated from ML training).
- `data/ml_eval_history.json` — Held-out Random Forest evaluation history (Admin-only).
- `data/phishing_rf_model.json` — Serialized 51-tree phishing classifier artifact.

## 2. Creating and Verifying Backups
1. Sign in as an **ADMIN** account and open **System Health & Admin Control** -> **Snapshots & Integrity**.
2. Click **Create Snapshot** (calls `POST /api/admin/backups`). Snapshots are stored under `data/backups/<backupId>/` with `0600` permissions and a signed SHA-256 `manifest.json`.
3. Click **Verify Integrity** (`POST /api/admin/backups/:id/verify`) to confirm every file hash and the manifest digest match. Never restore from a backup whose `valid` status is `false`.

## 3. Restore Procedure
1. Stop the running Node server cleanly.
2. Verify the target snapshot's checksums match `manifest.json`.
3. Copy verified files in order: `users_roles.json`, `soc_alerts_store.json`, `audit_logs.json`, `scan_history.json`, `false_positives.json`, `ml_eval_history.json`, and `phishing_rf_model.json` back into `data/`.
4. Restart the server and check **System Health** (`GET /api/admin/system-health`) and **ML Model Performance** (`POST /api/admin/ml/evaluate`) to confirm all 9 subsystems and model metrics are nominal.

## 4. Secret & Database Incidents
- Rotate exposed secrets immediately in environment variables (`GEMINI_API_KEY`, `VIRUSTOTAL_API_KEY`, `URLHAUS_AUTH_KEY`, webhook URLs) — secrets are never stored inside `data/backups/`.
- Deploy updated `firestore.rules` in Firebase Console whenever rule changes occur so client Firestore isolation matches server RBAC.
