# TSM Endpoint REST API v1

The API uses UTF-8 JSON request bodies and `Content-Type: application/json`. All routes are POST, including inventory reads. Response bodies are JSON for 200 and empty for 204. Other responses use standard HTTP status codes. All timestamps are UTC Unix seconds. Certificates and keys are Base64-encoded DER. Enrollment and ordinary requests remain small; the separately requested detailed inventory is limited to 1 MiB.

## Administrator routes

Use the regular TSM HTTPS listener, the active TSM administrator session cookie and a matching `Origin` header. Prefix `/api/endpoint/v1/admin/`.

| Route | Request | Result |
| --- | --- | --- |
| `list` | `{}` | Device summaries, policy states and queue, policy catalog, and up to 200 recent `history` entries. Detailed inventory is not included. |
| `token` | `{}` | `token` and `expires`. Token is returned once and expires in 600 seconds. |
| `policy` | `{"device":"UUID","policy":"screenCaptureDisabled","value":true}` | 204. Queue a catalog policy value. `confirm:true` is required for destructive factory reset. A new command replaces earlier pending commands for the same policy. |
| `validate-batch` | `device`, 1–50 typed `operations` | `valid` and policy dependency `conflicts`; does not queue commands. |
| `batch` | `device`, 1–50 typed `operations` | 204. Atomically validate and queue a policy batch. Confirmation is required for sensitive operations. |
| `inventory` | `device` | Cached detailed inventory, SHA-256 digest, update time and pending-refresh flag. |
| `inventory-refresh` | `device` | 204. Requests one separate detailed upload on the device's next mTLS sync. |
| `revoke` | `{"device":"UUID"}` | 204. Invalidate the current and pending certificates for the selected device. |
| `remove` | `{"device":"UUID"}` | 204. Revoke current and pending certificates, cancel pending commands, remove the device from active inventory, and retain audit entries. |

## Device routes

Use the separate Endpoint HTTPS listener and verify the HTTPS root and host. Prefix `/api/endpoint/v1/device/`. After enrollment, present the client certificate issued for the local private key, and send the issuer certificate as part of the client chain when available.

| Route | Request | Result |
| --- | --- | --- |
| `enroll` | `token`, `key`, `proof` | `id`, client `cert`, issuer `ca`, command `signer` SPKI. TLS server authentication for this request. |
| `sync` | `device`, optional changed `inventory` | `commands` and `inventoryRequested`. Records heartbeat and lightweight state. Detailed data is not included unless separately requested. |
| `inventory` | `device`, `detailedInventory`, SHA-256 `inventoryHash` | 204. Stores a separately requested, size-limited inventory after rejecting sensitive fields and verifying the digest. |
| `result` | `device`, `command`, `result` | 204. Results are `applied`, `denied` or `interrupted`. An identical retry is accepted. |
| `renew` | `device` | `cert`. Available in the last ten days of certificate validity. A retry returns the pending certificate. Start using it on a new TLS connection. |

Registration uses a P-256 SPKI in `key` and an ECDSA SHA-256 DER signature in `proof` covering the ASCII bytes of `TSM-ENDPOINT-ENROLL-V1:` followed by the exact token. `device` is the UUID from enrollment. The service binds it to the certificate fingerprint on every API request.

The lightweight `inventory` contains model and app metadata, Device Owner status, capabilities and reported policy state. Its canonical JSON hash is cached on Android so unchanged data is omitted from later sync requests. Detailed inventory is collected after enrollment or a manual administrator request, then cached by TSM until requested again. Entries include availability, source API and a reason when unavailable. The detailed payload excludes private keys, credentials, messages, SSIDs, MAC addresses and IP addresses. Installed app rows contain package metadata only. Inventory is device-reported. Online means a heartbeat within 30 minutes from a device with access.

A command contains `payload` (Base64 UTF-8 JSON) and `signature` (Base64 DER ECDSA SHA-256 over the decoded payload bytes). Verify with the enrollment `signer` key before parsing. The signed object contains `id`, `device`, `issued`, `expires`, `policy`, and typed `value`. The legacy `disabled` field is retained for compatibility. Check the target, validity window (up to 24 h; Android allows two minutes of future clock skew), field types and command ID. Persist the command ID before execution. If interrupted after reservation, report `interrupted` without executing the same ID again. A new command has a new ID. Device-reported policy state distinguishes desired, applied, pending, and error.

Expect 400 for invalid input, 401 for missing authorization or expired/used token, 403 for admin role or origin failures, 404 for unavailable routes/records, 409 for conflicting results or capacity limits, 415 for non-JSON, 429 for rate limits, and 503 for local storage or key failures. A TLS failure can occur before any HTTP response. Revocation is enforced at API request time, including on an established TLS connection.
