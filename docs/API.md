# Tech Pulse API Reference

**Base URL**: `https://api.techpulse.example/api/v1` (production)  
**Development**: `http://localhost:8080/api/v1` (via nginx proxy)

## Authentication

The API uses **cookie-based authentication** with automatic token refresh. All authenticated endpoints require the `tp_access` and `tp_refresh` cookies.

### Login

```bash
POST /api/v1/auth/login
Content-Type: application/x-www-form-urlencoded

username=admin&password=your-password
```

**Response (200)**:
```json
{
  "user_id": "uuid",
  "token_type": "bearer",
  "role": "ADMIN"
}
```

Cookies set:
- `tp_access` (access token, 30 min)
- `tp_refresh` (refresh token, 14 days)

### Logout

```bash
POST /api/v1/auth/logout
```

Clears both cookies.

### Token Refresh

```bash
POST /api/v1/auth/refresh
```

Uses the `tp_refresh` cookie to issue a new access token and rotates the refresh token.

### Email Verification

```bash
GET /api/v1/auth/verify?token=<token>
```

Verifies the email token and marks the account as verified.

### Password Reset

**Request reset**:
```bash
POST /api/v1/auth/password-reset/requests
Content-Type: application/x-www-form-urlencoded

email=user@example.com
```

**Confirm reset**:
```bash
POST /api/v1/auth/password-reset/confirm
Content-Type: application/json

{
  "token": "reset-token",
  "new_password": "new-password",
  "confirm_password": "new-password"
}
```

## Software Management

### List Software

```bash
GET /api/v1/software-management?limit=20&offset=0
```

### Get Software

```bash
GET /api/v1/software-management/{software_id}
```

### Create Software (with initial version)

```bash
POST /api/v1/software-management/upload
Content-Type: multipart/form-data

category_id: uuid
software_name: string
software_description: string
version: "1.0.0"
visibility: "public" | "private"
price_cents: 0
currency: "USD"
release_notes: "string"
target_platform: "linux"
files: [file1, file2, ...]
```

### Upload Version

```bash
POST /api/v1/software-management/{software_id}/versions/upload
Content-Type: multipart/form-data

version: "1.0.1"
release_notes: "Bug fixes"
target_platform: "linux"
files: [file1, ...]
```

### Download Version

```bash
GET /api/v1/software-management/{software_id}/versions/{version}/download
```

Returns a signed redirect URL (307) to the object storage.

### Download Artifact

```bash
GET /api/v1/software-management/{software_id}/versions/{version}/artifacts/{artifact_id}/download
```

### Software Summary (Authenticated)

```bash
GET /api/v1/software-management/summary
```

### Admin Software Summary (Admin only)

```bash
GET /api/v1/admin/software/summary
```

### Admin Software Packages (Admin only)

```bash
GET /api/v1/admin/software/packages
GET /api/v1/admin/software/packages/{software_id}
PATCH /api/v1/admin/software/packages/{software_id}
```

### Search

```bash
GET /api/v1/software-management/search?q=query&limit=20
```

### Version Actions

```bash
POST /api/v1/software-management/{software_id}/versions/{version}/deprecate
POST /api/v1/software-management/{software_id}/versions/{version}/revoke
POST /api/v1/software-management/{software_id}/versions/{version}/archive
```

### Pricing

```bash
PATCH /api/v1/software-management/{software_id}/pricing
Content-Type: application/json

{
  "price_cents": 999,
  "currency": "USD"
}
```

## Authentication & User Management

### Register

```bash
POST /api/v1/users
Content-Type: application/json

{
  "full_name": "John Doe",
  "username": "johndoe",
  "email": "john@example.com",
  "password": "SecurePass123",
  "gender": "PREFER_NOT_TO_SAY"
}
```

### Get Current User

```bash
GET /api/v1/users/me
```

### List Users (Admin)

```bash
GET /api/v1/admin/users
GET /api/v1/admin/users/{user_id}
PATCH /api/v1/admin/users/{user_id}
```

### Password Reset (User)

See `/api/v1/auth/password-reset/requests` and `/confirm` above.

### Email Verification

```bash
GET /api/v1/auth/verify?token=<token>
```

## Categories

### List Categories

```bash
GET /api/v1/categories?limit=100&offset=0&include_deleted=false
```

### Get Category

```bash
GET /api/v1/categories/{category_id}
```

### Create Category (Admin)

```bash
POST /api/v1/categories
Content-Type: application/json

{
  "name": "Category Name",
  "slug": "category-slug",
  "description": "Optional description"
}
```

### Bulk Create (Admin)

```bash
POST /api/v1/categories/bulk
Content-Type: application/json

{
  "categories": [
    {"name": "Cat 1", "slug": "cat-1"},
    {"name": "Cat 2", "slug": "cat-2"}
  ]
}
```

### Update Category (Admin)

```bash
PATCH /api/v1/categories/{category_id}
Content-Type: application/json

{
  "name": "New Name",
  "description": "Updated description"
}
```

### Delete Category (Admin)

```bash
DELETE /api/v1/categories/{category_id}
```

Returns 204 on success. Soft delete - blocked if software is assigned.

### Restore Category (Admin)

```bash
POST /api/v1/categories/{category_id}/restore
```

### Bulk Create

```bash
POST /api/v1/categories/bulk
Content-Type: application/json

{
  "categories": [
    {"name": "Cat 1", "slug": "cat-1"},
    {"name": "Cat 2", "slug": "cat-2"}
  ]
}
```

## Resources

```bash
GET /api/v1/resources
GET /api/v1/resources/{slug}
POST /api/v1/resources
DELETE /api/v1/resources/{slug}
```

## Security & Scanning

### Scan Summary (Authenticated)

```bash
GET /api/v1/security/summary
```

### Scan List (Authenticated)

```bash
GET /api/v1/security/scans?bucket=in_progress&limit=50&offset=0
```

### Scan Reports

```bash
GET /api/v1/security/scan-reports
GET /api/v1/security/scan-reports/{scan_id}
```

### Trigger Rescan (Authenticated)

```bash
POST /api/v1/security/scan
```

Returns 503 if scanner integration is disabled (default).

### Security Summary (Admin)

```bash
GET /api/v1/security/summary
```

## Admin

### Admin Overview

```bash
GET /api/v1/admin/overview
```

### Admin Alerts

```bash
GET /api/v1/admin/alerts
POST /api/v1/admin/alerts/{alert_id}/ack
```

### Audit Events

```bash
GET /api/v1/admin/audit-events
```

### Cookie Activity

```bash
GET /api/v1/admin/cookie-activity
```

### Admin Logs

```bash
GET /api/v1/admin/logs?lines=100
```

## Analytics

```bash
GET /api/v1/analytics?days=30
Authorization: Bearer <access_token>

POST /api/v1/analytics/events
Content-Type: application/json

{
  "event": "event_name",
  "properties": {}
}
```

`GET /api/v1/analytics` requires authentication and accepts `days=7`, `days=30`
(default), or `days=90`. The window is the last N UTC calendar days including
today. Administrators see all non-deleted software; other users see only their
own. Download counts and daily series come from download events recorded since
tracking was enabled; `totals.all_time_downloads` comes from the existing
software counters. `totals.downloads` equals the sum of `series[].downloads`.

## Support Chat

```bash
GET /api/v1/support-chat/messages
POST /api/v1/support-chat/messages
Content-Type: application/json

{
  "message": "Help needed"
}
```

## Resources

```bash
GET /api/v1/resources
POST /api/v1/resources
DELETE /api/v1/resources/{slug}
```

## Health

```bash
GET /health
GET /api/health
```

Returns `{"status": "healthy"}`.

---

## Cookie Authentication Details

The API uses **HTTP-only, Secure, SameSite=Lax cookies** for authentication:

| Cookie | Purpose | Expiry | Path |
|--------|---------|--------|------|
| `tp_access` | Access token (JWT) | 30 min | `/` |
| `tp_refresh` | Refresh token | 14 days | `/api/v1/auth` |

### Security Features

- **HttpOnly**: Prevents XSS access to tokens
- **Secure**: Only sent over HTTPS in production
- **SameSite=Lax**: CSRF protection for navigation
- **Automatic refresh**: Access token refreshed silently via refresh token
- **Rotation**: Refresh token rotated on each use
- **Revocation**: Logout and password reset revoke all sessions

### Production Requirements

- `ENVIRONMENT=production`
- `COOKIE_SECURE=true` (enforced)
- `FRONTEND_URL=https://yourdomain.com` (non-loopback)
- `TRUST_PROXY_HEADERS=true`
- `FORWARDED_ALLOW_IPS=172.30.0.10` (nginx proxy IP)
- HTTPS termination at nginx (port 8080)

### CORS

Production: Only `FRONTEND_URL` origin allowed (credentials enabled)  
Development: Loopback origins added automatically

---

## Rate Limits

| Endpoint | Limit | Window |
|----------|-------|--------|
| Login | 10 | 60s |
| Register | 3 | 300s |
| Password Reset Request | 5 | 300s |
| Password Reset Confirm | 10 | 300s |
| Session Refresh | 30 | 60s |
| Download | 1 | 30s |

Exceeded limits return `429 Too Many Requests`.

---

## Error Responses

```json
{
  "detail": "Error message",
  "type": "validation_error|unauthorized|forbidden|not_found|..."
}
```

Common status codes:
- `400` - Validation error
- `401` - Unauthorized (invalid/expired token)
- `403` - Forbidden (insufficient role)
- `404` - Not found
- `409` - Conflict (duplicate)
- `422` - Unprocessable entity
- `429` - Rate limited
- `503` - Scanner unavailable