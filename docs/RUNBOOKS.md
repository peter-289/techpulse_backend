# Tech Pulse Runbooks

Operational procedures for deploying, maintaining, and recovering the Tech Pulse stack.

---

## 1. First Deployment

### Prerequisites

- Docker 24+ and Docker Compose v2+
- Domain name pointed to server (for production HTTPS)
- TLS certificates (or use Let's Encrypt via nginx)
- PostgreSQL 16, Redis 7, RustFS (all in compose)

### Steps

```bash
# 1. Clone and configure
git clone <repo>
cd techpulse_backend
cp .env.example .env
# Edit .env with production values (see .env.example comments)

# 2. Generate secrets
# SECRET_KEY, EMAIL_VERIFY_SECRET, PASSWORD_RESET_SECRET: 32+ random chars each
# POSTGRES_PASSWORD, REDIS_PASSWORD, S3_*_SECRET: unique random strings
# SUPERUSER_PASSWORD: 12+ chars, not a placeholder

# 3. Start stack
docker compose up -d --build

# 4. Verify
docker compose ps -a                    # all services healthy
docker compose logs migrate             # migrations applied
docker compose logs api | grep "Ready to accept requests"

# 5. Bootstrap admin
printf '%s' 'your-admin-password' | docker compose run --rm -T api \
  python -m app.infrastructure.scripts.superuser_seeder --password-stdin

# 6. Verify frontend
curl -f http://yourdomain.com/healthz
curl -f http://yourdomain.com/api/health
```

### Production .env Checklist

- `ENVIRONMENT=production`
- `FRONTEND_URL=https://yourdomain.com` (non-loopback!)
- `BACKEND_URL=https://api.yourdomain.com`
- `COOKIE_SECURE=true`
- `TRUST_PROXY_HEADERS=true`
- `FORWARDED_ALLOW_IPS=172.30.0.10` (nginx fixed IP)
- `SECRET_KEY`, `EMAIL_VERIFY_SECRET`, `PASSWORD_RESET_SECRET`: 32+ unique chars
- `COOKIE_SECURE=true`
- `SMTP_*` configured for production mail provider
- `S3_AUTO_CREATE_BUCKETS=false` (production buckets from IaC)

---

## 2. Upgrade Deployment

### Zero-Downtime Upgrade (Code Changes Only)

```bash
# 1. Pull latest
git pull origin main

# 2. Rebuild and restart only API
docker compose up -d --build api

# 3. Verify
docker compose ps api          # healthy
docker compose logs api | grep "Ready to accept requests"
```

### Upgrade with Migrations

```bash
# 1. Pull latest
git pull origin main

# 2. Run migration
docker compose run --rm migrate

# 3. If migration succeeds, rebuild API
docker compose up -d --build api

# 4. Verify
docker compose ps -a           # migrate exited 0, api healthy
```

### Full Stack Upgrade (Infrastructure Changes)

```bash
# 1. Backup (see Restore runbook)
# 2. Pull latest
git pull origin main

# 2. Full rebuild
docker compose up -d --build

# 3. Verify all services
docker compose ps              # all healthy
docker compose logs -f         # watch startup
```

---

## 3. Rollback

### Code Rollback (No Migration)

```bash
# 1. Revert to previous commit
git checkout <previous-commit>

# 2. Rebuild API
docker compose up -d --build api

# 3. Verify
docker compose ps api
```

### Rollback with Migration (Destructive)

**⚠️ Destructive - data loss possible**

```bash
# 1. Stop stack
docker compose down

# 2. Restore database from backup (see Restore runbook)

# 3. Checkout old commit
git checkout <previous-commit>

# 4. Rebuild
docker compose up -d --build

# 4. Verify
docker compose ps
```

### Emergency Rollback (API Only)

```bash
# If API is broken but DB is fine
docker compose stop api
docker compose run --rm migrate  # ensure DB at compatible version
docker compose up -d --build api
```

---

## 4. Restore

### Database Restore

```bash
# 1. Stop services using DB
docker compose stop api email-worker scanning-transfer-worker scanning-control-worker

# 2. Restore from dump
gunzip -c backup_20240115.sql.gz | docker exec -i techpulse-db psql -U postgres techpulse

# 3. Restart services
docker compose up -d
```

### Volume Restore (PostgreSQL Data)

```bash
# 1. Stop all
docker compose down

# 2. Restore volume
docker run --rm -v techpulse_postgres_data:/data -v $(pwd):/backup alpine \
  tar xzf /backup/postgres_data.tar.gz -C /data

# 3. Start stack
docker compose up -d
```

### RustFS (S3) Restore

```bash
# 1. Stop dependent services
docker compose stop api email-worker scanning-transfer-worker scanning-control-worker

# 2. Restore volume
docker run --rm -v techpulse_rustfs_data:/data -v $(pwd):/backup alpine \
  tar xzf /backup/rustfs_data.tar.gz -C /data

# 3. Restart
docker compose up -d
```

### Full Stack Restore (Disaster Recovery)

```bash
# 1. Provision new server
# 2. Install Docker
# 3. Clone repo, checkout deploy tag
# 4. Restore volumes (DB, RustFS, Redis if persisted)
# 4. Deploy
docker compose up -d --build
```

---

## 5. Secret Rotation

### JWT Secrets (SECRET_KEY, EMAIL_VERIFY_SECRET, PASSWORD_RESET_SECRET)

```bash
# 1. Generate new secrets (32+ chars each)
NEW_SECRET_KEY=$(openssl rand -base64 48 | tr -d '/+=' | cut -c1-64)
NEW_EMAIL_SECRET=$(openssl rand -base64 48 | tr -d '/+=' | cut -c1-64)
NEW_RESET_SECRET=$(openssl rand -base64 48 | tr -d '/+=' | cut -c1-64)

# 2. Update .env
sed -i "s/^SECRET_KEY=.*/SECRET_KEY=$NEW_SECRET_KEY/" .env
sed -i "s/^EMAIL_VERIFY_SECRET=.*/EMAIL_VERIFY_SECRET=$NEW_EMAIL_SECRET/" .env
sed -i "s/^PASSWORD_RESET_SECRET=.*/PASSWORD_RESET_SECRET=$NEW_RESET_SECRET/" .env

# 3. Restart API (invalidates all existing sessions)
docker compose restart api

# 4. Users will need to log in again (expected)
```

### Database Password

```bash
# 1. Generate new password
NEW_PG_PASSWORD=$(openssl rand -base64 32 | tr -d '/+=')

# 2. Update PostgreSQL
docker exec techpulse-db psql -U postgres -c "ALTER USER postgres PASSWORD '$NEW_PG_PASSWORD';"

# 3. Update .env
sed -i "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$NEW_PG_PASSWORD/" .env
sed -i "s/^DATABASE_URL_ASYNC=.*/DATABASE_URL_ASYNC=postgresql+asyncpg:\/\/postgres:$NEW_PG_PASSWORD@db:5432\/techpulse/" .env
sed -i "s/^DATABASE_URL_SYNC=.*/DATABASE_URL_SYNC=postgresql+psycopg2:\/\/postgres:$NEW_PG_PASSWORD@db:5432\/techpulse/" .env

# 4. Restart stack
docker compose up -d
```

### Redis Password

```bash
# 1. Generate new password
NEW_REDIS_PASSWORD=$(openssl rand -base64 32 | tr -d '/+=')

# 2. Update Redis (requires restart)
docker exec techpulse-redis redis-cli -a "$OLD_PASSWORD" CONFIG SET requirepass "$NEW_REDIS_PASSWORD"

# 3. Update .env
sed -i "s/^REDIS_PASSWORD=.*/REDIS_PASSWORD=$NEW_REDIS_PASSWORD/" .env

# 4. Restart stack
docker compose up -d
```

### S3 Credentials

```bash
# 1. Generate new credentials
NEW_ACCESS=$(openssl rand -base64 24 | tr -d '/+=')
NEW_SECRET=$(openssl rand -base64 48 | tr -d '/+=')

# 2. Update RustFS (requires restart with new env)
# Update .env
sed -i "s/^S3_ACCESS_KEY_ID=.*/S3_ACCESS_KEY_ID=$NEW_ACCESS/" .env
sed -i "s/^S3_SECRET_ACCESS_KEY=.*/S3_SECRET_ACCESS_KEY=$NEW_SECRET/" .env
sed -i "s/^S3_WORKER_ACCESS_KEY_ID=.*/S3_WORKER_ACCESS_KEY_ID=worker-$NEW_ACCESS/" .env
sed -i "s/^S3_WORKER_SECRET_ACCESS_KEY=.*/S3_WORKER_SECRET_ACCESS_KEY=worker-$NEW_SECRET/" .env

# 3. Restart rustfs and dependent services
docker compose up -d rustfs api email-worker scanning-transfer-worker scanning-control-worker
```

---

## 6. Certificate Failure

### Let's Encrypt Renewal Failure

```bash
# 1. Check certbot logs
docker exec nginx cat /var/log/letsencrypt/letsencrypt.log

# 2. Manual renewal
docker exec nginx certbot renew --force-renewal

# 3. Reload nginx
docker exec nginx nginx -s reload
```

### Expired Certificate

```bash
# 1. Force renewal
docker exec nginx certbot renew --force-renewal --cert-name yourdomain.com

# 2. If rate limited, use staging temporarily
# Edit nginx to use staging cert, then switch back after prod cert obtained
```

### Self-Signed for Development

```bash
# Generate self-signed cert
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout /tmp/key.pem -out /tmp/cert.pem \
  -subj "/CN=localhost"

# Update nginx.conf to use self-signed cert
# Reload nginx
docker exec nginx nginx -s reload
```

---

## 7. Incident Response

### API Down

```bash
# 1. Check status
docker compose ps

# 2. Check logs
docker compose logs api --tail=100

# 3. Common causes:
#    - DB connection failed (check db health)
#    - Redis connection failed (check redis health)
#    - Migration pending (check migrate status)
#    - OOM kill (check docker stats api)

# 4. Restart if needed
docker compose restart api
```

### Database Connection Issues

```bash
# 1. Check DB
docker compose ps db
docker compose logs db --tail=50

# 2. Test connectivity
docker exec techpulse-api pg_isready -h db -U postgres -d techpulse

# 4. Restart DB if needed
docker compose restart db
```

### Redis Issues

```bash
# 1. Check Redis
docker compose ps redis
docker compose logs redis --tail=50

# 2. Test connectivity
docker exec techpulse-api redis-cli -h redis -a "$REDIS_PASSWORD" ping

# 3. Restart if needed
docker compose restart redis
```

### High Memory Usage

```bash
# 1. Check stats
docker stats --no-stream

# 2. Common culprits:
#    - API: memory leak, restart
#    - RustFS: large uploads, check disk
#    - Postgres: large queries, check pg_stat_activity

# 3. Mitigation
docker compose restart api  # clears Python memory
docker compose restart rustfs  # if RustFS
```

### Scan Stuck / Scanner Down

```bash
# 1. Check scan workers
docker compose logs scanning-transfer-worker --tail=50
docker compose logs scanning-control-worker --tail=50

# 2. Check scan queue
docker exec techpulse-api python -c "
import asyncio
from app.infrastructure.redis.client import redis_manager
async def check():
    await redis_manager.connect()
    keys = await redis_manager.client.keys('arq:*')
    print('Queue keys:', len(keys))
asyncio.run(check())
"

# 3. If scanner integration is off (default), scans stay in 'waiting' - expected
```

### Security Incident (Compromised Credentials)

```bash
# 1. Rotate ALL secrets immediately (see Secret Rotation)
# 2. Revoke all user sessions
docker exec techpulse-api python -c "
from app.infrastructure.database.db_setup import SessionLocal
from app.modules.user.infrastructure.persistence.repository.session_repo import SQLAlchemySessionRepository
async def revoke():
    async with SessionLocal() as s:
        repo = SQLAlchemySessionRepository(s)
        await repo.revoke_all_sessions()
        await s.commit()
import asyncio; asyncio.run(revoke())
"

# 3. Force password reset for all users (admin action)
# 4. Audit recent access logs
docker compose logs api | grep -i "auth\|login\|access"
```

### Data Breach

```bash
# 1. Isolate
docker compose stop api email-worker scanning-transfer-worker scanning-control-worker

# 2. Snapshot volumes
docker run --rm -v techpulse_postgres_data:/data -v $(pwd):/backup alpine \
  tar czf /backup/postgres_$(date +%F).tar.gz -C /data .
docker run --rm -v techpulse_rustfs_data:/data -v $(pwd):/backup alpine \
  tar czf /backup/rustfs_$(date +%F).tar.gz -C /data .

# 3. Notify stakeholders
# 4. Forensic analysis on snapshots
```

---

## Monitoring Commands Quick Reference

```bash
# Stack status
docker compose ps

# Service logs
docker compose logs -f api
docker compose logs -f db
docker compose logs -f redis
docker compose logs -f rustfs

# Resource usage
docker stats --no-stream

# Database
docker exec techpulse-db psql -U postgres -c "SELECT * FROM pg_stat_activity;"
docker exec techpulse-db psql -U postgres -c "SELECT pg_size_pretty(pg_database_size('techpulse'));"

# Redis
docker exec techpulse-redis redis-cli -a "$REDIS_PASSWORD" INFO memory
docker exec techpulse-redis redis-cli -a "$REDIS_PASSWORD" KEYS "arq:*"

# RustFS
docker exec techpulse-rustfs curl -s http://localhost:9000/health

# Scan queue
docker exec techpulse-api python -c "
import asyncio
from app.infrastructure.redis.client import redis_manager
async def check():
    await redis_manager.connect()
    keys = await redis_manager.client.keys('arq:*')
    print('Queue keys:', len(keys))
asyncio.run(check())
"
```

---

## Escalation Contacts

| Severity | Response Time | Contact |
|----------|---------------|---------|
| SEV-1 (Production Down) | 15 min | On-call Engineer |
| SEV-2 (Degraded) | 1 hour | Team Lead |
| SEV-3 (Minor Issue) | 4 hours | Team |

---

*Runbooks should be reviewed quarterly and updated after each incident.*