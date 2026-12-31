# Sprezz

Sprezzatura is a certain nonchalance, so as to conceal all art and make whatever one does or say appear to be without effort and almost without any thought about it. It is the ability to display an easy facility in accomplishing difficult actions which hides the conscious effort that went into them.

## Sprezz Identity

This project is an elegant and minimal identity provider and token server.

## Running it

The server runs as `production` unless told otherwise: secure cookies, rate limiting and HSTS are on. For development use the local profile, which loads `local.yaml` and relaxes those rules:

```bash
APP_ENV=local make run     # or put APP_ENV=local in .env
./sprezz-identity -env local
```

Secrets (`POSTGRES_PASSWORD`, `SPREZZ_MASTER_KEY`) come from the environment or from `.env`. `SPREZZ_MASTER_KEY` names its encoding with a prefix and holds 32 random bytes: `SPREZZ_MASTER_KEY=hex:$(openssl rand -hex 32)` (or `base64:` followed by `openssl rand -base64 32`). A value without the prefix is refused at startup. To replace the key, or to respond to a leak of the key or of the database, see section 8.11 of the same document: `sprezz-identity rekey` re-wraps the keys of every tenant, and `SPREZZ_MASTER_KEY_PREVIOUS` keeps the nodes running meanwhile. Outside the local profile an owner connection is required too (`POSTGRES_OWNER_USER` and `POSTGRES_OWNER_PASSWORD`, or `DATABASE_OWNER_URL`): the database role that runs the migrations and owns the audit trail, so that the role of the server cannot erase it (section 8.12.4, `docs/audit_roles.sql`). Each connection is either one URL (`DATABASE_URL`) or its parts; the URL wins. See `docs/architecture_blueprint.md` section 8.10 for the image, the probes and the CI pipeline.
