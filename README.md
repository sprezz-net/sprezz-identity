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

Secrets (`POSTGRES_PASSWORD`, `SPREZZ_MASTER_KEY`) come from the environment or from `.env`. See `docs/architecture_blueprint.md` section 8.10 for the image, the probes and the CI pipeline.
