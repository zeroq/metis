# METIS frontend

React + TypeScript (strict) + Vite + Tailwind CSS + TanStack Query operator UI.

## Development

```bash
cd frontend
npm install
cp .env.example .env   # optional; defaults are fine for local development
npm run dev
```

The Vite dev server (`http://localhost:5173`) proxies `/api` and `/admin` to the
Django server at `http://127.0.0.1:8000`. Start the backend separately:

```bash
.venv/bin/python backend/manage.py migrate
.venv/bin/python backend/manage.py runserver 127.0.0.1:8000
```

API requests use session cookies (`credentials: "include"`) and attach the
`csrftoken` cookie as `X-CSRFToken` on unsafe methods. The backend remains
authoritative for authentication and engagement-level authorization; the UI
only reflects access through API error states.

## Checks

```bash
npm run lint
npm run typecheck
npm test
npm run build
```

## Layout

- `src/app` — route definitions
- `src/components` — layout and accessible UI baseline
- `src/hooks` — TanStack Query hooks and query keys
- `src/lib` — API client, query client, error/format helpers
- `src/pages` — route pages
- `src/services` — typed METIS API endpoints
- `src/types` — API contracts mirroring backend serializers
- `tests` — Vitest + Testing Library tests
