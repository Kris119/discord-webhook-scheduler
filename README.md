# Dispatchify

Discord webhook web app — send, schedule, and manage Discord webhook messages.

```
dispatchify/
├── frontend/
│   └── index.html          ← static site, no build step
└── backend/
    ├── server.js
    ├── package.json
    ├── railway.toml
    └── .env.example
```

## Deploy

**Frontend** → point your static host (Vercel/Netlify/Cloudflare Pages) at the `/frontend` folder.

**Backend** → point Render/Railway at the `/backend` folder.
- Add a persistent disk/volume mounted at `/app/data`
- Set env vars from `backend/.env.example`

Before deploying the frontend, update the backend URL in `frontend/index.html`:
```js
const SCHEDULER_API = 'https://your-backend-url.onrender.com';
```
