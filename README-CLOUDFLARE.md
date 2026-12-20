# LabCare Pro — Cloudflare Pages Deployment Guide

1. Extract this ZIP and upload it to a GitHub/GitLab repository (or run locally).
2. In **Cloudflare Dashboard → Workers & Pages → Create → Pages**:
   - **Framework preset**: Vite
   - **Build command**: `npm run build`
   - **Build output directory**: `dist`
3. Wait for deployment to finish and copy your `.pages.dev` URL.
4. Go to **Firebase Console → Authentication → Settings → Authorized domains** and add your Cloudflare domain (e.g. `your-project.pages.dev`).

> Direct upload option: run `npm install && npm run build` on your machine, then upload the generated `dist/` folder to **Cloudflare Pages → Upload assets**.
> `public/_redirects` (`/* /index.html 200`) is included automatically so routes like `/admin` work on Cloudflare Pages.
> Firestore is configured to connect directly to Google's servers by default in this exported source package (no Express proxy required on Cloudflare Pages).
