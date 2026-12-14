# civic. - Student Council Election (with backend + admin dashboard)

Files: index.html | api/[action].js | package.json

## Deploy
1. Upload these files to your GitHub repo (keep the `api` folder). Replace the old ones.
2. Vercel -> import repo -> Framework Preset: Other -> Deploy.
3. Storage -> Upstash Redis -> Create -> Connect to this project (adds DB variables).
4. Settings -> Environment Variables:
   ADMIN_CODE         = your secret admin code (required)
   ADMIN_TOTP_SECRET  = optional, a base32 key (letters A-Z and digits 2-7, 16+ chars) for 2-step login.
                        Add it in Google Authenticator via "Enter a setup key".
5. Deployments -> ... -> Redeploy.

## Admin
Sign in -> I am a "Admin" -> admin code (+ authenticator code if enabled) -> open the "Admin" tab.
Tabs: Overview, Candidates (add/edit/remove), Students (clear vote, reset password, delete),
Approved IDs (only these can register; empty = anyone), Messages, Settings (deadline, open/close, reset).
