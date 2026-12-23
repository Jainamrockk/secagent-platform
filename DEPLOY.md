# Deploying SecAgent

SecAgent runs scanners and host subprocesses (Docker, Semgrep). **Never put the
dashboard on a public URL.** It is not a public web app — an exposed instance is
effectively unauthenticated remote command execution on the host.

There are two correct ways to run it.

## 1. CI — the real "deployment" (recommended)

`.github/workflows/security.yml` runs the scan on every pull request and push,
and **fails the build on any critical/high finding**. No server is exposed; this
is where the tool delivers its value.

It activates automatically once the repo is on GitHub — nothing else to deploy.
Reports are uploaded as a build artifact on each run.

## 2. Internal dashboard (private network only)

For a shared team dashboard, run it on an internal VM reachable only over your
VPN / private network, **with auth on**, behind HTTPS.

```bash
# on an internal VM with Docker installed
git clone <your repo> && cd secagent-platform
pip install -r requirements.txt && pip install semgrep

export SECAGENT_PASSWORD='a-strong-shared-password'   # required for non-local bind
export SECAGENT_SECRET="$(python -c 'import secrets;print(secrets.token_hex(32))')"
export SECAGENT_HOST=0.0.0.0        # bind for the private network
export PORT=5000

# run behind a reverse proxy that terminates HTTPS (nginx/caddy) and
# restricts access to your VPN CIDR. Do NOT expose port 5000 to the internet.
python webapp.py
```

Built-in guards:
- Without `SECAGENT_PASSWORD`, the app **refuses** to bind to any non-local host.
- With a password set, every page requires login.
- A `STOP` file in the project folder halts all scans (kill switch).

### Run it as a service (systemd)

```ini
# /etc/systemd/system/secagent.service
[Service]
WorkingDirectory=/opt/secagent-platform
Environment=SECAGENT_PASSWORD=change-me
Environment=SECAGENT_HOST=127.0.0.1
Environment=PORT=5000
ExecStart=/usr/bin/python3 webapp.py
Restart=on-failure
User=secagent
[Install]
WantedBy=multi-user.target
```

Put nginx/caddy in front for HTTPS, and firewall the port to your VPN only.

## What NOT to do

- No public hosting (Vercel/Netlify/public VM). The dashboard triggers scanners
  and subprocesses; serverless can't run it and public exposure is dangerous.
- Don't bind `0.0.0.0` without `SECAGENT_PASSWORD` (the app blocks this anyway).
- Don't scan any host that is not in `authorized_hosts` with written permission.
