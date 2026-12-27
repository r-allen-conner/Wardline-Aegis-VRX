# HTTPS

Docker Desktop must be running. Run commands in the project folder. Stop any uvicorn server first
(do not run both at once: they share the same database).

## Local mode (this PC only, default)
    docker compose up -d --build
Open https://localhost . Stop with: docker compose down

## Trust the certificate (stops the browser warning)
    MSYS_NO_PATHCONV=1 docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt wardline-root.crt
    certutil -user -addstore Root wardline-root.crt
On other PCs, copy wardline-root.crt over and run the certutil line there. Never copy any .key file.

## Network mode (other PCs)
1. In local mode, change every default password.
2. Find this PC's IPv4 address with: ipconfig
3. Start (use your address):
       WARDLINE_ADDRESS=192.168.1.50 WARDLINE_BIND=0.0.0.0 docker compose up -d --build
4. In PowerShell as administrator, allow the port on private networks:
       New-NetFirewallRule -DisplayName "Wardline HTTPS" -Direction Inbound -Protocol TCP -LocalPort 443 -Action Allow -Profile Private
5. On every PC (this one too) open https://192.168.1.50

Back to local mode: docker compose down, then docker compose up -d
Use a private network only. Do not expose this to the internet.
If the router changes this PC's address, start again with the new one.
