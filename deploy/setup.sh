#!/usr/bin/env bash
# Sets up (or updates) Parapet on an Ubuntu 24.04 server. deploy/ec2.sh push uploads the files
# below to the home directory and runs this; it can also be run by hand:
#
#   ~/parapet-server.zip   the server (scripts/build_dist.py)
#   ~/parapet.env          its settings and keys, becomes /opt/parapet/.env
#   ~/models.tar           optional: the classifier weights (models/<name>/...)
#
#   bash setup.sh <domain>      e.g. 13-250-1-2.sslip.io, or your own name pointing at this server
#
# Result: uvicorn on 127.0.0.1:8000 as the systemd service "parapet", and Caddy in front of it
# on ports 80 and 443 with a Let's Encrypt certificate for <domain>. Safe to run again: code is
# replaced, the virtual environment, weights, audit logs and recordings are kept.
set -euo pipefail

DOMAIN=${1:?usage: setup.sh <domain>}
APP=/opt/parapet
RUN_AS=$(id -un)
say() { printf '\n== %s\n' "$*"; }
[ "$(id -u)" != 0 ] || { echo "run this as the normal login user: it uses sudo where it needs to"; exit 1; }

say "packages"
if ! command -v caddy >/dev/null || ! command -v unzip >/dev/null; then
  sudo apt-get update -q
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q caddy unzip rsync
fi
if ! command -v uv >/dev/null; then
  curl -LsSf https://astral.sh/uv/install.sh | sudo env UV_INSTALL_DIR=/usr/local/bin INSTALLER_NO_MODIFY_PATH=1 sh
fi

say "swap (PyTorch's first import and uv sync like headroom)"
if ! swapon --show | grep -q .; then
  sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile >/dev/null && sudo swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
fi

say "code -> $APP"
sudo mkdir -p "$APP" && sudo chown "$RUN_AS": "$APP"
STAGE=$(mktemp -d)
unzip -q ~/parapet-server.zip -d "$STAGE"
# Keep what belongs to this server, not to the release: its venv, weights, keys, logs, recordings.
rsync -a --delete --exclude .venv --exclude models --exclude .env --exclude logs --exclude dist \
      --exclude data/recordings "$STAGE"/parapet-server-*/ "$APP"/
rsync -a "$STAGE"/parapet-server-*/data/recordings/ "$APP"/data/recordings/    # add new ones, keep the server's
rm -rf "$STAGE"

if [ -f ~/models.tar ]; then
  say "classifier weights"
  tar -xf ~/models.tar -C "$APP" && rm ~/models.tar
fi
if [ -f ~/parapet.env ]; then
  install -m 600 ~/parapet.env "$APP/.env" && rm ~/parapet.env
fi
[ -f "$APP/.env" ] || { echo "no $APP/.env: upload parapet.env first"; exit 1; }

say "Python environment (the first time downloads PyTorch: a few minutes)"
cd "$APP"
uv sync --frozen --no-dev --quiet

say "downloads for the product page"
if ls models/*/classifier.json >/dev/null 2>&1; then
  uv run --no-sync python scripts/build_dist.py --model
else
  uv run --no-sync python scripts/build_dist.py
fi

say "service"
sudo tee /etc/systemd/system/parapet.service >/dev/null <<EOF
[Unit]
Description=Parapet guard server
After=network-online.target
Wants=network-online.target

[Service]
User=$RUN_AS
WorkingDirectory=$APP
Environment=PYTHONUTF8=1
# One process: sessions, confirmations and the event stream live in its memory.
ExecStart=$APP/.venv/bin/uvicorn api.main:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips 127.0.0.1
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --quiet parapet
sudo systemctl restart parapet

say "HTTPS for $DOMAIN"
sudo tee /etc/caddy/Caddyfile >/dev/null <<EOF
$DOMAIN {
	@compress not path /events
	encode @compress zstd gzip
	reverse_proxy 127.0.0.1:8000 {
		flush_interval -1
	}
	header {
		Strict-Transport-Security "max-age=31536000"
		X-Content-Type-Options nosniff
		Referrer-Policy same-origin
	}
}
EOF
sudo systemctl enable --quiet caddy
sudo systemctl reload caddy 2>/dev/null || sudo systemctl restart caddy

say "waiting for the guard to load"
for _ in $(seq 1 90); do
  if health=$(curl -fsS http://127.0.0.1:8000/health 2>/dev/null); then
    echo "$health"
    echo
    echo "Parapet is up: https://$DOMAIN/   (the certificate can take a minute the first time)"
    exit 0
  fi
  sleep 2
done
echo "the service did not answer in 3 minutes; its log:"
sudo journalctl -u parapet -n 60 --no-pager
exit 1
