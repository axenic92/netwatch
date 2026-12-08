#!/usr/bin/env bash
set -euo pipefail

APP_DIR="/home/axenic/Projects/netwatch"
BIN_DIR="$HOME/.local/bin"
APPS_DIR="$HOME/.local/share/applications"
ICON_DIR="$HOME/.local/share/icons/hicolor/scalable/apps"
SERVICE_DIR="$HOME/.config/systemd/user"

echo "Installing NetWatch as a Linux Desktop Application..."

chmod +x "$APP_DIR/server.py" "$APP_DIR/desktop_app.py" "$APP_DIR/netwatch"

# 1. Install CLI & App Launcher in ~/.local/bin
mkdir -p "$BIN_DIR"
ln -sf "$APP_DIR/netwatch" "$BIN_DIR/netwatch"

# 2. Install SVG Icon
mkdir -p "$ICON_DIR"
cp "$APP_DIR/static/netwatch.svg" "$ICON_DIR/netwatch.svg"

# 3. Install Desktop Entry (.desktop) for KDE / Linux App Menu
mkdir -p "$APPS_DIR"
cat > "$APPS_DIR/netwatch.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=NetWatch
GenericName=Internet Connection Monitor
Comment=Live Internet Activity & Destination Scanner (Wireshark-lite)
Exec=$APP_DIR/netwatch app
Icon=$ICON_DIR/netwatch.svg
Terminal=false
Categories=Network;Monitor;System;Security;
Keywords=network;internet;wireshark;monitor;bandwidth;connections;firewall;
StartupWMClass=netwatch
Actions=OpenBrowser;StartService;StopService;

[Desktop Action OpenBrowser]
Name=Open in Web Browser
Exec=$APP_DIR/netwatch open

[Desktop Action StartService]
Name=Start Background Scanner
Exec=$APP_DIR/netwatch start

[Desktop Action StopService]
Name=Stop Background Scanner
Exec=$APP_DIR/netwatch stop
EOF

chmod +x "$APPS_DIR/netwatch.desktop"
update-desktop-database "$APPS_DIR" 2>/dev/null || true

# 4. Enable & Start low-priority systemd user service
"$APP_DIR/netwatch" enable

echo ""
echo "NetWatch is now installed on your Linux system!"
echo "  - App Menu: Search for 'NetWatch' in your application launcher"
echo "  - Desktop Window: Run 'netwatch app' (or click NetWatch in your menu)"
echo "  - Browser View:   Run 'netwatch open' (http://127.0.0.1:8765)"
