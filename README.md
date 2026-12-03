# steam-unblock

## What It Does

Bypasses DNS tampering and SNI/DPI blocking for Steam on Windows without a VPN. It sets a local Windows PAC proxy for Steam domains, resolves them via DNS-over-HTTPS (`8.8.8.8` / `1.1.1.1`), and splits outgoing TLS `ClientHello` records while leaving all other traffic direct.

## Usage

Build on Windows with Rust:

```powershell
cargo build --release
```

Run directly in the background:

```powershell
.\target\release\steam-unblock.exe
```

Or manage background autostart from the command line:

```powershell
# Copy to %LOCALAPPDATA%\steam-unblock\, enable Windows startup, and start now
.\target\release\steam-unblock.exe --install

# Stop the running instance
.\target\release\steam-unblock.exe --stop

# Stop, remove startup entry
.\target\release\steam-unblock.exe --uninstall
```

Options:

- `-i`, `--install` — Install autostart and launch in background
- `-u`, `--uninstall` — Stop running instance, remove autostart
- `-s`, `--stop` — Stop the running instance
- `-h`, `--help` — Show help message

Right-click or left-click the tray icon and choose **Exit** to stop the proxy and restore your original Windows Internet Settings.
