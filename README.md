# BLOODSHOT

## ★ Bloodshot Capture (desktop app)

A network monitor for Windows with a live 3D eye. It shows **which program talks to whom and
where**, explains problems in plain English, can **block** anything with one click, keeps a
**history**, and quietly lives in the **system tray**.

### Install it

| You want… | Do this |
|---|---|
| **A real installer to give to other people** | Run `build_installer.bat`. It makes `installer_output\BloodshotSetup.exe`, one file that installs Bloodshot, adds Start-menu and Desktop shortcuts, can start it with Windows, and downloads Npcap if it's missing. |
| The app on your own PC | Run `build_app.bat`. It builds `dist\Bloodshot Capture\` and adds a Desktop shortcut. |
| To run it straight from the code | Double-click `Bloodshot Capture.bat`, or `python capture_app.py` (`--demo` for fake traffic). |

It watches your real internet connection. Windows asks once for Administrator rights (needed to
see traffic and to block things); click **Yes**. You need [Npcap](https://npcap.com); the installer
offers to get it for you.

The installer isn't code-signed, so Windows shows "Windows protected your PC". Click
**More info → Run anyway**. See `SIGNING.md` for how to sign it.

### Pages

| Page (sidebar) | What it does |
|---|---|
| ◉ Overview | the eye, a 0–100 **health score**, what needs attention, traffic graph, busiest programs, and a **"while you were away"** summary |
| ▣ Apps | **every program using the internet**: download/upload, the servers it talks to (with names), **which countries** its data goes to. **Block internet access** in one click, or right-click one server to block just that |
| ⚠ Findings | grouped, plain-English findings (what happened / why it matters / what to do) with **Resolve**, **Block**, **Trust**, **Ignore** |
| ◷ History | day by day: total traffic, activity per hour, programs, **new programs**, new countries, findings. Kept on your PC for 90 days |
| ≡ Packets | the full Wireshark-style packet list with an **App** column, filters (`app == "Discord"`, `country == RU`), layer tree, hex |
| ⌂ Devices | every device on your network; trust or untrust them |
| ⇄ Conversations · ◌ DNS & Web · ▤ Protocols | the deep-dive views |
| ⛔ Blocked | everything Bloodshot blocked in Windows Firewall, with **Allow again** |

### What it watches for

Port scans, ARP spoofing, passwords sent unencrypted, DNS tunnelling, new devices, risky services
and plain HTTP. On top of that, per program:
- **programs running from Temp or Downloads** that go online (a classic malware sign);
- **new programs** going online for the first time;
- a known program talking to **a country it never used before**;
- **big uploads** by programs that don't normally upload.

### The tray

Closing the window keeps Bloodshot watching in the **tray** by the clock. The eye turns **red**
when something needs a look, and desktop notifications pop up for findings at or above your
**Pop-up alerts** level (Quiet / Balanced / Paranoid). Every morning you get a **"Yesterday on your
PC"** summary.

**⚙ → Start with Windows** starts it hidden in the tray when you log in, with no Administrator
prompt. Right-click the tray eye → **Quit** to really close it.

### Notes

- **Blocking** uses Windows Defender Firewall. The rules are named "Bloodshot block: …" and stay on even
  when Bloodshot is closed. Undo them on the Blocked page. Bloodshot refuses to block Windows'
  own networking or your router.
- **Countries** come from the free DB-IP Lite database (CC BY 4.0, "IP geolocation by DB-IP"). It's
  downloaded automatically and refreshed monthly.
- History, settings and the country database live in `%LOCALAPPDATA%\Bloodshot`.
- Demo mode keeps its own separate demo history.

Shortcuts: `Ctrl+1…9, 0` pages · `Ctrl+E` start/stop · `Ctrl+F` filter · `Ctrl+S` save · `Ctrl+O` open · `Space` pause

---

## Bloodshot (the eye)

*The eye that stays up all night watching your network.*

A 3D spherical crimson / black / white ASCII eye made of ~40,000 tiny glyphs, sized to fit your screen. It follows your cursor anywhere on screen, while its pupil, eyelid, red threat level and glitches respond to live network traffic.

| Network event | What the eye does |
|---|---|
| Traffic volume | pupil dilates |
| Busiest host | eye looks toward it in network-gaze mode (press `M`) |
| New device on your LAN | snaps toward it and glitches |
| New remote address (after the first 50) | threat rises and the red floods in |
| Port scan against your PC | full threat + glitch-out |
| Quiet network | drowsy lid, slow blinks |

## Setup (Windows, VS Code)

1. Open this folder in VS Code (**File → Open Folder…**).
2. Install dependencies in the terminal (**Ctrl+`**):
   ```
   pip install -r requirements.txt
   ```
3. Press **F5** and pick **Bloodshot (demo traffic)**. No admin rights needed, and the traffic is simulated.

### Live mode (real traffic)

1. Install **Npcap** from https://npcap.com (keep "WinPcap API-compatible mode" ticked).
2. Either double-click `run_live.bat` (it asks for Administrator), or start VS Code
   as Administrator and use the **Bloodshot (LIVE)** launch config.

Only monitor networks you own or have permission to monitor.

## Controls

| Key | Action |
|---|---|
| `M` | switch between cursor-follow (default) and network-driven gaze |
| `L` | show/hide the event log |
| `F` | fullscreen |
| `Q` / `Esc` | quit |

## Options

```
python bloodshot.py --live --iface "Wi-Fi"   # choose interface
python bloodshot.py --glyph 6                 # even tinier symbols (more detail, more CPU)
python bloodshot.py --glyph 12                # big chunky symbols (fastest)
python bloodshot.py --size 1280x720           # fixed window size
python bloodshot.py --fps 30                  # lower CPU use
python bloodshot.py --no-mouse                # start with network-driven gaze
python net_signals.py                         # signals only, printed in the terminal
```

## Files

- `bloodshot.py`: app window, HUD, keys
- `eye_renderer.py`: generates an eye texture, wraps it on a 3D sphere and renders it as ASCII (numpy + OpenCV)
- `net_signals.py`: packet sniffer thread and the signal mixer that turns traffic into eye movement

On Wi-Fi a normal PC mostly sees its own traffic plus broadcasts (ARP, mDNS) from other devices,
which is enough to spot new devices joining.

---

# BLOODSHOT // CAPTURE

A Wireshark-style packet analyzer in the same crimson style. It runs in your terminal (works in VS Code's).

```
python capture.py                  # demo traffic, no admin needed
python capture.py --live           # real traffic (Npcap + Administrator), or double-click run_capture_live.bat
python capture.py --read file.pcap # open a capture (also ones saved from Wireshark)
python capture.py --live --iface "Wi-Fi" --bpf "not port 22"
```

**Panels:** packet list · protocol dissection tree · hex/ASCII bytes · threats & stats (alerts, protocol mix, top talkers) · a mini eye that glances at inbound/outbound traffic.

**Decodes:** Ethernet, ARP, IPv4/IPv6, TCP (flags, seq/ack), UDP, ICMP, DNS/mDNS (queries + answers), HTTP request/response lines, TLS (ClientHello server name / SNI), QUIC, SSDP.

**Alerts:** new devices on the network, port scans, possible ARP spoofing (an IP suddenly answering from a different MAC).

| Key | Action |
|---|---|
| `/` | type a display filter, Enter to apply |
| `space` | pause / resume capture |
| `a` | auto-scroll on/off |
| `s` | show/hide the threats & stats panel |
| `Ctrl+S` | save shown packets to `captures/*.pcap` (opens in Wireshark) |
| `c` | clear |
| `q` | quit |

**Display filters:**

```
tcp                          dns or arp                 not arp && len > 1000
ip.addr == 192.168.1.1       ip.src == 10.0.0.5         port == 443
tcp.port == 80               udp.dstport == 53          tls || quic
info contains "github"       frame contains "password"  alert
(udp and port == 53) or icmp
```

Make the terminal big (maximise VS Code's panel, or Ctrl+` then drag it up) so the full logo shows: it needs ~150 columns.
