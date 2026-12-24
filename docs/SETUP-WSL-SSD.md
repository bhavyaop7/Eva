# Set up EVA on your SSD with WSL and Docker

This guide puts everything EVA needs on a second drive (an internal or USB SSD), so your C:
drive stays free: the Ubuntu system, Docker's images and containers, EVA's code, runs, evidence
and knowledge base. EVA runs inside Ubuntu on WSL 2, the same way it runs on a Linux VPS, and you
use the dashboard from your normal Windows browser.

The examples use drive **E:** and a Windows user called **smokie**. Change both to yours.

```
Windows (C:)                         SSD (E:)
  WSL itself (small)                   E:\WSL\Ubuntu-24.04\ext4.vhdx   Ubuntu, Docker data, EVA
  your browser -> 127.0.0.1:8765       E:\WSL\swap.vhdx                WSL swap
```

Time: about an hour, most of it downloads (the sandbox image is several GB).

## 1. Before you start

- Windows 11, or Windows 10 22H2 or newer, 64-bit.
- Virtualization on: Task Manager > Performance > CPU shows "Virtualization: Enabled". If not,
  turn on Intel VT-x or AMD-V (SVM) in your BIOS.
- RAM: 16 GB recommended, 8 GB works for one program.
- The SSD formatted as **NTFS** (exFAT and FAT32 can't hold WSL or Docker disks), with 80 GB or
  more free.
- A USB SSD works. Keep it plugged in and on the same drive letter whenever WSL or Docker runs,
  and run `wsl --shutdown` before you unplug it.

Check the drive in PowerShell:

```powershell
Get-Volume -DriveLetter E      # FileSystemType must say NTFS
```

If you already have the EVA repo on Windows, `scripts\wsl-ssd.ps1` checks the drive and prints
the exact commands for steps 3 and 6 (it only reads, it changes nothing):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\wsl-ssd.ps1 -Drive E
```

## 2. Install WSL 2

PowerShell **as Administrator**:

```powershell
wsl --install --no-distribution
```

Restart Windows. Then, in PowerShell (normal is fine):

```powershell
wsl --update
wsl --set-default-version 2
```

## 3. Put Ubuntu 24.04 on the SSD

Use **A** if you have no Ubuntu in WSL yet, **B** if you already have one on C:.

### A. New install straight onto the SSD

```powershell
wsl --install -d Ubuntu-24.04 --location E:\WSL\Ubuntu-24.04
```

It asks for a Linux user name and password. Use a lowercase name (for example `smokie`) and a
password you'll remember: `sudo` asks for it. Go to step 5.

### B. Move an Ubuntu you already have

Newer WSL can move it in one step:

```powershell
wsl --shutdown
wsl --manage Ubuntu-24.04 --move E:\WSL\Ubuntu-24.04
```

If `wsl --help` doesn't list `--move`, export and import instead. Your files come along.

```powershell
wsl --shutdown
mkdir E:\WSL
wsl --export Ubuntu-24.04 E:\WSL\ubuntu-24.04.tar
```

Check that `E:\WSL\ubuntu-24.04.tar` exists and is several GB before you go on. The next command
deletes the copy on C:, and the export is then the only copy.

```powershell
wsl --unregister Ubuntu-24.04
wsl --import Ubuntu-24.04 E:\WSL\Ubuntu-24.04 E:\WSL\ubuntu-24.04.tar --version 2
```

Once Ubuntu starts and your files are there, you can delete the `.tar` file.

## 4. Log in as your user, not root

A distro made with `--import` logs in as root. Set your user as the default (skip this after 3A):

```powershell
wsl -d Ubuntu-24.04 -u root -- bash -c "printf '[user]\ndefault=smokie\n' >> /etc/wsl.conf"
wsl --shutdown
```

Open Ubuntu again: the prompt should show `smokie@...`, not `root@...`.

## 5. Give WSL memory limits and put its swap on the SSD

Create `C:\Users\<you>\.wslconfig` in Notepad (one file for all of WSL):

```ini
[wsl2]
memory=10GB
processors=4
swap=8GB
swapFile=E:\\WSL\\swap.vhdx

[experimental]
sparseVhd=true
autoMemoryReclaim=gradual
```

Set `memory` to about 60% of your RAM (10GB on a 16 GB PC, 5GB on 8 GB). `sparseVhd` lets the
Ubuntu disk give space back to the SSD when files are deleted. Then:

```powershell
wsl --shutdown
```

## 6. Choose how Docker runs

**Option 1, recommended: Docker Engine inside Ubuntu.** `scripts/wsl-setup.sh` installs it in
step 8. Docker's images and containers then live inside the Ubuntu disk on your SSD, there is no
Docker Desktop in between, and nothing lands on C:. If Docker Desktop is also installed, either
quit it while you use EVA, or turn off its WSL integration for Ubuntu-24.04 (Docker Desktop >
Settings > Resources > WSL integration), so that only one Docker answers.

**Option 2: Docker Desktop.** Use it if you already rely on it for other work.

1. Install Docker Desktop with "Use WSL 2" ticked and accept its terms yourself.
2. Settings > Resources > Advanced > **Disk image location**: `E:\Docker`. Apply and restart.
3. Settings > Resources > WSL integration: turn on **Ubuntu-24.04**.
4. In step 8 run `bash scripts/wsl-setup.sh --no-docker`.

## 7. Get EVA into Ubuntu

Open **Ubuntu-24.04** from Windows Terminal. Keep EVA inside Linux (`~/eva`), never under
`/mnt/c` or `/mnt/e`: from WSL those Windows paths are many times slower, and Docker's mounts
there break. `~` is already on the SSD because the whole distro is.

Your Eva repo is private, so sign in to GitHub once with the GitHub CLI:

```bash
sudo apt-get update && sudo apt-get install -y gh
gh auth login            # GitHub.com, HTTPS, log in with a web browser
gh repo clone bhavyaop7/Eva ~/eva
cd ~/eva
```

## 8. Run the setup script

```bash
bash scripts/wsl-setup.sh
```

It installs Docker Engine and the compose plugin, Python's venv, git, jq and Google Chrome (for
EVA's sign-up browser, which runs headless). It turns on systemd for the distro, adds you to the
`docker` group, makes `.venv`, installs EVA into it, and copies `.env.example` to `.env` and
`providers.example.yaml` to `providers.yaml` if you have none. Running it again is safe.

When it says so, restart WSL from PowerShell, then open Ubuntu again:

```powershell
wsl --shutdown
```

```bash
cd ~/eva
.venv/bin/python -m eva doctor
```

`eva doctor` lists every check as ok, warn or FAIL with the fix for each. Run it again after
each of the next steps.

## 9. Pick your model providers and add their keys

EVA isn't tied to Claude. Pick a ready setup, then put the keys it names in `.env`:

```bash
.venv/bin/python -m eva providers presets        # claude, deepseek, tokenharbor, mix
.venv/bin/python -m eva providers use deepseek   # your old providers.yaml is kept as a backup
nano .env                                        # only the keys that setup needs
.venv/bin/python -m eva doctor                   # shows which models run each job, and missing keys
```

- **DeepSeek:** make a key at platform.deepseek.com (API keys) and put `DEEPSEEK_API_KEY=...` in
  `.env`. The preset uses DeepSeek's Anthropic-shaped endpoint (`https://api.deepseek.com/anthropic`)
  with `deepseek-flash` for recon and `deepseek-v4-pro` for the rest.
- **Token Harbor:** make a `thk_live_` key at tokenharbor.ai and put `TOKENHARBOR_API_KEY=...` in
  `.env`. The preset uses its `/v1/messages` endpoint. Keep free models switched off in your Token
  Harbor account: its privacy page says free routes may keep prompts and staff may read them, and
  EVA's prompts hold target data. EVA refuses such routes unless you set
  `allow_prompt_keeping: true` in `providers.yaml`.
- **A mix:** `eva providers use mix` runs DeepSeek for recon, Token Harbor's Qwen in the middle and
  Claude for proof, each provider with its own key, price and daily cap.
- **Anything else:** add it to `providers.yaml` (see `providers/README.md`). A provider with an
  Anthropic-compatible endpoint works everywhere in EVA; one that only speaks the OpenAI shape
  works for the agent team with `kind: openai`.

Prices in the presets were read from each provider's page on 2026-12-24; check them, because
EVA's spend caps are only as right as these numbers. Never paste a key into a chat.

## 10. Build EVA's images

```bash
sudo deploy/eva-vps.sh install
```

This builds `eva:dev` (the gateway) and `eva-agents:dev` (the agent team), pulls the sandbox
image (Kali tools, Caido, Chromium; several GB) and installs the `eva@` systemd service. Then
`eva doctor` should show all three images present.

## 11. Knowledge base (optional, recommended)

```bash
.venv/bin/python -m eva kb import
.venv/bin/python -m eva kb import --only user_skills --skills-zip "skills newhackbot.zip"   # your pack, if you have the zip here
```

It downloads the pinned public sources and builds `kb/index.db` (about 80 MB) on the SSD.

## 12. Your first program

```bash
.venv/bin/python -m eva init acme
nano programs/acme/scope.yaml          # examples/program-scope.example.yaml shows every field
.venv/bin/python -m eva check-scope acme
.venv/bin/python -m eva accounts acme --create    # attacker and victim with temp mail, if the program allows it
deploy/eva-vps.sh start acme           # scans now, then every EVA_EVERY (deploy/vps.env)
deploy/eva-vps.sh status acme
deploy/eva-vps.sh logs acme            # Ctrl+C stops following, not the scan
deploy/eva-vps.sh stop acme
```

Talk to a running scan with `.venv/bin/python -m eva live acme`, `say acme "focus on billing"`,
`pause acme`, `resume acme`. Report drafts land in `programs/acme/review/`. EVA never submits.

## 13. The dashboard in your Windows browser

```bash
.venv/bin/python -m eva dashboard --link     # prints the sign-in link once
.venv/bin/python -m eva dashboard            # leave this running
```

Open the link in Chrome or Edge on Windows. WSL forwards `127.0.0.1:8765` to Windows, and nothing
outside your PC can reach it. To have it start with WSL instead: `sudo deploy/eva-vps.sh dashboard-install`.

## 14. Keep it running

WSL shuts Ubuntu down a little while after its last window closes, and that stops any scan.
Keep an Ubuntu tab open in Windows Terminal while EVA hunts. Shutting the PC down or unplugging
the SSD stops it too: after a restart, open Ubuntu and the `eva@` services start again on their
own. For hunting around the clock, use a VPS (`deploy/VPS.md`).

## 15. Back up

- Your code and settings: `git push` (`.env`, `sessions/` and `kb/` are never committed).
- The whole Ubuntu disk, from PowerShell: `wsl --shutdown`, then
  `wsl --export Ubuntu-24.04 E:\Backup\eva-ubuntu.tar`.
- Free disk space: `deploy/eva-vps.sh prune` removes unused image layers and old build cache only.

## 16. Phone alerts and updates

- Phone alerts for confirmed P1/P2 findings: `docs/ALERTS.md` (ntfy, Discord or Telegram), then
  `.venv/bin/python -m eva alerts acme --test`.
- Get the latest EVA: `.venv/bin/python -m eva update` pulls (fast-forward only), reinstalls,
  rebuilds the images if EVA's code changed, and runs the doctor. `--check` only shows what's
  new. Restart running services after it: `deploy/eva-vps.sh stop acme` then `start acme`.
- A model per job: `providers.yaml` has `hunter_effort`, cheapest model first; the presets fill it
  in for Claude, DeepSeek, Token Harbor or a mix. Remove that role to run every agent on the
  hunter's model.
- Start a scan on one area: `EVA_FOCUS=business_logic` in `deploy/vps.env` (also `access_control`,
  `auth`, `injection`, `client_side`), or `eva run acme --focus business_logic`.

## Troubleshooting

| Problem | Fix |
| --- | --- |
| `docker: permission denied` | You were added to the docker group: run `wsl --shutdown` in PowerShell and open Ubuntu again. |
| `Cannot connect to the Docker daemon` | `sudo systemctl start docker`. If `ps -p 1 -o comm=` doesn't say systemd, run `wsl --shutdown` (setup turned systemd on). |
| Two Dockers answer, or images vanish | Docker Desktop's WSL integration is on as well: turn it off for Ubuntu-24.04, or use only Docker Desktop (option 2). |
| WSL starts as root | Step 4. |
| `Access is denied` after moving the distro | `wsl --shutdown`, then `wsl -d Ubuntu-24.04`. |
| WSL won't start after the SSD was unplugged | Plug it back in on the same letter, `wsl --shutdown`, open Ubuntu again. |
| Everything is slow | The repo is under `/mnt/...`: clone it into `~/eva` (step 7). `eva doctor` warns about this. |
| Disk keeps growing | `deploy/eva-vps.sh prune`, `EVA_KEEP_RUNS` in `deploy/vps.env`, and `sparseVhd=true` (step 5). |
| `providers.yaml does not load` | Step 9: switch to a preset (`eva providers use deepseek`), or fill in each provider's prices or remove it. |
| Chrome missing | `bash scripts/wsl-setup.sh` again, or add `export EVA_CHROME_PATH=/path/to/chrome` to `~/.bashrc`. |
