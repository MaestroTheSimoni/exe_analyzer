# MARS su Ubuntu — installazione e uso

Architettura su Linux:

```
Ubuntu (host, MARS)  ──vmrun──►  VM Windows 10 (VMware, rete host-only vmnet1)
        ▲                               │
        └── socket Unix /tmp/sandbox_serial ◄── COM1 (agente Python nel guest)
```

Il campione **non viene mai eseguito su Ubuntu**: viene copiato nella VM, detonato
lì, e la VM viene riportata allo snapshot pulito a ogni analisi.

---

## 1. Host: ambiente Python (già fatto)

```bash
cd ~/Scrivania/exe\ analyzer/exe_analyzer
uv venv --python 3.12 .venv
grep -vE '^(pyserial|pywin32|wmi)\b' requirements.txt | sed 's/#.*//' | grep -v '^\s*$' > /tmp/req.txt
uv pip install --python .venv/bin/python -r /tmp/req.txt
```

Interprete dedicato con i permessi di cattura di rete (così il privilegio non
finisce sul Python di sistema usato da tutto il resto):

```bash
cp "$(readlink -f .venv/bin/python)" .venv/bin/python-mars
sudo setcap cap_net_raw,cap_net_admin+eip .venv/bin/python-mars
```

D'ora in poi MARS si avvia con `.venv/bin/python-mars`.

## 2. Host: VMware Workstation Pro

1. Scaricare il bundle Linux dal portale di supporto Broadcom (gratuito per uso personale).
2. `sudo sh VMware-Workstation-Full-*.bundle`
3. `sudo vmware-modconfig --console --install-all`
   — con Secure Boot attivo (`mokutil --sb-state`) i moduli `vmmon`/`vmnet`
   vanno firmati con una chiave MOK, altrimenti non si caricano.
4. Verifica: `which vmrun` → `/usr/bin/vmrun`.

Rete: `sudo vmware-netcfg` → **vmnet1 = Host-only**, senza NAT.
Poi isolare l'host dal guest (il guest non ha bisogno di raggiungere Ubuntu:
`vmrun` passa dai VMware Tools, la telemetria dalla porta seriale):

```bash
sudo iptables -I INPUT -i vmnet1 -j DROP      # oppure: sudo ufw deny in on vmnet1
```

## 3. La VM Windows 10 (sandbox)

Creare la VM (es. in `~/vmware/Windows10_Sandbox/`), poi **mentre ha ancora Internet**:

1. **VMware Tools** installati.
2. **Account**: `net user Administrator /active:yes` e `net user Administrator Password123`
   (o altra password, da riportare in `config.yaml`), con **accesso automatico**
   a quell'utente (l'agente parte in modalità interattiva sul desktop).
3. **Python 3.9** installato in `C:\Python39` (installazione personalizzata, per tutti gli utenti),
   poi: `C:\Python39\python.exe -m pip install pyserial psutil watchdog pywin32 wmi`.
   Nota: i wheel nella cartella `wheels/` del repo sono per Python 3.14, non per il 3.9 del guest.
4. **Procmon** in `C:\Tools\procmon.exe` (c'è una copia in `sandbox_agents/tools/Procmon.exe`;
   avviarlo una volta e accettare la EULA).
5. **FakeNet-NG** (release ufficiale Mandiant, cartella intera) in `C:\Tools\Fakenet\`
   con `FakeNet.exe` dentro.
6. Disattivare Windows Defender (protezione in tempo reale + invio campioni),
   Windows Update e lo screensaver/blocco schermo.

Poi, **VM spenta**:

7. *VM → Settings → Add → Serial Port* → **Use socket (named pipe)**,
   percorso `/tmp/sandbox_serial`, *From: Server*, *To: An application*.
   Equivale a queste righe nel `.vmx`:
   ```
   serial0.present = "TRUE"
   serial0.fileType = "pipe"
   serial0.fileName = "/tmp/sandbox_serial"
   serial0.pipe.endPoint = "server"
   ```
8. Scheda di rete → **Host-only (vmnet1)**. Mai NAT o Bridged.
9. Togliere cartelle condivise, drag & drop e copia/incolla tra host e guest.
10. Accendere la VM, attendere il desktop loggato, e fare lo snapshot **`Clean_State`**
    (*VM → Snapshot → Take Snapshot*). Uno snapshot a VM accesa rende ogni analisi più rapida.

## 4. Configurazione

In `config/config.yaml`, sezione `sandbox`:

| Chiave | Valore |
|---|---|
| `vmx_path` | percorso reale del `.vmx` |
| `guest_user` / `guest_pass` | account del punto 3.2 |
| `guest_python` | `C:\Python39\python.exe` |
| `serial_pipe` | `/tmp/sandbox_serial` (uguale al punto 3.7) |
| `network_interface` | `vmnet1` |
| `allow_simulation` | **`false`** — con `true`, se la VM non risponde, MARS inventa telemetria demo che finisce nel punteggio |

## 5. Verifica prerequisiti

```bash
.venv/bin/python-mars scripts/linux_preflight.py          # host
.venv/bin/python-mars scripts/linux_preflight.py --guest  # con la VM accesa: Tools, Python, Procmon, FakeNet, dipendenze
```

Procedere solo con `ALL REQUIRED CHECKS PASSED`.

## 6. Eseguire un'analisi

**Dashboard web**

```bash
.venv/bin/python-mars main.py          # poi aprire http://localhost:8000
```

Caricare il file (`.exe .dll .sys .msi .zip .malz`), scegliere la strategia
(*Full Detonation*, *Static Only*, *Dynamic Only*, *Bifurcated* per gli installer
che rilasciano un payload) e la durata, poi seguire il log in tempo reale.

**Riga di comando**

```bash
.venv/bin/python-mars -m cli.main campione.exe --no-dynamic           # solo statica (non serve la VM)
.venv/bin/python-mars -m cli.main campione.exe -d 180                 # statica + detonazione 3 minuti
.venv/bin/python-mars -m cli.main setup.exe --mode auto-install -d 300
```

**Risultati**: `workspace/reports/` (PDF, JSON, grafici, log dell'agente),
PCAP in `/tmp/mars_workspace/04_pcaps/`.

## 7. Regole di sicurezza

- I campioni caricati restano in chiaro in `/tmp/mars_workspace/01_quarantine/`: svuotarla dopo l'uso.
- Conservare i campioni in ZIP cifrati; non aprirli mai fuori da MARS; non installare Wine sull'host.
- Mai detonare con la VM su NAT/Bridged, né senza lo snapshot `Clean_State`.
- Il server ascolta solo su `localhost` e non ha autenticazione: non esporlo in rete.
