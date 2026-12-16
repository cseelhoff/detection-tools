# Detection Tools

A comprehensive endpoint detection and response (EDR) toolkit for Windows and Linux environments. Remotely collects system state snapshots from target hosts via PSRemoting (Windows) and SSH (Linux), stores them in a PostgreSQL database, provides tooling to diff snapshots over time to detect changes, and includes a YAML-playbook-driven response framework for executing remediation actions at scale.

## Problem

In defensive cyber operations (DCO) / hunt missions, operators need to:

1. **Baseline and monitor endpoint state** — Know what's running, what's persisting, who's logged in, and what network connections exist across every machine in the environment.
2. **Detect changes over time** — Compare snapshots to spot new autoruns entries, new processes, new user accounts, or new network connections that could indicate compromise.
3. **Identify persistence mechanisms** — Autoruns (services, scheduled tasks, drivers, etc.) are a primary way attackers maintain access. Cataloging them across every host and flagging unique/rare ones surfaces anomalies.
4. **Assess security posture** — Inventory Defender exclusions, ASR rules, audit policies, credential protection settings, firewall rules, and security product health — detect weakening or misconfiguration.
5. **Respond quickly** — Once threats are identified, operators need to kill processes, remove files, disable accounts, rotate credentials, adjust firewall rules, and remove persistence entries across multiple hosts rapidly.

Commercial EDR tools may not be available in all environments (air-gapped networks, exercise environments, etc.), so a lightweight, script-based approach is needed.

## Solution

This toolkit automates the full cycle:

1. **Collect** — PSRemote into Windows hosts and SSH into Linux hosts, gather comprehensive system state (~60 data categories per host), and save as JSON.
2. **Store** — Import collected JSON snapshots into a PostgreSQL database with a relational schema, enabling SQL-based analysis.
3. **Analyze** — Use SQL queries/views to diff snapshots, count autorun frequency across hosts, and surface outliers.
4. **Respond** — Use the response toolkit (`respond.ps1`) to execute response actions from YAML-driven playbooks with full audit logging, dry-run mode, and safe credential rotation.

## Data Collected Per Host

### Windows (collect-snapshots.ps1)

| Category | Details |
|---|---|
| **Computer Info** | Hostname, domain, manufacturer, model, OS version, last boot time |
| **Disk Volumes** | Drive letters, types, sizes, file systems |
| **Network Adapters** | MAC addresses, status, physical media type, DNS settings |
| **IP Addresses** | All addresses with prefix length, address family, type |
| **DNS Servers** | Per-interface DNS server addresses |
| **DNS Search Suffixes** | Per-interface suffix search lists |
| **DNS Cache** | Cached DNS entries (C2/recon detection) |
| **ARP Cache** | IP-to-MAC mappings and state |
| **Routes** | Routing table with destination, next hop, metric |
| **TCP Connections** | Local/remote address:port, owning process, state |
| **UDP Endpoints** | Local/remote address:port, owning process |
| **Processes** | Name, user, PID, parent PID, command line, executable path |
| **Local Users** | Name, enabled, last logon, password last set, SID |
| **Local Groups** | Name, SID |
| **Group Membership** | User SID to Group SID mappings |
| **SMB Shares** | Name, path, scope |
| **Security Products** | AV/Firewall/AntiSpyware from SecurityCenter2 WMI with product state decoding |
| **Defender Status** | Real-time protection, behavior monitor, signatures, tamper protection, running mode |
| **EDR Services** | Known EDR service detection (CrowdStrike, Carbon Black, SentinelOne, Tanium, etc.) |
| **Firewall Profiles** | Per-profile enabled state, default actions, logging config |
| **Firewall Rules** | All enabled rules with direction, action, profile |
| **Logged-On Users** | Console, RDP, and disconnected sessions (query user) |
| **WinRM Sessions** | Active PSRemoting shells with owner and client IP |
| **SSH Sessions** | OpenSSH sshd process connections |
| **Security Policy** | secedit export: System Access, Registry Values, Privilege Rights |
| **Audit Policies** | auditpol: all advanced audit subcategories and inclusion settings |
| **Domain Controller** | Auto-detection (DomainRole ≥ 4) with AD queries when true |
| **Domain Users** | Name, UPN, enabled, logon, password info, MemberOf, SID (DC only) |
| **Domain Service Accounts** | MSAs and gMSAs (DC only) |
| **Domain Groups** | Name, scope, category, SID (DC only) |
| **Domain Computers** | Name, DNS, OS, last logon, IPv4, SID (DC only) |
| **Domain Group Memberships** | All group→member mappings (DC only) |
| **GPOs** | All GPOs with full XML reports (DC only) |
| **Autoruns** | Entry location, signer, image path, hashes (MD5/SHA1/SHA256), launch string |
| **User Executables** | Executables (.exe, .bat, .ps1, .msi, etc.) under user profile directories |
| **NTFS File Inventory** | MFT-based fast scan of all files on the system drive (WizTree-style) |
| **Registry Watchlist** | ~65 security-critical keys: Defender exclusions, UAC, LSASS protection, WDigest, CredSSP, RDP, WinRM, SMB signing, event log config, PS logging, proxy, audit policy |
| **Environment Variables** | All environment variables |
| **Installed Applications** | All software from Uninstall registry with version, publisher, install date |
| **Scheduled Tasks** | Non-Microsoft tasks with actions, run-as, state |
| **Third-Party Services** | Non-Microsoft services with binary path, company, start account |
| **Third-Party Drivers** | Non-Microsoft kernel drivers (BYOVD detection baseline) |
| **Named Pipes** | All named pipes (C2 framework detection baseline) |
| **Credential Guard Status** | VBS, Credential Guard configured/running (WMI) |
| **ASR Rules** | Attack Surface Reduction rules, status, and exclusions |
| **LAPS Detection** | LAPS DLL and policy presence |
| **AppLocker Policy** | Effective AppLocker policy as XML |
| **WEF Config** | Windows Event Forwarding subscription manager |
| **PS Session Configs** | WinRM plugin SDDLs (who can remote in) |
| **AMSI Providers** | Registered AMSI provider CLSIDs resolved to DLL paths |
| **Certificates** | Certs with private keys, EKU, template (AD CS abuse surface) |
| **Cloud Environment** | AWS/Azure/GCP detection |
| **Cached Credentials** | cmdkey /list output |
| **AutoLogon** | Winlogon auto-logon credentials |
| **AlwaysInstallElevated** | HKLM + HKCU elevation policy |
| **Point-and-Print** | PrintNightmare policy settings |
| **.NET Versions** | Framework versions (AMSI support assessment) |
| **Sysmon Config** | Hashing algorithm, options |
| **WSL Distributions** | Installed WSL distros |
| **Container Detection** | Running inside a container check |
| **SAM/SYSTEM Backups** | Backup file presence and size |
| **Unattend Files** | Sysprep/unattend credential file presence |
| **Printers** | Installed printers with driver info |
| **Token Privileges** | Current token privileges (SeDebug, SeImpersonate, etc.) |
| **Installed Hotfixes** | All patches with KB, description, install date |
| **Saved RDP Connections** | Saved RDP server history with username hints |
| **PuTTY Sessions** | Saved PuTTY/SSH session configurations |
| **PowerShell History** | Last 200 lines per user (credential leak detection) |
| **Recent Events** | Last 100 logons (4624), 50 failed logons (4625), 50 process creation (4688), 50 ScriptBlock (4104) |
| **DPAPI Keys** | Master key and credential file inventory |
| **WiFi Profiles** | Saved wireless network names |
| **Mapped Drives** | Network drive mappings |
| **Hosts File** | DNS override entries |
| **Service Binary ACLs** | SDDL for every service executable (offline priv-esc analysis) |
| **Task Binary ACLs** | SDDL for scheduled task executables |
| **PATH Directory ACLs** | SDDL for each PATH directory (hijacking analysis) |
| **Named Pipe ACLs** | SDDL for named pipes (impersonation analysis) |
| **Share ACLs** | SMB share permissions |
| **Home Directory ACLs** | SDDL for user home directories |

### Linux (linux-collector.py)

| Category | Details |
|---|---|
| **System UUID** | DMI product UUID |
| **Computer Info** | Hostname, FQDN, domain, OS, kernel, CPU, memory, manufacturer, model |
| **Disk Volumes** | lsblk or df output with filesystem type, size, mount points |
| **Network Adapters** | Interface name, MAC, state, MTU, flags |
| **IP Addresses** | All addresses with prefix, family, scope |
| **DNS Config** | resolv.conf nameservers and search domains |
| **ARP Cache** | IP-to-MAC mappings |
| **Routes** | Full routing table |
| **TCP/UDP Connections** | All connections with owning process |
| **Processes** | PID, PPID, user, status, CPU/mem, command line, exe path (/proc) |
| **Users** | /etc/passwd + /etc/shadow (password status, fingerprint for change detection, aging) + lastlog |
| **Groups** | /etc/group with members |
| **Members** | Full user-to-group mapping (supplementary + primary) |
| **Shares** | NFS exports + Samba shares |
| **Security Products** | ClamAV, CrowdStrike, Carbon Black, SentinelOne, Tanium, Wazuh, OSSEC, Elastic, Sophos, McAfee, Trend Micro, Cylance detection |
| **Logged-In Users** | who, SSH connections, loginctl sessions |
| **Audit Config** | auditctl rules, auditd.conf, auditd status |
| **PAM Config** | All /etc/pam.d files + /etc/login.defs |
| **Persistence** | systemd services/timers, cron (system + user + periodic), at jobs, rc.local, init.d, profile.d, ld.so.preload, XDG autostart |
| **SSH Authorized Keys** | All users' authorized_keys |
| **SSH Config** | sshd_config hardening settings, host keys, agent sockets, TCP wrappers |
| **Kernel Modules** | lsmod output |
| **Installed Packages** | dpkg/rpm/pacman/apk |
| **User Executables** | Executable files under /home + /root |
| **File Inventory** | find -printf on all local mounts |
| **Sudoers** | /etc/sudoers + sudoers.d |
| **SUID/SGID Binaries** | All setuid/setgid files with permissions |
| **File Capabilities** | getcap -r / (cap_setuid, cap_sys_admin, etc.) |
| **Docker Containers** | docker ps -a |
| **Firewall Rules** | iptables, nftables, firewalld, ufw |
| **SELinux/AppArmor** | Security module status |
| **Hosts File** | /etc/hosts entries |
| **Environment Variables** | All env vars |
| **Kernel Hardening** | ASLR, kptr_restrict, ptrace_scope, dmesg_restrict, symlink/hardlink protection, seccomp, lockdown, BPF, userns, virtualization |
| **Container Info** | Container detection (Docker/Podman/K8s), runtime tools, socket writability, K8s tokens |
| **Cloud Environment** | AWS/Azure/GCP detection + credential file inventory |
| **Writable Critical Paths** | Writable PATH dirs, /etc/passwd, network-scripts, ld.so.conf paths |
| **Deleted Executables** | Running processes with deleted binaries (strong IOC) |
| **Fstab** | Mount options (nosuid/noexec/nodev gap detection) |
| **D-Bus Services** | busctl service inventory |
| **Unix Sockets** | Listening Unix sockets with owning process |
| **Privileged Groups** | Members of sudo/wheel/docker/lxd/disk/shadow + UID 0 users |
| **Kerberos Config** | krb5.conf, keytab files, cached AD hashes |
| **Attack Tools** | Offensive tool presence (nmap, gcc, gdb, john, hashcat, hydra, etc.) |
| **Sensitive Process Env** | /proc/*/environ scan for PASSWORD/SECRET/TOKEN vars across all processes |
| **inetd/xinetd Services** | Legacy service entries |
| **R-Commands Trust** | /etc/hosts.equiv and .rhosts files |
| **Terminal Sessions** | Active tmux/screen sessions |
| **Sudo Version** | CVE matching (Baron Samedit, etc.) |
| **Shell History** | Last 200 lines per user (credential leak detection) |
| **SSH Private Keys** | Private key file locations with permissions |
| **Interesting Hidden Files** | .env, .netrc, .pgpass, .my.cnf, .git-credentials, .kube/config, etc. |
| **Process Binary Permissions** | stat on every running process binary (offline writable-binary analysis) |
| **Systemd Unit Permissions** | Permissions on .service files (writable = persistence hijack) |
| **Cron Script Permissions** | Permissions on cron-referenced scripts |
| **ld.so.conf Permissions** | Library search path permissions (shared library injection) |

## Prerequisites

- **PowerShell 5.1+** with PSRemoting enabled on Windows target hosts
- **Windows PowerShell 5.1+ or PowerShell 7 on Windows** for the embedded autoruns scanner; no external autoruns executable or download is needed. Administrative access improves protected-file and other-user profile coverage.
- **Python 3.6+** on Linux targets (no dependencies beyond stdlib)
- **SSH access** to Linux targets (key-based or password)
- **PostgreSQL** database server (for storage/analysis)
- **Npgsql.dll** — .NET PostgreSQL driver (GAC-installed or local path)
- **sops + age** (optional, recommended) — for encrypted credential storage ([install sops](https://github.com/getsops/sops), [install age](https://github.com/FiloSottile/age))

## Configuration

### Inventory & Credentials

The toolkit uses a **YAML inventory file** that replaces the old `targetHosts.txt` with per-host credential support, group-based inheritance, and optional encryption for unattended scheduled runs.

**File resolution order** (scripts auto-discover):
1. `inventory.sops.yml` — SOPS-encrypted (preferred for production)
2. `inventory.yml` — plaintext (warns)
3. `targetHosts.txt` — legacy fallback (single-credential, prompts interactively)

#### Quick Start — Interactive (no setup)

Just list hostnames in `targetHosts.txt` and run. You'll be prompted for credentials:

```
dc01.example.local
web01.example.local
dbserver.example.local
```

When hosts have no stored credentials, the toolkit asks:

```
  ┌─────────────────────────────────────────────────┐
  │  Credentials needed for 3 host(s)               │
  └─────────────────────────────────────────────────┘
    - dc01.example.local
    - web01.example.local
    - dbserver.example.local

  Options:
    [1] Enter ONE set of credentials for ALL 3 hosts
    [2] Enter credentials individually per host
    [3] Skip these hosts
  Choice (1/2/3): 1

  Platform for these hosts:
    [1] Windows (WinRM/PSRemoting)
    [2] Linux (SSH with password)
    [3] Linux (SSH with key)
  Choice (1/2/3): 1
```

After successful collection, you're asked:
```
  Save these credentials for future unattended use? (y/N): y
  Saved credentials for 3 host(s) to inventory.yml
```

**Credentials that fail to connect are never saved.**

#### Inventory YAML — Per-Host Credentials

Create `inventory.yml` for multi-credential environments:

```yaml
credentials:
  domain-admin:
    type: winrm
    username: admin@example.local
    password: MyPassword123
  linux-root-key:
    type: ssh-key
    username: root
    key_file: ~/.ssh/id_ed25519
  linux-svc:
    type: ssh-password
    username: svc-account
    password: LinuxPass456

groups:
  windows-servers:
    credential: domain-admin
    platform: windows
  linux-servers:
    credential: linux-root-key
    platform: linux

hosts:
  dc01.example.local:
    group: windows-servers
  web01.example.local:
    group: windows-servers
  dbserver.example.local:
    group: linux-servers
  appserver.example.local:
    group: linux-servers
    credential: linux-svc          # override group default
  newhost.example.local:
    platform: linux                # no credential — prompts at runtime
```

**Credential inheritance**: host-level `credential` overrides group-level, which overrides interactive prompt.

**Auth types**:

| `type` | Platform | How it connects |
|---|---|---|
| `winrm` | Windows | PSCredential → `New-PSSession -ComputerName` |
| `ssh-password` | Linux | SSH with password |
| `ssh-key` | Linux | SSH with `-i key_file` |

#### Encrypted Credentials (SOPS + age) — Unattended Runs

For scheduled/automated collection without human interaction, encrypt the inventory with SOPS + age:

```bash
# 1. Install age and sops (one-time)
#    https://github.com/FiloSottile/age/releases
#    https://github.com/getsops/sops/releases

# 2. Generate an age key pair (one-time per operator/machine)
age-keygen -o age-key.txt
#   → Public key: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p

# 3. Write your inventory in plaintext, then encrypt
sops --encrypt --age age1ql3z7hjy54pw... inventory.yml > inventory.sops.yml

# 4. Delete the plaintext version
rm inventory.yml

# 5. For scheduled runs, set the env var pointing to your age key:
export SOPS_AGE_KEY_FILE=./age-key.txt
```

The encrypted file is **safe to commit to git** — SOPS only encrypts values, leaving keys visible for review and diffs.

**Multiple operators**: List multiple age public keys as recipients when encrypting — any operator with their private key can decrypt.

**Never commit `age-key.txt`** — add it to `.gitignore`.

### config.json (Database)

```json
{
    "npgsqlPath": "C:\\path\\to\\Npgsql.dll",
    "connectionString": "Host=localhost;Username=postgres;Password=yourpassword;Database=postgres"
}
```

## Usage — Step by Step

### Step 1: Collect Snapshots

**Windows hosts (and mixed Windows/Linux inventories):**
```powershell
.\collectors\collect-snapshots.ps1
```
Loads inventory → resolves per-host credentials → PSRemotes into Windows hosts (or uses unified `collectors/ssh-collect.py` over SSH with `SSH_COLLECT_PASSWORD` / SSH keys for Linux or Windows-SSH hosts) → collects all data → saves `system-info_<hostname>.json`.

Hosts without stored credentials are prompted interactively with the option to save for future use.

#### Embedded Windows autoruns

`Invoke-EmbeddedAutoruns` is self-contained in `collectors/windows-collector.ps1`, so standalone,
SSH-uploaded, and minified collectors need no companion module. `collectors/collect-snapshots.ps1`
invokes `collectors/windows-collector.ps1` directly (locally or via `Invoke-Command -FilePath`
over PSRemoting).
The scanner covers all 19 reference categories in system-wide then per-profile passes.
Loaded user hives are read directly; unloaded profiles are opened with read-only
`RegLoadAppKey` handles, never mounted globally. Access failures are reported, not
silently treated as complete all-user coverage.

`Autorunsc` retains the 18 original TSV properties and the original nonempty-MD5
filter. File timestamps, full-file hashes, Authenticode PE hashes, import hashes,
version metadata, COM registrations, task actions, shortcuts, hosted service DLLs,
and package startup manifests are resolved in-process. Embedded signatures use
Windows trust verification; catalog fallback uses the catalog-aware built-in
`Get-AuthenticodeSignature`. Ordinal import names for the standard Winsock/OLE
libraries are resolved from Windows exports without loading executable code.
`AutorunscErrors` contains objects with `Category`, `Profile`, `Location`, and
`Message`; consumers of this diagnostics field should not assume a scalar stderr string.
Database table definitions and snapshot analysis/import consumers are unchanged.

The behavioral starting point is `cseelhoff-ms/autoruns`'s `autorunsc-re/src`
(`types.hpp`, `enumerators.cpp`, `util.cpp`, `output.cpp`, `main.cpp`).
The supplied local sources were uncommitted on HEAD
`2ea7d28f539aa95abeeda897c2860c1bb4ea3e07`; this commit alone does not identify
their contents. They omit all-other-user scanning, catalog verification, populated
PE/import hashes, and executable resolution for packaged apps. Those omissions
are not used as evidence of parity with the real Sysinternals binary.

Run scanner-only validation without the full collector's MFT/security-data collection:

```powershell
.\tests\test-local-collection.ps1 -AutorunsOnly -OutputFile "$env:TEMP\autoruns-snapshot.json"
.\tests\test-embedded-autoruns.ps1 -AutorunscPath 'C:\Tools\autorunsc64.exe' -OutputDirectory "$env:TEMP\autoruns-comparison"
.\utils\minify.ps1 -InputFile .\collectors\windows-collector.ps1 -OutputFile "$env:TEMP\windows-collector.min.ps1"
.\tests\test-embedded-autoruns.ps1 -CollectorPath "$env:TEMP\windows-collector.min.ps1"
```

The comparison command executes only the explicitly supplied existing binary with
`-accepteula -a * -ct -s -h -nobanner *`; it does not download one.
It saves raw stdout/stderr, parsed rows, per-category counts, field-level differences,
and privilege/coverage summaries. Optional `-ReferencePath` compares the reconstructed
reference executable separately. Passing the schema/hash/recovery checks is not
a claim of exact binary parity: inspect the saved differences, including signer
selection, resource strings, and path casing. The importer is exercised with an
in-memory command adapter, never a live database. `Time` and `Description` remain
output properties even though the existing Autorunsc database table omits them.
Minification preserves statement newlines and string/here-string contents.

**Linux hosts:**
```bash
./collectors/collect-snapshots-linux.sh
```
Loads inventory → resolves per-host SSH credentials/keys → SSHes into each host → pipes `collectors/linux-collector.py` → saves `system-info_<hostname>.json`.

**Legacy mode** (still works):
```bash
SSH_USER=root SSH_KEY=~/.ssh/id_rsa ./collectors/collect-snapshots-linux.sh
```

### Step 2: Import to Database

```powershell
.\db\import-to-psql.ps1
```
Auto-creates tables from `db/table_definitions.json`, imports all JSON snapshots and bulk file inventory CSVs.

### Step 3: Analyze

Use the provided SQL files in `db/`:
- **`db/query-autorun-diff.sql`** — Diff latest vs. oldest autorunsc entries (new/removed persistence)
- **`db/view-latest-snapshots.sql`** — Latest snapshot per system
- **`db/query-autorun-frequency.sql`** — Autorun frequency analysis (rare = suspicious)
- **`db/schema-migration.sql`** — Maintenance scripts
- **`db/migrate-add-cascade.sql`** — Add `ON DELETE CASCADE` to legacy snapshot FKs

Or run the **offline security analyzer** (PEASS-ng-style) directly against snapshot JSON files:

```bash
# Analyze all snapshots in current directory
python analysis/analyze-snapshots.py

# Analyze a specific host
python analysis/analyze-snapshots.py system-info_host1.example.local.json

# Disable colors (for logging/piping)
python analysis/analyze-snapshots.py --no-color

# Quick summary of all hosts
python analysis/analyze-snapshots.py --summary
```

This performs ~95% of the checks that winPEAS/linPEAS do (security products, Defender exclusions, ASR rules, credential protection, UAC, privilege escalation vectors, audit policies, logging gaps, firewall, persistence, ACL analysis, credential exposure, etc.) — entirely offline from the JSON snapshots, with colored output and MITRE ATT&CK technique IDs.

### Step 4: Respond

Create a YAML playbook and execute:

```powershell
# Dry run — preview actions without executing
.\response\respond.ps1 -PlaybookPath .\examples\playbook-sample.yml -WhatIf

# Execute with confirmation prompts
.\response\respond.ps1 -PlaybookPath .\examples\playbook-sample.yml

# Execute without prompts (scripted/automated)
.\response\respond.ps1 -PlaybookPath .\examples\playbook-sample.yml -Force
```

See `examples/playbook-sample.yml` for a complete example covering all action types.

**Supported Response Actions:**

| Action | Windows | Linux | Description |
|---|---|---|---|
| `kill-process` | ✅ | ✅ | Kill by PID, name, or path |
| `disable-local-user` | ✅ | — | Disable local user account |
| `disable-domain-user` | ✅ | — | Disable AD user account |
| `disable-user` | — | ✅ | Lock user + set shell to nologin |
| `force-logoff` | ✅ | ✅ | Disconnect user sessions |
| `reset-local-password` | ✅ | — | Rotate local password (auto-generated, saved encrypted) |
| `reset-domain-password` | ✅ | — | Rotate AD password (auto-generated, must-change-at-logon) |
| `reset-password` | — | ✅ | Rotate Linux user password |
| `delete-file` | ✅ | ✅ | Delete a file |
| `quarantine-file` | ✅ | ✅ | Move to quarantine dir with hash rename |
| `collect-file` | ✅ | ✅ | Copy file to operator machine |
| `disable-persistence` | ✅ | — | Reversible Autoruns-style disable (`registry-value`, `registry-key`, `registry-token`, `startup-file`, `startup-approved`, `packaged-app`/`startup-task`, `scheduled-task`, `service`, `driver`, `ifeo-debugger`, `wmi-subscription`; supports `ntuser_path`/`user_profile` for unloaded user hives) |
| `enable-persistence` | ✅ | — | Reversible Autoruns-style restore across all persistence types (restores `\AutorunsDisabled` values/keys/tokens/files, saved service `Start` type or `params.start_type`, scheduled tasks, `StartupApproved`, `StartupTask`, and WMI bindings) |
| `remove-persistence` | ✅ | — | Unified persistence removal (`registry-value`, `registry-key`, `registry-token`, `startup-file`, `startup-approved`, `packaged-app`/`startup-task`, `scheduled-task`, `service`, `driver`, `ifeo-debugger`, `wmi-subscription`) |
| `disable-registry-persistence` | ✅ | — | Move registry value or subkey to sibling `\AutorunsDisabled` key (supports `ntuser_path`/`user_profile`) |
| `enable-registry-persistence` | ✅ | — | Restore registry value or subkey from sibling `\AutorunsDisabled` key (supports `ntuser_path`/`user_profile`) |
| `disable-registry-token` | ✅ | — | Reversibly strip a single token from delimited or `REG_MULTI_SZ` values and save metadata in `\AutorunsDisabled` |
| `enable-registry-token` | ✅ | — | Restore a disabled token from `\AutorunsDisabled` without duplicating it |
| `remove-registry-token` | ✅ | — | Permanently strip a single token from delimited or `REG_MULTI_SZ` values (Winlogon, AppInit_DLLs, LSA, BootExecute) |
| `disable-startup-entry` | ✅ | — | Move Startup folder shortcut/file into `AutorunsDisabled\` subfolder |
| `enable-startup-entry` | ✅ | — | Restore Startup folder shortcut/file from `AutorunsDisabled\` subfolder |
| `remove-startup-entry` | ✅ | — | Delete (or quarantine) a Startup folder shortcut/file |
| `disable-startup-approved` / `enable-startup-approved` / `remove-startup-approved` | ✅ | — | Manage 12-byte binary `StartupApproved` (`Run`, `Run32`, `StartupFolder`) state flags (`03 00 00 00` + FILETIME disabled; `02 00 00 00` + zeroed FILETIME enabled) |
| `disable-packaged-app` / `enable-packaged-app` / `remove-packaged-app` | ✅ | — | Manage UWP/MSIX `StartupTask` `State` DWORD (`1` = `DisabledByUser`, `2` = `Enabled`) under `AppModel\SystemAppData\<PFN>\<TaskId>` |
| `disable-scheduled-task` / `enable-scheduled-task` | ✅ | — | Disable or re-enable a scheduled task (supports `\TaskPath\TaskName`) |
| `delete-scheduled-task` | ✅ | — | Unregister a scheduled task (supports `\TaskPath\TaskName`) |
| `disable-service` / `enable-service` | ✅ | ✅ (disable) | Disable (saving original `Start` DWORD in `AutorunsDisabled`) or re-enable a service/driver (restoring original `Start` or `params.start_type`) |
| `delete-service` | ✅ | — | Stop and delete a service/driver (or clear `Parameters\ServiceDll`) |
| `disable-wmi-subscription` / `enable-wmi-subscription` | ✅ | — | Export and remove only `__FilterToConsumerBinding` (keeping Filter/Consumer intact), or re-create the binding from saved JSON backup |
| `remove-wmi-subscription` | ✅ | — | Permanently remove `ROOT\subscription` binding, consumer, and optional event filter |
| `remove-cron` | — | ✅ | Remove a cron entry |
| `remove-authorized-key` | — | ✅ | Remove an SSH authorized key |
| `registry-delete` | ✅ | — | Delete registry key or value |
| `registry-set` | ✅ | — | Set registry value |
| `firewall-block` | ✅ | ✅ | Block IP/port |
| `firewall-remove-rule` | ✅ | — | Remove a firewall rule |
| `firewall-unblock` | — | ✅ | Remove iptables block |
| `isolate-host` | ✅ | ✅ | Network isolation (allow management only) |
| `unisolate-host` | ✅ | ✅ | Remove network isolation |
| `set-audit-policy` | ✅ | — | Configure audit subcategory |
| `enable-ps-logging` | ✅ | — | Enable ScriptBlock + Module + Transcription logging |
| `set-event-log-size` | ✅ | — | Set event log maximum size |
| `block-hash` | ✅ | — | Block file hash via Defender |
| `set-sysctl` | — | ✅ | Set kernel parameter persistently |
| `enable-auditd-rule` | — | ✅ | Add auditd rule |
| `run-script` | ✅ | ✅ | Execute arbitrary script/command |

**Response features:**
- Full JSON-lines audit log (operator, timestamp, host, action, target, pre-state, result, duration)
- `-WhatIf` dry-run mode (logs resolved actions without connecting to remote hosts)
- Confirmation prompts for destructive actions (skip with `-Force`)
- Credential rotation with secure encrypted output (never in playbook)
- Pre-action state capture for rollback reference
- Tanium mass password rotation via `response/Invoke-TaniumPasswordReset.ps1` (Windows & Linux), with minified payloads generated on demand via `utils/minify.ps1` and `utils/minify-linux.ps1` (outputs are `.gitignore`d)

## AD Enumeration

`utils/ad_query.ps1` enumerates Active Directory users and computers with group memberships via LDAP.

## Database Schema

The database uses a **serial ID schema** where `systemsnapshots` has an auto-incrementing `snapshotid` primary key. All child tables reference snapshots via a `snapshotid` foreign key with `ON DELETE CASCADE`.

**Single source of truth:** `db/table_definitions.json` is the canonical schema definition. `db/publicddl.sql` is deterministically generated from it via `db/Generate-Schema.ps1`:

```powershell
# Regenerate db/publicddl.sql after editing db/table_definitions.json
.\db\Generate-Schema.ps1

# Verify zero schema drift (exits non-zero if out of sync)
.\db\Generate-Schema.ps1 -Check
```

**Relational tables** (flat/tabular data imported to PostgreSQL):
All 111 snapshot tables in `db/table_definitions.json` plus `systemsnapshots`, `fileinventory`, and `unique_autorunsc_signer_path_cmdline`.

## Directory Layout & File Reference

| File | Purpose |
|---|---|
| **`collectors/`** | |
| `collectors/collect-snapshots.ps1` | Parallel Windows (PSRemoting/SSH) & Linux (SSH) snapshot orchestrator |
| `collectors/windows-collector.ps1` | Self-contained Windows collector with embedded 19-category autoruns & MFT scan |
| `collectors/linux-collector.py` | Python agent that collects Linux system state (piped via SSH) |
| `collectors/collect-snapshots-linux.sh` | Bash orchestrator for parallel Linux SSH collection |
| `collectors/ssh-collect.py` | Unified SSH collector for Linux and Windows targets (env/stdin password, no CLI argv) |
| `collectors/Invoke-Inventory.ps1` | Shared PowerShell module for inventory loading + credential resolution |
| **`response/`** | |
| `response/respond.ps1` | YAML-playbook-driven response framework with Autoruns-parity persistence removal |
| `response/Invoke-TaniumPasswordReset.ps1` | Parameterized Tanium password-reset dispatcher (Windows & Linux) |
| `response/Reset-LocalWinPasswords.ps1` | Local Windows account password rotation payload |
| `response/Reset-LocalLinuxPasswords.sh` | Local Linux account password rotation payload |
| `response/Get-GeneratedPassword.ps1` | Deterministic password derivation helper |
| **`db/`** | |
| `db/table_definitions.json` | Canonical PostgreSQL schema source of truth |
| `db/Generate-Schema.ps1` | Deterministic `db/publicddl.sql` generator and `-Check` drift verifier |
| `db/publicddl.sql` | Generated PostgreSQL DDL (do not edit manually) |
| `db/import-to-psql.ps1` | Import JSON snapshots and bulk file inventory CSVs into PostgreSQL |
| `db/migrate-add-cascade.sql` | Idempotent migration adding `ON DELETE CASCADE` to legacy snapshot FKs |
| `db/schema-migration.sql` | Maintenance & snapshot purge SQL |
| `db/view-latest-snapshots.sql` | Latest snapshot per system view |
| `db/query-autorun-diff.sql` | Snapshot diff query — new/removed autoruns |
| `db/query-autorun-frequency.sql` | Autorun frequency analysis query |
| **`analysis/`** | |
| `analysis/analyze-snapshots.py` | Offline PEASS-ng-style security analyzer (reads JSON snapshots) |
| `analysis/analyze-fileinventory.py` | Offline file inventory analyzer |
| `analysis/analyze-schema-compat.py` | Windows/Linux snapshot schema compatibility checker |
| **`tests/`** | |
| `tests/test-local-collection.ps1` | Local snapshot / `-AutorunsOnly` test runner |
| `tests/test-embedded-autoruns.ps1` | Embedded autoruns validation and optional binary comparison |
| `tests/test-respond-persistence.ps1` | Safe isolated `-WhatIf` & temp-file/HKCU persistence removal tests |
| `tests/test-mft-diag.ps1` | NTFS MFT diagnostic test |
| `tests/run-test.ps1` | Wrapper to run `collectors/windows-collector.ps1` locally |
| **`examples/`** | |
| `examples/playbook-sample.yml` | Annotated sample response playbook |
| `examples/inventory-sample.yml` | Annotated sample inventory with credentials, groups, hosts |
| `examples/targetHosts.txt` | Sample legacy host list |
| **`utils/`** | |
| `utils/minify.ps1` | PowerShell minifier (generates `.gitignore`d `tanium-mini.ps1`) |
| `utils/minify-linux.ps1` | Linux payload base64 wrapper (generates `.gitignore`d `tanium-mini-linux.sh`) |
| `utils/ad_query.ps1` | AD user/computer enumeration with group membership |
| `utils/dns_enumeration.ps1` | DNS enumeration utility |
| `utils/powershell-scriptblock-logging.ps1` | Enable PowerShell ScriptBlock logging |
| `utils/procs_only.ps1` | Quick single-host process snapshot |
| `utils/trusted-host-setup.ps1` | Configure WinRM TrustedHosts and test connectivity |