# unifi-ipmaze-sync

Mirror a UniFi network into [IPMaze](https://github.com/amaze-labs/IPMaze), the self-hosted IP address manager.
Run it once to fill an empty IPMaze, then daily to keep it current.

It is a single Python file using only the standard library (Python 3.9+). It only **reads** from UniFi.

## What it syncs

| UniFi | IPMaze |
|---|---|
| Every enabled LAN / VLAN network with a subnet | A network: subnet, gateway, VLAN id, DHCP pool and DHCP DNS servers, on one site (default `Home`) |
| WAN address and ISP name | The site's public IP, plus an Internet line on the gateway's WAN port |
| Fixed-IP clients (DHCP reservations) | Hosts with label `unifi-reservation` (`not-seen-1y` if UniFi hasn't seen them for a year) |
| Wired and WiFi clients seen in the last `dhcp_client_days` | Hosts with labels `dhcp-client` + `wired` / `wifi` (and `private-mac` for randomized MACs), holding their current address, or the last one UniFi saw |
| Gateways, switches, access points | Appliances with their ports: label, link speed, media (RJ45 / SFP / SFP+), PoE, and the uplink / WAN role |
| Device uplinks | Port-to-port cables between the appliances |
| Which client MAC sits on which switch port | A cable from that port to the host's interface |
| `static_hosts` in the config | Hosts with label `static`, for devices whose IP is set on the device itself |

### Notes on how things are stored

- **Dynamic addresses are stored as static interfaces.** IPMaze's `dhcp` interfaces cannot hold an address, so a DHCP client's current lease is recorded as `static`. The `dhcp-client` label tells these apart from fixed addresses.
- **Moving addresses.** When a dynamic address moves from one device to another, the device seen most recently gets it. The other device is kept, without an address.
- **Unique host names.** IPMaze needs host names to be unique. When two devices share a name, the sync adds the last 4 hex digits of the MAC.
- **Names.** Clients with no name in UniFi are named `wifi-xxxxxx` or `wired-xxxxxx`, from the end of their MAC.

## Network purpose

Each network is described as, for example, `UniFi network 'Cameras' (Security)`. UniFi itself calls almost every LAN `corporate`, so the sync works the purpose out, in this order:

1. Your `network_purposes` entry for the network.
2. UniFi's own guest (`Guest`) and VPN (`VPN`) network types.
3. The network's name: `Security`, `DMZ`, `Guest`, `IoT`, `Printer`, `Media`, `Management`, `Server`, `Gaming`, `Corporate` or `Home`. For example `Cameras` is Security, `Smart Home` is IoT, `Home Lab` is Server and `Default` or `LAN` is Home.
4. The native VLAN, if its name matched nothing, is `Management`.
5. An isolated network whose name matched nothing is `Security` without internet access, else `IoT`.
6. Otherwise `Unclassified`.

A `Home`, `Corporate` or `Gaming` name on a network without internet access is not believed: it becomes `Security` if isolated, else `Unclassified`.

The idea follows [Network Optimizer for UniFi](https://github.com/phersys/networkoptimizer). UniFi's firewall zones are not read.

## Who owns what

The sync tags everything it creates with `external_source` (default `unifi-sync`). Those rows belong to the tool:

- A later run **overwrites edits made to them in the UI**. The exception is labels: labels you add yourself are kept.
- A row is **deleted** once UniFi no longer reports it, for example a client not seen within `dhcp_client_days`.

Rows **without** that `external_source` were made by a person. The sync never changes or deletes them:

- If a device is already in IPMaze as a hand-made host with the same MAC, the sync skips that device entirely. It does the same for reservations and static hosts that match by IP.
- A cable you drew by hand from a synced port to your own host stays.

**Safety guard:** if a run would delete more than `max_delete_fraction` (default 30%) of the rows the tool owns, it stops without writing anything. This covers cases like the wrong UniFi site or a half-broken controller answer. Use `--force` when the deletions are what you want.

## Setup

1. **UniFi account.** Create a local account on the console (*Settings → Admins & Users*, "Restrict to local access only") just for this tool. The tool never writes to UniFi, so a read-only (View Only) role should be enough.
   - Use a dedicated account rather than your own: UniFi OS rate-limits logins (HTTP 429, about 15 minutes) and expects MFA on cloud accounts.
   - **The session is kept between runs** in `--session-dir`: the cookie and CSRF token, in a mode-700 folder. The default is `$CACHE_DIRECTORY`, else `~/.cache/unifi-ipmaze-sync`. The tool logs in only when there is no session or UniFi answers 401, and never logs out. So frequent runs or testing never hit the login limit.
   - Works with UniFi OS consoles (UDM, UDR, UCG, UX, Cloud Key Gen2+) and the self-hosted Network application.

2. **IPMaze token.** In IPMaze, go to *Settings → API tokens* and create a token with scope `read-write`.
   - For a shared workspace, use a workspace service token with the `manager` role. Or use a personal token and pass `--tenant-id`.

3. **Try it** with a dry run:

   ```sh
   export UNIFI_URL=https://192.168.1.1 UNIFI_USERNAME=ipmaze-sync UNIFI_INSECURE=1
   export UNIFI_PASSWORD_FILE=~/.config/unifi-ipmaze-sync/unifi_password
   export IPMAZE_URL=https://ipmaze.example.lan IPMAZE_TOKEN_FILE=~/.config/unifi-ipmaze-sync/ipmaze_token
   ./unifi_ipmaze_sync.py --config config.json --dry-run -v
   ```

   Drop `--dry-run` to apply. A second run right after should report `changed: 0`.

4. **Schedule it.** The `systemd/` folder has a service and a daily timer:
   - Copy the script to `/opt/unifi-ipmaze-sync/` and the units to `/etc/systemd/system/`.
   - Put the variables in `/etc/unifi-ipmaze-sync/env`, and the password and token in their own root-only files (paths are in the unit).
   - Run `systemctl enable --now unifi-ipmaze-sync.timer`.
   - Plain cron works too.

### Options

Secrets come only from the environment or from files: `UNIFI_PASSWORD` / `UNIFI_PASSWORD_FILE` and `IPMAZE_TOKEN` / `IPMAZE_TOKEN_FILE`. There are no command-line flags for them, so they never show up in `ps`.

| Flag | Env | |
|---|---|---|
| `--unifi-url` | `UNIFI_URL` | Console or controller URL, e.g. `https://192.168.1.1` or `https://controller:8443` |
| | `UNIFI_USERNAME` | The local account |
| `--unifi-site` | `UNIFI_SITE` | UniFi site id (`default`) |
| `--unifi-ca` / `--unifi-insecure` | `UNIFI_CA` / `UNIFI_INSECURE=1` | Consoles ship a self-signed certificate |
| `--ipmaze-url` | `IPMAZE_URL` | |
| `--ipmaze-ca` / `--ipmaze-insecure` | `IPMAZE_CA` / `IPMAZE_INSECURE=1` | |
| `--session-dir` | `UNIFI_SESSION_DIR` | Where the UniFi session is kept between runs |
| `--tenant-id` | `IPMAZE_TENANT_ID` | Shared workspace (personal token only) |
| `-c`, `--config` | | JSON config (below) |
| `-n`, `--dry-run` | | Print what would change, write nothing |
| `-v`, `--verbose` | | Explain every host skipped or left without an address |
| `--force` | | Allow more deletions than `max_delete_fraction` |

### Config file

Every key is optional. See `config.example.json` for examples.

| Key | Default | |
|---|---|---|
| `site_name` | `"Home"` | IPMaze site for the networks and appliances. Created if missing; an existing site with that name is used. |
| `external_source` | `"unifi-sync"` | Marks the rows this tool owns. Use a different value per UniFi site if you sync several into one workspace. |
| `dhcp_client_days` | `7` | Clients seen within this many days become hosts. `0` = no DHCP clients, only reservations. |
| `include_reservations` | `true` | |
| `include_appliances` | `true` | |
| `skip_networks` | `[]` | UniFi network names to leave out (e.g. `"Guest"`), together with the clients on them. |
| `network_purposes` | `{}` | `{"UniFi network name": "purpose"}`, to set the [purpose](#network-purpose) yourself. Names are matched exactly. |
| `skip_mac_prefixes` | `[]` | Clients to leave out. For example `"bc:24:11:"` for Proxmox VMs, if something else documents those. |
| `virtual_mac_prefixes` | Proxmox, QEMU, Docker, VMware, Hyper-V | Clients with these MACs become `virtual` hosts. |
| `role_by_name` | `{}` | `{"regex": "role"}`, matched case-insensitively against the host name. Roles: `server storage power workstation printer media surveillance smart_home mobile other`. |
| `static_hosts` | `{}` | `{"ip": {"hostname", "role", "description", "kind"}}`, for devices with an address set on the device that UniFi only sees as a client. |
| `router_ip` | gateway of UniFi's Default network | The gateway's management address. |
| `wan` | `{}` | `kind` (`fiber cable dsl cellular satellite wireless other`), `download_mbps`, `upload_mbps`, `carrier` (default: the ISP name UniFi reports). |
| `max_delete_fraction` | `0.3` | |

## Limitations

- **One UniFi site per run.** For several, run once per site, each with its own `site_name` and `external_source`.
- **IPv4 only**, as IPMaze is.
- **No Wi-Fi networks (SSIDs).** IPMaze stores a Wi-Fi together with its password, and this tool doesn't copy passwords anywhere. WiFi clients are still synced, with the `wifi` label.
- **Ports change through the API.** Ports are created and deleted one by one, so a hand-edited panel layout on a synced appliance is overwritten.
- **Interfaces are replaced, not edited.** When a host's interfaces change, they are deleted and created again, so anything attached to an interface by hand (a Wi-Fi, a hand-drawn cable) goes with it.

## License

MIT. Not affiliated with Ubiquiti or the IPMaze project.
