#!/usr/bin/env python3
"""unifi-ipmaze-sync: mirror a UniFi Network site into IPMaze (https://github.com/amaze-labs/IPMaze).

Reads (never writes) a UniFi Network controller: UniFi OS consoles (UDM, UDR, UCG, UX, Cloud Key Gen2+) and the
classic self-hosted Network application. Writes to IPMaze:

  site        one site (default "Home") with the WAN address as its public IP
  networks    every enabled LAN/VLAN with a subnet: gateway, VLAN id, DHCP pool and DNS
  hosts       DHCP reservations (fixed IPs), wired + WiFi DHCP clients seen in the last N days,
              and the hand-listed static hosts from the config file
  appliances  gateways, switches and APs with their ports, the cables between them, and which host's
              interface sits on which switch port; the gateway's WAN port gets its Internet line

Everything it creates carries external_source (default "unifi-sync"): the tool owns those rows, overwrites
UI edits to them on the next run and deletes them when UniFi no longer has them. Rows without that
external_source were made by someone else and are never changed or deleted. A run that would delete more
than max_delete_fraction (default 30%) of its rows stops, unless --force.

Only the Python 3.9+ standard library is needed.

    UNIFI_URL=https://192.168.1.1 UNIFI_USERNAME=ipmaze-sync UNIFI_PASSWORD_FILE=/etc/ipmaze-sync/unifi \
    IPMAZE_URL=https://ipmaze.example.lan IPMAZE_TOKEN_FILE=/etc/ipmaze-sync/token \
        ./unifi_ipmaze_sync.py --dry-run
"""
import argparse, http.cookiejar, ipaddress, json, os, re, ssl, time, urllib.error, urllib.parse, urllib.request

__version__ = "0.1.0"

DEFAULTS = {
    "site_name": "Home",                 # IPMaze site that gets the UniFi networks (created if missing)
    "site": {},                          # latitude, longitude, download_mbps, upload_mbps, public_subnet set by hand
    "external_source": "unifi-sync",     # marks the rows this tool owns
    "dhcp_client_days": 7,               # clients seen within this many days become hosts; 0 = none
    "include_reservations": True,        # hosts for UniFi fixed-IP clients
    "include_appliances": True,          # gateways, switches, APs, ports, cables
    "skip_networks": [],                 # UniFi network names to leave out
    "virtual_mac_prefixes": ["bc:24:11:", "52:54:00:", "02:42:", "00:0c:29:", "00:50:56:", "00:15:5d:"],
    "skip_mac_prefixes": [],             # clients to leave out entirely (e.g. VMs another tool syncs)
    "role_by_name": {},                  # {"regex": "role"} on the host name; roles are IPMaze's enum
    "static_hosts": {},                  # {"ip": {"hostname", "role", "description", "kind"}}
    "router_ip": None,                   # gateway's LAN address; default: gateway of UniFi's default network
    "wan": {},                           # {"kind": "fiber", "download_mbps": 1000, "upload_mbps": 1000, "carrier": "..."}
    "max_delete_fraction": 0.3,
}
ROLES = {"server", "storage", "power", "workstation", "printer", "media", "surveillance", "smart_home", "mobile", "other"}
OUR_LABELS = {"unifi-reservation", "dhcp-client", "wired", "wifi", "private-mac", "static", "not-seen-1y"}
SPEEDS = {10: "10M", 100: "100M", 1000: "1G", 2500: "2.5G", 5000: "5G", 10000: "10G", 25000: "25G", 40000: "40G", 100000: "100G"}
MEDIA = {"GE": "RJ45", "FE": "RJ45", "2P5GE": "RJ45", "10GE": "RJ45", "SFP": "SFP", "SFP+": "SFP+", "SFP28": "SFP28", "QSFP28": "QSFP28"}
DEVICE_KIND = {"udm": "router", "ugw": "router", "uxg": "router", "ucg": "router", "usw": "switch", "uap": "ap"}


def mac(m):
    return m.lower() if m else None


NOTES, VERBOSE = [], False


def note(msg):
    NOTES.append(msg)
    if VERBOSE:
        print("note:", msg)


def tls_context(ca, insecure):
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


def secret(name):
    """NAME from the environment, or the first line of the file in NAME_FILE (keeps secrets out of argv)."""
    if os.environ.get(name + "_FILE"):
        with open(os.environ[name + "_FILE"]) as f:
            return f.readline().strip()
    return os.environ.get(name)


class ApiError(RuntimeError):
    def __init__(self, method, path, status, body):
        self.status, self.body = status, body
        super().__init__(f"{method} {path} -> HTTP {status}: {body[:300]}")


# ---------------------------------------------------------------- UniFi (read-only)
class UniFi:
    """The session (cookie + CSRF token) is kept in session_dir and reused across runs; it logs in again only
    when UniFi answers 401. UniFi OS rate-limits logins (HTTP 429, ~15 min lockout), so never log in per call."""

    def __init__(self, url, site, username, password, ctx, session_dir):
        self.url, self.site, self.creds = url.rstrip("/"), site, {"username": username, "password": password}
        self.dir = session_dir
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.jar = http.cookiejar.LWPCookieJar(os.path.join(self.dir, "cookies"))
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                                  urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf, self.prefix = None, None
        try:
            with open(os.path.join(self.dir, "state.json")) as f:
                st = json.load(f)
            if st.get("url") == self.url and st.get("username") == username:
                self.jar.load(ignore_discard=True)
                self.csrf, self.prefix = st.get("csrf"), st.get("prefix")
        except (OSError, ValueError, http.cookiejar.LoadError):
            pass
        if self.prefix is None:
            self._login()

    def _save(self):
        old = os.umask(0o077)
        try:
            self.jar.save(ignore_discard=True)
            with open(os.path.join(self.dir, "state.json"), "w") as f:
                json.dump({"url": self.url, "username": self.creds["username"], "csrf": self.csrf, "prefix": self.prefix}, f)
        finally:
            os.umask(old)

    def _req(self, method, path, body=None):
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        req = urllib.request.Request(self.url + path, method=method, headers=headers,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with self.opener.open(req, timeout=30) as r:
                self.csrf = r.headers.get("X-Updated-CSRF-Token") or r.headers.get("X-CSRF-Token") or self.csrf
                raw = r.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            raise ApiError(method, path, e.code, e.read().decode(errors="replace")) from None

    def _login(self):
        creds = self.creds
        self.jar.clear()
        self.csrf = None
        try:   # UniFi OS console: one login for the whole console, Network app behind /proxy/network
            self._req("POST", "/api/auth/login", creds)
            self.prefix = "/proxy/network"
            self._save()
            return
        except ApiError as e:
            if e.status == 429:
                raise SystemExit("UniFi: login rate limit hit (HTTP 429); wait ~15 minutes") from None
            if e.status not in (404, 405):
                raise SystemExit(f"UniFi: login failed (HTTP {e.status}); check UNIFI_USERNAME / UNIFI_PASSWORD") from None
        try:   # classic self-hosted Network application
            self._req("POST", "/api/login", creds)
            self.prefix = ""
            self._save()
        except ApiError as e:
            raise SystemExit(f"UniFi: login failed (HTTP {e.status})") from None

    def get(self, path):
        path = f"{self.prefix}/api/s/{self.site}{path}"
        try:
            d = self._req("GET", path)
        except ApiError as e:
            if e.status != 401:
                raise
            self._login()   # stored session expired: log in once, then retry
            d = self._req("GET", path)
        self._save()        # keep the newest CSRF token / cookie
        return d.get("data", d)

    def location(self):
        """(latitude, longitude) as set on the console's map, or None. UniFi OS holds it in its own settings;
        older Network applications keep it on the site record."""
        def from_console():
            loc = self._req("GET", "/api/system").get("location") or {}
            return loc.get("lat"), loc.get("long")

        def from_site():
            sites = self._req("GET", f"{self.prefix}/api/self/sites").get("data") or []
            site = next((x for x in sites if x.get("name") == self.site), {})
            return site.get("location_lat"), site.get("location_lng")

        for read in ([from_console, from_site] if self.prefix else [from_site]):
            try:
                lat, lon = map(float, read())
            except (ApiError, AttributeError, TypeError, ValueError):
                continue   # not reported by this version
            if (lat, lon) != (0, 0) and -90 <= lat <= 90 and -180 <= lon <= 180:
                return round(lat, 6), round(lon, 6)
        return None


# ---------------------------------------------------------------- IPMaze
class IPMaze:
    def __init__(self, url, token, tenant, ctx, dry):
        self.url, self.ctx, self.dry = url.rstrip("/"), ctx, dry
        self.headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json", "Accept": "application/json"}
        if tenant:
            self.headers["X-Tenant-ID"] = tenant

    def call(self, method, path, body=None):
        req = urllib.request.Request(self.url + path, method=method, headers=self.headers,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            raise ApiError(method, path, e.code, e.read().decode(errors="replace")) from None

    def get(self, path):
        return self.call("GET", path)

    def write(self, method, path, body=None):
        """POST/PUT/DELETE, skipped in --dry-run (returns None)."""
        return None if self.dry else self.call(method, path, body)


SITE_FIELDS = ("latitude", "longitude", "download_mbps", "upload_mbps", "public_subnet")


def site_details(u, nets_raw):
    """What UniFi knows about the site. Anything it doesn't report is left out."""
    found = {}
    where = u.location()
    if where:
        found.update(latitude=where[0], longitude=where[1])
    wan = next((n for n in nets_raw if n.get("purpose") == "wan" and n.get("wan_networkgroup", "WAN") == "WAN"), {})
    line = wan.get("wan_provider_capabilities") or {}   # the ISP speeds entered in UniFi, in kbit/s
    for field, key in (("download_mbps", "download_kilobits_per_second"), ("upload_mbps", "upload_kilobits_per_second")):
        if line.get(key):
            found[field] = line[key] / 1000
    if wan.get("wan_type") == "static" and wan.get("wan_ip") and wan.get("wan_netmask"):
        try:
            net = ipaddress.ip_network(f"{wan['wan_ip']}/{wan['wan_netmask']}", strict=False)
        except ValueError:
            net = None
        if net and net.is_global:   # a private WAN address means another router is in front: not public
            found["public_subnet"] = str(net)
    return found


# ---------------------------------------------------------------- collect: what IPMaze should hold
def collect(u, cfg, foreign):
    """Build the wanted state from UniFi. foreign = names/IPs already held by rows this tool doesn't own."""
    nets_raw, users, sta = u.get("/rest/networkconf"), u.get("/rest/user"), u.get("/stat/sta")
    devices = u.get("/stat/device") if cfg["include_appliances"] else []
    health = u.get("/stat/health")
    wan = next((h for h in health if h.get("subsystem") == "wan"), {})
    now = time.time()

    networks, default_gw, first_gw = {}, None, None
    for n in nets_raw:
        if n.get("purpose") == "wan" or not n.get("ip_subnet") or n.get("enabled") is False \
                or n.get("name") in cfg["skip_networks"]:
            continue
        gw = n["ip_subnet"].split("/")[0]
        dhcp = bool(n.get("dhcpd_enabled"))
        networks["unifi:" + n["_id"]] = dict(
            subnet=str(ipaddress.ip_network(n["ip_subnet"], strict=False)), gateway=gw,
            vlan=n.get("vlan") if n.get("vlan_enabled") else None,
            dhcp_start=n.get("dhcpd_start") if dhcp else None, dhcp_end=n.get("dhcpd_stop") if dhcp else None,
            dhcp_dns=[x for x in (n.get("dhcpd_dns_1"), n.get("dhcpd_dns_2")) if x] or None,
            description=f"UniFi network '{n.get('name')}' ({n.get('purpose')})")
        if n.get("attr_hidden_id") == "LAN":
            default_gw = gw               # UniFi's built-in Default network: the gateway's LAN address
        elif default_gw is None and n.get("purpose") == "corporate":
            first_gw = first_gw or gw

    default_gw = default_gw or first_gw

    def net_for(ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        return next((k for k, n in networks.items() if a in ipaddress.ip_network(n["subnet"])), None)

    gateways = {n["gateway"] for n in networks.values()}
    online = {mac(c["mac"]): c for c in sta if c.get("mac")}
    known = {mac(x["mac"]): x for x in users if x.get("mac")}
    live_ip = {m: c.get("ip") for m, c in online.items() if c.get("ip")}
    resv = {m: x for m, x in known.items() if x.get("use_fixedip") and x.get("fixed_ip")}
    dev_macs = {mac(d.get("mac")) for d in devices}
    skip = tuple(p.lower() for p in cfg["skip_mac_prefixes"])
    virt = tuple(p.lower() for p in cfg["virtual_mac_prefixes"])

    def role_for(name, default="other"):
        for rx, r in cfg["role_by_name"].items():
            if r in ROLES and re.search(rx, name, re.I):
                return r
        return default

    def clean(name, fallback):
        n = re.sub(r"\s*\(.*\)$", "", (name or "").strip())
        n = re.sub(r"[^A-Za-z0-9._-]+", "-", n).strip("-.")
        return (n or fallback)[:56]

    hosts, claimed_ips, used_macs = {}, set(), set()

    def add_host(key, hostname, ip, m, labels, description, role, kind="physical", ip_is_current=True):
        # same MAC, or same address when the address is certain (fixed, or a lease in use right now)
        mine = foreign["macs"].get(m) or (foreign["ips"].get(ip) if ip_is_current else None)
        if mine:   # a person already keeps this device in IPMaze: theirs wins
            note(f"{hostname}: already in IPMaze as '{mine}' (not made by this tool); skipped")
            return
        net = net_for(ip) if ip else None
        if ip and not net:   # on a skipped (or unknown) network: leave the device out
            note(f"{hostname}: {ip} is in no synced network; skipped")
            return
        if ip and (ip in claimed_ips or ip in gateways or ip in foreign["ips"]):
            note(f"{hostname}: {ip} is held by another host (or is a gateway); recorded without an address")
            ip, net = None, None
        hosts[key] = dict(hostname=hostname, kind=kind, role=role, labels=set(labels), description=description,
                          ifaces=[dict(ip=ip, mac=m, addressing="static" if ip else "none", net=net)])
        if ip:
            claimed_ips.add(ip)
        if m:
            used_macs.add(m)

    # 1. static hosts from the config (IP set on the device itself)
    for ip, s in cfg["static_hosts"].items():
        m = next((mm for mm, li in live_ip.items() if li == ip), None) or \
            next((mm for mm, r in resv.items() if r["fixed_ip"] == ip), None)
        labels = {"static"} | ({"unifi-reservation"} if m in resv else set())
        add_host("static:" + ip, clean(s.get("hostname"), "host-" + ip.replace(".", "-")), ip, m, labels,
                 s.get("description"), s.get("role") if s.get("role") in ROLES else "other",
                 "virtual" if s.get("kind") == "virtual" else "physical")

    # 2. DHCP reservations (UniFi fixed IPs)
    if cfg["include_reservations"]:
        for m, r in sorted(resv.items()):
            if m in used_macs or m.startswith(skip) or m in dev_macs:
                continue
            ip = r["fixed_ip"]
            name = clean(r.get("name") or r.get("hostname"), "host-" + ip.replace(".", "-"))
            labels = {"unifi-reservation"}
            if r.get("last_seen") and now - r["last_seen"] > 365 * 86400:
                labels.add("not-seen-1y")
            add_host("res:" + m, name, ip, m, labels, "UniFi DHCP reservation",
                     role_for(name, "server" if m.startswith(virt) else "other"),
                     "virtual" if m.startswith(virt) else "physical")

    # 3. DHCP clients, wired + WiFi, newest first (the device holding a dynamic IP now gets it)
    days = cfg["dhcp_client_days"] or 0
    cands = []
    for m in (set(online) | set(known)) if days > 0 else ():
        c, k = online.get(m, {}), known.get(m, {})
        seen = c.get("last_seen") or k.get("last_seen") or 0
        if (not c and seen < now - days * 86400) or m in used_macs or m in dev_macs or m.startswith(skip):
            continue
        cands.append((bool(c), seen, m, c, k))
    for _, _, m, c, k in sorted(cands, reverse=True):
        wired = c.get("is_wired") if c else k.get("is_wired", False)
        kind = "wired" if wired else "wifi"
        name = clean(k.get("name") or c.get("name") or k.get("hostname") or c.get("hostname"),
                     kind + "-" + m.replace(":", "")[-6:])
        labels = {"dhcp-client", kind}
        if int(m[:2], 16) & 2:
            labels.add("private-mac")   # randomized (locally administered) MAC
        netname = c.get("network") or k.get("last_connection_network_name") or "?"
        add_host(f"{kind}:{m}", name, c.get("ip") or k.get("last_ip"), m, labels,
                 f"{'WiFi' if kind == 'wifi' else 'Wired'} DHCP client on {netname} (dynamic address, as UniFi saw it)",
                 role_for(name), "virtual" if m.startswith(virt) else "physical", ip_is_current=bool(c.get("ip")))

    # IPMaze host names are unique per workspace (case-insensitive), including hosts this tool doesn't own
    seen = {n.lower() for n in foreign["names"]}
    for key in sorted(hosts, key=lambda k: (k.split(":")[0] != "static", k.split(":")[0] != "res", k)):
        h, base = hosts[key], hosts[key]["hostname"]
        ip = h["ifaces"][0]["ip"]
        tail = key.split(":", 1)[1]
        suffix = ip.split(".")[-1] if key.startswith("static:") else tail.replace(":", "")[-4:]
        name, i = base, 2
        while name.lower() in seen:
            name = f"{base}-{suffix}" if i == 2 else f"{base}-{suffix}-{i}"
            i += 1
        h["hostname"] = name
        seen.add(name.lower())

    # appliances: gateways, switches, APs; their ports; uplink cables; which client is on which switch port
    appliances, port_clients = {}, {}
    for c in sta:
        if c.get("is_wired") and mac(c.get("sw_mac")) in dev_macs and c.get("sw_port") is not None:
            port_clients.setdefault((mac(c["sw_mac"]), c["sw_port"]), []).append(mac(c["mac"]))
    for d in devices:
        kind = DEVICE_KIND.get(d.get("type"))
        if not kind:
            continue
        up = d.get("uplink") or {}
        ports = []
        for p in d.get("port_table") or []:
            if p.get("port_idx") is None:
                continue
            label = p.get("name") or ""
            media = MEDIA.get(p.get("media"))
            ports.append(dict(number=p["port_idx"], label=None if re.fullmatch(r"(Port|SFP\+?|SFP28) \d+", label) else label or None,
                              speed=SPEEDS.get(p.get("speed")) if p.get("up") else None, media=media,
                              poe=bool(p.get("port_poe")) and media == "RJ45",
                              role="uplink" if p.get("is_uplink") else "access"))
        if kind == "ap":   # an AP's port table is often empty: one uplink port stands in for it
            ports = [dict(number=0, label="uplink", speed=SPEEDS.get(up.get("speed")), media="RJ45", poe=False, role="uplink")]
        ip = d.get("ip") if kind != "router" else (cfg["router_ip"] or default_gw)
        appliances[mac(d["mac"])] = dict(
            kind=kind, name=d.get("name") or d.get("model") or d["mac"], model=d.get("model"), ip=ip,
            net=net_for(ip) if ip else None, ports=ports,
            uplink=(mac(up.get("uplink_mac")), up.get("uplink_remote_port"), 0 if kind == "ap" else up.get("port_idx")),
            wan_port=up.get("port_idx") if kind == "router" else None)

    site = dict(public_ip=wan.get("wan_ip"), isp=wan.get("isp_name"), details=site_details(u, nets_raw))
    return networks, hosts, appliances, port_clients, site


# ---------------------------------------------------------------- apply
class Sync:
    def __init__(self, ipm, cfg, force):
        self.ipm, self.cfg, self.force, self.src = ipm, cfg, force, cfg["external_source"]
        self.changes = 0

    def log(self, *a):
        self.changes += 1
        print(*a)

    def run(self, unifi):
        ipm, src = self.ipm, self.src
        q = "?external_source=" + urllib.parse.quote(src)
        have_h = {h["external_id"]: h for h in ipm.get("/api/hosts" + q)}
        have_n = {n["external_id"]: n for n in ipm.get("/api/networks" + q)}
        have_a = {a["external_id"]: a for a in ipm.get("/api/appliances" + q)} if self.cfg["include_appliances"] else {}
        all_hosts = ipm.get("/api/hosts")
        ours = {h["id"] for h in have_h.values()}
        ifaces = ipm.get("/api/interfaces")
        name_of = {h["id"]: h["hostname"] for h in all_hosts if h["id"] not in ours}
        theirs = [i for i in ifaces if i["host_id"] in name_of]
        foreign = dict(names=set(name_of.values()),
                       ips={i["ip"]: name_of[i["host_id"]] for i in theirs if i.get("ip")},
                       macs={mac(i["mac"]): name_of[i["host_id"]] for i in theirs if i.get("mac")})

        networks, hosts, appliances, port_clients, site = collect(unifi, self.cfg, foreign)
        print(f"UniFi: {len(networks)} networks, {len(hosts)} hosts, {len(appliances)} appliances")

        gone_h = [h for k, h in have_h.items() if k not in hosts]
        gone_n = [n for k, n in have_n.items() if k not in networks]
        gone_a = [a for k, a in have_a.items() if k not in appliances]
        total = len(have_h) + len(have_n) + len(have_a)
        frac = self.cfg["max_delete_fraction"]
        if total and (len(gone_h) + len(gone_n) + len(gone_a)) / total > frac and not self.force:
            raise SystemExit(f"refusing to delete {len(gone_h)} hosts, {len(gone_n)} networks, {len(gone_a)} appliances "
                             f"(more than {frac:.0%} of what this tool owns); check UniFi, or run with --force")

        site_id = self.site(site)
        label_id = self.labels(hosts)
        net_id = self.networks(networks, have_n, site_id)
        for h in gone_h:   # first, so a renamed host can take over a freed name
            self.log("host -", h["hostname"])
            ipm.write("DELETE", f"/api/hosts/{h['id']}")
        host_id = self.hosts(hosts, have_h, ifaces, label_id, net_id)
        if self.cfg["include_appliances"]:
            self.appliances(appliances, have_a, port_clients, site, site_id, net_id, hosts, host_id)
            for a in gone_a:
                self.log("appliance -", a["name"])
                ipm.write("DELETE", f"/api/appliances/{a['id']}")
        for n in gone_n:   # last: interfaces on it are gone or moved by now
            self.log("network -", n["subnet"])
            ipm.write("DELETE", f"/api/networks/{n['id']}")

    def site(self, s):
        name = self.cfg["site_name"]
        cur = next((x for x in self.ipm.get("/api/sites") if x["name"] == name), None)
        if not cur:
            self.log("site +", name)
            cur = self.ipm.write("POST", "/api/sites", {"name": name, "cloud": False, "description": "UniFi site (unifi-ipmaze-sync)"})
            cur = cur or {}   # a dry run: nothing was created
        self.site_properties(name, cur, s["details"])
        if not cur.get("id"):
            return None
        if s["public_ip"] and cur.get("current_public_ip") != s["public_ip"]:
            self.log("site public ip", name, s["public_ip"])
            self.ipm.write("PUT", f"/api/sites/{cur['id']}/public-ip", {"public_ip": s["public_ip"]})
        return cur["id"]

    def site_properties(self, name, cur, found):
        """Values from the config are applied; values from UniFi only fill what is empty, so that a
        correction made in IPMaze stays."""
        own = {k: v for k, v in self.cfg["site"].items() if k in SITE_FIELDS and v is not None}
        unknown = sorted(set(self.cfg["site"]) - set(SITE_FIELDS))
        if unknown:
            print(f"note: unknown \"site\" settings ignored: {', '.join(unknown)}")
        if cur.get("latitude") is None and "latitude" not in found and "latitude" not in own:
            print("note: UniFi did not report the console's location; set \"site\" latitude/longitude in the config")
        changes = {k: v for k, v in own.items() if cur.get(k) != v}
        empty = {k for k in SITE_FIELDS if cur.get(k) in (None, "") and k not in own}
        # a position is a pair: never pair one of UniFi's coordinates with one of somebody else's
        if not {"latitude", "longitude"} <= empty:
            empty -= {"latitude", "longitude"}
        changes.update((k, v) for k, v in found.items() if k in empty)
        if changes:
            self.log("site ~", name, ", ".join(f"{k}={v}" for k, v in sorted(changes.items())))
            if cur.get("id"):
                self.ipm.write("PUT", f"/api/sites/{cur['id']}", changes)

    def labels(self, hosts):
        have = {l["name"]: l["id"] for l in self.ipm.get("/api/labels")}
        for name in sorted(set().union(*(h["labels"] for h in hosts.values())) if hosts else ()):
            if name not in have:
                self.log("label +", name)
                r = self.ipm.write("POST", "/api/labels", {"name": name, "description": "set by unifi-ipmaze-sync"})
                have[name] = r["id"] if r else None
        return have

    def networks(self, networks, have, site_id):
        ids = {}
        for k, n in networks.items():
            body = {"kind": "site", "site_id": site_id, "external_source": self.src, "external_id": k,
                    **{f: n[f] for f in ("subnet", "description", "gateway", "dhcp_start", "dhcp_end", "dhcp_dns", "vlan")}}
            cur = have.get(k)
            if not cur:
                self.log("network +", n["subnet"], n["description"])
                r = self.ipm.write("POST", "/api/networks", body)
                ids[k] = r["id"] if r else None
            else:
                ids[k] = cur["id"]
                if any(not same(cur.get(f), body[f]) for f in ("subnet", "description", "gateway", "dhcp_start",
                                                              "dhcp_end", "dhcp_dns", "vlan", "site_id")):
                    self.log("network ~", n["subnet"])
                    self.ipm.write("PUT", f"/api/networks/{cur['id']}", body)
        return ids

    def hosts(self, hosts, have, ifaces, label_id, net_id):
        ipm, ids, by_host, creates = self.ipm, {}, {}, []
        ours_labels = {label_id.get(n) for n in OUR_LABELS} - {None}
        for i in ifaces:
            by_host.setdefault(i["host_id"], []).append(i)
        for k in sorted(hosts):
            h, cur = hosts[k], have.get(k)
            mine = {label_id[n] for n in h["labels"] if label_id.get(n)}
            keep = set(cur.get("label_ids") or []) - ours_labels if cur else set()   # labels a person added stay
            body = {"hostname": h["hostname"], "kind": h["kind"], "role": h["role"], "description": h["description"],
                    "label_ids": sorted(mine | keep), "external_source": self.src, "external_id": k}
            if not cur:
                self.log("host +", h["hostname"], h["ifaces"][0]["ip"] or "")
                r = ipm.write("POST", "/api/hosts", body)
                hid = ids[k] = r["id"] if r else None
            else:
                hid = ids[k] = cur["id"]
                if any(not same(cur.get(f), body[f]) for f in ("hostname", "kind", "role", "description")) \
                        or sorted(cur.get("label_ids") or []) != body["label_ids"]:
                    self.log("host ~", h["hostname"])
                    ipm.write("PUT", f"/api/hosts/{hid}", body)
            want = sorted((i["ip"], i["mac"], i["addressing"], net_id.get(i["net"]) if i["net"] else None) for i in h["ifaces"])
            got = sorted((i.get("ip"), mac(i.get("mac")), i.get("addressing"), i.get("network_id")) for i in by_host.get(hid, []))
            if hid is None or want != got:
                if cur:
                    self.log("interfaces ~", h["hostname"], [w[0] for w in want])
                for i in by_host.get(hid, []):
                    ipm.write("DELETE", f"/api/interfaces/{i['id']}")
                creates.append((h["hostname"], hid, want))
        for name, hid, want in creates:   # after every delete, so a lease IP that moved between hosts can't collide
            for ip, m, addressing, nid in want:
                body = {"host_id": hid, "ip": ip, "mac": m, "addressing": addressing, "network_id": nid}
                try:
                    ipm.write("POST", "/api/interfaces", body)
                except ApiError as e:
                    if e.status != 409:
                        raise
                    print(f"note: {name}: {ip} refused ({e.body[:120]}); recorded without it")
                    ipm.write("POST", "/api/interfaces", {**body, "ip": None, "addressing": "none", "network_id": None})
        return ids

    def appliances(self, apps, have, port_clients, site, site_id, net_id, hosts, host_id):
        ipm, app_id, port_id, port_app = self.ipm, {}, {}, {}
        for m, a in apps.items():
            body = {"kind": a["kind"], "name": a["name"], "model": a["model"], "description": f"UniFi {a['model']}",
                    "management_ip": a["ip"] if a["net"] else None, "management_mac": m,
                    "management_network_id": net_id.get(a["net"]) if a["net"] else None,
                    "managed": True, "site_id": site_id, "external_source": self.src, "external_id": m}
            cur = have.get(m)
            if not cur:
                self.log("appliance +", a["name"])
                cur = ipm.write("POST", "/api/appliances", body)
            elif any(not same(cur.get(f), body[f]) for f in ("kind", "name", "model", "description", "management_ip",
                                                             "management_network_id", "site_id")) \
                    or mac(cur.get("management_mac")) != m:
                self.log("appliance ~", a["name"])
                ipm.write("PUT", f"/api/appliances/{cur['id']}", body)
            if not cur:
                continue   # dry run: a new appliance has no id to hang ports on
            aid = app_id[m] = cur["id"]
            hp = {p["number"]: p for p in ipm.get(f"/api/appliances/{aid}/ports")}
            for p in a["ports"]:
                pb = {**p, "role": "wan" if a["wan_port"] == p["number"] else p["role"]}
                c = hp.pop(p["number"], None)
                if not c:
                    self.log("port +", a["name"], p["number"])
                    c = ipm.write("POST", f"/api/appliances/{aid}/ports", pb)
                elif any(not same(c.get(f), pb[f]) for f in ("label", "speed", "media", "poe", "role")):
                    self.log("port ~", a["name"], p["number"])
                    ipm.write("PUT", f"/api/appliances/{aid}/ports/{c['id']}", {**pb, "printed_number": c.get("printed_number")})
                if c:
                    port_id[(m, p["number"])] = c["id"]
                    port_app[c["id"]] = aid
            for c in hp.values():
                self.log("port -", a["name"], c["number"])
                ipm.write("DELETE", f"/api/appliances/{aid}/ports/{c['id']}")
            if a["wan_port"] is not None and (m, a["wan_port"]) in port_id:
                w = self.cfg["wan"]
                ipm.write("PUT", f"/api/appliances/{aid}/ports/{port_id[(m, a['wan_port'])]}/uplink",
                          {"kind": w.get("kind", "other"), "role": "primary", "carrier": w.get("carrier") or site["isp"],
                           "public_address": site["public_ip"], "download_mbps": w.get("download_mbps"),
                           "upload_mbps": w.get("upload_mbps")})

        # cables. Wanted: device uplinks (port to port) and access port -> the physical host whose MAC is seen there
        ifaces = ipm.get("/api/interfaces")
        our_hids = {hid for hid in host_id.values() if hid}
        phys = {hid for k, hid in host_id.items() if hid and hosts[k]["kind"] == "physical"}
        our_ifaces = {i["id"] for i in ifaces if i["host_id"] in our_hids}
        by_mac = {}
        for i in ifaces:
            if i.get("mac") and i["host_id"] in phys:
                by_mac.setdefault(mac(i["mac"]), []).append(i)
        ours = set(port_id.values())
        existing = {}
        for l in ipm.get("/api/appliance-links"):
            if l["port_id"] in ours or l.get("peer_port_id") in ours:
                peer = l.get("peer_port_id") or l.get("peer_interface_id")
                existing[link_key(l["port_id"], peer, bool(l.get("peer_port_id")))] = l
        busy = {x for l in existing.values() for x in (l["port_id"], l.get("peer_port_id"), l.get("peer_interface_id")) if x}
        want = {}
        for m, a in apps.items():
            um, uport, myport = a["uplink"]
            p1, p2 = port_id.get((m, myport)), port_id.get((um, uport))
            if p1 and p2:
                want[link_key(p1, p2, True)] = (p1, p2, True)
        taken = {x for (p1, p2, _) in want.values() for x in (p1, p2)}
        for (sw, num), macs in sorted(port_clients.items()):
            pid = port_id.get((sw, num))
            if not pid or pid in taken:
                continue
            hit = next((i for mm in macs for i in by_mac.get(mm, [])), None)
            if hit:
                want[link_key(pid, hit["id"], False)] = (pid, hit["id"], False)
                taken.add(pid)
        where = {pid: f"{apps[m]['name']} port {n}" for (m, n), pid in port_id.items()}
        for key, l in existing.items():
            peer = l.get("peer_port_id") or l.get("peer_interface_id")
            if key not in want and (peer in ours or peer in our_ifaces):   # cables a person drew to their own hosts stay
                p = l["port_id"] if l["port_id"] in port_app else peer
                self.log("cable -", where.get(p, p))
                ipm.write("DELETE", f"/api/appliances/{port_app[p]}/ports/{p}/link")
                busy -= {l["port_id"], peer}
        for key, (pid, peer, is_port) in want.items():
            if key in existing or pid in busy or peer in busy:
                continue
            self.log("cable +", where[pid], "->", where.get(peer) if is_port else
                     next((h["hostname"] for k, h in hosts.items() for i in ifaces if i["id"] == peer and host_id.get(k) == i["host_id"]), "host"))
            ipm.write("POST", f"/api/appliances/{port_app[pid]}/ports/{pid}/link",
                      {"peer_port_id": peer} if is_port else {"peer_interface_id": peer})


def link_key(a, b, is_port):
    return frozenset((a, b)) if is_port else (a, b)   # a port-to-port cable is the same either way round


def same(a, b):
    if isinstance(a, str) and isinstance(b, str) and re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", a, re.I):
        return a.lower() == b.lower()
    return (a or None) == (b or None)


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="Mirror a UniFi Network site into IPMaze.",
                                 epilog="Secrets come from the environment (UNIFI_PASSWORD, IPMAZE_TOKEN) or files named "
                                        "in UNIFI_PASSWORD_FILE / IPMAZE_TOKEN_FILE, never from the command line.")
    ap.add_argument("-c", "--config", help="JSON config file (see config.example.json)")
    ap.add_argument("-n", "--dry-run", action="store_true", help="show what would change, write nothing")
    ap.add_argument("-v", "--verbose", action="store_true", help="print a note for every host skipped or left without an address")
    ap.add_argument("--force", action="store_true", help="apply even if it deletes more than max_delete_fraction")
    ap.add_argument("--unifi-url", default=os.environ.get("UNIFI_URL"), help="e.g. https://192.168.1.1 or https://controller:8443 (env UNIFI_URL)")
    ap.add_argument("--unifi-site", default=os.environ.get("UNIFI_SITE", "default"), help="UniFi site id (default: default)")
    ap.add_argument("--unifi-ca", default=os.environ.get("UNIFI_CA"), help="CA bundle for the UniFi certificate")
    ap.add_argument("--unifi-insecure", action="store_true", default=os.environ.get("UNIFI_INSECURE") == "1",
                    help="don't verify the UniFi certificate (the consoles' self-signed default)")
    ap.add_argument("--ipmaze-url", default=os.environ.get("IPMAZE_URL"), help="e.g. https://ipmaze.example.lan (env IPMAZE_URL)")
    ap.add_argument("--ipmaze-ca", default=os.environ.get("IPMAZE_CA"), help="CA bundle for the IPMaze certificate")
    ap.add_argument("--ipmaze-insecure", action="store_true", default=os.environ.get("IPMAZE_INSECURE") == "1")
    ap.add_argument("--session-dir", default=os.environ.get("UNIFI_SESSION_DIR") or os.path.join(
                        os.environ.get("CACHE_DIRECTORY") or os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"),
                        "unifi-ipmaze-sync"), help="where the UniFi session is kept between runs (mode 700)")
    ap.add_argument("--tenant-id", default=os.environ.get("IPMAZE_TENANT_ID"), help="shared workspace id (personal token only)")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args()
    global VERBOSE
    VERBOSE = args.verbose

    cfg = dict(DEFAULTS)
    if args.config:
        with open(args.config) as f:
            cfg.update({k: v for k, v in json.load(f).items() if not k.startswith("_")})
    missing = [n for n, v in (("UNIFI_URL", args.unifi_url), ("IPMAZE_URL", args.ipmaze_url),
                              ("UNIFI_USERNAME", os.environ.get("UNIFI_USERNAME")), ("UNIFI_PASSWORD", secret("UNIFI_PASSWORD")),
                              ("IPMAZE_TOKEN", secret("IPMAZE_TOKEN"))) if not v]
    if missing:
        ap.error("missing: " + ", ".join(missing))

    unifi = UniFi(args.unifi_url, args.unifi_site, os.environ["UNIFI_USERNAME"], secret("UNIFI_PASSWORD"),
                  tls_context(args.unifi_ca, args.unifi_insecure), args.session_dir)
    ipm = IPMaze(args.ipmaze_url, secret("IPMAZE_TOKEN"), args.tenant_id, tls_context(args.ipmaze_ca, args.ipmaze_insecure),
                 args.dry_run)
    s = Sync(ipm, cfg, args.force)
    try:
        s.run(unifi)
    except ApiError as e:
        raise SystemExit(f"error: {e}") from None
    if NOTES and not args.verbose:
        print(f"{len(NOTES)} notes (hosts skipped or without an address): run with -v to see them")
    print(f"{'would change' if args.dry_run else 'changed'}: {s.changes}")


if __name__ == "__main__":
    main()
