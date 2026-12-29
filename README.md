# hbot

`hbot` is a small interactive Go tool for managing a personal `sing-box` server.

It is intentionally narrow:

- first-run setup for `sing-box`
- initialize `/etc/sing-box/config.json`
- enable/start the `sing-box` service when a service manager exists
- fallback to hbot-managed background mode when `systemctl` is unavailable
- try to enable BBR; failures are warnings
- add Shadowsocks and VLESS TCP Reality inbounds
- add HTTP exit outbounds
- route selected inbound nodes through selected exits
- share one port between clients with separate credentials and exits
- export Clash `proxies` config
- show status, start, restart, and stop `sing-box`

The config format targets current `sing-box` 1.13.x.

Alpine 3.23+ is supported.

## Build

```bash
go build -buildvcs=false -o hbot .
```

Build Linux/Ubuntu binaries from Windows:

```bat
build-linux.bat
```

It creates both `hbot-linux-amd64` and `hbot-linux-arm64`.

GitHub Actions: **Actions → Build Linux → Run workflow**. Pushes to `master` or `main` and `v*` tags also trigger the build.

## Publish

After both builds succeed, GitHub Actions publishes these two uncompressed binaries to **Releases**:

```text
hbot-linux-amd64
hbot-linux-arm64
```

Branch builds on `master` and `main` increment the patch number (for example, `v0.0.03` → `v0.0.04`). A `v*` tag build uses that tag. Re-running an already published commit does not overwrite its release. The installer uses the latest release by default.

The installer script stays in the Git repository. Use jsDelivr first because `raw.githubusercontent.com` can return `429 Too Many Requests` on shared NAT IPs.

Install latest release:

```bash
curl -fsSL https://cdn.jsdelivr.net/gh/ranhongfeixue/hbot@master/install-hbot.sh | sh
```

or:

```bash
wget -O - https://cdn.jsdelivr.net/gh/ranhongfeixue/hbot@master/install-hbot.sh | sh
```

Pin a specific release tag if needed:

```bash
wget -O - https://cdn.jsdelivr.net/gh/ranhongfeixue/hbot@master/install-hbot.sh | HBOT_BASE_URL=https://github.com/ranhongfeixue/hbot/releases/download/v1.0.0 sh
```

Raw GitHub fallback:

```bash
wget -O - https://raw.githubusercontent.com/ranhongfeixue/hbot/master/install-hbot.sh | sh
```

The installer downloads the right binary for `amd64` or `arm64`, installs it as `hbot` under a global `PATH` directory, and makes it executable. It prefers `/usr/local/bin`; if that is not in `PATH`, it uses `/usr/bin`.

Copy the binary to the server:

```bash
sudo install -m 0755 hbot-linux-amd64 /usr/local/bin/hbot
```

Use `hbot-linux-arm64` instead for ARM64 Ubuntu.

## Run

Run the tool without commands:

```bash
sudo hbot
```

On first run it checks whether `sing-box` exists. If missing, it asks whether to download and install `sing-box` 1.13.14 using the official installer.

It then initializes the server config if needed:

- asks for your server domain/IP
- creates `/etc/hbot/state.json`
- creates `/etc/sing-box/config.json` if missing
- tries to enable `sing-box` at boot when a supported boot manager exists
- starts `sing-box`
- tries to enable BBR

After setup, it opens the function menu:

```text
1) add
2) export
3) status
4) add exit
5) rules
6) restart
7) start
8) stop
9) test
10) remove
11) dns
12) add client (share port)
0) exit
```

Command mode is intentionally disabled. Use `sudo hbot`, not `hbot add` or `hbot restart`.

If OpenRC has a service for sing-box, hbot uses `rc-service`. If no supported service manager is available, hbot starts sing-box itself in the background:

- pid: `/etc/hbot/sing-box.pid`
- log: `/etc/hbot/sing-box.log`

This is useful for minimal Ubuntu/container-style environments where commands like `systemctl`, `apt`, `nano`, or `vim` are not available.

## Add

Choose `add`, then select:

- `ss`
- `vless-reality`

Name rules:

- required
- must start with an English letter
- may contain only English letters, numbers, `_`, and `-`

Shadowsocks defaults:

- method: `aes-256-gcm`
- network: TCP + UDP
- password: generated automatically

VLESS Reality defaults:

- SNI: `www.nvidia.com`
- UUID: generated automatically
- Reality private/public key pair: generated automatically
- short id: 8 random hex characters
- fingerprint: `chrome`

After a profile is added, hbot checks the generated sing-box config and restarts sing-box so the new inbound takes effect immediately.

## Share a port between clients

For example, to have two clients use port `11001` but different HTTP exits:

1. Add both HTTP exits with `4) add exit`.
2. Use `1) add` to create `Alice` on `11001` (or use an existing profile). Use `5) rules` to assign Alice to the first exit.
3. Choose `12) add client (share port)`, select the listener on `11001`, enter `Bob`, and select the second exit. Alternatively, enter an existing port in `1) add` with the same protocol and confirm sharing.
4. Use `2) export` to give each client its **own** profile. `3) status` and `9) test` show each client's route separately.

The first client keeps its credentials and route. Shared Shadowsocks (`aes-256-gcm`) clients use different passwords. Shared VLESS Reality clients use different UUIDs with the same listener, SNI and Reality settings. Two devices using the same credentials count as one client. Do not mix protocols on a port.

`5) rules` can reassign one client without changing the others. `10) remove` revokes the selected credentials and only deletes the listener when the last client is removed. Changes restart sing-box, briefly interrupting existing connections. Back up both `state.json` and `config.json` before downgrading: older hbot versions do not understand shared listeners.

## Status

Choose `status` to show:

- service state
- state and config paths
- initialized server
- profiles and their current exit
- configured outbounds
- inbound-to-exit rules

Profiles without an explicit rule use their own/direct server exit.

## Add Exit

Choose `add exit` to add an HTTP outbound.

The flow asks for:

- name
- HTTP server domain/IP
- port
- optional username and password

The generated sing-box outbound uses:

```json
{
  "type": "http",
  "tag": "http-proxy",
  "server": "proxy.example.com",
  "server_port": 8080
}
```

Adding an exit does not change any profile by itself.

## Rules

Choose `rules` to select which profiles should use an HTTP exit.

The flow asks for:

- exit: an HTTP exit, or `direct` to clear the rule
- profiles: all or selected numbers

hbot writes sing-box route rules in this shape:

```json
{
  "inbound": ["ss-tw"],
  "action": "route",
  "outbound": "http-proxy"
}
```

Only selected profiles get explicit rules. Profiles without rules keep the default direct/own exit.

For shared ports, hbot matches both `inbound` and `auth_user`. For example, two rules can share a listener:

```json
[
  {"inbound": ["ss-alice"], "auth_user": ["Alice"], "action": "route", "outbound": "http-one"},
  {"inbound": ["ss-alice"], "auth_user": ["Bob"], "action": "route", "outbound": "http-two"}
]
```

## Test Nodes

Choose `9) test` to check saved profiles and HTTP exits. This is read-only and requires `sing-box` in `PATH`.

1. TCP (5 seconds): profiles use `127.0.0.1`, falling back to `::1`, to avoid hairpin NAT. HTTP exits use their configured address.
2. HTTPS (25 seconds including startup, up to three clients at once): hbot runs a temporary sing-box client with the saved SS, VLESS Reality or HTTP exit settings. It uses an authenticated loopback listener and passes the configuration via stdin. The client never falls back to a direct outbound.
3. `PASS` requires an HTTPS 200 response containing an IP address from `api.ipify.org`. The service sees the egress IP. The reported duration includes the protocol and HTTPS exchanges, not client startup. A failed request does not by itself distinguish authentication, DNS, routing and test-site failures.

The configured rule and the observed IP are separate. Use `5) rules` to assign an exit; testing does not change routing. Public port forwarding, firewall access and latency from your Windows computer still need testing from that computer.

## DNS

On HTTPS failure, hbot also attempts an independent DNS lookup for the test hostname. Use `11) dns` to run the check separately. It supports the system resolver when there is no DNS section, or a single simple UDP/TLS DNS server specified by IP. It does not simulate custom DNS routing.

If the current lookup fails and `1.1.1.1:53` succeeds, hbot offers to switch to **unencrypted UDP**. The default answer is no. If confirmed, hbot backs up the config, preserves the DNS tag and unrelated settings, checks the config, then restarts sing-box. A failed check or restart triggers rollback. Working resolvers and complex configurations are left unchanged. Run `9) test` again to verify the full path.

## Remove Nodes

Choose `remove` to delete either profile/inbound nodes or HTTP exit nodes.

Removing a profile:

- deletes it from `/etc/hbot/state.json`
- removes only its user and routing rule if other clients share the port
- removes the inbound and its route references when no clients remain
- restarts sing-box

Removing an HTTP exit:

- removes the HTTP outbound
- removes route rules that point to the deleted exit
- restarts sing-box

## Export Clash

Choose `export`.

The export flow asks:

- which profiles to export: all or selected numbers

The Clash `server` field uses the domain/IP saved during first-run setup. The port comes from each saved profile.

Output goes to stdout as:

```yaml
proxies:
  - {name: "tw-iepl-1", server: "fde63gz6-1y61.apt-hcloud.com", port: 12046, type: "ss", cipher: "aes-256-gcm", password: "secret", udp: true}
  - {name: "neburst-jk-hk", type: "vless", server: "fde63gz6-1y61.apt-hcloud.com", port: 53790, uuid: "bdf18969-4589-4060-9627-82909a5505fe", cipher: "auto", tls: true, udp: false, network: "tcp", servername: "www.nvidia.com", "client-fingerprint": "chrome", "reality-opts": {"public-key": "SsN67VcBMJvXwp7lo9YjRxBRObbCW0J46Y_hBzU3ji0", "short-id": "9fa0"}}
```

## Random Values

All random values use Go `crypto/rand`.

- Shadowsocks password: 32 random bytes, base64url encoded. About 256 bits.
- VLESS UUID: UUID v4. About 122 random bits.
- Reality private key: generated X25519 key. The public key is derived from it and becomes the client `pbk`.
- Reality short id: 8 random hex characters. This is 32 bits, so there are 4,294,967,296 possible values.
- `spx`: 8 random bytes, base64url encoded, used as a generated path-like value in the share link.

For one personal server with a small number of profiles, collisions are effectively irrelevant.
