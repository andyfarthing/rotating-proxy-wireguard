# multi-openvpn-proxy

An HTTP/HTTPS proxy that routes outbound connections through a pool of OpenVPN tunnels. Each request or CONNECT tunnel leases an exclusive interface for its lifetime. Interfaces are selected round-robin; when none are available, clients wait up to the configured lease timeout before receiving a 503.

## How it works

The container starts one OpenVPN client per `.ovpn` profile, with a separate `tun` interface and local management socket. OpenVPN's route changes are disabled so that the VPN clients themselves continue to use the container's normal network. The proxy uses `SO_BINDTODEVICE` and per-interface policy routing to send each leased connection, including its DNS queries, through the assigned interface. Only connected tunnels are offered for new leases; a reconnecting tunnel returns to the pool after the next state refresh.

## Requirements and configuration

- Docker with `NET_ADMIN` and access to `/dev/net/tun` on the Docker host.
- One or more OpenVPN **client** profiles from your VPN provider. Existing WireGuard configs cannot be converted automatically: obtain OpenVPN profiles and credentials from the provider.
- Put `.ovpn` files in `configs/`; each creates one tunnel. See [the example](configs/example-client.ovpn.example).
- Include any referenced CA, certificate, key, and credential files in `configs/`, or use inline certificates supplied in the profile. Relative paths resolve from `/etc/openvpn/configs`. Interactive prompts cannot be answered.
- Profiles must use TUN, provide an IPv4 tunnel address, and run in the foreground. Do not configure `daemon`, management options, custom device names, route scripts, or options that require interactive input. The application manages the interface name, management socket and routes. Trust profiles before using them: OpenVPN profiles can reference scripts and sensitive files.
- The proxy's DNS resolver uses `1.1.1.1` through the selected tunnel. Your VPN provider must permit that DNS traffic.

Profiles and credentials are mounted read-only and excluded from the Docker build context. Keep them private and out of version control; everything under `configs/` is ignored by Git except example files ending in `.example`.

### Username and password for each tunnel

Leave the downloaded `.ovpn` profiles unchanged. The app automatically pairs each profile with a credentials file having the same name and an `.auth` extension:

1. Put your provider's profile at `configs/Windscribe-London-1984.ovpn`.
2. Create `configs/Windscribe-London-1984.auth` with exactly two lines: the OpenVPN username on the first line and the OpenVPN password on the second. Use the credentials supplied for OpenVPN by your provider; they may differ from your website login. Do not include labels or quotes.
3. Restrict access to the credentials file, for example with `chmod 600 configs/Windscribe-London-1984.auth`. The container must still be able to read it. Start or restart the container after changing profiles or credentials.

The app supplies the matching `.auth` file to OpenVPN at startup without modifying the profile. When present, it overrides any `auth-user-pass` setting in that profile. If there is no matching `.auth` file, the profile's own authentication settings are left unchanged; profiles requiring an interactive username or password cannot connect unattended.

For 10 tunnels, put all 10 `.ovpn` files in `configs/` and create a matching `.auth` file for each. If they use the same credentials, each `.auth` file can contain the same username and password. Whether simultaneous connections are allowed depends on your VPN provider and account. Do not give credentials files an `.ovpn` extension, since every `.ovpn` file is treated as a tunnel profile.

## Usage

```sh
docker compose up --build
```

Configure clients to use `http://localhost:8080` as their HTTP proxy. The status UI at `http://localhost:8088` shows lease state, OpenVPN endpoint, connection time and TUN traffic counters. The endpoint country is looked up using ipinfo.io and cached for the container lifetime. Set `WEB_UI_PORT=0` to disable the UI.

The proxy and UI do not provide authentication. Restrict access to trusted clients, for example by binding published ports to localhost or placing an authenticated proxy in front of them.

## Environment variables

Durations accept seconds as a number or a Go duration such as `500ms`.

| Variable | Default | Description |
| --- | --- | --- |
| `PROXY_PORT` | `8080` | Proxy listening port |
| `WEB_UI_PORT` | `8088` | UI listening port; `0` disables it |
| `LEASE_TIMEOUT` | `30` | Maximum wait for a free connected tunnel |
| `DIAL_TIMEOUT` | `30` | Upstream connection timeout |
| `STATS_INTERVAL` | `5` | Interval for OpenVPN state and interface counter refresh; Compose overrides this to `1` |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` |
| `CONFIG_DIR` | `/etc/openvpn/configs` | Directory containing OpenVPN profiles and referenced files |
| `MANIFEST_PATH` | `/run/openvpn-proxy/manifest.json` | Manifest path; management sockets are created in the same directory |

The `/api/status` endpoint retains the tunnel lease and traffic fields. It reports `disconnected` when a tunnel is not connected, and `connected_at` rather than WireGuard's `latest_handshake`: OpenVPN does not expose an equivalent periodic handshake timestamp.

## Tests

Run unit tests with `cd proxy && go test ./...`. Integration tests require a running container with working OpenVPN profiles and network access:

```sh
python -m pytest tests/ -v
```

See `tests/requirements.txt` for Python dependencies.

To test startup credential pairing with mocked VPN processes in an isolated container:

```sh
docker build -t openvpn-proxy-test .
docker run --rm --network none --entrypoint /bin/sh \
  -v "$(pwd)/tests/test_entrypoint.sh:/test-entrypoint.sh:ro" \
  openvpn-proxy-test /test-entrypoint.sh
```
