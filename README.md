# RTSP Streaming with Dahua P2P Protocol Implementation

This is a proof of concept implementation of RTSP over Dahua P2P protocol. It works with Dahua and derived cameras / NVRs.

## Motivation

The Dahua P2P protocol is utilized for remote access to Dahua devices. It is commonly used by Dahua apps such as [gDMSS Lite](https://play.google.com/store/apps/details?id=com.mm.android.direct.gdmssphoneLite) on Android or [SmartPSS](https://dahuawiki.com/SmartPSS), [KBiVMS](https://kbvisiongroup.com/support/download-center.html) on Windows.

In my specific scenario, I have a KBVision CCTV system. Although I can access the cameras using the KBiVMS client, I primarily use non-Windows platforms. Therefore, I wanted to explore alternative options for streaming the video using an RTSP client, which is more widely supported. As a result, I decided to experiment with reimplementing the Dahua P2P protocol.

## Files

- Rust implementation:
  - `src/*.rs` - Rust source files
  - `Cargo.toml` - Rust dependencies
- Python implementation:
  - `main.py` - Main script
  - `helpers.py` - Helper functions
  - `requirements.txt` - Python dependencies
- Others:
  - `dh-p2p.lua` - Wireshark dissector for Dahua P2P protocol

## Rust implementation

Rust implementation utilizing async programming and message passing pattern, making it more efficient and flexible.

### Building and running locally

See `BUILDING.md` for the canonical local workflow. In particular, build release binaries with:

```bash
CARGO_TARGET_DIR=target cargo build --release
```

`run.sh` executes `./target/release/dh-p2p`, so using an alternate Cargo target directory can leave `run.sh` running a stale binary.

### Rust usage

```text
A PoC implementation of TCP tunneling over Dahua P2P protocol.

Usage: dh-p2p [OPTIONS] <SERIAL>

Arguments:
  <SERIAL>  Serial number of the camera

Options:
  -p, --port <[bind_address:]port:remote_port>
          Bind address, port and remote port. Default: 127.0.0.1:1554:554
  -r, --relay
          Relay mode (experimental)
  -b, --buffer-ms <ms>
          Delay added to smooth delivery, in milliseconds (0 to disable). Default: 0
  -H, --health-interval-secs <secs>
          Interval for periodic health logs (default: 60)
      --heartbeat-interval-secs <secs>
          SDK proxy/PTCP keepalive send interval in seconds (default: 5)
      --heartbeat-missed-limit <count>
          Consecutive heartbeat intervals without inbound PTCP activity before restart (default: 2)
      --heartbeat-timeout-grace-secs <secs>
          Extra grace period before restarting an inactive PTCP session (default: 0)
  -e, --enable-probe
          Enable HTTP probe server for liveness/readiness (/livez, /readyz)
  -P, --probe-port <port>
          HTTP probe listen port (default: 8080)
  -v, --verbose...
          Increase verbosity (-v for debug, -vv for trace)
  -h, --help
          Print help
```

### HTTP probes

When `--enable-probe` is set, an internal HTTP server exposes:
- `/livez`: always 200 OK while the process runs.
- `/readyz`: 200 OK only after PTCP handshake succeeds and heartbeat/activity is healthy; otherwise 503.

Configure probe port with `--probe-port` (default 8080). Intended for Kubernetes liveness/readiness probes.

### PTCP heartbeat and inactivity watchdog

The Rust proxy sends PTCP heartbeats every `--heartbeat-interval-secs` and restarts the PTCP session if no inbound PTCP activity is observed for:

```text
heartbeat_interval_secs * heartbeat_missed_limit + heartbeat_timeout_grace_secs
```

The default is `5 * 2 + 0 = 10` seconds. The 5-second heartbeat cadence is an SDK proxy-channel keepalive experiment based on the native `CProxyChannelClient` long-time task, while the 10-second watchdog keeps the existing low-loss fallback for silent relay stalls. If an active PTCP heartbeat, bind, payload, or ACK send returns `ECONNREFUSED`, the proxy requests an immediate restart instead of waiting for the watchdog. For Kubernetes deployments, keep these values explicit in the manifest so watchdog behavior is obvious during operations.

### Packet size and blocked sessions

Devices send UDP packets of up to 1464 bytes and resend lost ones at the same size. If the network in front of the proxy has a smaller MTU (Kubernetes pod networks often use 1450) and a packet arrives marked "don't fragment", it is dropped every time and the session blocks. In Kubernetes, use `hostNetwork: true` so that the proxy gets the node's MTU of 1500.

If a new client gets no answer for 10 seconds and nothing else arrives from the device in that time, the session is restarted.

### Bad relays

Dahua chooses the relay, and some lose a large part of the traffic. If more than 10% of the data has to be sent again over 30 seconds (data that only arrives out of order does not count), the proxy looks for another relay while the current session keeps running, and reconnects only once there is one. Relays that lost data are avoided for an hour. This memory is not kept when the process restarts.

At most 3 such switches are made per hour. If every relay looks bad, the problem is more likely the internet connection of the proxy or the device, and switching would only interrupt the streams.

### Jitter Buffer

Lost and reordered packets are always handled by the PTCP layer: data after a gap is held, the device is asked to resend what is missing, and the session is restarted if a gap is not filled within 5 seconds. The optional jitter buffer (`-b`) runs after that and only smooths delivery, by delaying data for the specified duration (in milliseconds).

Leave it at 0 for Frigate or any other consumer that does its own buffering: `-b` adds its full value as latency and is not needed for reliability.

### Slow clients

Data is never skipped for a client that falls behind, because that would corrupt its RTSP stream until it reconnects. A client that accepts no data for 5 seconds, or that falls about 1000 packets behind, is disconnected instead. Other clients are not affected. These disconnects are counted as `forced_client_closes` in the health log.

### Graceful shutdown

The Rust server handles `SIGTERM`/`SIGINT` (Ctrl+C). On shutdown it:
- Stops accepting new TCP clients and lets heartbeat/IO tasks exit via a shared shutdown signal.
- Sends a PTCP `DISC` status to every active realm before closing channels so devices can tear down cleanly.

This makes it friendlier for containers/orchestrators (e.g., Kubernetes rolling updates) by reducing dropped connections during termination.

### Logging

The application supports configurable log levels via the `-v` flag:

| Flag | Level | Description |
|------|-------|-------------|
| (none) | INFO | User-facing messages only (session status, connections) |
| `-v` | DEBUG | Protocol flow (requests, responses, packet types) |
| `-vv` | TRACE | Full wire-level details (raw bytes, packet dumps) |

You can also use the `RUST_LOG` environment variable for fine-grained control:

```bash
RUST_LOG=trace ./dh-p2p YOUR_SERIAL
```

Single gaps in the received data are only logged at DEBUG level, because most are packets that arrive out of order. The health log counts them (`ptcp_gaps`, `ptcp_reordered`, `ptcp_retransmits_received`). Heavy loss and gaps that are never filled are logged as warnings.

## Python implementation

The Python implementation of DH-P2P is a simple and straightforward approach. It is used for drafting and testing purposes due to its quick and easy-to-write nature. Additionally, the implementation is more linear and follows a top-down execution flow, making it easier to understand. Python, being a popular programming language, further contributes to its accessibility and familiarity among developers.

### Setup

```bash
# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run
python main.py [CAMERA_SERIAL]

# Stream (e.g. with ffplay) rtsp://[username]:[password]@127.0.0.1/cam/realmonitor?channel=1&subtype=0
ffplay -rtsp_transport tcp -i "rtsp://[username]:[password]@127.0.0.1/cam/realmonitor?channel=1&subtype=0"
```

### Python usage

To use the script with a device that requires authentication when creating a channel, use the `-t 1` option.

When running in `--debug` mode or when the `--type` > 0, the `USERNAME` and `PASSWORD` arguments are mandatory. Additionally, make sure that `ffplay` is in the system path when debug mode is enabled.

```text
usage: main.py [-h] [-u USERNAME] [-p PASSWORD] [-d] serial

positional arguments:
  serial                Serial number of the camera

options:
  -h, --help            show this help message and exit
  -d, --debug           Enable debug mode
  -t TYPE, --type TYPE  Type of the camera
  -u USERNAME, --username USERNAME
                        Username of the camera
  -p PASSWORD, --password PASSWORD
                        Password of the camer
```

### Limitations

- Single threaded, so only one client can connect at a time
- Polling based, so it's inefficient and inflexible
- Not fully implemented (e.g. only simplex keep-alive, no mulpile connections, etc.)
- Work better with `ffplay` and `-rtsp_transport tcp` option
- Still unstable, can crash at any time

## Protocol description

For reverse engineering the protocol, I used [Wireshark](https://www.wireshark.org/) and [KBiVMS V2.02.0](https://kbvisiongroup.com/support/download-center.html) as a client on Windows. Using `dh-p2p.lua` dissector, you can see the protocol in Wireshark easier.

For RTSP client, either [VLC](https://www.videolan.org/vlc/) or [ffplay](https://ffmpeg.org/ffplay.html) can be used for easier control of the signals.

### Overview

```mermaid
graph LR
  App[[This script]]
  Service[Easy4IPCloud]
  Device[Camera/NVR]
  App -- 1 --> Service
  Service -- 2 --> Device
  App <-. 3 .-> Device
```

The Dahua P2P protocol initiates with a P2P handshake. This process involves locating the device using its Serial Number (SN) via a third-party service, Easy4IPCloud:

1. The script queries the service to retrieve the device's status and IP address.
2. The service then communicates with the device to prepare it for connection.
3. Finally, the script establishes a connection with the device.

```mermaid
graph LR
  Device[Camera/NVR]
  App[[This script]]
  Client1[RTSP Client 1]
  Client2[RTSP Client 2]
  Clientn[RTSP Client n]
  Client1 -- TCP --> App
  Client2 -- TCP --> App
  Clientn -- TCP --> App
  App <-. UDP\nPTCP protocol .-> Device
```

Following the P2P handshake, the script begins to listen for RTSP connections on port 554. Upon a client's connection, the script initiates a new realm within the PTCP protocol. Essentially, this script serves as a tunnel between the client and the device, facilitating communication through PTCP encapsulation.

### P2P handshake

```mermaid
sequenceDiagram
  participant A as This script
  participant B as Easy4IPCloud
  participant C1 as P2P Server
  participant C2 as Relay Server
  participant C3 as Agent Server
  participant D as Camera/NVR

  A->>B: /probe/p2psrv
  B-->>A: ;
  A->>B: /online/p2psrv/{SN}
  B-->>A: p2psrv info

  A->>C1: /probe/device/{SN}
  C1-->>A: ;

  A->>C1: /info/device/{SN}
  C1-->>A: [randsalt]

  A->>B: /online/relay
  B-->>A: relay info

  A->>B: /device/{SN}/p2p-channel (*)

  par
    A->>C2: /relay/agent
    C2-->>A: agent info + token
    A->>C3: /relay/start/{token}
    C3-->>A: ;
  end

  B-->>A: device info

  A->>B: /device/{SN}/relay-channel + agent info

  C3-->>A: Server Nat Info!
  A->>C3: PTCP SYN
  A->>C3: PTCP request sign
  C3-->>A: PTCP sign

  A->>D: PTCP handshake (*)
```

_Note_: Both connections marked with `(*)` and all subsequent connections to the device must use the same UDP local port.

### PTCP protocol

PTCP (PhonyTCP) is a proprietary protocol developed by Dahua. It serves the purpose of encapsulating TCP packets within UDP packets, enabling the creation of a tunnel between a client and a device behind a NAT.

Please note that official documentation for PTCP is not available. The information provided here is based on reverse engineering.

### PTCP packet header

The PTCP packet header is a fixed 24-byte structure, as outlined below:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             magic                             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             sent                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             recv                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      ext      |     flags     |            window             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             lmid                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             rmid                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- `magic`: A constant value, `PTCP`.
- `sent`: Sequence number of the first body byte. Every non-empty body uses sequence space, not just TCP data.
- `recv`: Cumulative ACK, the next byte expected. The peer discards everything before it, so it must never cover a gap.
- `ext`: Non-zero if an extension block sits between the header and the body.
- `flags`: `0x02` for SYN, `0x04` for reset.
- `window`: Bytes the sender of this packet can still receive. The device limits its sending rate to this value.
- `lmid`: The sender's clock in milliseconds.
- `rmid`: Echo of the peer's `lmid`, used to measure round trips.

The extension block is one length byte followed by `[kind, len, data]` options. Kind `0` is a NACK: the ACK as a little-endian `u32`, then a pair of little-endian `u16` offsets from it (first and last missing byte) per gap. Extensions use no sequence space.

### PTCP packet body

The packet body varies in size (0, 4, 12 bytes or more) based on the packet type. Its structure is as follows:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      type       |                     len                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             realm                             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             padding                           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             data                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- `type`: Specifies the packet type.
- `len`: The length of the `data` field.
- `realm`: The Realm ID of the connection.
- `padding`: Padding bytes, always set to 0.
- `data`: The packet data.

Packet types:

- Special:
  - Empty body
  - `0x00`: SYN, the body is always 4 bytes `0x00030100`.
- Realm:
  - `0x10`: TCP data, where `len` is the length of the TCP data.
  - `0x11`: Binding port request.
  - `0x12`: Connection status, where the data is either `CONN` or `DISC`.
- Common (with `realm` set to 0):
  - `0x13`: Heartbeat, where `len` is always 0.
  - `0x17`
  - `0x18`
  - `0x19`: Authentication.
  - `0x1a`: Server response after `0x19`.
  - `0x1b`: Client response after `0x1a`.

## Acknowledgments

This project has been inspired and influenced by the following projects and people:

- [mcw0/PoC](https://github.com/mcw0/PoC): The foundational structure for the handshake and the PTCP protocol.
- [@p2p-sys](https://github.com/p2p-sys): The idea of inverting the STUN protocol.
