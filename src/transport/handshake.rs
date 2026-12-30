use base64::Engine;
use log::{debug, error, info, trace, warn};
use rand::Rng;
use sha1::Digest;
use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::{SocketAddr, SocketAddrV4},
    sync::atomic::{AtomicI64, Ordering},
    time::Instant,
};
use tokio::{net::UdpSocket, time};
use xml::reader::{EventReader, XmlEvent};

use super::ptcp::{PTCPBody, PTCPPacket, PTCPReadError, PTCPSession, PTCP};
use super::relay_history::RelayHistory;
use crate::shutdown::ShutdownReason;

static MAIN_SERVER: &str = "www.easy4ipcloud.com:8800";
const RELAY_STOP_TIMEOUT: time::Duration = time::Duration::from_secs(2);
/// Wait before a request is sent again. Doubles on every attempt, like the SDK.
const REQUEST_INITIAL_WAIT: time::Duration = time::Duration::from_millis(500);
const REQUEST_TIMEOUT: time::Duration = time::Duration::from_secs(10);
const AUTH_RETRY_LIMIT: u8 = 3;
const SYNC_INITIAL_WAIT: time::Duration = time::Duration::from_millis(250);
const SYNC_MAX_WAIT: time::Duration = time::Duration::from_secs(1);
/// How often to ask one relay server for an agent that did not fail recently.
const AGENT_REQUESTS_PER_SERVER: usize = 2;
/// Some relay servers never answer. Used while there are others left to try.
const RELAY_SERVER_TIMEOUT: time::Duration = time::Duration::from_secs(4);
const SDK_VERSION: &str = "6.7.11";
const SDK_TS_VERSION: &str = "TS_1.1.4";
const SDK_TOU_TYPE: &str = "Client/Dmss_Android";
const SDK_TRANS_TYPE: &str = "1";

static USERNAME: &str = "cba1b29e32cb17aa46b8ff9e73c7f40b";
static USERKEY: &str = "996103384cdf19179e19243e959bbf8b";

/// Server clock minus ours, in seconds. Learned from the `Date` of a 401, because requests
/// signed with a time too far off are rejected.
static CLOCK_OFFSET_SECS: AtomicI64 = AtomicI64::new(0);

#[derive(Clone, Debug)]
pub struct RelayLease {
    token: String,
    relay: String,
    agent: String,
}

impl RelayLease {
    pub fn agent(&self) -> &str {
        &self.agent
    }

    fn release_in_background(self) {
        tokio::spawn(self.release());
    }

    pub async fn release(self) {
        if let Err(e) = release_relay_session(&self.token, &self.relay).await {
            warn!(
                "Failed to release relay session (relay={}, agent={}, token_len={}): {}",
                self.relay,
                self.agent,
                self.token.len(),
                e
            );
        } else {
            info!(
                "Released relay session for relay {} (agent={})",
                self.relay, self.agent
            );
        }
    }

    pub async fn release_with_socket(self, socket: &UdpSocket, reason: ShutdownReason) {
        if let Err(e) =
            release_relay_session_on_socket(socket, &self.token, &self.relay, reason).await
        {
            warn!(
                "Failed to release relay session with existing socket (relay={}, agent={}, token_len={}): {}",
                self.relay,
                self.agent,
                self.token.len(),
                e
            );
        } else {
            info!(
                "Released relay session for relay {} with existing socket (agent={})",
                self.relay, self.agent
            );
        }
    }
}

fn ip_to_bytes(ip: &str) -> io::Result<Vec<u8>> {
    let addr: SocketAddrV4 = ip.parse().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid address '{}': {}", ip, e),
        )
    })?;
    let ip = addr.ip().octets();
    let port = addr.port();

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&port.to_be_bytes());
    bytes.extend_from_slice(&ip);

    Ok(bytes.iter().map(|b| !b).collect())
}

fn response_body_field<'a>(res: &'a DHResponse, key: &str) -> io::Result<&'a str> {
    let body = res.body.as_ref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("missing response body while reading key '{}'", key),
        )
    })?;
    body.get(key).map(String::as_str).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("missing response field '{}'", key),
        )
    })
}

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

async fn resolve(addr: &str) -> io::Result<SocketAddr> {
    tokio::net::lookup_host(addr)
        .await?
        .find(SocketAddr::is_ipv4)
        .ok_or_else(|| invalid_data(format!("no IPv4 address for '{}'", addr)))
}

fn server_now() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now() + chrono::Duration::seconds(CLOCK_OFFSET_SECS.load(Ordering::Relaxed))
}

fn learn_server_clock(res: &DHResponse) {
    let Some(date) = res
        .header("Date")
        .and_then(|d| chrono::DateTime::parse_from_rfc3339(d).ok())
    else {
        return;
    };
    let offset = date.timestamp() - chrono::Utc::now().timestamp();
    if CLOCK_OFFSET_SECS.swap(offset, Ordering::Relaxed) != offset {
        warn!("Clock differs from the server's by {}s, correcting", offset);
    }
}

/// Send a request until its response arrives.
///
/// The request number is random and kept across attempts. The device ignores numbers it has
/// seen in the last 10 to 20 seconds, so counting from 1 on every connection made quick
/// reconnects fail. Responses are matched by that number and may come from another address:
/// `relay-channel` is sent to the main server and answered by the relay agent.
async fn request(
    socket: &UdpSocket,
    to: SocketAddr,
    path: &str,
    stage: &str,
    limit: time::Duration,
    body: impl Fn() -> Option<String>,
) -> io::Result<DHResponse> {
    let deadline = time::Instant::now() + limit;
    let cseq = rand::thread_rng().gen_range(1..=i32::MAX as u32);
    let mut wait = REQUEST_INITIAL_WAIT;
    let mut attempt = 0u32;
    let mut auth_failures = 0u8;

    'send: loop {
        attempt += 1;
        let packet = build_request(path, body().as_deref(), cseq);
        debug!(">>> {} {} (attempt {})", to, stage, attempt);
        trace!("{}", packet);
        match socket.send_to(packet.as_bytes(), to).await {
            // Reported for an earlier packet, so this one may still get through.
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {}
            sent => {
                sent?;
            }
        }

        let resend_at = (time::Instant::now() + wait).min(deadline);
        while let Ok(received) = time::timeout_at(resend_at, read_response(socket)).await {
            let (res, from) = match received {
                Ok(received) => received,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::InvalidData | io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    debug!("Ignoring while waiting for {}: {}", stage, e);
                    continue;
                }
                Err(e) => return Err(e),
            };
            if res.header("CSeq").and_then(|v| v.parse().ok()) != Some(cseq) {
                debug!("Ignoring a response to an earlier request from {}", from);
                continue;
            }
            debug!("<<< {} {} {} {}", from, stage, res.code, res.status);
            match res.code {
                100..=199 => continue,
                200..=299 => return Ok(res),
                401 if auth_failures < AUTH_RETRY_LIMIT => {
                    auth_failures += 1;
                    warn!(
                        "{} got 401 Unauthorized; retrying ({}/{})",
                        stage, auth_failures, AUTH_RETRY_LIMIT
                    );
                    learn_server_clock(&res);
                    continue 'send;
                }
                code => {
                    let kind = match code {
                        401 | 403 => io::ErrorKind::PermissionDenied,
                        _ => io::ErrorKind::InvalidData,
                    };
                    return Err(io::Error::new(
                        kind,
                        format!("{} error response: {} ({})", stage, res.status, code),
                    ));
                }
            }
        }

        if time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "{} got no response within {}s ({} attempts)",
                    stage,
                    limit.as_secs(),
                    attempt
                ),
            ));
        }
        warn!(
            "{} got no response within {}ms, sending it again",
            stage,
            wait.as_millis()
        );
        wait *= 2;
    }
}

/// Open the PTCP session, repeating the Sync until the peer answers it.
async fn open_ptcp(socket: &UdpSocket, session: &mut PTCPSession) -> io::Result<()> {
    let deadline = time::Instant::now() + REQUEST_TIMEOUT;
    let sync = session.send(PTCPBody::Sync);
    let mut wait = SYNC_INITIAL_WAIT;

    while time::Instant::now() < deadline {
        socket.ptcp_request(sync.clone()).await?;
        let resend_at = (time::Instant::now() + wait).min(deadline);
        while let Ok(received) = time::timeout_at(resend_at, socket.ptcp_read()).await {
            match received {
                Ok(packet) if matches!(packet.body, PTCPBody::Sync) => {
                    session.recv(packet);
                    return Ok(());
                }
                Ok(packet) => debug!("Ignoring {:?} while opening PTCP", packet.body),
                // A repeated response to the last request can still be queued.
                Err(PTCPReadError::Malformed(e)) => debug!("Ignoring while opening PTCP: {}", e),
                Err(PTCPReadError::Io(e)) => return Err(e),
            }
        }
        wait = (wait * 2).min(SYNC_MAX_WAIT);
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "PTCP Sync got no response within {}s",
            REQUEST_TIMEOUT.as_secs()
        ),
    ))
}

fn peer_addr_display(socket: &UdpSocket) -> String {
    socket
        .peer_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| "<unconnected>".to_string())
}

fn body_keys(res: &DHResponse) -> String {
    let Some(body) = &res.body else {
        return "<none>".to_string();
    };

    let mut keys = body.keys().map(String::as_str).collect::<Vec<_>>();
    keys.sort_unstable();
    keys.join(",")
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_body(fields: &[(&str, String)]) -> String {
    let mut sorted = BTreeMap::new();
    for (key, value) in fields {
        sorted.insert(*key, value.as_str());
    }

    let mut body = String::from("<body>");
    for (key, value) in sorted {
        body.push('<');
        body.push_str(key);
        body.push('>');
        body.push_str(&xml_escape(value));
        body.push_str("</");
        body.push_str(key);
        body.push('>');
    }
    body.push_str("</body>");
    body
}

fn format_client_id(cid: &[u8; 8]) -> String {
    cid.iter()
        .map(|b| format!("{:x}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

fn relay_channel_nonce() -> String {
    rand::random::<u32>().to_string()
}

fn relay_channel_create_date() -> String {
    server_now().timestamp().to_string()
}

fn pcs_request_id() -> String {
    format!(
        "{:016x}{:016x}",
        rand::random::<u64>(),
        rand::random::<u64>()
    )
}

fn trace_peer(prefix: &str, socket: &UdpSocket) {
    trace!("{} {}", prefix, peer_addr_display(socket));
}

fn command_tail<'a>(body: &'a PTCPBody, min_len: usize, ctx: &str) -> io::Result<&'a [u8]> {
    match body {
        PTCPBody::Command(c) if c.len() >= min_len => Ok(&c[min_len..]),
        PTCPBody::Command(_) => Err(invalid_data(format!(
            "{} response too short; expected at least {} bytes",
            ctx, min_len
        ))),
        _ => Err(invalid_data(format!("invalid response type for {}", ctx))),
    }
}

fn parse_header_line(line: &str) -> io::Result<(String, String)> {
    let (key, value) = line
        .split_once(':')
        .ok_or_else(|| invalid_data(format!("malformed header line: '{}'", line)))?;
    let key = key.trim();
    let value = value.trim();
    if key.is_empty() {
        return Err(invalid_data(format!(
            "malformed header line with empty key: '{}'",
            line
        )));
    }
    Ok((key.to_string(), value.to_string()))
}

fn split_response_sections(res: &str) -> Option<(&str, &str)> {
    res.split_once("\r\n\r\n")
        .or_else(|| res.split_once("\n\n"))
}

async fn read_non_empty_packet(
    socket: &UdpSocket,
    session: &mut PTCPSession,
) -> io::Result<PTCPPacket> {
    let mut res = session.recv(socket.ptcp_read().await?);
    while let PTCPBody::Empty = res.body {
        res = session.recv(socket.ptcp_read().await?);
    }
    Ok(res)
}

async fn discover_bootstrap(
    socket: &UdpSocket,
    main_server: SocketAddr,
    serial: &str,
) -> io::Result<(SocketAddr, String)> {
    let get = |path: String, stage: &'static str| async move {
        request(socket, main_server, &path, stage, REQUEST_TIMEOUT, || None).await
    };
    get("/probe/p2psrv".to_string(), "server probe").await?;

    let p2psrv_res = get(format!("/online/p2psrv/{}", serial), "online p2psrv").await?;
    let p2psrv = response_body_field(&p2psrv_res, "body/US")?;
    info!(
        "P2P bootstrap resolved server for serial {}: p2psrv={} (code={}, status={}, body_keys={})",
        serial,
        p2psrv,
        p2psrv_res.code,
        p2psrv_res.status,
        body_keys(&p2psrv_res)
    );
    let p2psrv = resolve(p2psrv).await?;

    let relay = offered_relay_server(socket, main_server).await?;
    info!(
        "P2P bootstrap resolved relay for serial {}: relay={}",
        serial, relay
    );
    Ok((p2psrv, relay))
}

async fn offered_relay_server(socket: &UdpSocket, main_server: SocketAddr) -> io::Result<String> {
    let path = "/online/relay";
    let res = request(
        socket,
        main_server,
        path,
        "online relay",
        REQUEST_TIMEOUT,
        || None,
    )
    .await?;
    Ok(response_body_field(&res, "body/Address")?.to_string())
}

async fn request_p2p_channel(
    socket: &UdpSocket,
    main_server: SocketAddr,
    serial: &str,
    cid: &[u8; 8],
) -> io::Result<DHResponse> {
    let local_addr = socket.local_addr()?;
    let body = xml_body(&[
        ("Identify", format_client_id(cid)),
        ("IpEncrpt", "true".to_string()),
        ("LocalAddr", format!("127.0.0.1:{}", local_addr.port())),
        ("PubAddr", local_addr.to_string()),
        ("version", "5.0.0".to_string()),
    ]);
    debug!("P2P channel request body_keys=Identify,IpEncrpt,LocalAddr,PubAddr,version");
    let res = request(
        socket,
        main_server,
        &format!("/device/{}/p2p-channel", serial),
        "p2p channel",
        REQUEST_TIMEOUT,
        || Some(body.clone()),
    )
    .await;
    if matches!(&res, Err(e) if e.kind() == io::ErrorKind::PermissionDenied) {
        error!("Device requires authentication when creating P2P channel.");
        error!("Authentication is not supported at this time.");
    }
    res
}

async fn allocate_agent(
    socket: &UdpSocket,
    relay: &str,
    serial: &str,
    limit: time::Duration,
) -> io::Result<RelayLease> {
    let body = xml_body(&[("Dev", serial.to_string())]);
    let data = request(
        socket,
        resolve(relay).await?,
        "/relay/agent",
        "relay agent",
        limit,
        || Some(body.clone()),
    )
    .await?;
    let lease = RelayLease {
        token: response_body_field(&data, "body/Token")?.to_string(),
        relay: relay.to_string(),
        agent: response_body_field(&data, "body/Agent")?.to_string(),
    };
    info!(
        "Relay agent allocated: relay={}, agent={}, token_len={}, code={}, status={}, body_keys={}",
        lease.relay,
        lease.agent,
        lease.token.len(),
        data.code,
        data.status,
        body_keys(&data)
    );
    Ok(lease)
}

/// Allocate an agent that did not fail recently, from the offered relay server or else from
/// another known one. Returns whether there was one. If not, `lease` is the agent whose
/// failure is longest ago.
///
/// The lease is stored as soon as it exists, so that the caller can release it whatever
/// happens next.
async fn choose_agent(
    socket: &UdpSocket,
    offered: &str,
    serial: &str,
    relays: &RelayHistory,
    lease: &mut Option<RelayLease>,
) -> io::Result<bool> {
    let servers = relays.servers_from(offered);
    let mut last_error = None;
    for (i, server) in servers.iter().enumerate() {
        let is_last = i + 1 == servers.len() && lease.is_none();
        let limit = if is_last {
            REQUEST_TIMEOUT
        } else {
            RELAY_SERVER_TIMEOUT
        };
        for _ in 0..AGENT_REQUESTS_PER_SERVER {
            let new = match allocate_agent(socket, server, serial, limit).await {
                Ok(new) => new,
                Err(e) => {
                    warn!("Relay server {} gave no agent: {}", server, e);
                    relays.forget_server(server);
                    last_error = Some(e);
                    break;
                }
            };
            relays.note_server(server);
            let now = Instant::now();
            let new_failed_at = relays.failed_at(&new.agent, now);
            let worse = lease
                .as_ref()
                .is_some_and(|best| new_failed_at >= relays.failed_at(&best.agent, now));
            if new_failed_at.is_some() {
                info!("Relay {} lost data recently, trying others", new.agent);
            }
            let unused = if worse { Some(new) } else { lease.replace(new) };
            if let Some(unused) = unused {
                unused.release_in_background();
            }
            if new_failed_at.is_none() {
                return Ok(true);
            }
        }
    }
    match last_error {
        Some(e) if lease.is_none() => Err(e),
        _ => Ok(false),
    }
}

/// Whether a reconnect would get a relay that did not fail recently.
pub async fn better_relay_available(serial: &str, relays: &RelayHistory) -> io::Result<bool> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    let offered = offered_relay_server(&socket, resolve(MAIN_SERVER).await?).await?;
    let mut lease = None;
    let found = choose_agent(&socket, &offered, serial, relays, &mut lease).await;
    if let Some(lease) = lease {
        lease.release_in_background();
    }
    found
}

/// Choose a relay agent and start it.
async fn setup_relay_agent(
    socket: &UdpSocket,
    offered: &str,
    serial: &str,
    relays: &RelayHistory,
    lease: &mut Option<RelayLease>,
) -> io::Result<SocketAddr> {
    if !choose_agent(socket, offered, serial, relays, lease).await? {
        info!("No better relay available, using one that lost data before");
    }
    let RelayLease { token, agent, .. } = lease.clone().unwrap();

    let agent = resolve(&agent).await?;
    let start_body = xml_body(&[("Client", ":0".to_string()), ("Dev", serial.to_string())]);
    let start_res = request(
        socket,
        agent,
        &format!("/relay/start/{}", token),
        "relay start",
        REQUEST_TIMEOUT,
        || Some(start_body.clone()),
    )
    .await?;
    info!(
        "Relay started: agent={}, token_len={}, code={}, status={}, body_keys={}",
        agent,
        token.len(),
        start_res.code,
        start_res.status,
        body_keys(&start_res)
    );
    Ok(agent)
}

async fn establish_relay_channel(
    socket: &UdpSocket,
    main_server: SocketAddr,
    serial: &str,
    agent: SocketAddr,
) -> io::Result<()> {
    let res = request(
        socket,
        main_server,
        &format!("/device/{}/relay-channel", serial),
        "relay channel",
        REQUEST_TIMEOUT,
        || {
            Some(xml_body(&[
                ("CreateDate", relay_channel_create_date()),
                ("Nonce", relay_channel_nonce()),
                ("TransType", SDK_TRANS_TYPE.to_string()),
                ("agentAddr", agent.to_string()),
            ]))
        },
    )
    .await?;
    info!(
        "Relay channel ready for serial {} via agent {} (code={}, status={}, body_keys={})",
        serial,
        agent,
        res.code,
        res.status,
        body_keys(&res)
    );
    Ok(())
}

async fn release_relay_session(token: &str, relay: &str) -> io::Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    release_relay_session_on_socket(&socket, token, relay, ShutdownReason::Stop).await
}

async fn release_relay_session_on_socket(
    socket: &UdpSocket,
    token: &str,
    relay: &str,
    reason: ShutdownReason,
) -> io::Result<()> {
    let relay = resolve(relay).await?;
    // The socket may still be connected to the agent.
    socket.connect(relay).await?;
    let path = format!("/relay/unbind/{}", token);
    match request(
        socket,
        relay,
        &path,
        "relay unbind",
        RELAY_STOP_TIMEOUT,
        || None,
    )
    .await
    {
        Ok(_) => {}
        // Best-effort cleanup: the SDK does not wait for this response either.
        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
            debug!("relay unbind returned no response before timeout; continuing");
        }
        Err(e) if reason.is_ptcp_send_refused() && e.kind() == io::ErrorKind::PermissionDenied => {
            info!(
                "relay unbind returned 403 after PTCP ECONNREFUSED; treating as expired lease cleanup noise"
            );
        }
        Err(e) => {
            warn!(
                "relay unbind returned error response during {:?}, continuing anyway: {}",
                reason, e
            );
        }
    }
    Ok(())
}

async fn negotiate_relay_sign(
    socket2: &UdpSocket,
    session: &mut PTCPSession,
) -> io::Result<Vec<u8>> {
    socket2
        .ptcp_request(session.send(PTCPBody::Command(
            b"\x17\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
        )))
        .await?;
    let res = read_non_empty_packet(socket2, session).await?;
    let sign = command_tail(&res.body, 12, "relay sign")?.to_vec();
    trace!(
        "Sign: {}",
        sign.iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join("")
    );
    Ok(sign)
}

async fn perform_direct_handshake(
    socket: &UdpSocket,
    device: &str,
    device_laddr: &str,
    cid: &[u8; 8],
    sign: &[u8],
) -> io::Result<PTCPSession> {
    let cookie: [u8; 4] = rand::random();
    let trans_id: [u8; 12] = rand::random();
    let cid: Vec<u8> = cid.iter().map(|b| !b).collect();

    trace_peer(">>>", socket);
    let data = [
        b"\xff\xfe\xff\xe7".to_vec(),
        cookie.to_vec(),
        trans_id.to_vec(),
        b"\x7f\xd5\xff\xf7".to_vec(),
        cid.clone(),
        b"\xff\xfb\xff\xf7\xff\xfe".to_vec(),
        ip_to_bytes(device)?,
    ]
    .concat();
    trace!(
        "Raw [{}]",
        data.iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ")
    );
    socket.send(&data).await?;
    trace!("---");

    trace_peer("<<<", socket);
    let mut buf = [0u8; 4096];
    let result = time::timeout(time::Duration::from_secs(5), socket.recv(&mut buf)).await;
    if result.is_err() {
        warn!("Timeout occurred while waiting for a response from the device.");
        warn!("If the issue persists, you may need to use relay mode (--relay) with this device.");
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Device response timeout",
        ));
    }
    let n = match result {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(e),
        Err(_) => unreachable!("timeout handled above"),
    };
    if n < 20 {
        return Err(invalid_data(format!(
            "device response too short: expected at least 20 bytes, got {}",
            n
        )));
    }
    trace!(
        "Raw [{}]",
        buf[0..n]
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ")
    );
    trace!("---");

    let rtrans_id = &buf[8..20];
    trace_peer(">>>", socket);
    let data = [
        b"\xfe\xfe\xff\xe7".to_vec(),
        cookie.to_vec(),
        rtrans_id.to_vec(),
        b"\x7f\xd6\xff\xf7".to_vec(),
        cid.clone(),
        b"\xff\xfb\xff\xf7\xff\xfe".to_vec(),
        ip_to_bytes(device_laddr)?,
    ]
    .concat();
    trace!(
        "Raw [{}]",
        data.iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ")
    );
    socket.send(&data).await?;
    trace!("---");

    for _ in 0..5 {
        trace_peer("<<<", socket);
        let n = socket.recv(&mut buf).await?;
        trace!(
            "Raw [{}]",
            buf[0..n]
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<Vec<_>>()
                .join(" ")
        );
        trace!("---");
    }

    let mut session = PTCPSession::new();
    open_ptcp(socket, &mut session).await?;

    socket
        .ptcp_request(
            session.send(PTCPBody::Command(
                [
                    b"\x19\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
                    sign.to_vec(),
                ]
                .concat(),
            )),
        )
        .await?;

    let mut res = read_non_empty_packet(socket, &mut session).await?;
    match res.body {
        PTCPBody::Command(ref c) => {
            if c.first().copied() != Some(0x1A) {
                return Err(invalid_data("unexpected direct sign response command"));
            }
        }
        _ => return Err(invalid_data("invalid direct sign response body")),
    }

    socket
        .ptcp_request(session.send(PTCPBody::Command(
            b"\x1b\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
        )))
        .await?;
    res = session.recv(socket.ptcp_read().await?);
    if !matches!(res.body, PTCPBody::Empty) {
        return Err(invalid_data("invalid final direct handshake response body"));
    }

    Ok(session)
}

pub async fn p2p_handshake(
    socket: UdpSocket,
    serial: String,
    relay_mode: bool,
    relays: &RelayHistory,
    limit: time::Duration,
) -> io::Result<(UdpSocket, PTCPSession, Option<RelayLease>)> {
    let start = Instant::now();
    let relay_socket = UdpSocket::bind("0.0.0.0:0").await?;
    let mut lease = None;

    let connecting = connect_device(
        &socket,
        &relay_socket,
        &serial,
        relay_mode,
        relays,
        &mut lease,
    );
    let result = time::timeout(limit, connecting).await.unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("timed out after {}s", limit.as_secs()),
        ))
    });
    match result {
        Ok(session) => {
            info!(
                "P2P handshake complete (serial={}, relay={}, elapsed_ms={})",
                serial,
                relay_mode,
                start.elapsed().as_millis()
            );
            let socket = if relay_mode { relay_socket } else { socket };
            Ok((socket, session, lease))
        }
        Err(e) => {
            if let Some(lease) = lease {
                // In the background, so that it does not delay the next attempt.
                tokio::spawn(async move {
                    lease
                        .release_with_socket(&relay_socket, ShutdownReason::Restart)
                        .await
                });
            }
            Err(e)
        }
    }
}

async fn connect_device(
    socket: &UdpSocket,
    relay_socket: &UdpSocket,
    serial: &str,
    relay_mode: bool,
    relays: &RelayHistory,
    lease: &mut Option<RelayLease>,
) -> io::Result<PTCPSession> {
    info!(
        "Connecting to P2P service (serial={}, relay={})...",
        serial, relay_mode
    );
    let main_server = resolve(MAIN_SERVER).await?;
    // Connected so that `local_addr` is the address we are reachable at. The relay socket is
    // not, because its responses come from more than one server.
    socket.connect(main_server).await?;
    let (p2psrv, relay) = discover_bootstrap(socket, main_server, serial).await?;

    info!("Probing device {}...", serial);
    request(
        relay_socket,
        p2psrv,
        &format!("/probe/device/{}", serial),
        "device probe",
        REQUEST_TIMEOUT,
        || None,
    )
    .await?;

    info!("Setting up relay connection...");
    let cid: [u8; 8] = rand::random();
    let (channel, agent) = tokio::join!(
        request_p2p_channel(socket, main_server, serial, &cid),
        setup_relay_agent(relay_socket, &relay, serial, relays, lease),
    );
    let (channel, agent) = (channel?, agent?);

    establish_relay_channel(relay_socket, main_server, serial, agent).await?;
    relay_socket.connect(agent).await?;

    info!(
        "Initiating PTCP session (serial={}, relay={})...",
        serial, relay_mode
    );
    let mut session = PTCPSession::new();
    open_ptcp(relay_socket, &mut session).await?;
    if relay_mode {
        return Ok(session);
    }

    let sign = negotiate_relay_sign(relay_socket, &mut session).await?;
    let device_laddr = response_body_field(&channel, "body/LocalAddr")?;
    let device = response_body_field(&channel, "body/PubAddr")?;
    info!(
        "Establishing direct P2P connection (serial={}, relay={})...",
        serial, relay_mode
    );
    socket.connect(device).await?;
    perform_direct_handshake(socket, device, device_laddr, &cid, &sign).await
}

#[derive(Debug)]
#[allow(dead_code)]
struct DHResponse {
    version: String,
    code: u16,
    status: String,
    headers: HashMap<String, String>,
    body: Option<HashMap<String, String>>,
}

impl DHResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn parse_body(body: &str) -> io::Result<HashMap<String, String>> {
        let mut parser = EventReader::from_str(body);
        let mut stack = Vec::new();
        let mut tree = HashMap::new();

        loop {
            match parser.next() {
                Ok(XmlEvent::StartElement { name, .. }) => {
                    stack.push(name.local_name);
                }
                Ok(XmlEvent::EndElement { .. }) => {
                    if stack.pop().is_none() {
                        return Err(invalid_data("malformed xml: unexpected closing tag"));
                    }
                }
                Ok(XmlEvent::Characters(s)) => {
                    let key = stack.as_slice().join("/");
                    // Repeated XML paths overwrite previous values. This matches
                    // the expected DH payload shape and preserves prior behavior.
                    tree.insert(key, s);
                }
                Ok(XmlEvent::EndDocument) => {
                    break;
                }
                Err(e) => {
                    return Err(invalid_data(format!("xml parse error: {}", e)));
                }
                _ => {}
            }
        }

        Ok(tree)
    }

    fn parse_response(res: &str) -> io::Result<DHResponse> {
        let (head, body) = split_response_sections(res)
            .ok_or_else(|| invalid_data("malformed response: missing header/body separator"))?;

        let mut head_parts = head.lines().map(|line| line.trim_end_matches('\r'));
        let status_line_raw = head_parts
            .next()
            .ok_or_else(|| invalid_data("malformed response: missing status line"))?;
        let mut status_line = status_line_raw.split_whitespace();
        let version = status_line
            .next()
            .ok_or_else(|| invalid_data("malformed response: missing version"))?
            .to_string();
        let code = status_line
            .next()
            .ok_or_else(|| invalid_data("malformed response: missing status code"))?
            .parse::<u16>()
            .map_err(|e| invalid_data(format!("invalid status code: {}", e)))?;
        let status = status_line.collect::<Vec<_>>().join(" ");
        let status = if status.is_empty() {
            "UNKNOWN".to_string()
        } else {
            status
        };

        let mut headers = HashMap::new();
        for line in head_parts {
            let (key, value) = parse_header_line(line)?;
            headers.insert(key, value);
        }

        let body = match body.trim().len() {
            0 => None,
            _ => Some(DHResponse::parse_body(body)?),
        };

        Ok(DHResponse {
            version,
            code,
            status,
            headers,
            body,
        })
    }
}

fn build_request(path: &str, body: Option<&str>, cseq: u32) -> String {
    let method = if body.is_some() { "NFPOST" } else { "NFGET" };
    let body = body.unwrap_or("");

    let nonce = rand::random::<u32>();
    let created = server_now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let password = format!("{}{}DHP2P:{}:{}", nonce, created, USERNAME, USERKEY);
    let digest = base64::engine::general_purpose::STANDARD.encode(sha1::Sha1::digest(password));

    format!(
        "{} {} HTTP/1.1\r\n\
        X-Version: {}\r\n\
        X-TSVersion: {}\r\n\
        x-pcs-request-id: {}\r\n\
        X-ToUType: {}\r\n\
        CSeq: {}\r\n\
        Authorization: WSSE profile=\"UsernameToken\"\r\n\
        X-WSSE: UsernameToken Username=\"{}\", PasswordDigest=\"{}\", Nonce=\"{}\", Created=\"{}\"\r\n\
        Content-Type: \r\n\
        Content-Length: {}\r\n\r\n{}",
        method,
        path,
        SDK_VERSION,
        SDK_TS_VERSION,
        pcs_request_id(),
        SDK_TOU_TYPE,
        cseq,
        USERNAME,
        digest,
        nonce,
        created,
        body.len(),
        body,
    )
}

async fn read_response(socket: &UdpSocket) -> io::Result<(DHResponse, SocketAddr)> {
    let mut buf = [0u8; 4096];
    let (n, from) = socket.recv_from(&mut buf).await?;
    let res = String::from_utf8_lossy(&buf[0..n]);
    trace!("<<< {}\n{}", from, res);
    Ok((DHResponse::parse_response(&res)?, from))
}

#[cfg(test)]
mod tests {
    use super::{
        choose_agent, command_tail, format_client_id, open_ptcp, parse_header_line, request,
        xml_body, DHResponse, CLOCK_OFFSET_SECS, REQUEST_TIMEOUT,
    };
    use crate::transport::ptcp::{PTCPBody, PTCPSession};
    use crate::transport::relay_history::RelayHistory;
    use rand::{rngs::StdRng, Rng, SeedableRng};
    use std::{
        io,
        net::SocketAddr,
        panic,
        sync::atomic::Ordering,
        time::{Duration, Instant},
    };
    use tokio::net::UdpSocket;

    #[test]
    fn parse_response_rejects_missing_separator() {
        let raw = "HTTP/1.1 200 OK\r\nCSeq: 1\r\n";
        assert!(DHResponse::parse_response(raw).is_err());
    }

    #[test]
    fn parse_response_rejects_malformed_status_code() {
        let raw = "HTTP/1.1 abc OK\r\nCSeq: 1\r\n\r\n";
        assert!(DHResponse::parse_response(raw).is_err());
    }

    #[test]
    fn parse_response_rejects_malformed_xml_body() {
        let raw = "HTTP/1.1 200 OK\r\nCSeq: 1\r\n\r\n<body><Token>abc</Token>";
        assert!(DHResponse::parse_response(raw).is_err());
    }

    #[test]
    fn parse_response_accepts_header_without_space_after_colon() {
        let raw = "HTTP/1.1 200 OK\r\nCSeq:1\r\nServer:device\r\n\r\n";
        let res = DHResponse::parse_response(raw).expect("response should parse");
        assert_eq!(res.headers.get("CSeq").map(String::as_str), Some("1"));
        assert_eq!(
            res.headers.get("Server").map(String::as_str),
            Some("device")
        );
    }

    #[test]
    fn parse_header_line_accepts_common_variants() {
        let cases = [
            ("CSeq: 1", "CSeq", "1"),
            ("CSeq:1", "CSeq", "1"),
            ("  CSeq  :  1  ", "CSeq", "1"),
            ("X-Empty: ", "X-Empty", ""),
            ("X-Tab:\t42", "X-Tab", "42"),
        ];
        for (line, exp_key, exp_val) in cases {
            let (key, value) = parse_header_line(line).expect("header line should parse");
            assert_eq!(key, exp_key);
            assert_eq!(value, exp_val);
        }
    }

    #[test]
    fn parse_header_line_rejects_malformed_variants() {
        for line in ["CSeq 1", ": value", "", "   :1"] {
            assert!(parse_header_line(line).is_err());
        }
    }

    #[test]
    fn xml_body_sorts_fields_and_escapes_values() {
        let body = xml_body(&[
            ("Dev", "CAM&1".to_string()),
            ("Client", "192.0.2.10:1234".to_string()),
            ("Note", "<quoted>\"value\"".to_string()),
        ]);

        assert_eq!(
            body,
            "<body><Client>192.0.2.10:1234</Client><Dev>CAM&amp;1</Dev><Note>&lt;quoted&gt;&quot;value&quot;</Note></body>"
        );
    }

    #[test]
    fn format_client_id_matches_sdk_style_hex_bytes() {
        let cid = [0x00, 0x01, 0x0a, 0x10, 0xab, 0xcd, 0xef, 0xff];
        assert_eq!(format_client_id(&cid), "0 1 a 10 ab cd ef ff");
    }

    async fn bind() -> (UdpSocket, SocketAddr) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        (socket, addr)
    }

    /// Receive a request, returning its number, its `Created` time and the sender.
    async fn receive(server: &UdpSocket) -> (u32, String, SocketAddr) {
        let mut buf = [0u8; 4096];
        let (n, from) = server.recv_from(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        let after = |key: &str, end: char| {
            let rest = &text[text.find(key).unwrap() + key.len()..];
            rest[..rest.find(end).unwrap()].to_string()
        };
        let cseq = after("CSeq: ", '\r').parse().unwrap();
        (cseq, after("Created=\"", '"'), from)
    }

    async fn reply(server: &UdpSocket, to: SocketAddr, status: &str, cseq: u32) {
        let text = format!("HTTP/1.1 {}\r\nCSeq: {}\r\n\r\n", status, cseq);
        server.send_to(text.as_bytes(), to).await.unwrap();
    }

    async fn get(client: &UdpSocket, to: SocketAddr) -> io::Result<DHResponse> {
        request(client, to, "/test", "test", REQUEST_TIMEOUT, || None).await
    }

    #[tokio::test]
    async fn request_takes_only_the_final_response_to_its_own_number() {
        let (client, _) = bind().await;
        let (server, addr) = bind().await;
        let (other_server, _) = bind().await;
        let serve = async {
            let (cseq, _, from) = receive(&server).await;
            server.send_to(b"PTCP not a response", from).await.unwrap();
            reply(&server, from, "200 Stale", cseq ^ 1).await;
            reply(&server, from, "404 Stale", cseq ^ 1).await;
            reply(&server, from, "100 Trying", cseq).await;
            reply(&other_server, from, "200 Mine", cseq).await;
        };
        let (res, _) = tokio::join!(get(&client, addr), serve);
        assert_eq!(res.unwrap().status, "Mine");
    }

    #[tokio::test]
    async fn request_repeats_its_number_and_the_next_request_uses_another() {
        let (client, _) = bind().await;
        let (server, addr) = bind().await;
        let serve = async {
            let (lost, ..) = receive(&server).await;
            let (repeated, _, from) = receive(&server).await;
            assert_eq!(lost, repeated);
            reply(&server, from, "200 OK", repeated).await;
            let (next, _, from) = receive(&server).await;
            assert_ne!(next, repeated);
            reply(&server, from, "404 Not Found", next).await;
        };
        let ask = async {
            get(&client, addr).await.unwrap();
            get(&client, addr).await.unwrap_err()
        };
        let (err, _) = tokio::join!(ask, serve);
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("Not Found (404)"));
    }

    #[tokio::test]
    async fn request_gives_up_at_its_limit() {
        let (client, _) = bind().await;
        let (_server, addr) = bind().await;
        let limit = Duration::from_millis(700);
        let err = request(&client, addr, "/test", "test", limit, || None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("2 attempts"), "{}", err);
    }

    #[tokio::test]
    async fn request_corrects_the_clock_after_a_401() {
        let (client, _) = bind().await;
        let (server, addr) = bind().await;
        let server_time = chrono::Utc::now() + chrono::Duration::hours(3);
        let serve = async {
            let (cseq, _, from) = receive(&server).await;
            let text = format!(
                "HTTP/1.1 401 Unauthorized\r\nCSeq: {}\r\nDate: {}\r\n\r\n",
                cseq,
                server_time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            );
            server.send_to(text.as_bytes(), from).await.unwrap();
            let (cseq, created, from) = receive(&server).await;
            let created = chrono::DateTime::parse_from_rfc3339(&created).unwrap();
            assert!((created.timestamp() - server_time.timestamp()).abs() <= 2);
            reply(&server, from, "200 OK", cseq).await;
        };
        let (res, _) = tokio::join!(get(&client, addr), serve);
        CLOCK_OFFSET_SECS.store(0, Ordering::Relaxed);
        res.unwrap();
    }

    /// A relay server that hands out these agents in turn, repeating the last one.
    async fn relay_server(agents: &'static [&'static str]) -> String {
        let (server, addr) = bind().await;
        tokio::spawn(async move {
            let mut agents = agents.iter().peekable();
            let mut buf = [0u8; 4096];
            loop {
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let cseq = text.split("CSeq: ").nth(1).unwrap();
                let cseq = cseq.split('\r').next().unwrap();
                let agent = agents.peek().unwrap();
                let body = if text.contains(" /relay/agent ") {
                    format!("<body><Agent>{agent}</Agent><Token>t</Token></body>")
                } else {
                    String::new()
                };
                if !body.is_empty() && agents.len() > 1 {
                    agents.next();
                }
                let res = format!("HTTP/1.1 200 OK\r\nCSeq: {cseq}\r\n\r\n{body}");
                server.send_to(res.as_bytes(), from).await.unwrap();
            }
        });
        addr.to_string()
    }

    async fn choose(offered: &str, relays: &RelayHistory) -> (bool, String) {
        let (socket, _) = bind().await;
        let mut lease = None;
        let good = choose_agent(&socket, offered, "serial", relays, &mut lease)
            .await
            .unwrap();
        (good, lease.unwrap().agent)
    }

    #[tokio::test]
    async fn failed_agents_are_avoided_even_if_their_server_offers_nothing_else() {
        let stuck = relay_server(&["192.0.2.1:1"]).await;
        let varied = relay_server(&["192.0.2.2:1", "192.0.2.3:1"]).await;
        let relays = RelayHistory::default();
        let t0 = Instant::now();

        assert_eq!(choose(&varied, &relays).await, (true, "192.0.2.2:1".into()));
        assert_eq!(choose(&stuck, &relays).await, (true, "192.0.2.1:1".into()));

        relays.note_failure("192.0.2.1:9", t0);
        assert_eq!(choose(&stuck, &relays).await, (true, "192.0.2.3:1".into()));

        // Nothing good is left, so the oldest failure is used.
        relays.note_failure("192.0.2.3:9", t0 + Duration::from_millis(1));
        assert_eq!(
            choose(&varied, &relays).await,
            (false, "192.0.2.1:1".into())
        );
    }

    #[tokio::test]
    async fn a_silent_relay_server_is_replaced_by_a_known_one() {
        let (_silent, silent) = bind().await;
        let working = relay_server(&["192.0.2.2:1"]).await;
        let relays = RelayHistory::default();
        relays.note_server(&working);
        let chosen = choose(&silent.to_string(), &relays).await;
        assert_eq!(chosen, (true, "192.0.2.2:1".into()));
    }

    #[tokio::test]
    async fn open_ptcp_repeats_a_lost_sync() {
        let (client, client_addr) = bind().await;
        let (server, addr) = bind().await;
        client.connect(addr).await.unwrap();
        reply(&server, client_addr, "200 Repeated", 1).await;
        let serve = async {
            let (mut lost, mut repeated) = ([0u8; 64], [0u8; 64]);
            let n = server.recv(&mut lost).await.unwrap();
            assert_eq!(server.recv(&mut repeated).await.unwrap(), n);
            assert_eq!(lost, repeated);
            server.send_to(&repeated[..n], client_addr).await.unwrap();
        };
        let mut session = PTCPSession::new();
        let (res, _) = tokio::join!(open_ptcp(&client, &mut session), serve);
        res.unwrap();
    }

    #[test]
    fn command_tail_rejects_short_command_payload() {
        let body = PTCPBody::Command(vec![0x10, 0x20]);
        assert!(command_tail(&body, 12, "relay sign").is_err());
    }

    #[test]
    fn command_tail_rejects_non_command_body() {
        let body = PTCPBody::Sync;
        assert!(command_tail(&body, 12, "relay sign").is_err());
    }

    #[test]
    fn parse_response_accepts_lf_only_separator() {
        let raw = "HTTP/1.1 200 OK\nCSeq:1\nServer:device\n\n";
        let res = DHResponse::parse_response(raw).expect("lf-only response should parse");
        assert_eq!(res.headers.get("CSeq").map(String::as_str), Some("1"));
        assert_eq!(
            res.headers.get("Server").map(String::as_str),
            Some("device")
        );
    }

    #[test]
    fn parse_response_random_inputs_do_not_panic() {
        let mut rng = StdRng::seed_from_u64(0xD0A1_CE55);
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-: \r\n\t";
        for _ in 0..1500 {
            let len = rng.gen_range(0..256);
            let s: String = (0..len)
                .map(|_| {
                    let idx = rng.gen_range(0..alphabet.len());
                    alphabet[idx] as char
                })
                .collect();
            let result = panic::catch_unwind(|| DHResponse::parse_response(&s));
            assert!(result.is_ok(), "parse_response panicked for input: {:?}", s);
        }
    }
}
