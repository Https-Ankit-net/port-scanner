# How it works

## TCP and UDP in one paragraph

TCP is a conversation: the two sides agree to talk (the handshake), number every piece, resend what's lost, and say goodbye. Web, SSH, mail and databases use it. UDP just throws packets and hopes: no handshake, no guarantee, but fast. DNS lookups, video calls and games use it. SafeScan scans TCP only, because TCP's handshake gives clear answers; a UDP port usually just stays silent whether it's open or not.

## The three-way handshake

```
client                       server
  | ------ SYN ------------>  |   "I'd like to talk on port 22"
  | <----- SYN-ACK ---------  |   "OK, I'm listening"
  | ------ ACK ------------>  |   "Great, let's go"
```

A port is a numbered door on a machine (1 to 65,535). A program "listens" on a port to accept connections there.

## Open, closed, filtered

SafeScan calls `connect()` for each port. The operating system sends the SYN and reports what happened:

| What came back | Python sees | SafeScan says | Meaning |
|---|---|---|---|
| SYN-ACK | `connect()` succeeds | **open** | A program is listening |
| RST (reset) | `ConnectionRefusedError` | **closed** | The machine is up, nothing listens there |
| Nothing, until the timeout | `TimeoutError` | **filtered** | A firewall dropped the packet |

### Connect scan vs SYN scan

A connect scan lets the operating system do the full handshake, so any user can run it. A **SYN ("half-open") scan**, nmap's default, builds packets by hand: send SYN, read the SYN-ACK or RST, then send RST instead of the final ACK. The connection never completes, so many applications never log it. Building raw packets needs raw sockets, which need root (Administrator on Windows). SafeScan stays with connect scans so it needs no special rights and every line is easy to read.

## What a firewall does to a scan

A firewall sits between you and the ports and decides which packets get through.

- **Drop** (silently discard): no reply, the scanner waits for the timeout, the port shows **filtered**. Scans get slow, and you can't tell what's behind it.
- **Reject** (send RST or an ICMP error): the port looks **closed**. Fast for everyone.
- **Allow**: you see the real state.

So "filtered" tells a defender the firewall is doing its job, and tells an attacker there's something worth hiding.

## Why banner grabbing matters

The port number is a convention, not a rule. Admins move SSH to 2222 to cut log noise, developers run web servers on 8081, Redis can sit on 6380. Attackers move things too: a backdoor on port 443 looks like HTTPS at a glance.

Many services introduce themselves as soon as you connect:

| Service | First words |
|---|---|
| SSH | `SSH-2.0-OpenSSH_9.6` |
| FTP | `220 ... FTP ready` |
| SMTP | `220 mail.example.com ESMTP` |
| VNC | `RFB 003.008` |
| Telnet | a `login:` prompt |

Web servers wait for the client, so SafeScan sends one `HEAD / HTTP/1.0` on web ports and reads the status line and `Server:` header. A Redis that requires a password answers `-NOAUTH`. SafeScan compares the banner with its fingerprint list first and uses the port number only when the banner says nothing. In the demo all five services are on non-standard ports, and all five are named correctly.

Banner grabbing is gentle: one short read, at most one small request, then the connection closes.

## How a port gets its risk

The risk follows the *service*, not the number: Telnet on 2323 is still Telnet.

- **High**: plain-text logins (Telnet, FTP) or services attackers hunt for when exposed (SMB, RDP, VNC, Redis, MongoDB, Elasticsearch, Memcached, databases, MS-RPC).
- **Medium**: plain HTTP, SMTP, POP3, IMAP without TLS.
- **Low**: SSH (if keys only and patched), HTTPS, DNS.
- **Info**: unknown services. Still part of the attack surface: find the owner (`ss -tlnp`) and close it if unneeded.

## Why defenders scan their own networks

The **attack surface** is everything an attacker can reach and talk to. Each open port is part of it. Attackers scan the whole internet within hours of a new bug, so defenders need to know first. That practice is **attack surface management**:

1. Scan your own hosts on a schedule.
2. Compare with the last scan (`safescan diff`). A newly opened port means someone started a service.
3. For every open port: is it needed? Is it patched? Should a firewall hide it?
4. Close what isn't needed. The cheapest port to defend is a closed one.
