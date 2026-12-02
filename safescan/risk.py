"""Rate every open port: high / medium / low / info, with a reason and a fix.
Rules are keyed by the *identified* service, so Telnet on port 2323 is still
rated as Telnet."""

RULES = {
    "Telnet": ("high", "Telnet sends everything, passwords included, as plain text.",
               "Turn Telnet off and use SSH."),
    "FTP": ("high", "FTP sends the username and password as plain text.",
            "Use SFTP (over SSH) or FTPS instead."),
    "SMB": ("high", "SMB is a favourite attack target: WannaCry spread through it in 2017 (EternalBlue).",
            "Never expose SMB beyond the local network; block 139/445 at the firewall and patch."),
    "RDP": ("high", "Exposed Remote Desktop is brute-forced constantly and had the BlueKeep bug.",
            "Reach it only through a VPN, with Network Level Authentication and MFA."),
    "VNC": ("high", "VNC often has a weak password or none, and many versions don't encrypt.",
            "Reach it only through SSH or a VPN; use a strong password."),
    "Redis": ("high", "Redis was built for trusted networks; an exposed one can be read, wiped or taken over.",
              "Bind it to 127.0.0.1, require a password (ACLs), firewall the port."),
    "MongoDB": ("high", "Exposed MongoDB servers have been wiped and held for ransom by the thousand.",
                "Bind to localhost or a private network and turn on authentication."),
    "Elasticsearch": ("high", "Open Elasticsearch clusters have leaked billions of records.",
                      "Bind to a private network and enable security (login + TLS)."),
    "Memcached": ("high", "Memcached has no login and was abused for record-size DDoS attacks.",
                  "Bind to localhost and firewall the port."),
    "MySQL": ("high", "A database reachable from the network gets brute-forced and probed for bugs.",
              "Keep databases on a private network, reachable only by the app; firewall the port."),
    "PostgreSQL": ("high", "A database reachable from the network gets brute-forced and probed for bugs.",
                   "Keep databases on a private network, reachable only by the app; firewall the port."),
    "MSSQL": ("high", "A database reachable from the network gets brute-forced and probed for bugs.",
              "Keep databases on a private network; firewall the port."),
    "Oracle": ("high", "A database reachable from the network gets brute-forced and probed for bugs.",
               "Keep databases on a private network; firewall the port."),
    "MS-RPC": ("high", "Microsoft RPC exposes many Windows services and has a long history of worms.",
               "Block it at the firewall for anything outside the local network."),
    "HTTP": ("medium", "Plain HTTP isn't encrypted: logins and cookies can be read or changed in transit.",
             "Serve the site over HTTPS and redirect HTTP to it."),
    "SMTP": ("medium", "A mail server facing the network must not be an open relay for spammers.",
             "Require authentication for sending; use STARTTLS."),
    "POP3": ("medium", "POP3 without TLS sends the mail password as plain text.", "Use POP3S (995)."),
    "IMAP": ("medium", "IMAP without TLS sends the mail password as plain text.", "Use IMAPS (993)."),
    "SSH": ("low", "SSH is encrypted and fine to expose, if passwords are off and it's patched.",
            "Allow key-based logins only, disable root login, consider fail2ban."),
    "HTTPS": ("low", "Encrypted web traffic. The risk is in the web app itself, not the port.",
              "Keep the server and TLS settings up to date."),
    "DNS": ("low", "Fine for a DNS server; an open resolver can be abused for DDoS amplification.",
            "Answer recursive queries only for your own network."),
}
UNKNOWN = ("info", "Unknown service: every open port is part of the attack surface.",
           "Find out what program owns it (ss -tlnp) and close it if it isn't needed.")
LEVELS = ["high", "medium", "low", "info"]


def rate(service):
    """(level, reason, fix) for an identified service."""
    return RULES.get(service, UNKNOWN)
