from .config import CFG

FEATURES = {
    "apache": ("Apache web server, vhosts and certificates", ["web"]),
    "nginx": ("Nginx web server and vhosts", ["nginx"]),
    "mail": ("Mail server (Postfix/Dovecot)", ["mail"]),
    "docker": ("Docker", ["docker"]),
    "firewall": ("Firewall (iptables, nftables or ufw)", ["firewall"]),
    "fail2ban": ("Fail2ban", ["fail2ban"]),
    "minecraft": ("Minecraft server", ["minecraft"]),
    "media": ("Medien (Jellyfin, jDownloader, Bibliothek, Konvertierung)", ["media"]),
}
PROVIDER_FEATURE = {"apache": "apache", "nginx": "nginx", "certs": "apache", "mail": "mail", "docker": "docker", "firewall": "firewall",
                    "minecraft": "minecraft", "media": "media", "mediaconvert": "media"}


DEFAULT_OFF = {"nginx"}


def enabled(name):
    return bool((CFG.get("features") or {}).get(name, name not in DEFAULT_OFF))


def provider_on(provider):
    f = PROVIDER_FEATURE.get(provider)
    return enabled(f) if f else True


def hidden_pages():
    return sorted(p for f, (_, pages) in FEATURES.items() if not enabled(f) for p in pages)
