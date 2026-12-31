"""KiddoGate built-in App, Category, ASN, SafeSearch, Private Relay, and DoH signature catalog."""
import ipaddress
import json
import os
import re
import socket
import tempfile
import urllib.parse
import urllib.request
from typing import Dict, List

CATALOG_CACHE_PATH = "/var/db/kiddogate_catalog_cache.json"
DEFAULT_REMOTE_CATALOG_URL = ""
_DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$")

# Apple iCloud Private Relay & MASQUE proxy domains (returning NXDOMAIN cleanly disables Private Relay on iOS/macOS)
PRIVATE_RELAY_DOMAINS: List[str] = [
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "mask-api.icloud.com",
    "mask.apple-dns.net",
    "canary.mask.apple-dns.net"
]

# Apple iCloud Private Relay ingress proxy IPv4 ranges (drops already-established Safari Private Relay tunnels)
PRIVATE_RELAY_CIDRS: List[str] = [
    "17.248.128.0/18",
    "17.253.31.0/24",
    "172.224.0.0/13"
]

# Apps automatically blocked during Homework / Focus Mode (Social Media, Gaming, Video Streaming, Chat)
HOMEWORK_MODE_SERVICES: List[str] = [
    "tiktok", "youtube", "instagram", "snapchat", "discord",
    "roblox", "fortnite", "rockstar", "steam", "twitch", "netflix",
    "plex", "jellyfin",
    "reddit", "facebook", "x"
]

HOMEWORK_MODE_CATEGORIES: List[str] = [
    "social", "gaming", "streaming", "chat", "adult", "gambling", "dating", "piracy"
]

# Service-to-ASN mapping for automatic BGP IPv4 prefix updates via RIPE Stat API
# Strictly single-tenant ASNs only (never shared CDN or multi-product ASNs like Meta AS32934,
# Akamai, Fastly, or Cloudflare) so blocking one app never collateral-blocks unrelated services.
SERVICE_ASNS: Dict[str, List[str]] = {
    "tiktok": ["AS138699", "AS396986"],
    "roblox": ["AS22697"],
    "steam": ["AS32590"],
    "netflix": ["AS2906"],
    "twitch": ["AS46489"]
}

# Curated Community Category Blocklist Feed URLs (OISD / StevenBlack / BlocklistProject)
# Parsed and capped cleanly per category so Unbound reloads fast and reliably
COMMUNITY_FEED_URLS: Dict[str, List[str]] = {
    "adult": [
        "https://blocklistproject.github.io/Lists/alt-version/porn-nl.txt",
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts"
    ],
    "gambling": [
        "https://blocklistproject.github.io/Lists/alt-version/gambling-nl.txt",
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts"
    ],
    "social": [
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts"
    ],
    "piracy": [
        "https://blocklistproject.github.io/Lists/alt-version/piracy-nl.txt",
        "https://blocklistproject.github.io/Lists/alt-version/torrent-nl.txt"
    ],
    "dating": [
        "https://raw.githubusercontent.com/aziNs/Blocklist/main/Dating"
    ],
    "gaming": [
        "https://blocklistproject.github.io/Lists/alt-version/gaming-nl.txt"
    ]
}
MAX_FEED_DOMAINS_PER_CATEGORY = 6000

# Built-in Application & Service signatures (Domains + well-known ports/CIDRs)
BUILTIN_SERVICES: Dict[str, Dict[str, List[str]]] = {
    "tiktok": {
        "domains": [
            "tiktok.com", "www.tiktok.com", "tiktokv.com", "tiktokv.us",
            "tiktokv.eu", "tiktokw.us", "tiktokw.eu", "tiktokcdn.com",
            "tiktokcdn-us.com", "tiktokcdn-eu.com", "tiktokcdn-in.com",
            "tiktokd.org", "tiktokd.net", "tiktok-row.net", "ttwstatic.com",
            "ttlivecdn.com", "ttoversea.net", "ttoverseaus.net",
            "byteoversea.com", "byteoversea.net", "bytedance.com", "bytedance.net",
            "bytefcdn-oversea.com", "bytefcdn-ttpeu.com", "bytegecko.com",
            "byteglb.com", "byteigtm.com", "bytemaimg.com", "bytescm.com",
            "ibytedtos.com", "ibyteimg.com", "ipstatp.com", "isnssdk.com",
            "muscdn.com", "musical.ly", "sgpstatp.com", "sgsnssdk.com",
            "capcut.com", "lemon8-app.com",
            "tiktokcdn-us.com.edgesuite.net", "tiktokv.com.edgesuite.net",
            "tiktokv.us.edgesuite.net", "tiktokw.us.edgesuite.net",
            "ttcdn-us.com", "ttcdn-tos.kkimg.com", "tik-tokapi.com",
            "byteeffecttos-g.com", "hypstarcdn.com", "snssdk.com",
            "byteintlapi.com", "tiktokrow-cdn.com", "ttdns2.com",
            "tiktokw.com", "tiktokglobalshop.com", "tiktokglobalshopv.com", "bytedapm.com",
            "bytegoofy.com", "byteimg.com"
        ],
        # Strictly dedicated ByteDance / TikTok prefixes only (no shared Akamai/Fastly/ISP ranges)
        "cidrs": [
            "130.44.212.0/22",
            "139.177.224.0/19",
            "147.160.176.0/20",
            "161.117.0.0/16",
            "192.64.14.0/23"
        ],
        "ports": []
    },
    "youtube": {
        "domains": [
            "youtube.com", "www.youtube.com", "m.youtube.com", "youtu.be",
            "googlevideo.com", "ytimg.com", "i.ytimg.com", "s.ytimg.com",
            "youtubei.googleapis.com", "youtube.googleapis.com",
            "youtube-nocookie.com", "youtube-ui.l.google.com",
            "yt3.ggpht.com", "wide-youtube.l.google.com"
        ],
        "ports": []
    },
    "instagram": {
        "domains": [
            "instagram.com", "www.instagram.com", "cdninstagram.com",
            "i.instagram.com", "graph.instagram.com", "ig.me", "igsonar.com",
            "instagr.am", "threads.net"
        ],
        # Do NOT block shared Meta /14-/16 CIDRs here; Instagram is enforced cleanly via
        # Unbound DNS + Suricata L7 SNI so Messenger Kids & WhatsApp keep working!
        "cidrs": [],
        "ports": []
    },
    "snapchat": {
        "domains": ["snapchat.com", "www.snapchat.com", "sc-cdn.net", "snapkit.co", "snap.com"],
        "ports": []
    },
    "discord": {
        "domains": ["discord.com", "discordapp.com", "discord.gg", "discordapp.net", "discord.media"],
        "ports": []
    },
    "roblox": {
        "domains": ["roblox.com", "www.roblox.com", "rbxcdn.com", "robloxlabs.com", "rbxinfra.net"],
        # Roblox owns dedicated AS22697 (128.116.0.0/16); never block generic ephemeral ports 49152:65535
        # so FaceTime, Zoom, and Nintendo/video calls remain unaffected.
        "cidrs": ["128.116.0.0/16"],
        "ports": []
    },
    "fortnite": {
        "domains": ["epicgames.com", "fortnite.com", "unrealengine.com", "ol.epicgames.com"],
        "ports": ["5795:5847"]
    },
    "rockstar": {
        "domains": [
            "rockstargames.com", "rsg.sc", "ros.rockstargames.com",
            "socialclub.rockstargames.com", "gamedownloads.rockstargames.com",
            "take2games.com"
        ],
        "ports": ["6672"]
    },
    "steam": {
        "domains": ["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "valve.software"],
        "ports": ["27015:27050"]
    },
    "twitch": {
        "domains": ["twitch.tv", "www.twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net"],
        "ports": []
    },
    "netflix": {
        "domains": ["netflix.com", "www.netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"],
        "ports": []
    },
    "reddit": {
        "domains": ["reddit.com", "www.reddit.com", "old.reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"],
        "ports": []
    },
    "facebook": {
        "domains": [
            "facebook.com", "www.facebook.com", "m.facebook.com", "fb.com",
            "fb.me", "fbcdn.net", "fbsbx.com", "fbpigeon.com",
            "messenger.com", "www.messenger.com", "m.me", "msngr.com",
            "edge-mqtt.facebook.com", "mqtt-mini.facebook.com",
            "star.c10r.facebook.com", "star-mini.c10r.facebook.com",
            "web.facebook.com", "b-api.facebook.com", "b-graph.facebook.com",
            "graph.facebook.com", "rupload.facebook.com", "connect.facebook.net",
            "tfbnw.net", "facebook-hardware.com"
        ],
        # Enforced cleanly via Unbound DNS + resolved Facebook/Messenger IPs + Suricata L7 SNI
        # (omits blanket Meta AS32934 CIDRs so WhatsApp & Messenger Kids aren't collateral-blocked)
        "cidrs": [],
        "ports": []
    },
    "x": {
        "domains": ["twitter.com", "x.com", "t.co", "twimg.com"],
        "ports": []
    },
    "characterai": {
        "domains": ["character.ai", "beta.character.ai", "c.ai", "characterai.io", "neo.character.ai"],
        "ports": []
    },
    "chatgpt": {
        "domains": ["chatgpt.com", "chat.openai.com", "openai.com", "oaistatic.com", "oaiusercontent.com"],
        "ports": []
    },
    "whatsapp": {
        "domains": ["whatsapp.com", "www.whatsapp.com", "web.whatsapp.com", "whatsapp.net", "wa.me"],
        "ports": []
    },
    "telegram": {
        "domains": ["telegram.org", "web.telegram.org", "t.me", "telegram.me", "tdesktop.com", "telesco.pe"],
        "ports": []
    },
    "minecraft": {
        "domains": ["minecraft.net", "www.minecraft.net", "mojang.com", "minecraftservices.com", "realms.minecraft.net"],
        "ports": []
    },
    "playstation": {
        "domains": ["playstation.net", "playstation.com", "sonyentertainmentnetwork.com", "playstationnetwork.com"],
        "ports": []
    },
    "xbox": {
        "domains": ["xboxlive.com", "xbox.com", "xboxservices.com", "xboxab.com"],
        "ports": []
    },
    "nintendo": {
        "domains": ["nintendo.net", "nintendowifi.net", "nintendo.com", "eshop.nintendo.net"],
        "ports": []
    },
    "disneyplus": {
        "domains": ["disneyplus.com", "www.disneyplus.com", "bamgrid.com", "dssott.com", "disney-plus.net"],
        "ports": []
    },
    "primevideo": {
        "domains": ["primevideo.com", "www.primevideo.com", "amazonvideo.com", "aiv-cdn.net", "aiv-delivery.net"],
        "ports": []
    },
    "hulu": {
        "domains": ["hulu.com", "www.hulu.com", "hulustream.com", "huluim.com"],
        "ports": []
    },
    "max": {
        "domains": ["max.com", "www.max.com", "hbomax.com", "hbomaxcdn.com"],
        "ports": []
    },
    "spotify": {
        "domains": ["spotify.com", "open.spotify.com", "scdn.co", "spotifycdn.com", "spclient.wg.spotify.com"],
        "ports": []
    },
    "pinterest": {
        "domains": ["pinterest.com", "www.pinterest.com", "pinimg.com", "pin.it"],
        "ports": []
    },
    "threads": {
        "domains": ["threads.net", "www.threads.net", "threads.com"],
        "ports": []
    },
    "plex": {
        "domains": [
            "plex.tv", "www.plex.tv", "app.plex.tv", "plex.direct",
            "plex.bz", "plex.services", "myplex.tv", "plexapp.com"
        ],
        "ports": ["32400"]
    },
    "jellyfin": {
        "domains": ["jellyfin.org"],
        "ports": ["8096", "8920"]
    }
}

# Built-in Content Categories mapped to domains AND built-in service signatures
BUILTIN_CATEGORIES: Dict[str, List[str]] = {
    "social": [
        "tiktok.com", "instagram.com", "snapchat.com", "facebook.com",
        "twitter.com", "x.com", "reddit.com", "pinterest.com", "tumblr.com",
        "threads.net", "bsky.app", "linkedin.com", "bereal.com", "vk.com"
    ],
    "gaming": [
        "roblox.com", "epicgames.com", "fortnite.com", "rockstargames.com", "rsg.sc",
        "steampowered.com", "steamcommunity.com", "minecraft.net", "xbox.com", "XboxLive.com",
        "playstation.com", "playstation.net", "ea.com", "blizzard.com",
        "battle.net", "riotgames.com", "leagueoflegends.com", "valorant.com",
        "nintendo.com", "nintendo.net", "poki.com", "crazygames.com",
        "coolmathgames.com", "itch.io", "chess.com"
    ],
    "streaming": [
        "youtube.com", "youtu.be", "googlevideo.com", "netflix.com",
        "nflxvideo.net", "twitch.tv", "hulu.com", "disneyplus.com",
        "primevideo.com", "max.com", "hbomax.com", "peacocktv.com",
        "crunchyroll.com", "paramountplus.com", "pluto.tv", "tubitv.com",
        "dailymotion.com", "vimeo.com", "kick.com"
    ],
    "chat": [
        "discord.com", "discordapp.com", "discord.gg", "whatsapp.com",
        "whatsapp.net", "telegram.org", "t.me", "messenger.com",
        "signal.org", "skype.com", "viber.com", "wechat.com", "line.me",
        "guilded.gg", "slack.com"
    ],
    "adult": [
        "porn.com", "sex.com", "xxx.com", "adult.com", "hentai.com",
        "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com",
        "redtube.com", "youporn.com", "onlyfans.com", "chaturbate.com",
        "stripchat.com", "livejasmin.com", "bongacams.com", "camsoda.com",
        "spankbang.com", "eporner.com", "tube8.com", "thumbzilla.com",
        "brazzers.com", "realitykings.com", "naughtyamerica.com",
        "rule34.xxx", "nhentai.net", "hanime.tv", "literotica.com",
        "fetlife.com", "fansly.com", "manyvids.com", "motherless.com",
        "heavy-r.com", "fuq.com", "txxx.com", "hclips.com", "upornia.com",
        "tnaflix.com", "empflix.com", "drtuber.com", "sunporno.com",
        "beeg.com", "HQporner.com", "daftsex.com", "sxyprn.com",
        "porntrex.com", "javhd.com", "missav.com", "gelbooru.com",
        "danbooru.donmai.us", "e621.net", "luscious.net", "redgifs.com",
        "cam4.com", "myfreecams.com", "flirt4free.com", "imlive.com",
        "jerkmate.com", "faphouse.com", "vixen.com", "blacked.com",
        "tushy.com", "deeper.com", "bangbros.com", "mofos.com",
        "babes.com", "twistys.com", "digitalplayground.com", "wicked.com",
        "evilangel.com", "kink.com", "playboy.com", "penthouse.com",
        "hustler.com"
    ],
    "gambling": [
        "draftkings.com", "fanduel.com", "bet365.com", "betmgm.com",
        "pokerstars.com", "stake.com", "888casino.com", "caesars.com",
        "williamhill.com", "bovada.lv", "betway.com", "unibet.com",
        "bwin.com", "partypoker.com", "fanatics.com", "prizepicks.com",
        "underdogfantasy.com", "kalshi.com", "polymarket.com", "roobet.com"
    ],
    "dating": [
        "tinder.com", "bumble.com", "hinge.co", "match.com",
        "okcupid.com", "plentyoffish.com", "pof.com", "eharmony.com",
        "badoo.com", "grindr.com", "zoosk.com", "coffee-meets-bagel.com",
        "feeld.co", "ashleymadison.com", "seeking.com"
    ],
    "piracy": [
        "thepiratebay.org", "1337x.to", "rarbg.to", "yts.mx",
        "nyaa.si", "fitgirl-repacks.site", "torrentgalaxy.to",
        "limetorrents.lol", "eztvx.to", "rutracker.org", "fmoviesz.to",
        "soap2day.id", "123moviesfree.net", "libgen.is", "z-lib.gs",
        "sci-hub.se"
    ],
    "vpn": [
        "engage.cloudflareclient.com", "zero-trust-client.cloudflareclient.com",
        "warp.plus", "one.one.one.one",
        "protonvpn.com", "protonvpn.net",
        "nordvpn.com", "nordcdn.com", "nordaccount.com",
        "expressvpn.com", "xvtelink.com",
        "mullvad.net", "surfshark.com", "windscribe.com",
        "psiphon.ca", "psiphon3.com", "tunnelbear.com",
        "hide.me", "hidemyass.com", "privateinternetaccess.com",
        "cyberghostvpn.com", "hotspotshield.com", "ultrasurf.us",
        "betternet.co", "x-vpn.com", "supervpn.net", "thundervpn.com",
        "torproject.org", "croxyproxy.com", "proxysite.com",
        "kproxy.com", "blockaway.net", "plainproxies.com"
    ],
    "ai": [
        "character.ai", "c.ai", "characterai.io", "chatgpt.com", "openai.com",
        "claude.ai", "perplexity.ai", "poe.com", "janitorai.com",
        "crushon.ai", "replika.com", "chai.ml", "spicychat.ai", "polybuzz.ai"
    ]
}

# VPN tunnel ports blocked per-profile when the 'vpn' category is enabled (WireGuard, OpenVPN, L2TP, PPTP)
VPN_BLOCK_PORTS: List[str] = ["51820", "1194", "1701", "1723"]

# Maps each Content Category to all Built-in App/Service signatures (domains + CIDRs + ports + ASNs)
CATEGORY_TO_SERVICES: Dict[str, List[str]] = {
    "social": ["tiktok", "instagram", "snapchat", "facebook", "reddit", "x", "pinterest", "threads"],
    "gaming": ["roblox", "fortnite", "rockstar", "steam", "minecraft", "playstation", "xbox", "nintendo"],
    "streaming": ["youtube", "twitch", "netflix", "tiktok", "disneyplus", "primevideo", "hulu", "max", "plex", "jellyfin"],
    "chat": ["discord", "snapchat", "facebook", "whatsapp", "telegram"],
    "ai": ["characterai", "chatgpt"],
    "adult": [],
    "gambling": [],
    "dating": [],
    "piracy": [],
    "vpn": []
}

# Well-known public DoH / DoT resolvers to block when block_doh is enabled
DOH_RESOLVER_IPS: List[str] = [
    "1.1.1.1", "1.0.0.1",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
    "94.140.14.14", "94.140.15.15"
]

SAFESEARCH_CNAME_MAP: Dict[str, str] = {
    "www.google.com": "forcesafesearch.google.com",
    "google.com": "forcesafesearch.google.com",
    "www.bing.com": "strict.bing.com",
    "bing.com": "strict.bing.com",
    "duckduckgo.com": "safe.duckduckgo.com",
    "www.duckduckgo.com": "safe.duckduckgo.com",
    "pixabay.com": "safesearch.pixabay.com"
}

YOUTUBE_HOSTNAMES: List[str] = [
    "www.youtube.com",
    "m.youtube.com",
    "youtubei.googleapis.com",
    "youtube.googleapis.com",
    "www.youtube-nocookie.com"
]

DAY_MAP = {0: "mon", 1: "tue", 2: "wed", 3: "thu", 4: "fri", 5: "sat", 6: "sun"}


def _sanitize_domain_list(raw_list) -> List[str]:
    if not isinstance(raw_list, list):
        return []
    out: List[str] = []
    seen = set()
    for item in raw_list[:500]:
        d = str(item or "").strip().lower().lstrip("*.")
        if d and "." in d and _DOMAIN_RE.match(d) and d not in seen:
            seen.add(d)
            out.append(d)
    return out


def merge_catalog_payload(payload: Dict) -> Dict[str, int]:
    """Safely merge domain-only updates from a validated catalog.json into BUILTIN_SERVICES & BUILTIN_CATEGORIES."""
    added_svc = 0
    added_cat = 0
    if not isinstance(payload, dict):
        return {"services_added": 0, "categories_added": 0}

    svcs = payload.get("services")
    if isinstance(svcs, dict):
        for svc_id, svc_doms in svcs.items():
            k = re.sub(r"[^a-z0-9_-]", "", str(svc_id or "").strip().lower())
            if not k:
                continue
            clean_doms = _sanitize_domain_list(svc_doms)
            if not clean_doms:
                continue
            if k in BUILTIN_SERVICES:
                existing = set(BUILTIN_SERVICES[k].get("domains", []))
                for d in clean_doms:
                    if d not in existing:
                        BUILTIN_SERVICES[k]["domains"].append(d)
                        existing.add(d)
                        added_svc += 1
            else:
                BUILTIN_SERVICES[k] = {"domains": clean_doms, "ports": []}
                added_svc += len(clean_doms)

    cats = payload.get("categories")
    if isinstance(cats, dict):
        for cat_id, cat_doms in cats.items():
            k = re.sub(r"[^a-z0-9_-]", "", str(cat_id or "").strip().lower())
            if not k or k not in BUILTIN_CATEGORIES:
                continue
            clean_doms = _sanitize_domain_list(cat_doms)
            existing = set(d.lower() for d in BUILTIN_CATEGORIES[k])
            for d in clean_doms:
                if d not in existing:
                    BUILTIN_CATEGORIES[k].append(d)
                    existing.add(d)
                    added_cat += 1

    return {"services_added": added_svc, "categories_added": added_cat}


def apply_cached_catalog_overrides() -> None:
    """Load cached remote catalog.json overrides (if present) on daemon startup."""
    if not os.path.exists(CATALOG_CACHE_PATH):
        return
    try:
        with open(CATALOG_CACHE_PATH, "r", encoding="utf-8") as f:
            payload = json.load(f)
        merge_catalog_payload(payload)
    except Exception:
        pass


def is_safe_public_https_url(url: str) -> bool:
    """Verify URL uses https:// and resolves exclusively to public global IP addresses (blocks SSRF)."""
    try:
        parsed = urllib.parse.urlparse((url or "").strip())
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            return False
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443, type=socket.SOCK_STREAM)
        if not infos:
            return False
        for fam, _, _, _, sockaddr in infos:
            ip_obj = ipaddress.ip_address(sockaddr[0])
            if (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or
                    ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified):
                return False
        return True
    except Exception:
        return False


class _SafePublicRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not is_safe_public_https_url(newurl):
            raise urllib.error.URLError("Blocked redirect to non-public or non-HTTPS URL")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def refresh_remote_catalog(url: str = "") -> Dict:
    """Fetch HTTPS catalog.json (max 512 KB, SSRF-guarded), validate strictly, save atomically (0600), and merge."""
    target_url = (url or DEFAULT_REMOTE_CATALOG_URL or "").strip()
    if not target_url:
        return {"result": "skipped", "reason": "No remote catalog_url configured"}
    if not is_safe_public_https_url(target_url):
        return {"result": "rejected", "reason": "Remote catalog_url must be a public https:// URL"}
    try:
        opener = urllib.request.build_opener(_SafePublicRedirectHandler())
        req = urllib.request.Request(target_url, headers={"User-Agent": "KiddoGate-Catalog/3.0"})
        with opener.open(req, timeout=10) as resp:
            raw = resp.read(524288)
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict) or ("services" not in payload and "categories" not in payload):
            return {"result": "failed", "reason": "Invalid catalog.json schema"}
        counts = merge_catalog_payload(payload)
        os.makedirs(os.path.dirname(CATALOG_CACHE_PATH), exist_ok=True)
        fd, tmp_p = tempfile.mkstemp(dir=os.path.dirname(CATALOG_CACHE_PATH), prefix=".kg_cat_")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as tf:
                json.dump(payload, tf, indent=2)
            os.chmod(tmp_p, 0o600)
            os.replace(tmp_p, CATALOG_CACHE_PATH)
        except Exception:
            try:
                os.unlink(tmp_p)
            except OSError:
                pass
            raise
        return {"result": "ok", "version": str(payload.get("version", "")), **counts}
    except Exception as exc:
        return {"result": "failed", "reason": str(exc)}


# Trusted infrastructure/CDN parent domains exempt from heuristic keyword classification
_HEURISTIC_SAFE_PARENTS = (
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
    "apple.com", "icloud.com", "mzstatic.com", "aaplimg.com",
    "microsoft.com", "msftncsi.com", "windowsupdate.com", "office.com", "live.com",
    "amazon.com", "amazonaws.com", "cloudfront.net", "akamai.net", "akamaized.net",
    "fastly.net", "cloudflare.com", "github.com", "githubusercontent.com",
    "wikipedia.org", "wikimedia.org", "mozilla.org", "ubuntu.com", "debian.org",
    "opnsense.org", "freebsd.org"
)

# High-confidence heuristic content rules for brand-new/unlisted bypass & risky domains
_SUSPICIOUS_DOMAIN_RULES = (
    ("vpn", "Web Proxy / Unblocker", "high", re.compile(
        r"(?:^|[.-])(webproxy|croxyproxy|rammerhead|holyunblocker|holy-unblocker|"
        r"ultraviolet-proxy|uv-proxy|unblocker|proxysite|proxy-site|hide-my-ass|"
        r"hidemyass|kproxy|hidester|blockaway|plainproxies|vpnbook|freevpn|free-vpn|"
        r"shadowsocks|v2ray|psiphon|ultrasurf)(?:$|[.-])"
    )),
    ("adult", "Adult / Explicit", "high", re.compile(
        r"(?:^|[.-])(porn|pornhub|xvideos|xnxx|xhamster|hentai|nhentai|rule34|nsfw|"
        r"onlyfans|chaturbate|stripchat|brazzers|camgirl|sexchat|redtube|youporn|"
        r"spankbang|eporner|xxx)(?:$|[.-])|\.xxx$"
    )),
    ("gambling", "Gambling / Betting", "medium", re.compile(
        r"(?:^|[.-])(casino|sportsbook|bet365|draftkings|fanduel|pokerstars|"
        r"slot-machine|online-slots|blackjack-online|roulette-online|gamble|gambling|"
        r"betting|bookmaker)(?:$|[.-])"
    )),
    ("gaming", "Unblocked Games Mirror", "medium", re.compile(
        r"(?:^|[.-])(unblockedgames|unblocked-games|games-unblocked|classroom6x|"
        r"classroom-6x|6x-games|76games|poki-unblocked|coolmath-unblocked|"
        r"freegames-unblocked|crazygames|y8games)(?:$|[.-])"
    )),
    ("ai", "AI Companion / Chatbot", "medium", re.compile(
        r"(?:^|[.-])(characterai|character-ai|janitorai|spicychat|crushon|chub|"
        r"candy-ai|talkie-ai|polyai|replika|nsfw-ai|undress-ai)(?:$|[.-])"
    )),
)


_VALID_DNS_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+$"
)


def classify_suspicious_domain(domain: str) -> tuple:
    """
    Fast, zero-MITM heuristic classifier for brand-new or unlisted bypass, proxy, adult,
    gambling, unblocked-games, and AI-companion domains.
    Returns (category_id, human_label, severity) or ("", "", "") if benign/unknown.
    """
    dom = (domain or "").lower().strip().rstrip(".")
    if not dom or len(dom) > 253 or not _VALID_DNS_HOST_RE.match(dom):
        return "", "", ""
    for safe_p in _HEURISTIC_SAFE_PARENTS:
        if dom == safe_p or dom.endswith("." + safe_p):
            return "", "", ""
    for cat_id, label, sev, pat in _SUSPICIOUS_DOMAIN_RULES:
        if pat.search(dom):
            return cat_id, label, sev
    return "", "", ""


