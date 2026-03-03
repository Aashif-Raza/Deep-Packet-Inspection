/**
 * Shared types and data structures for DPI scanning
 */

// Application Types Enum Equivalent
const AppType = {
    UNKNOWN: 0,
    HTTP: 1,
    HTTPS: 2,
    DNS: 3,
    TLS: 4,
    QUIC: 5,
    GOOGLE: 6,
    FACEBOOK: 7,
    YOUTUBE: 8,
    TWITTER: 9,
    INSTAGRAM: 10,
    NETFLIX: 11,
    AMAZON: 12,
    MICROSOFT: 13,
    APPLE: 14,
    WHATSAPP: 15,
    TELEGRAM: 16,
    TIKTOK: 17,
    SPOTIFY: 18,
    ZOOM: 19,
    DISCORD: 20,
    GITHUB: 21,
    CLOUDFLARE: 22,
    APP_COUNT: 23
};

function appTypeToString(type) {
    switch (type) {
        case AppType.UNKNOWN:    return "Unknown";
        case AppType.HTTP:       return "HTTP";
        case AppType.HTTPS:      return "HTTPS";
        case AppType.DNS:        return "DNS";
        case AppType.TLS:        return "TLS";
        case AppType.QUIC:       return "QUIC";
        case AppType.GOOGLE:     return "Google";
        case AppType.FACEBOOK:   return "Facebook";
        case AppType.YOUTUBE:    return "YouTube";
        case AppType.TWITTER:    return "Twitter/X";
        case AppType.INSTAGRAM:  return "Instagram";
        case AppType.NETFLIX:    return "Netflix";
        case AppType.AMAZON:     return "Amazon";
        case AppType.MICROSOFT:  return "Microsoft";
        case AppType.APPLE:      return "Apple";
        case AppType.WHATSAPP:   return "WhatsApp";
        case AppType.TELEGRAM:   return "Telegram";
        case AppType.TIKTOK:     return "TikTok";
        case AppType.SPOTIFY:    return "Spotify";
        case AppType.ZOOM:       return "Zoom";
        case AppType.DISCORD:    return "Discord";
        case AppType.GITHUB:     return "GitHub";
        case AppType.CLOUDFLARE: return "Cloudflare";
        default:                 return "Unknown";
    }
}

// Convert an SNI string (domain) into an Application Type Enum
function sniToAppType(sni) {
    if (!sni) return AppType.UNKNOWN;

    const lowerSni = sni.toLowerCase();

    if (lowerSni.includes("google") || lowerSni.includes("gstatic") || lowerSni.includes("googleapis") || lowerSni.includes("ggpht") || lowerSni.includes("gvt1")) return AppType.GOOGLE;
    if (lowerSni.includes("youtube") || lowerSni.includes("ytimg") || lowerSni.includes("youtu.be") || lowerSni.includes("yt3.ggpht")) return AppType.YOUTUBE;
    if (lowerSni.includes("facebook") || lowerSni.includes("fbcdn") || lowerSni.includes("fb.com") || lowerSni.includes("fbsbx") || lowerSni.includes("meta.com")) return AppType.FACEBOOK;
    if (lowerSni.includes("instagram") || lowerSni.includes("cdninstagram")) return AppType.INSTAGRAM;
    if (lowerSni.includes("whatsapp") || lowerSni.includes("wa.me")) return AppType.WHATSAPP;
    if (lowerSni.includes("twitter") || lowerSni.includes("twimg") || lowerSni.includes("x.com") || lowerSni.includes("t.co")) return AppType.TWITTER;
    if (lowerSni.includes("netflix") || lowerSni.includes("nflxvideo") || lowerSni.includes("nflximg")) return AppType.NETFLIX;
    if (lowerSni.includes("amazon") || lowerSni.includes("amazonaws") || lowerSni.includes("cloudfront") || lowerSni.includes("aws")) return AppType.AMAZON;
    if (lowerSni.includes("microsoft") || lowerSni.includes("msn.com") || lowerSni.includes("office") || lowerSni.includes("azure") || lowerSni.includes("live.com") || lowerSni.includes("outlook") || lowerSni.includes("bing")) return AppType.MICROSOFT;
    if (lowerSni.includes("apple") || lowerSni.includes("icloud") || lowerSni.includes("mzstatic") || lowerSni.includes("itunes")) return AppType.APPLE;
    if (lowerSni.includes("telegram") || lowerSni.includes("t.me")) return AppType.TELEGRAM;
    if (lowerSni.includes("tiktok") || lowerSni.includes("tiktokcdn") || lowerSni.includes("musical.ly") || lowerSni.includes("bytedance")) return AppType.TIKTOK;
    if (lowerSni.includes("spotify") || lowerSni.includes("scdn.co")) return AppType.SPOTIFY;
    if (lowerSni.includes("zoom")) return AppType.ZOOM;
    if (lowerSni.includes("discord") || lowerSni.includes("discordapp")) return AppType.DISCORD;
    if (lowerSni.includes("github") || lowerSni.includes("githubusercontent")) return AppType.GITHUB;
    if (lowerSni.includes("cloudflare") || lowerSni.includes("cf-")) return AppType.CLOUDFLARE;

    return AppType.HTTPS;
}

const ConnectionState = {
    NEW: 0,
    ESTABLISHED: 1,
    CLASSIFIED: 2,
    BLOCKED: 3,
    CLOSED: 4
};

const PacketAction = {
    FORWARD: 0,
    DROP: 1,
    INSPECT: 2,
    LOG_ONLY: 3
};

class FiveTuple {
    constructor(srcIp, dstIp, srcPort, dstPort, protocol) {
        this.src_ip = srcIp;
        this.dst_ip = dstIp;
        this.src_port = srcPort;
        this.dst_port = dstPort;
        this.protocol = protocol;
    }

    // Creates a unique fast string key used for JS HashMaps (Maps)
    get hashKey() {
        return `${this.src_ip}:${this.src_port}-${this.dst_ip}:${this.dst_port}-${this.protocol}`;
    }

    reverse() {
        return new FiveTuple(this.dst_ip, this.src_ip, this.dst_port, this.src_port, this.protocol);
    }
}

class Connection {
    constructor(tuple) {
        this.tuple = tuple;
        this.state = ConnectionState.NEW;
        this.app_type = AppType.UNKNOWN;
        this.sni = '';
        
        this.packets_in = 0;
        this.packets_out = 0;
        this.bytes_in = 0;
        this.bytes_out = 0;
        
        this.first_seen = Date.now();
        this.last_seen = this.first_seen;
        
        this.action = PacketAction.FORWARD;
        
        // TCP State
        this.syn_seen = false;
        this.syn_ack_seen = false;
        this.fin_seen = false;
    }
}

class DPIStats {
    constructor() {
        this.total_packets = 0n; // Use BigInt for potentially huge packet numbers
        this.total_bytes = 0n;
        this.forwarded_packets = 0n;
        this.dropped_packets = 0n;
        this.tcp_packets = 0n;
        this.udp_packets = 0n;
        this.other_packets = 0n;
        this.active_connections = 0n;
    }
}

function ipNumberToString(ipInt) {
    return `${(ipInt >>> 24) & 255}.${(ipInt >>> 16) & 255}.${(ipInt >>> 8) & 255}.${ipInt & 255}`;
}

function ipStringToNumber(ipStr) {
    const parts = ipStr.split('.');
    if (parts.length !== 4) return 0;
    return ((parseInt(parts[0], 10) << 24) |
            (parseInt(parts[1], 10) << 16) |
            (parseInt(parts[2], 10) << 8) |
             parseInt(parts[3], 10)) >>> 0; // >>> 0 makes it unsigned
}

module.exports = {
    AppType,
    appTypeToString,
    sniToAppType,
    ConnectionState,
    PacketAction,
    FiveTuple,
    Connection,
    DPIStats,
    ipNumberToString,
    ipStringToNumber
};
