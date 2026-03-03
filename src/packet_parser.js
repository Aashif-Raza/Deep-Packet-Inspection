// TCP Flag constants
const TCPFlags = {
    FIN: 0x01,
    SYN: 0x02,
    RST: 0x04,
    PSH: 0x08,
    ACK: 0x10,
    URG: 0x20
};

// Protocol numbers
const Protocol = {
    ICMP: 1,
    TCP: 6,
    UDP: 17
};

// EtherType values
const EtherType = {
    IPv4: 0x0800,
    IPv6: 0x86DD,
    ARP: 0x0806
};

class ParsedPacket {
    constructor() {
        // Timestamps
        this.timestamp_sec = 0;
        this.timestamp_usec = 0;
        
        // Ethernet layer
        this.src_mac = "";
        this.dest_mac = "";
        this.ether_type = 0;
        
        // IP layer 
        this.has_ip = false;
        this.ip_version = 0;
        this.src_ip = "";
        this.dest_ip = "";
        this.protocol = 0;
        this.ttl = 0;
        
        // Transport layer 
        this.has_tcp = false;
        this.has_udp = false;
        this.src_port = 0;
        this.dest_port = 0;
        
        // TCP-specific
        this.tcp_flags = 0;
        this.seq_number = 0;
        this.ack_number = 0;
        
        // Payload
        this.payload_length = 0;
        this.payload_data = null; // Buffer slice
    }
}

class PacketParser {
    static parse(rawPacket) {
        const rawBuffer = rawPacket.data;
        const rawHeader = rawPacket.header;
        const parsed = new ParsedPacket();
        
        parsed.timestamp_sec = rawHeader.ts_sec;
        parsed.timestamp_usec = rawHeader.ts_usec;
        
        const len = rawBuffer.length;
        let offset = 0;
        
        // Parse Ethernet header first
        offset = this.parseEthernet(rawBuffer, len, parsed, offset);
        if (offset === -1) return undefined;
        
        // Parse IP layer if it's an IPv4 packet
        if (parsed.ether_type === EtherType.IPv4) {
             offset = this.parseIPv4(rawBuffer, len, parsed, offset);
             if (offset === -1) return undefined;
            
            // Parse transport layer based on protocol
            if (parsed.protocol === Protocol.TCP) {
                offset = this.parseTCP(rawBuffer, len, parsed, offset);
                if (offset === -1) return undefined;
            } else if (parsed.protocol === Protocol.UDP) {
                offset = this.parseUDP(rawBuffer, len, parsed, offset);
                if (offset === -1) return undefined;
            }
        }
        
        // Set payload information
        if (offset < len && offset !== -1) {
            parsed.payload_length = len - offset;
            parsed.payload_data = rawBuffer.subarray(offset); 
        } else {
            parsed.payload_length = 0;
            parsed.payload_data = null;
        }
        
        return parsed;
    }
    
    static parseEthernet(data, len, parsed, offset) {
        const ETH_HEADER_LEN = 14;
        
        if (len < ETH_HEADER_LEN) {
            return -1;
        }
        
        parsed.dest_mac = this.macToString(data.subarray(offset, offset + 6));
        parsed.src_mac = this.macToString(data.subarray(offset + 6, offset + 12));
        parsed.ether_type = data.readUInt16BE(offset + 12);
        
        return offset + ETH_HEADER_LEN;
    }

    static parseIPv4(data, len, parsed, offset) {
        const MIN_IP_HEADER_LEN = 20;
        
        if (len < offset + MIN_IP_HEADER_LEN) {
            return -1;
        }
        
        const versionIhl = data[offset];
        parsed.ip_version = (versionIhl >> 4) & 0x0F;
        const ihl = versionIhl & 0x0F;
        
        if (parsed.ip_version !== 4) {
            return -1;
        }
        
        const ipHeaderLen = ihl * 4;
        if (ipHeaderLen < MIN_IP_HEADER_LEN || len < offset + ipHeaderLen) {
            return -1;
        }
        
        parsed.ttl = data[offset + 8];
        parsed.protocol = data[offset + 9];
        
        // Source and destination IPs - in networking byte order
        const srcIpUInt = data.readUInt32LE(offset + 12);
        const dstIpUInt = data.readUInt32LE(offset + 16);
        
        parsed.src_ip = this.ipToString(srcIpUInt);
        parsed.dest_ip = this.ipToString(dstIpUInt);
        
        parsed.has_ip = true;
        
        return offset + ipHeaderLen;
    }

    static parseTCP(data, len, parsed, offset) {
        const MIN_TCP_HEADER_LEN = 20;
        
        if (len < offset + MIN_TCP_HEADER_LEN) {
            return -1;
        }
        
        parsed.src_port = data.readUInt16BE(offset);
        parsed.dest_port = data.readUInt16BE(offset + 2);
        parsed.seq_number = data.readUInt32BE(offset + 4);
        parsed.ack_number = data.readUInt32BE(offset + 8);
        
        const dataOffset = (data[offset + 12] >> 4) & 0x0F;
        const tcpHeaderLen = dataOffset * 4;
        
        parsed.tcp_flags = data[offset + 13];
        
        if (tcpHeaderLen < MIN_TCP_HEADER_LEN || len < offset + tcpHeaderLen) {
            return -1;
        }
        
        parsed.has_tcp = true;
        
        return offset + tcpHeaderLen;
    }

    static parseUDP(data, len, parsed, offset) {
        const UDP_HEADER_LEN = 8;
        
        if (len < offset + UDP_HEADER_LEN) {
            return -1;
        }
        
        parsed.src_port = data.readUInt16BE(offset);
        parsed.dest_port = data.readUInt16BE(offset + 2);
        
        parsed.has_udp = true;
        
        return offset + UDP_HEADER_LEN;
    }

    static macToString(macBuffer) {
        const arr = [];
        for (let i = 0; i < 6; i++) {
            arr.push(macBuffer[i].toString(16).padStart(2, '0'));
        }
        return arr.join(':');
    }

    static ipToString(ipIntLE) {
        // C++ version reads directly to memory as LE so 
        // byte 0 is octet 1, ... etc. It returns ((ip >> 0) & 0xFF).
        // Let's implement based on identical string output requirement:
        return `${(ipIntLE) & 0xFF}.${(ipIntLE >> 8) & 0xFF}.${(ipIntLE >> 16) & 0xFF}.${(ipIntLE >>> 24) & 0xFF}`;
    }

    static protocolToString(protocol) {
        switch (protocol) {
            case Protocol.ICMP: return "ICMP";
            case Protocol.TCP:  return "TCP";
            case Protocol.UDP:  return "UDP";
            default: return `Unknown(${protocol})`;
        }
    }

    static tcpFlagsToString(flags) {
        let result = "";
        if (flags & TCPFlags.SYN) result += "SYN ";
        if (flags & TCPFlags.ACK) result += "ACK ";
        if (flags & TCPFlags.FIN) result += "FIN ";
        if (flags & TCPFlags.RST) result += "RST ";
        if (flags & TCPFlags.PSH) result += "PSH ";
        if (flags & TCPFlags.URG) result += "URG ";
        
        if (result.length > 0) {
            return result.substring(0, result.length - 1);
        }
        return "none";
    }
}

module.exports = {
    TCPFlags,
    Protocol,
    EtherType,
    ParsedPacket,
    PacketParser
};
