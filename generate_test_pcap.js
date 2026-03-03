#!/usr/bin/env node
/**
 * Generate a test PCAP file with various protocols for DPI testing.
 * Includes TLS Client Hello with SNI, HTTP, DNS, etc.
 */

const fs = require('fs');
const crypto = require('crypto');

class PCAPWriter {
    constructor(filename) {
        this.fd = fs.openSync(filename, 'w');
        this.writeGlobalHeader();
        this.timestamp = 1700000000;
    }

    writeGlobalHeader() {
        // Magic, version 2.4, timezone 0, sigfigs 0, snaplen 65535, linktype Ethernet
        const header = Buffer.alloc(24);
        header.writeUInt32LE(0xa1b2c3d4, 0);
        header.writeUInt16LE(2, 4);
        header.writeUInt16LE(4, 6);
        header.writeUInt32LE(0, 8);
        header.writeUInt32LE(0, 12);
        header.writeUInt32LE(65535, 16);
        header.writeUInt32LE(1, 20);
        fs.writeSync(this.fd, header);
    }
    
    writePacket(data) {
        const ts_sec = this.timestamp;
        const ts_usec = Math.floor(Math.random() * 1000000);
        this.timestamp += 1;
        
        const pktHeader = Buffer.alloc(16);
        pktHeader.writeUInt32LE(ts_sec, 0);
        pktHeader.writeUInt32LE(ts_usec, 4);
        pktHeader.writeUInt32LE(data.length, 8);
        pktHeader.writeUInt32LE(data.length, 12);
        
        fs.writeSync(this.fd, pktHeader);
        fs.writeSync(this.fd, data);
    }
    
    close() {
        fs.closeSync(this.fd);
    }
}

function hexToBytes(hex) {
    return Buffer.from(hex.replace(/:/g, ''), 'hex');
}

function createEthernetHeader(srcMac, dstMac, ethertype = 0x0800) {
    const dst = hexToBytes(dstMac);
    const src = hexToBytes(srcMac);
    const type = Buffer.alloc(2);
    type.writeUInt16BE(ethertype, 0);
    return Buffer.concat([dst, src, type]);
}

function createIpHeader(srcIp, dstIp, protocol, payloadLen) {
    const header = Buffer.alloc(20);
    header[0] = 0x45; // version_ihl
    header[1] = 0; // tos
    header.writeUInt16BE(20 + payloadLen, 2); // total_len
    header.writeUInt16BE(Math.floor(Math.random() * 65535) + 1, 4); // ident
    header.writeUInt16BE(0x4000, 6); // flags_frag
    header[8] = 64; // ttl
    header[9] = protocol;
    header.writeUInt16BE(0, 10); // checksum
    
    const sip = Buffer.from(srcIp.split('.').map(Number));
    const dip = Buffer.from(dstIp.split('.').map(Number));
    
    sip.copy(header, 12);
    dip.copy(header, 16);
    
    return header;
}

function createTcpHeader(srcPort, dstPort, seq, ack, flags, payloadLen = 0) {
    const header = Buffer.alloc(20);
    header.writeUInt16BE(srcPort, 0);
    header.writeUInt16BE(dstPort, 2);
    header.writeUInt32BE(seq, 4);
    header.writeUInt32BE(ack, 8);
    const dataOffset = 5 << 4;
    header[12] = dataOffset;
    header[13] = flags;
    header.writeUInt16BE(65535, 14); // window
    header.writeUInt16BE(0, 16); // checksum
    header.writeUInt16BE(0, 18); // urgent
    return header;
}

function createUdpHeader(srcPort, dstPort, payloadLen) {
    const header = Buffer.alloc(8);
    header.writeUInt16BE(srcPort, 0);
    header.writeUInt16BE(dstPort, 2);
    header.writeUInt16BE(8 + payloadLen, 4);
    header.writeUInt16BE(0, 6);
    return header;
}

function createTlsClientHello(sni) {
    const sniBytes = Buffer.from(sni, 'ascii');
    const sniEntry = Buffer.alloc(3 + sniBytes.length);
    sniEntry[0] = 0;
    sniEntry.writeUInt16BE(sniBytes.length, 1);
    sniBytes.copy(sniEntry, 3);
    
    const sniList = Buffer.alloc(2 + sniEntry.length);
    sniList.writeUInt16BE(sniEntry.length, 0);
    sniEntry.copy(sniList, 2);
    
    const sniExt = Buffer.alloc(4 + sniList.length);
    sniExt.writeUInt16BE(0x0000, 0);
    sniExt.writeUInt16BE(sniList.length, 2);
    sniList.copy(sniExt, 4);
    
    const supportedVersions = Buffer.alloc(7);
    supportedVersions.writeUInt16BE(0x002b, 0);
    supportedVersions.writeUInt16BE(3, 2);
    supportedVersions[4] = 2;
    supportedVersions.writeUInt16BE(0x0304, 5);
    
    const extensions = Buffer.concat([sniExt, supportedVersions]);
    const extensionsData = Buffer.alloc(2 + extensions.length);
    extensionsData.writeUInt16BE(extensions.length, 0);
    extensions.copy(extensionsData, 2);
    
    const clientVersion = Buffer.alloc(2);
    clientVersion.writeUInt16BE(0x0303, 0);
    const randomBytes = crypto.randomBytes(32);
    const sessionId = Buffer.alloc(1);
    sessionId[0] = 0;
    const cipherSuites = Buffer.alloc(6);
    cipherSuites.writeUInt16BE(4, 0);
    cipherSuites.writeUInt16BE(0x1301, 2);
    cipherSuites.writeUInt16BE(0x1302, 4);
    const compression = Buffer.alloc(2);
    compression[0] = 1; compression[1] = 0;
    
    const clientHelloBody = Buffer.concat([clientVersion, randomBytes, sessionId, cipherSuites, compression, extensionsData]);
    
    const handshake = Buffer.alloc(4 + clientHelloBody.length);
    handshake[0] = 0x01;
    // 24-bit length
    handshake[1] = (clientHelloBody.length >> 16) & 0xff;
    handshake[2] = (clientHelloBody.length >> 8) & 0xff;
    handshake[3] = clientHelloBody.length & 0xff;
    clientHelloBody.copy(handshake, 4);
    
    const record = Buffer.alloc(5 + handshake.length);
    record[0] = 0x16;
    record.writeUInt16BE(0x0301, 1);
    record.writeUInt16BE(handshake.length, 3);
    handshake.copy(record, 5);
    
    return record;
}

function createHttpRequest(host, path = '/') {
    return Buffer.from(`GET ${path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: DPI-Test/1.0\r\nAccept: */*\r\n\r\n`);
}

function createDnsQuery(domain) {
    const txid = Buffer.alloc(2);
    txid.writeUInt16BE(Math.floor(Math.random() * 65535) + 1, 0);
    const flags = Buffer.alloc(2);
    flags.writeUInt16BE(0x0100, 0);
    const counts = Buffer.alloc(8);
    counts.writeUInt16BE(1, 0); // questions
    counts.writeUInt16BE(0, 2); // answers
    counts.writeUInt16BE(0, 4); // auth
    counts.writeUInt16BE(0, 6); // additional
    
    const labels = domain.split('.');
    let qLen = 0;
    for (const label of labels) qLen += 1 + label.length;
    qLen += 1; // null
    
    const question = Buffer.alloc(qLen + 4);
    let offset = 0;
    for (const label of labels) {
        question[offset++] = label.length;
        Buffer.from(label).copy(question, offset);
        offset += label.length;
    }
    question[offset++] = 0;
    question.writeUInt16BE(1, offset); // type A
    question.writeUInt16BE(1, offset + 2); // class IN
    
    return Buffer.concat([txid, flags, counts, question]);
}

function main() {
    const args = process.argv.slice(2);
    const outputFile = args[0] || 'test_dpi.pcap';
    const writer = new PCAPWriter(outputFile);
    
    const userMac = '00:11:22:33:44:55';
    const userIp = '192.168.1.100';
    const gatewayMac = 'aa:bb:cc:dd:ee:ff';
    
    const tlsConnections = [
        ['142.250.185.206', 'www.google.com', 443],
        ['142.250.185.110', 'www.youtube.com', 443],
        ['157.240.1.35', 'www.facebook.com', 443],
        ['157.240.1.174', 'www.instagram.com', 443],
        ['104.244.42.65', 'twitter.com', 443],
        ['52.94.236.248', 'www.amazon.com', 443],
        ['23.52.167.61', 'www.netflix.com', 443],
        ['140.82.114.4', 'github.com', 443],
        ['104.16.85.20', 'discord.com', 443],
        ['35.186.224.25', 'zoom.us', 443],
        ['35.186.227.140', 'web.telegram.org', 443],
        ['99.86.0.100', 'www.tiktok.com', 443],
        ['35.186.224.47', 'open.spotify.com', 443],
        ['192.0.78.24', 'www.cloudflare.com', 443],
        ['13.107.42.14', 'www.microsoft.com', 443],
        ['17.253.144.10', 'www.apple.com', 443]
    ];
    
    const httpConnections = [
        ['93.184.216.34', 'example.com', 80],
        ['185.199.108.153', 'httpbin.org', 80]
    ];
    
    const dnsQueries = [
        'www.google.com',
        'www.youtube.com',
        'www.facebook.com',
        'api.twitter.com'
    ];
    
    let seqBase = 1000;
    
    for (const [dstIp, sni, dstPort] of tlsConnections) {
        const srcPort = Math.floor(Math.random() * (65535 - 49152)) + 49152;
        
        let eth = createEthernetHeader(userMac, gatewayMac);
        let tcp = createTcpHeader(srcPort, dstPort, seqBase, 0, 0x02);
        let ip = createIpHeader(userIp, dstIp, 6, tcp.length);
        writer.writePacket(Buffer.concat([eth, ip, tcp]));
        
        tcp = createTcpHeader(dstPort, srcPort, seqBase + 1000, seqBase + 1, 0x12);
        ip = createIpHeader(dstIp, userIp, 6, tcp.length);
        eth = createEthernetHeader(gatewayMac, userMac);
        writer.writePacket(Buffer.concat([eth, ip, tcp]));
        
        eth = createEthernetHeader(userMac, gatewayMac);
        tcp = createTcpHeader(srcPort, dstPort, seqBase + 1, seqBase + 1001, 0x10);
        ip = createIpHeader(userIp, dstIp, 6, tcp.length);
        writer.writePacket(Buffer.concat([eth, ip, tcp]));
        
        const tlsData = createTlsClientHello(sni);
        tcp = createTcpHeader(srcPort, dstPort, seqBase + 1, seqBase + 1001, 0x18);
        ip = createIpHeader(userIp, dstIp, 6, tcp.length + tlsData.length);
        writer.writePacket(Buffer.concat([eth, ip, tcp, tlsData]));
        
        seqBase += 10000;
    }
    
    for (const [dstIp, host, dstPort] of httpConnections) {
        const srcPort = Math.floor(Math.random() * (65535 - 49152)) + 49152;
        
        let eth = createEthernetHeader(userMac, gatewayMac);
        let tcp = createTcpHeader(srcPort, dstPort, seqBase, 0, 0x02);
        let ip = createIpHeader(userIp, dstIp, 6, tcp.length);
        writer.writePacket(Buffer.concat([eth, ip, tcp]));
        
        const httpData = createHttpRequest(host);
        tcp = createTcpHeader(srcPort, dstPort, seqBase + 1, 1, 0x18);
        ip = createIpHeader(userIp, dstIp, 6, tcp.length + httpData.length);
        writer.writePacket(Buffer.concat([eth, ip, tcp, httpData]));
        
        seqBase += 10000;
    }
    
    const dnsServer = '8.8.8.8';
    for (const domain of dnsQueries) {
        const srcPort = Math.floor(Math.random() * (65535 - 49152)) + 49152;
        
        const dnsData = createDnsQuery(domain);
        const eth = createEthernetHeader(userMac, gatewayMac);
        const udp = createUdpHeader(srcPort, 53, dnsData.length);
        const ip = createIpHeader(userIp, dnsServer, 17, udp.length + dnsData.length);
        writer.writePacket(Buffer.concat([eth, ip, udp, dnsData]));
    }
    
    const blockedSourceIp = '192.168.1.50';
    for (let i = 0; i < 5; i++) {
        const srcPort = Math.floor(Math.random() * (65535 - 49152)) + 49152;
        const dstIp = '172.217.0.100';
        
        const eth = createEthernetHeader('00:11:22:33:44:56', gatewayMac);
        const tcp = createTcpHeader(srcPort, 443, seqBase, 0, 0x02);
        const ip = createIpHeader(blockedSourceIp, dstIp, 6, tcp.length);
        writer.writePacket(Buffer.concat([eth, ip, tcp]));
        
        seqBase += 1000;
    }
    
    writer.close();
    console.log(`Created ${outputFile} with test traffic`);
    console.log(`  - ${tlsConnections.length} TLS connections with SNI`);
    console.log(`  - ${httpConnections.length} HTTP connections`);
    console.log(`  - ${dnsQueries.length} DNS queries`);
    console.log(`  - 5 packets from blocked IP ${blockedSourceIp}`);
}

if (require.main === module) {
    main();
}
