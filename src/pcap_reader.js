const fs = require('fs');

const PCAP_MAGIC_NATIVE = 0xa1b2c3d4;
const PCAP_MAGIC_SWAPPED = 0xd4c3b2a1;

class PcapGlobalHeader {
    constructor() {
        this.magic_number = 0;
        this.version_major = 0;
        this.version_minor = 0;
        this.thiszone = 0;
        this.sigfigs = 0;
        this.snaplen = 0;
        this.network = 0;
    }
}

class PcapPacketHeader {
    constructor() {
        this.ts_sec = 0;
        this.ts_usec = 0;
        this.incl_len = 0;
        this.orig_len = 0;
    }
}

class RawPacket {
    constructor() {
        this.header = new PcapPacketHeader();
        this.data = null; // Buffer
    }
}

class PcapReader {
    constructor() {
        this.fd = null;
        this.global_header = new PcapGlobalHeader();
        this.needs_byte_swap = false;
        // Optimization: Pre-allocate a buffer for packet headers
        this.pktHeaderBuf = Buffer.alloc(16);
    }

    // Since file I/O operations are synchronous in the original C++ reader
    // we use synchronous Node I/O to match the tight-loop design.
    open(filename) {
        this.close();
        
        try {
            this.fd = fs.openSync(filename, 'r');
            
            const globalHeaderBuf = Buffer.alloc(24);
            const bytesRead = fs.readSync(this.fd, globalHeaderBuf, 0, 24, null);
            
            if (bytesRead < 24) {
               console.error("Error: Could not read PCAP global header");
               this.close();
               return false;
            }
            
            this.global_header.magic_number = globalHeaderBuf.readUInt32LE(0);
            
            if (this.global_header.magic_number === PCAP_MAGIC_NATIVE) {
                this.needs_byte_swap = false;
            } else if (this.global_header.magic_number === PCAP_MAGIC_SWAPPED) {
                this.needs_byte_swap = true;
            } else {
                console.error(`Error: Invalid PCAP magic number: 0x${this.global_header.magic_number.toString(16)}`);
                this.close();
                return false;
            }
            
            const read16 = this.needs_byte_swap ? globalHeaderBuf.readUInt16BE.bind(globalHeaderBuf) : globalHeaderBuf.readUInt16LE.bind(globalHeaderBuf);
            const read32 = this.needs_byte_swap ? globalHeaderBuf.readUInt32BE.bind(globalHeaderBuf) : globalHeaderBuf.readUInt32LE.bind(globalHeaderBuf);
            
            this.global_header.version_major = read16(4);
            this.global_header.version_minor = read16(6);
            this.global_header.thiszone = read32(8) | 0; // signed 32
            this.global_header.sigfigs = read32(12);
            this.global_header.snaplen = read32(16);
            this.global_header.network = read32(20);
            
            console.log(`Opened PCAP file: ${filename}`);
            console.log(`  Version: ${this.global_header.version_major}.${this.global_header.version_minor}`);
            console.log(`  Snaplen: ${this.global_header.snaplen} bytes`);
            console.log(`  Link type: ${this.global_header.network}${this.global_header.network === 1 ? ' (Ethernet)' : ''}`);
            
            return true;
        } catch (err) {
            console.error(`Error: Could not open file: ${filename}`, err);
            return false;
        }
    }

    close() {
        if (this.fd !== null) {
            try { fs.closeSync(this.fd); } catch (e) {}
            this.fd = null;
        }
        this.needs_byte_swap = false;
    }

    readNextPacket(packet) {
        if (this.fd === null) return false;
        
        let bytesRead;
        try {
            bytesRead = fs.readSync(this.fd, this.pktHeaderBuf, 0, 16, null);
        } catch (err) {
            return false;
        }
        
        if (bytesRead < 16) return false; // EOF or error
        
        const read32 = this.needs_byte_swap ? this.pktHeaderBuf.readUInt32BE.bind(this.pktHeaderBuf) : this.pktHeaderBuf.readUInt32LE.bind(this.pktHeaderBuf);
        
        packet.header.ts_sec = read32(0);
        packet.header.ts_usec = read32(4);
        packet.header.incl_len = read32(8);
        packet.header.orig_len = read32(12);
        
        if (packet.header.incl_len > this.global_header.snaplen || packet.header.incl_len > 65535) {
            console.error(`Error: Invalid packet length: ${packet.header.incl_len}`);
            return false;
        }
        
        // Optimize allocation per packet - or reuse buffer up to snaplen if desired.
        // For simplicity and to match C++, we return a new buffer slice for the data
        const dataBuf = Buffer.allocUnsafe(packet.header.incl_len);
        try {
            bytesRead = fs.readSync(this.fd, dataBuf, 0, packet.header.incl_len, null);
        } catch (err) {
            console.error("Error: Could not read packet data");
            return false;
        }
        
        if (bytesRead < packet.header.incl_len) return false;
        
        packet.data = dataBuf;
        return true;
    }

    getGlobalHeader() {
        return this.global_header;
    }
    
    isOpen() {
        return this.fd !== null;
    }
}

module.exports = {
    PcapGlobalHeader,
    PcapPacketHeader,
    RawPacket,
    PcapReader
};
