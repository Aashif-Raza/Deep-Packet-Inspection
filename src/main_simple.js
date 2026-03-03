const { PcapReader } = require('./pcap_reader');
const { PacketParser } = require('./packet_parser');
const { SNIExtractor } = require('./sni_extractor');

function main() {
    const args = process.argv.slice(2);
    
    if (args.length < 1) {
        console.error("Usage: node main_simple.js <pcap_file>");
        process.exit(1);
    }
    
    const pcapFile = args[0];
    const reader = new PcapReader();
    
    if (!reader.open(pcapFile)) {
        process.exit(1);
    }
    
    let count = 0;
    let tlsCount = 0;
    
    console.log("Processing packets...");
    
    while (true) {
        const { RawPacket } = require('./pcap_reader');
        const raw = new RawPacket();
        if (!reader.readNextPacket(raw)) break;
        
        count++;
        
        const parsed = PacketParser.parse(raw);
        if (!parsed) continue;
        if (!parsed.has_ip) continue;
        
        process.stdout.write(`Packet ${count}: ${parsed.src_ip}:${parsed.src_port} -> ${parsed.dest_ip}:${parsed.dest_port}`);
        
        if (parsed.has_tcp && parsed.dest_port === 443 && parsed.payload_length > 0) {
            let payloadOffset = 14; 
            const ipIhl = raw.data[14] & 0x0F;
            payloadOffset += ipIhl * 4;
            
            if (payloadOffset + 12 < raw.data.length) {
                const tcpOffset = (raw.data[payloadOffset + 12] >> 4) & 0x0F;
                payloadOffset += tcpOffset * 4;
                
                if (payloadOffset < raw.data.length) {
                    const payloadLen = raw.data.length - payloadOffset;
                    const sni = SNIExtractor.extract(raw.data.subarray(payloadOffset), payloadLen);
                    
                    if (sni) {
                        process.stdout.write(` [SNI: ${sni}]`);
                        tlsCount++;
                    }
                }
            }
        }
        
        console.log();
    }
    
    console.log(`\nTotal packets: ${count}`);
    console.log(`SNI extracted: ${tlsCount}`);
    
    reader.close();
}

if (require.main === module) {
    main();
}
