const fs = require('fs');
const path = require('path');
const { AppType, appTypeToString, DPIStats, ConnectionState } = require('./types');
const { PcapReader } = require('./pcap_reader');
const { PacketParser } = require('./packet_parser');
const { RuleManager } = require('./rule_manager');
const { GlobalConnectionTable } = require('./connection_tracker');
const { LBManager } = require('./load_balancer');
const { FPManager } = require('./fast_path');

class DPIEngine {
    constructor(config = {}) {
        this.config = {
            num_load_balancers: config.num_load_balancers || 2,
            fps_per_lb: config.fps_per_lb || 2,
            rules_file: config.rules_file || "",
            verbose: config.verbose || false
        };
        
        console.log("\n");
        console.log("╔══════════════════════════════════════════════════════════════╗");
        console.log("║                    DPI ENGINE v1.0 (Node.js)                  ║");
        console.log("║               Deep Packet Inspection System                   ║");
        console.log("╠══════════════════════════════════════════════════════════════╣");
        console.log("║ Configuration:                                                ║");
        console.log(`║   Load Balancers:    ${this.config.num_load_balancers.toString().padStart(3)}                                       ║`);
        console.log(`║   FPs per LB:        ${this.config.fps_per_lb.toString().padStart(3)}                                       ║`);
        console.log(`║   Total FP logic:    ${(this.config.num_load_balancers * this.config.fps_per_lb).toString().padStart(3)}                                       ║`);
        console.log("╚══════════════════════════════════════════════════════════════╝");
        
        this.rule_manager = null;
        this.global_conn_table = null;
        this.fp_manager = null;
        this.lb_manager = null;
        
        this.stats = new DPIStats();
        
        this.output_fd = null;
        this.output_buffer = [];
    }
    
    initialize() {
        this.rule_manager = new RuleManager();
        
        if (this.config.rules_file) {
            this.rule_manager.loadRules(this.config.rules_file);
        }
        
        const outputCb = (job, action) => {
            this.handleOutput(job, action);
        };
        
        const totalFps = this.config.num_load_balancers * this.config.fps_per_lb;
        this.fp_manager = new FPManager(totalFps, this.rule_manager, outputCb);
        
        this.lb_manager = new LBManager(
            this.config.num_load_balancers,
            this.config.fps_per_lb,
            this.fp_manager
        );
        
        this.global_conn_table = new GlobalConnectionTable(totalFps);
        for (let i = 0; i < totalFps; i++) {
            this.global_conn_table.registerTracker(i, this.fp_manager.getFP(i).conn_tracker);
        }
        
        console.log("[DPIEngine] Initialized successfully");
        return true;
    }
    
    processFile(inputFile, outputFile) {
        console.log(`\n[DPIEngine] Processing: ${inputFile}`);
        console.log(`[DPIEngine] Output to:  ${outputFile}\n`);
        
        if (!this.rule_manager && !this.initialize()) {
            return false;
        }
        
        try {
            this.output_fd = fs.openSync(outputFile, 'w');
        } catch (err) {
            console.error(`[DPIEngine] Error: Cannot open output file ${outputFile}: ${err.message}`);
            return false;
        }
        
        const reader = new PcapReader();
        if (!reader.open(inputFile)) {
            console.error("[Reader] Error: Cannot open input file");
            if (this.output_fd) fs.closeSync(this.output_fd);
            return false;
        }
        
        this.writeOutputHeader(reader.getGlobalHeader());
        
        let packetId = 0n;
        const BATCH_SIZE = 1000;
        let packetBatch = [];
        
        console.log("[Reader] Starting packet processing...");
        
        // Read packets sequentially (event loop or synchronous blocking since we simulate tight loop)
        while (true) {
            const { RawPacket } = require('./pcap_reader');
            const raw = new RawPacket();
            if (!reader.readNextPacket(raw)) break; // EOF
            
            const parsed = PacketParser.parse(raw);
            if (!parsed) continue;
            
            if (!parsed.has_ip || (!parsed.has_tcp && !parsed.has_udp)) {
                continue;
            }
            
            const job = this.createPacketJob(raw, parsed, packetId++);
            
            this.stats.total_packets++;
            this.stats.total_bytes += BigInt(raw.data.length);
            
            if (parsed.has_tcp) {
                this.stats.tcp_packets++;
            } else if (parsed.has_udp) {
                this.stats.udp_packets++;
            }
            
            packetBatch.push(job);
            
            if (packetBatch.length >= BATCH_SIZE) {
                this.lb_manager.processPackets(packetBatch);
                packetBatch = [];
            }
        }
        
        // Process remaining
        if (packetBatch.length > 0) {
            this.lb_manager.processPackets(packetBatch);
        }
        
        console.log(`[Reader] Finished reading ${packetId} packets`);
        reader.close();
        
        // Flush output
        this.flushOutput();
        if (this.output_fd) {
            fs.closeSync(this.output_fd);
            this.output_fd = null;
        }
        
        console.log(this.generateReport());
        console.log(this.fp_manager.generateClassificationReport());
        
        return true;
    }
    
    createPacketJob(raw, parsed, packetId) {
        const { ipStringToNumber } = require('./types');
        
        const job = {
            packet_id: packetId,
            ts_sec: raw.header.ts_sec,
            ts_usec: raw.header.ts_usec,
            tuple: {
                src_ip: ipStringToNumber(parsed.src_ip),
                dst_ip: ipStringToNumber(parsed.dest_ip),
                src_port: parsed.src_port,
                dst_port: parsed.dest_port,
                protocol: parsed.protocol,
                hashKey: ""
            },
            tcp_flags: parsed.tcp_flags,
            data: raw.data,
            eth_offset: 0,
            ip_offset: 14,
            transport_offset: 0,
            payload_offset: 0,
            payload_length: 0,
            payload_data: null
        };
        
        // Build hash key for Map lookups
        const { FiveTuple } = require('./types');
        const ft = new FiveTuple(job.tuple.src_ip, job.tuple.dst_ip, job.tuple.src_port, job.tuple.dst_port, job.tuple.protocol);
        job.tuple = ft;
        
        if (job.data.length > 14) {
            const ipIhl = job.data[14] & 0x0F;
            const ipHeaderLen = ipIhl * 4;
            job.transport_offset = 14 + ipHeaderLen;
            
            if (parsed.has_tcp && job.data.length > job.transport_offset) {
                const tcpDataOffset = (job.data[job.transport_offset + 12] >> 4) & 0x0F;
                const tcpHeaderLen = tcpDataOffset * 4;
                job.payload_offset = job.transport_offset + tcpHeaderLen;
            } else if (parsed.has_udp) {
                job.payload_offset = job.transport_offset + 8;
            }
            
            if (job.payload_offset < job.data.length) {
                job.payload_length = job.data.length - job.payload_offset;
                job.payload_data = job.data.subarray(job.payload_offset);
            }
        }
        
        return job;
    }
    
    handleOutput(job, action) {
        const { PacketAction } = require('./types');
        if (action === PacketAction.DROP) {
            this.stats.dropped_packets++;
            return;
        }
        
        this.stats.forwarded_packets++;
        this.writeOutputPacket(job);
    }
    
    writeOutputHeader(header) {
        if (!this.output_fd) return false;
        
        const buf = Buffer.alloc(24);
        buf.writeUInt32LE(header.magic_number, 0);
        buf.writeUInt16LE(header.version_major, 4);
        buf.writeUInt16LE(header.version_minor, 6);
        buf.writeInt32LE(header.thiszone, 8);
        buf.writeUInt32LE(header.sigfigs, 12);
        buf.writeUInt32LE(header.snaplen, 16);
        buf.writeUInt32LE(header.network, 20);
        
        fs.writeSync(this.output_fd, buf);
        return true;
    }
    
    writeOutputPacket(job) {
        if (!this.output_fd) return;
        
        const buf = Buffer.alloc(16);
        buf.writeUInt32LE(job.ts_sec, 0);
        buf.writeUInt32LE(job.ts_usec, 4);
        buf.writeUInt32LE(job.data.length, 8);
        buf.writeUInt32LE(job.data.length, 12);
        
        // Buffer up to reduce disk I/O, writing every 100 packets
        this.output_buffer.push(buf);
        this.output_buffer.push(job.data);
        
        if (this.output_buffer.length >= 200) { // 100 packets
            this.flushOutput();
        }
    }
    
    flushOutput() {
        if (!this.output_fd || this.output_buffer.length === 0) return;
        
        const combined = Buffer.concat(this.output_buffer);
        fs.writeSync(this.output_fd, combined);
        this.output_buffer = [];
    }
    
    // ========== Rule Management API ==========
    blockIP(ip) { if (this.rule_manager) this.rule_manager.blockIP(ip); }
    unblockIP(ip) { if (this.rule_manager) this.rule_manager.unblockIP(ip); }
    
    blockApp(app) {
        if (!this.rule_manager) return;
        if (typeof app === 'string') {
            for (let i = 0; i < AppType.APP_COUNT; i++) {
                if (appTypeToString(i) === app) {
                    this.rule_manager.blockApp(i);
                    return;
                }
            }
            console.error(`[DPIEngine] Unknown app: ${app}`);
        } else {
            this.rule_manager.blockApp(app);
        }
    }
    
    unblockApp(app) {
        if (!this.rule_manager) return;
        if (typeof app === 'string') {
            for (let i = 0; i < AppType.APP_COUNT; i++) {
                if (appTypeToString(i) === app) {
                    this.rule_manager.unblockApp(i);
                    return;
                }
            }
        } else {
            this.rule_manager.unblockApp(app);
        }
    }
    
    blockDomain(domain) { if (this.rule_manager) this.rule_manager.blockDomain(domain); }
    unblockDomain(domain) { if (this.rule_manager) this.rule_manager.unblockDomain(domain); }
    
    loadRules(filename) { return this.rule_manager ? this.rule_manager.loadRules(filename) : false; }
    saveRules(filename) { return this.rule_manager ? this.rule_manager.saveRules(filename) : false; }
    
    // ========== Reporting ==========
    generateReport() {
        let report = "\n╔══════════════════════════════════════════════════════════════╗\n";
        report += "║                    DPI ENGINE STATISTICS                      ║\n";
        report += "╠══════════════════════════════════════════════════════════════╣\n";
        
        report += "║ PACKET STATISTICS                                             ║\n";
        report += `║   Total Packets:      ${this.stats.total_packets.toString().padStart(12)}                        ║\n`;
        report += `║   Total Bytes:        ${this.stats.total_bytes.toString().padStart(12)}                        ║\n`;
        report += `║   TCP Packets:        ${this.stats.tcp_packets.toString().padStart(12)}                        ║\n`;
        report += `║   UDP Packets:        ${this.stats.udp_packets.toString().padStart(12)}                        ║\n`;
        
        report += "╠══════════════════════════════════════════════════════════════╣\n";
        report += "║ FILTERING STATISTICS                                          ║\n";
        report += `║   Forwarded:          ${this.stats.forwarded_packets.toString().padStart(12)}                        ║\n`;
        report += `║   Dropped/Blocked:    ${this.stats.dropped_packets.toString().padStart(12)}                        ║\n`;
        
        if (this.stats.total_packets > 0n) {
            const dropRate = Number(this.stats.dropped_packets) * 100.0 / Number(this.stats.total_packets);
            report += `║   Drop Rate:          ${dropRate.toFixed(2).padStart(11)}%                        ║\n`;
        }
        
        if (this.lb_manager) {
            const lbStats = this.lb_manager.getAggregatedStats();
            report += "╠══════════════════════════════════════════════════════════════╣\n";
            report += "║ LOAD BALANCER STATISTICS                                      ║\n";
            report += `║   LB Received:        ${lbStats.total_received.toString().padStart(12)}                        ║\n`;
            report += `║   LB Dispatched:      ${lbStats.total_dispatched.toString().padStart(12)}                        ║\n`;
        }
        
        if (this.fp_manager) {
            const fpStats = this.fp_manager.getAggregatedStats();
            report += "╠══════════════════════════════════════════════════════════════╣\n";
            report += "║ FAST PATH STATISTICS                                          ║\n";
            report += `║   FP Processed:       ${fpStats.total_processed.toString().padStart(12)}                        ║\n`;
            report += `║   FP Forwarded:       ${fpStats.total_forwarded.toString().padStart(12)}                        ║\n`;
            report += `║   FP Dropped:         ${fpStats.total_dropped.toString().padStart(12)}                        ║\n`;
            report += `║   Active Connections: ${fpStats.total_connections.toString().padStart(12)}                        ║\n`;
        }
        
        if (this.rule_manager) {
            const ruleStats = this.rule_manager.getStats();
            report += "╠══════════════════════════════════════════════════════════════╣\n";
            report += "║ BLOCKING RULES                                                ║\n";
            report += `║   Blocked IPs:        ${ruleStats.blocked_ips.toString().padStart(12)}                        ║\n`;
            report += `║   Blocked Apps:       ${ruleStats.blocked_apps.toString().padStart(12)}                        ║\n`;
            report += `║   Blocked Domains:    ${ruleStats.blocked_domains.toString().padStart(12)}                        ║\n`;
            report += `║   Blocked Ports:      ${ruleStats.blocked_ports.toString().padStart(12)}                        ║\n`;
        }
        
        report += "╚══════════════════════════════════════════════════════════════╝\n";
        return report;
    }
}

module.exports = { DPIEngine };
