const { ConnectionState, PacketAction, AppType, appTypeToString } = require('./types');
const { DNSExtractor, HTTPHostExtractor, SNIExtractor } = require('./sni_extractor');
const { ConnectionTracker } = require('./connection_tracker');

class FastPathProcessor {
    constructor(fp_id, rule_manager, output_callback) {
        this.fp_id = fp_id;
        this.rule_manager = rule_manager;
        this.output_callback = output_callback;
        
        this.conn_tracker = new ConnectionTracker(fp_id);
        
        // Node.js doesn't need thread-safe queues internally for async tasks typically,
        // but since we're using a single thread in this converted design or chunked arrays, 
        // we'll just process arrays of packets handed to us directly by the load balancer.
        
        this.packets_processed = 0n;
        this.packets_forwarded = 0n;
        this.packets_dropped = 0n;
        this.sni_extractions = 0n;
        this.classification_hits = 0n;
    }

    // Instead of a running thread with a while loop popping from a queue,
    // in Node.js we can just process an array of packets or handle them as they arrive.
    processPackets(packetJobs) {
        for (const job of packetJobs) {
            this.packets_processed++;
            
            const action = this.processPacket(job);
            
            if (this.output_callback) {
                this.output_callback(job, action);
            }
            
            if (action === PacketAction.DROP) {
                this.packets_dropped++;
            } else {
                this.packets_forwarded++;
            }
        }
        
        // Periodic cleanup can be handled externally or simply after every batch
        this.conn_tracker.cleanupStale(300000); // 5 minutes
    }

    processPacket(job) {
        const conn = this.conn_tracker.getOrCreateConnection(job.tuple);
        if (!conn) return PacketAction.FORWARD;
        
        // In this model, assume all traffic is outbound for stats matching C++
        this.conn_tracker.updateConnection(conn, job.data.length, true);
        
        if (job.tuple.protocol === 6) { // TCP
            this.updateTCPState(conn, job.tcp_flags);
        }
        
        if (conn.state === ConnectionState.BLOCKED) {
            return PacketAction.DROP;
        }
        
        if (conn.state !== ConnectionState.CLASSIFIED && job.payload_length > 0) {
            this.inspectPayload(job, conn);
        }
        
        return this.checkRules(job, conn);
    }

    inspectPayload(job, conn) {
        if (job.payload_length === 0 || !job.payload_data) return;
        
        const payload = job.payload_data;
        
        if (this.tryExtractSNI(job, conn, payload)) return;
        if (this.tryExtractHTTPHost(job, conn, payload)) return;
        
        // DNS
        if (job.tuple.dst_port === 53 || job.tuple.src_port === 53) {
            const domain = DNSExtractor.extractQuery(payload, job.payload_length);
            if (domain) {
                this.conn_tracker.classifyConnection(conn, AppType.DNS, domain);
                return;
            }
        }
        
        // Basic fallback
        if (job.tuple.dst_port === 80) {
            this.conn_tracker.classifyConnection(conn, AppType.HTTP, "");
        } else if (job.tuple.dst_port === 443) {
            this.conn_tracker.classifyConnection(conn, AppType.HTTPS, "");
        }
    }

    tryExtractSNI(job, conn, payload) {
        if (job.tuple.dst_port !== 443 && job.payload_length < 50) return false;
        
        const sni = SNIExtractor.extract(payload, job.payload_length);
        if (sni) {
            this.sni_extractions++;
            const { sniToAppType } = require('./types');
            const app = sniToAppType(sni);
            this.conn_tracker.classifyConnection(conn, app, sni);
            
            if (app !== AppType.UNKNOWN && app !== AppType.HTTPS) {
                this.classification_hits++;
            }
            return true;
        }
        return false;
    }

    tryExtractHTTPHost(job, conn, payload) {
        if (job.tuple.dst_port !== 80) return false;
        
        const host = HTTPHostExtractor.extract(payload, job.payload_length);
        if (host) {
            const { sniToAppType } = require('./types');
            const app = sniToAppType(host);
            this.conn_tracker.classifyConnection(conn, app, host);
            
            if (app !== AppType.UNKNOWN && app !== AppType.HTTP) {
                this.classification_hits++;
            }
            return true;
        }
        return false;
    }

    checkRules(job, conn) {
        if (!this.rule_manager) return PacketAction.FORWARD;
        
        const blockReason = this.rule_manager.shouldBlock(
            job.tuple.src_ip,
            job.tuple.dst_port,
            conn.app_type,
            conn.sni
        );
        
        if (blockReason) {
            let reasonStr = "";
            switch (blockReason.type) {
                case 'IP': reasonStr = `IP ${blockReason.detail}`; break;
                case 'APP': reasonStr = `App ${blockReason.detail}`; break;
                case 'DOMAIN': reasonStr = `Domain ${blockReason.detail}`; break;
                case 'PORT': reasonStr = `Port ${blockReason.detail}`; break;
            }
            
            console.log(`[FP${this.fp_id}] BLOCKED packet: ${reasonStr}`);
            this.conn_tracker.blockConnection(conn);
            return PacketAction.DROP;
        }
        
        return PacketAction.FORWARD;
    }

    updateTCPState(conn, tcp_flags) {
        const SYN = 0x02;
        const ACK = 0x10;
        const FIN = 0x01;
        const RST = 0x04;
        
        if (tcp_flags & SYN) {
            if (tcp_flags & ACK) {
                conn.syn_ack_seen = true;
            } else {
                conn.syn_seen = true;
            }
        }
        
        if (conn.syn_seen && conn.syn_ack_seen && (tcp_flags & ACK)) {
            if (conn.state === ConnectionState.NEW) {
                conn.state = ConnectionState.ESTABLISHED;
            }
        }
        
        if (tcp_flags & FIN) {
            conn.fin_seen = true;
        }
        
        if (tcp_flags & RST) {
            conn.state = ConnectionState.CLOSED;
        }
        
        if (conn.fin_seen && (tcp_flags & ACK)) {
            conn.state = ConnectionState.CLOSED;
        }
    }

    getStats() {
        return {
            packets_processed: this.packets_processed,
            packets_forwarded: this.packets_forwarded,
            packets_dropped: this.packets_dropped,
            connections_tracked: BigInt(this.conn_tracker.getActiveCount()),
            sni_extractions: this.sni_extractions,
            classification_hits: this.classification_hits
        };
    }
}

class FPManager {
    constructor(numFps, ruleManager, outputCallback) {
        this.fps = [];
        for (let i = 0; i < numFps; i++) {
            this.fps.push(new FastPathProcessor(i, ruleManager, outputCallback));
        }
        console.log(`[FPManager] Created ${numFps} fast path processors`);
    }

    getFP(id) {
        return this.fps[id];
    }

    getNumFPs() {
        return this.fps.length;
    }

    getAggregatedStats() {
        let stats = {
            total_processed: 0n,
            total_forwarded: 0n,
            total_dropped: 0n,
            total_connections: 0n
        };
        
        for (const fp of this.fps) {
            const fpStats = fp.getStats();
            stats.total_processed += fpStats.packets_processed;
            stats.total_forwarded += fpStats.packets_forwarded;
            stats.total_dropped += fpStats.packets_dropped;
            stats.total_connections += fpStats.connections_tracked;
        }
        
        return stats;
    }

    generateClassificationReport() {
        const appCounts = new Map();
        let totalClassified = 0;
        let totalUnknown = 0;
        
        for (const fp of this.fps) {
            fp.conn_tracker.forEach(conn => {
                const count = appCounts.get(conn.app_type) || 0;
                appCounts.set(conn.app_type, count + 1);
                
                if (conn.app_type === AppType.UNKNOWN) {
                    totalUnknown++;
                } else {
                    totalClassified++;
                }
            });
        }
        
        let report = "\n╔══════════════════════════════════════════════════════════════╗\n";
        report += "║                 APPLICATION CLASSIFICATION REPORT             ║\n";
        report += "╠══════════════════════════════════════════════════════════════╣\n";
        
        const total = totalClassified + totalUnknown;
        const classifiedPct = total > 0 ? (100.0 * totalClassified / total) : 0;
        const unknownPct = total > 0 ? (100.0 * totalUnknown / total) : 0;
        
        report += `║ Total Connections:    ${total.toString().padStart(10)}                           ║\n`;
        report += `║ Classified:           ${totalClassified.toString().padStart(10)} (${classifiedPct.toFixed(1)}%)                  ║\n`;
        report += `║ Unidentified:         ${totalUnknown.toString().padStart(10)} (${unknownPct.toFixed(1)}%)                  ║\n`;
        
        report += "╠══════════════════════════════════════════════════════════════╣\n";
        report += "║                    APPLICATION DISTRIBUTION                   ║\n";
        report += "╠══════════════════════════════════════════════════════════════╣\n";
        
        const sortedApps = Array.from(appCounts.entries()).sort((a, b) => b[1] - a[1]);
        
        for (const [appType, count] of sortedApps) {
            const pct = total > 0 ? (100.0 * count / total) : 0;
            const barLen = Math.floor(pct / 5);
            const bar = "#".repeat(barLen).padEnd(20);
            
            const appStr = appTypeToString(appType).padEnd(15);
            const countStr = count.toString().padStart(8);
            const pctStr = pct.toFixed(1).padStart(5);
            
            report += `║ ${appStr}${countStr} ${pctStr}% ${bar}   ║\n`;
        }
        
        report += "╚══════════════════════════════════════════════════════════════╝\n";
        
        return report;
    }
}

module.exports = {
    FastPathProcessor,
    FPManager
};
