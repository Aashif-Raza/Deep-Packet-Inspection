const { ConnectionState, PacketAction, Connection, AppType, appTypeToString } = require('./types');

class ConnectionTracker {
    constructor(fp_id, max_connections = 100000) {
        this.fp_id = fp_id;
        this.max_connections = max_connections;
        
        // Use a JS Map for O(1) inserts/deletes, relying on tuple.hashKey for the key
        this.connections = new Map();
        
        // Statistics
        this.total_seen = 0n;
        this.classified_count = 0n;
        this.blocked_count = 0n;
    }
    
    getOrCreateConnection(tuple) {
        const key = tuple.hashKey;
        let conn = this.connections.get(key);
        
        if (conn) {
            return conn;
        }
        
        if (this.connections.size >= this.max_connections) {
            this.evictOldest();
        }
        
        conn = new Connection(tuple);
        this.connections.set(key, conn);
        this.total_seen++;
        
        return conn;
    }
    
    getConnection(tuple) {
        let conn = this.connections.get(tuple.hashKey);
        if (conn) return conn;
        
        // Try reverse tuple
        conn = this.connections.get(tuple.reverse().hashKey);
        if (conn) return conn;
        
        return null;
    }
    
    updateConnection(conn, packet_size, is_outbound) {
        if (!conn) return;
        
        conn.last_seen = Date.now();
        
        if (is_outbound) {
            conn.packets_out++;
            conn.bytes_out += packet_size;
        } else {
            conn.packets_in++;
            conn.bytes_in += packet_size;
        }
    }
    
    classifyConnection(conn, app, sni) {
        if (!conn) return;
        
        if (conn.state !== ConnectionState.CLASSIFIED) {
            conn.app_type = app;
            conn.sni = sni;
            conn.state = ConnectionState.CLASSIFIED;
            this.classified_count++;
        }
    }
    
    blockConnection(conn) {
        if (!conn) return;
        
        conn.state = ConnectionState.BLOCKED;
        conn.action = PacketAction.DROP;
        this.blocked_count++;
    }
    
    closeConnection(tuple) {
        const conn = this.connections.get(tuple.hashKey);
        if (conn) {
            conn.state = ConnectionState.CLOSED;
        }
    }
    
    cleanupStale(timeoutMs = 300000) { // Default 5 mins
        const now = Date.now();
        let removed = 0;
        
        for (const [key, conn] of this.connections.entries()) {
            const age = now - conn.last_seen;
            if (age > timeoutMs || conn.state === ConnectionState.CLOSED) {
                this.connections.delete(key);
                removed++;
            }
        }
        
        return removed;
    }
    
    getAllConnections() {
        return Array.from(this.connections.values());
    }
    
    getActiveCount() {
        return this.connections.size;
    }
    
    getStats() {
        return {
            active_connections: this.connections.size,
            total_connections_seen: this.total_seen,
            classified_connections: this.classified_count,
            blocked_connections: this.blocked_count
        };
    }
    
    clear() {
        this.connections.clear();
    }
    
    forEach(callback) {
        for (const conn of this.connections.values()) {
            callback(conn);
        }
    }
    
    evictOldest() {
        if (this.connections.size === 0) return;
        
        let oldestKey = null;
        let oldestTime = Infinity;
        
        // Map iterates in insertion order, so this is simple but we do a full scan to be sure
        for (const [key, conn] of this.connections.entries()) {
            if (conn.last_seen < oldestTime) {
                oldestTime = conn.last_seen;
                oldestKey = key;
            }
        }
        
        if (oldestKey !== null) {
            this.connections.delete(oldestKey);
        }
    }
}

class GlobalConnectionTable {
    constructor(num_fps) {
        this.trackers = new Array(num_fps).fill(null);
    }
    
    registerTracker(fp_id, tracker) {
        if (fp_id >= 0 && fp_id < this.trackers.length) {
            this.trackers[fp_id] = tracker;
        }
    }
    
    getGlobalStats() {
        const stats = {
            total_active_connections: 0,
            total_connections_seen: 0n,
            app_distribution: new Map(),
            top_domains: []
        };
        
        const domainCounts = new Map();
        
        for (const tracker of this.trackers) {
            if (!tracker) continue;
            
            const trackerStats = tracker.getStats();
            stats.total_active_connections += trackerStats.active_connections;
            stats.total_connections_seen += trackerStats.total_connections_seen;
            
            tracker.forEach(conn => {
                const appCount = stats.app_distribution.get(conn.app_type) || 0;
                stats.app_distribution.set(conn.app_type, appCount + 1);
                
                if (conn.sni) {
                    const domCount = domainCounts.get(conn.sni) || 0;
                    domainCounts.set(conn.sni, domCount + 1);
                }
            });
        }
        
        // Sort top domains
        const domainArr = Array.from(domainCounts.entries());
        domainArr.sort((a, b) => b[1] - a[1]);
        stats.top_domains = domainArr.slice(0, 20);
        
        return stats;
    }
    
    generateReport() {
        const stats = this.getGlobalStats();
        
        let report = "\n╔══════════════════════════════════════════════════════════════╗\n";
        report += "║               CONNECTION STATISTICS REPORT                   ║\n";
        report += "╠══════════════════════════════════════════════════════════════╣\n";
        
        report += `║ Active Connections:     ${stats.total_active_connections.toString().padStart(10)}                          ║\n`;
        report += `║ Total Connections Seen: ${stats.total_connections_seen.toString().padStart(10)}                          ║\n`;
        
        report += "╠══════════════════════════════════════════════════════════════╣\n";
        report += "║                    APPLICATION BREAKDOWN                     ║\n";
        report += "╠══════════════════════════════════════════════════════════════╣\n";
        
        let totalApps = 0;
        for (const count of stats.app_distribution.values()) {
            totalApps += count;
        }
        
        const sortedApps = Array.from(stats.app_distribution.entries());
        sortedApps.sort((a, b) => b[1] - a[1]);
        
        for (const [appType, count] of sortedApps) {
            const pct = totalApps > 0 ? (100.0 * count / totalApps) : 0;
            const appStr = appTypeToString(appType).padEnd(20);
            const countStr = count.toString().padStart(10);
            const pctStr = pct.toFixed(1).padStart(5);
            report += `║ ${appStr}${countStr} (${pctStr}%)           ║\n`;
        }
        
        if (stats.top_domains.length > 0) {
            report += "╠══════════════════════════════════════════════════════════════╣\n";
            report += "║                      TOP DOMAINS                             ║\n";
            report += "╠══════════════════════════════════════════════════════════════╣\n";
            
            for (const [domain, count] of stats.top_domains) {
                let domStr = domain;
                if (domStr.length > 35) {
                    domStr = domStr.substring(0, 32) + "...";
                }
                domStr = domStr.padEnd(40);
                const countStr = count.toString().padStart(10);
                report += `║ ${domStr}${countStr}           ║\n`;
            }
        }
        
        report += "╚══════════════════════════════════════════════════════════════╝\n";
        
        return report;
    }
}

module.exports = {
    ConnectionTracker,
    GlobalConnectionTable
};
