const fs = require('fs');
const { AppType, appTypeToString, ipStringToNumber, ipNumberToString } = require('./types');

class RuleManager {
    constructor() {
        this.blocked_ips = new Set();
        this.blocked_apps = new Set();
        this.blocked_domains = new Set();
        this.domain_patterns = [];
        this.blocked_ports = new Set();
    }

    // ========== IP Blocking ==========

    blockIP(ip) {
        let ipNum = typeof ip === 'string' ? ipStringToNumber(ip) : ip;
        this.blocked_ips.add(ipNum);
        console.log(`[RuleManager] Blocked IP: ${ipNumberToString(ipNum)}`);
    }

    unblockIP(ip) {
        let ipNum = typeof ip === 'string' ? ipStringToNumber(ip) : ip;
        this.blocked_ips.delete(ipNum);
        console.log(`[RuleManager] Unblocked IP: ${ipNumberToString(ipNum)}`);
    }

    isIPBlocked(ipNum) {
        return this.blocked_ips.has(ipNum);
    }

    getBlockedIPs() {
        return Array.from(this.blocked_ips).map(ip => ipNumberToString(ip));
    }

    // ========== Application Blocking ==========

    blockApp(app) {
        this.blocked_apps.add(app);
        console.log(`[RuleManager] Blocked app: ${appTypeToString(app)}`);
    }

    unblockApp(app) {
        this.blocked_apps.delete(app);
        console.log(`[RuleManager] Unblocked app: ${appTypeToString(app)}`);
    }

    isAppBlocked(app) {
        return this.blocked_apps.has(app);
    }

    getBlockedApps() {
        return Array.from(this.blocked_apps);
    }

    // ========== Domain Blocking ==========

    blockDomain(domain) {
        if (domain.includes('*')) {
            this.domain_patterns.push(domain);
        } else {
            this.blocked_domains.add(domain);
        }
        console.log(`[RuleManager] Blocked domain: ${domain}`);
    }

    unblockDomain(domain) {
        if (domain.includes('*')) {
            const idx = this.domain_patterns.indexOf(domain);
            if (idx !== -1) {
                this.domain_patterns.splice(idx, 1);
            }
        } else {
            this.blocked_domains.delete(domain);
        }
        console.log(`[RuleManager] Unblocked domain: ${domain}`);
    }

    domainMatchesPattern(domain, pattern) {
        if (pattern.startsWith('*.')) {
            const suffix = pattern.substring(1); // .example.com
            if (domain.endsWith(suffix)) return true;
            if (domain === pattern.substring(2)) return true; // example.com matches *.example.com
        }
        return false;
    }

    isDomainBlocked(domain) {
        if (this.blocked_domains.has(domain)) return true;

        const lowerDomain = domain.toLowerCase();
        for (const pattern of this.domain_patterns) {
            if (this.domainMatchesPattern(lowerDomain, pattern.toLowerCase())) {
                return true;
            }
        }

        return false;
    }

    getBlockedDomains() {
        return Array.from(this.blocked_domains).concat(this.domain_patterns);
    }

    // ========== Port Blocking ==========

    blockPort(port) {
        this.blocked_ports.add(port);
        console.log(`[RuleManager] Blocked port: ${port}`);
    }

    unblockPort(port) {
        this.blocked_ports.delete(port);
    }

    isPortBlocked(port) {
        return this.blocked_ports.has(port);
    }

    // ========== Combined Check ==========

    shouldBlock(src_ip, dst_port, app, domain) {
        if (this.isIPBlocked(src_ip)) {
            return { type: 'IP', detail: ipNumberToString(src_ip) };
        }
        if (this.isPortBlocked(dst_port)) {
            return { type: 'PORT', detail: dst_port.toString() };
        }
        if (this.isAppBlocked(app)) {
            return { type: 'APP', detail: appTypeToString(app) };
        }
        if (domain && this.isDomainBlocked(domain)) {
            return { type: 'DOMAIN', detail: domain };
        }
        return null;
    }

    // ========== Persistence ==========

    saveRules(filename) {
        try {
            let content = "[BLOCKED_IPS]\n";
            for (const ip of this.getBlockedIPs()) content += ip + "\n";
            
            content += "\n[BLOCKED_APPS]\n";
            for (const app of this.getBlockedApps()) content += appTypeToString(app) + "\n";
            
            content += "\n[BLOCKED_DOMAINS]\n";
            for (const domain of this.getBlockedDomains()) content += domain + "\n";
            
            content += "\n[BLOCKED_PORTS]\n";
            for (const port of this.blocked_ports) content += port + "\n";

            fs.writeFileSync(filename, content);
            console.log(`[RuleManager] Rules saved to: ${filename}`);
            return true;
        } catch (err) {
            console.error(`[RuleManager] Error saving rules: ${err}`);
            return false;
        }
    }

    loadRules(filename) {
        try {
            if (!fs.existsSync(filename)) return false;
            const content = fs.readFileSync(filename, 'utf8');
            const lines = content.split('\n');
            let currentSection = "";

            for (let line of lines) {
                line = line.trim();
                if (!line) continue;

                if (line.startsWith('[')) {
                    currentSection = line;
                    continue;
                }

                if (currentSection === "[BLOCKED_IPS]") {
                    this.blockIP(line);
                } else if (currentSection === "[BLOCKED_APPS]") {
                    // Reverse map string to AppType
                    for (let i = 0; i < AppType.APP_COUNT; i++) {
                        if (appTypeToString(i) === line) {
                            this.blockApp(i);
                            break;
                        }
                    }
                } else if (currentSection === "[BLOCKED_DOMAINS]") {
                    this.blockDomain(line);
                } else if (currentSection === "[BLOCKED_PORTS]") {
                    this.blockPort(parseInt(line, 10));
                }
            }
            console.log(`[RuleManager] Rules loaded from: ${filename}`);
            return true;
        } catch (err) {
            console.error(`[RuleManager] Error loading rules: ${err}`);
            return false;
        }
    }

    clearAll() {
        this.blocked_ips.clear();
        this.blocked_apps.clear();
        this.blocked_domains.clear();
        this.domain_patterns = [];
        this.blocked_ports.clear();
        console.log("[RuleManager] All rules cleared");
    }

    getStats() {
        return {
            blocked_ips: this.blocked_ips.size,
            blocked_apps: this.blocked_apps.size,
            blocked_domains: this.blocked_domains.size + this.domain_patterns.length,
            blocked_ports: this.blocked_ports.size
        };
    }
}

module.exports = { RuleManager };
