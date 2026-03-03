// Node.js Load Balancer implementation
// Since Node.js is single-threaded (without worker threads), the standard approach
// isn't to create queues and threads, but rather mapping flows to logic chunks.
// For parity with C++ "lb_id" and "fp_id", we'll just implement the hashes.

const crypto = require('crypto');

class LoadBalancer {
    constructor(lbId, fpsServed) {
        this.lb_id = lbId;
        this.fps_served = fpsServed; // Array of FP instances
        this.num_fps = fpsServed.length;
        
        this.packets_received = 0n;
        this.packets_dispatched = 0n;
        this.per_fp_counts = new Array(this.num_fps).fill(0n);
        
        // Instead of thread, we just receive packets synchronously or via an event/array
    }
    
    // Hash function to pick an FP deterministically based on FiveTuple
    selectFP(tuple) {
        // We can just use a simple string hash
        const str = tuple.hashKey;
        let hash = 0;
        for (let i = 0; i < str.length; i++) {
            hash = (hash << 5) - hash + str.charCodeAt(i);
            hash |= 0; // Convert to 32bit integer
        }
        return Math.abs(hash) % this.num_fps;
    }
    
    // Synchronously accept and dispatch an array of packets
    processPackets(packetJobs) {
        this.packets_received += BigInt(packetJobs.length);
        
        // Group jobs by selected FP to avoid heavy iteration
        const jobGroups = Array.from({ length: this.num_fps }, () => []);
        
        for (const job of packetJobs) {
            const fpIndex = this.selectFP(job.tuple);
            jobGroups[fpIndex].push(job);
            
            this.packets_dispatched++;
            this.per_fp_counts[fpIndex]++;
        }
        
        // Dispatch groups to their FPs
        for (let i = 0; i < this.num_fps; i++) {
            if (jobGroups[i].length > 0) {
                this.fps_served[i].processPackets(jobGroups[i]);
            }
        }
    }
    
    getStats() {
        return {
            packets_received: this.packets_received,
            packets_dispatched: this.packets_dispatched,
            per_fp_packets: this.per_fp_counts
        };
    }
}

class LBManager {
    constructor(numLbs, fpsPerLb, fpManager) {
        this.lbs = [];
        this.fps_per_lb = fpsPerLb;
        
        for (let i = 0; i < numLbs; i++) {
            const fpStart = i * fpsPerLb;
            const lbsServed = [];
            for (let j = 0; j < fpsPerLb; j++) {
                lbsServed.push(fpManager.getFP(fpStart + j));
            }
            this.lbs.push(new LoadBalancer(i, lbsServed));
        }
        
        console.log(`[LBManager] Created ${numLbs} load balancers, ${fpsPerLb} FPs each`);
    }
    
    getLBForPacket(tuple) {
        const str = tuple.hashKey;
        let hash = 0;
        for (let i = 0; i < str.length; i++) {
            hash = (hash << 5) - hash + str.charCodeAt(i);
            hash |= 0; // Convert to 32bit integer
        }
        const index = Math.abs(hash) % this.lbs.length;
        return this.lbs[index];
    }
    
    processPackets(packetJobs) {
        // We can just push everything to the LB based on tuple hash
        const jobGroups = Array.from({ length: this.lbs.length }, () => []);
        
        for (const job of packetJobs) {
            const lbIndex = this.getLBForPacket(job.tuple).lb_id;
            jobGroups[lbIndex].push(job);
        }
        
        // Dispatch
        for (let i = 0; i < this.lbs.length; i++) {
            if (jobGroups[i].length > 0) {
                this.lbs[i].processPackets(jobGroups[i]);
            }
        }
    }
    
    getAggregatedStats() {
        let stats = {
            total_received: 0n,
            total_dispatched: 0n
        };
        
        for (const lb of this.lbs) {
            const lbStats = lb.getStats();
            stats.total_received += lbStats.packets_received;
            stats.total_dispatched += lbStats.packets_dispatched;
        }
        
        return stats;
    }
}

module.exports = {
    LoadBalancer,
    LBManager
};
