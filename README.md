# Deep Packet Inspection (Node.js)

By **Md Aashif Raza**

This document explains **everything** about this project - from basic networking concepts to the complete code architecture of the Node.js DPI engine. After reading this, you should understand exactly how packets flow through the system without needing to read the code.

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [The Journey of a Packet (Simple Version)](#5-the-journey-of-a-packet-simple-version)
6. [The Journey of a Packet (Event-Driven Production Version)](#6-the-journey-of-a-packet-event-driven-production-version)
7. [Deep Dive: Each Component](#7-deep-dive-each-component)
8. [How SNI Extraction Works](#8-how-sni-extraction-works)
9. [How Blocking Works](#9-how-blocking-works)
10. [Building and Running](#10-building-and-running)
11. [Understanding the Output](#11-understanding-the-output)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** is a technology used to examine the contents of network packets as they pass through a checkpoint. Unlike simple firewalls that only look at packet headers (source/destination IP), DPI looks *inside* the packet payload.

### Real-World Uses:
- **ISPs**: Throttle or block certain applications (e.g., BitTorrent)
- **Enterprises**: Block social media on office networks
- **Parental Controls**: Block inappropriate websites
- **Security**: Detect malware or intrusion attempts

### What Our DPI Engine Does:
```text
User Traffic (PCAP) → [DPI Engine] → Filtered Traffic (PCAP)
                           ↓
                    - Identifies apps (YouTube, Facebook, etc.)
                    - Blocks based on rules
                    - Generates reports
```

---

## 2. Networking Background

### The Network Stack (Layers)

When you visit a website, data travels through multiple "layers":

```text
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS               │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IP addresses (routing)       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local network)│
└─────────────────────────────────────────────────────────┘
```

### A Packet's Structure

Every network packet is like a **Russian nesting doll** - headers wrapped inside headers:

```text
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IP Header (20 bytes)                                         │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP Header (20 bytes)                                    │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI                      │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A **connection** (or "flow") is uniquely identified by 5 values:

| Field | Example | Purpose |
|-------|---------|---------|
| Source IP | 192.168.1.100 | Who is sending |
| Destination IP | 172.217.14.206 | Where it's going |
| Source Port | 54321 | Sender's application identifier |
| Destination Port | 443 | Service being accessed (443 = HTTPS) |
| Protocol | TCP (6) | TCP or UDP |

**Why is this important?** 
- All packets with the same 5-tuple belong to the same connection
- If we block one packet of a connection, we should block all of them
- This is how we "track" conversations between computers

### What is SNI?

**Server Name Indication (SNI)** is part of the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:

1. Your browser sends a "Client Hello" message
2. This message includes the domain name in **plaintext** (not encrypted yet!)
3. The server uses this to know which certificate to send

```text
TLS Client Hello:
├── Version: TLS 1.2
├── Random: [32 bytes]
├── Cipher Suites: [list]
└── Extensions:
    └── SNI Extension:
        └── Server Name: "www.youtube.com"  ← We extract THIS!
```

**This is the key to DPI**: Even though HTTPS is encrypted, the domain name is visible in the first packet!

---

## 3. Project Overview

### What This Project Does

```text
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│ Wireshark   │     │ DPI Engine  │     │ Output      │
│ Capture     │ ──► │ (Node.js)   │ ──► │ PCAP        │
│ (input.pcap)│     │ - Parse     │     │ (filtered)  │
└─────────────┘     │ - Classify  │     └─────────────┘
                    │ - Block     │
                    │ - Report    │
                    └─────────────┘
```

### Two Versions

| Version | File | Use Case |
|---------|------|----------|
| Simple | `src/main_simple.js` | Learning, small captures |
| Production / Architecture | `src/main_dpi.js` | Complex batch, pipelined parsing, mimicking production designs |

---

## 4. File Structure

```text
packet_analyzer/
├── src/                        # Implementation files
│   ├── pcap_reader.js         # PCAP file handling with Node fs
│   ├── packet_parser.js       # Protocol parsing using Node Buffers
│   ├── sni_extractor.js       # SNI/Host extraction on payloads
│   ├── types.js               # Helper classes and JS structs
│   ├── main_simple.js         # ★ SIMPLE VERSION ★
│   ├── main_dpi.js            # ★ EVENT-DRIVEN / PIPELINED VERSION ★
│   ├── dpi_engine.js          # Main orchestrator for DPI logic
│   ├── rule_manager.js        # Blocking components
│   ├── connection_tracker.js  # Connection Map states
│   ├── fast_path.js           # DPI inspection and processing
│   └── load_balancer.js       # LB packet orchestration dispatch
│
├── generate_test_pcap.js      # Creates test data using Buffer arrays
├── test_dpi.pcap              # Sample capture with various traffic
└── README.md                  # This file!
```

---

## 5. The Journey of a Packet (Simple Version)

Let's trace a single packet through `main_simple.js`:

### Step 1: Read PCAP File

```javascript
const reader = new PcapReader();
reader.open("capture.pcap");
```

**What happens:**
1. Open the file synchronously with `fs.openSync`
2. Read the 24-byte global header (magic number, version, etc.) into a Buffer
3. Verify it's a valid PCAP file natively

**PCAP File Format:**
```text
┌────────────────────────────┐
│ Global Header (24 bytes)   │  ← Read once at start
├────────────────────────────┤
│ Packet Header (16 bytes)   │  ← Timestamp, length
│ Packet Data (variable)     │  ← Actual network bytes
├────────────────────────────┤
│ Packet Header (16 bytes)   │
│ Packet Data (variable)     │
├────────────────────────────┤
│ ... more packets ...       │
└────────────────────────────┘
```

### Step 2: Read Each Packet

```javascript
const { RawPacket } = require('./pcap_reader');
const raw = new RawPacket();

while (reader.readNextPacket(raw)) {
    // raw.data contains the packet bytes (Node Buffer)
    // raw.header contains timestamp and length
}
```

**What happens:**
1. Read 16-byte packet header buffer
2. Read N bytes of packet data buffer (N = header.incl_len)
3. Return undefined when no more packets

### Step 3: Parse Protocol Headers

```javascript
const parsed = PacketParser.parse(raw);
```

**What happens (in packet_parser.js):**

```text
raw.data bytes:
[0-13]   Ethernet Header
[14-33]  IP Header  
[34-53]  TCP Header
[54+]    Payload

After parsing:
parsed.src_mac  = "00:11:22:33:44:55"
parsed.dest_mac = "aa:bb:cc:dd:ee:ff"
parsed.src_ip   = "192.168.1.100"
parsed.dest_ip  = "172.217.14.206"
parsed.src_port = 54321
parsed.dest_port = 443
parsed.protocol = 6 (TCP)
parsed.has_tcp  = true
```

**Parsing the Ethernet Header (14 bytes):**
```text
Bytes 0-5:   Destination MAC
Bytes 6-11:  Source MAC
Bytes 12-13: EtherType (0x0800 = IPv4)
```

**Parsing the IP Header (20+ bytes):**
```text
Byte 0:      Version (4 bits) + Header Length (4 bits)
Byte 8:      TTL (Time To Live)
Byte 9:      Protocol (6=TCP, 17=UDP)
Bytes 12-15: Source IP (using buffer.readUInt32LE/BE)
Bytes 16-19: Destination IP
```

**Parsing the TCP Header (20+ bytes):**
```text
Bytes 0-1:   Source Port
Bytes 2-3:   Destination Port
Bytes 4-7:   Sequence Number
Bytes 8-11:  Acknowledgment Number
Byte 12:     Data Offset (header length)
Byte 13:     Flags (SYN, ACK, FIN, etc.)
```

### Step 4: Create Five-Tuple and Look Up Flow

```javascript
const tuple = new FiveTuple(
    ipStringToNumber(parsed.src_ip),
    ipStringToNumber(parsed.dest_ip),
    parsed.src_port,
    parsed.dest_port,
    parsed.protocol
);

let flow = flows.get(tuple.hashKey);  // Get or create via Map
```

**What happens:**
- The flow table is an ES6 `Map` object: `tuple.hashKey → Connection`
- If this 5-tuple exists, we get the existing flow
- If not, a new flow is created
- All packets with the same 5-tuple share the same flow tracking instance

### Step 5: Extract SNI (Deep Packet Inspection)

```javascript
// For HTTPS traffic (port 443)
if (parsed.has_tcp && parsed.dest_port === 443 && parsed.payload_length > 5) {
    const sni = SNIExtractor.extract(parsed.payload_data, parsed.payload_length);
    if (sni) {
        flow.sni = sni;                       // "www.youtube.com"
        flow.app_type = sniToAppType(sni);    // AppType.YOUTUBE
    }
}
```

**What happens (in sni_extractor.js):**

1. **Check if it's a TLS Client Hello:**
   ```text
   Byte 0: Content Type = 0x16 (Handshake) ✓
   Byte 5: Handshake Type = 0x01 (Client Hello) ✓
   ```

2. **Navigate to Extensions:**
   ```text
   Skip: Version, Random, Session ID, Cipher Suites, Compression
   ```

3. **Find SNI Extension (type 0x0000):**
   ```text
   Extension Type: 0x0000 (SNI)
   Extension Length: N
   SNI List Length: M
   SNI Type: 0x00 (hostname)
   SNI Length: L
   SNI Value: "www.youtube.com"  ← FOUND!
   ```

4. **Map SNI to App Type:**
   ```javascript
   // In types.js
   if (sni.includes("youtube")) {
       return AppType.YOUTUBE;
   }
   ```

### Step 6: Check Blocking Rules

```javascript
if (rule_manager.isBlocked(tuple.src_ip, flow.app_type, flow.sni)) {
    flow.blocked = true;
}
```

**What happens:**
```javascript
// Check IP blacklist
if (blocked_ips.has(src_ip)) return true;

// Check app blacklist
if (blocked_apps.has(app)) return true;

// Check domain blacklist (substring match)
for (const dom of blocked_domains) {
    if (sni.includes(dom)) return true;
}

return false;
```

### Step 7: Forward or Drop

```javascript
if (flow.blocked) {
    dropped++;
    // Don't write to output
} else {
    forwarded++;
    // Write packet to output file stream buffer
    fs.writeSync(fd, packet_header_buffer);
    fs.writeSync(fd, packet_data_buffer);
}
```

### Step 8: Generate Report

After processing all packets:
```javascript
// Count apps
for (const flow of flows.values()) {
    app_stats[flow.app_type]++;
}

// Print report
"YouTube: 150 packets (15%)"
"Facebook: 80 packets (8%)"
...
```

---

## 6. The Journey of a Packet (Event-Driven Production Version)

The pipelined version (`main_dpi.js` with `dpi_engine.js`) mimics enterprise routing architectures. In a Node.js single-threaded environment, we use Class modularity to perform batch dispatching through LoadBalancers and FastPath Processors. This architecture allows developers to easily drop in `worker_threads` for scaling across CPUs.

### Architecture Overview

```text
                     ┌─────────────────┐
                     │ PcapReader File │
                     │  (reads PCAP)   │
                     └────────┬────────┘
                              │
               ┌──────────────┴──────────────┐
               │      hash(5-tuple) % 2      │
               ▼                             ▼
     ┌─────────────────┐           ┌─────────────────┐
     │  LB0 Class      │           │  LB1 Class      │
     │  (Load Balancer)│           │  (Load Balancer)│
     └────────┬────────┘           └────────┬────────┘
              │                             │
       ┌──────┴──────┐               ┌──────┴──────┐
       │hash % 2     │               │hash % 2     │
       ▼             ▼               ▼             ▼
 ┌──────────┐ ┌──────────┐   ┌──────────┐ ┌──────────┐
 │FP0 Map   │ │FP1 Map   │   │FP2 Map   │ │FP3 Map   │
 │(Fast Path)│ │(Fast Path)│   │(Fast Path)│ │(Fast Path)│
 └─────┬────┘ └─────┬────┘   └─────┬────┘ └─────┬────┘
       │            │              │            │
       └────────────┴──────────────┴────────────┘
                           │
                           ▼
               ┌───────────────────────┐
               │   Output Buffer Array │
               └───────────┬───────────┘
                           │
                           ▼
               ┌───────────────────────┐
               │  fs.writeSync flush   │
               │  (writes to PCAP)     │
               └───────────────────────┘
```

### Why This Design?

1. **Load Balancers (LBs):** Distribute batch arrays across FPs
2. **Fast Paths (FPs):** Do the actual DPI processing inside their localized `Map` collections.
3. **Consistent Hashing:** Same 5-tuple always evaluates to the same FP string key and JS Object.

**Why consistent hashing matters:**
```text
Connection: 192.168.1.100:54321 → 142.250.185.206:443

Packet 1 (SYN):         hash → FP2
Packet 2 (SYN-ACK):     hash → FP2  (same FP!)
Packet 3 (Client Hello): hash → FP2  (same FP!)
Packet 4 (Data):        hash → FP2  (same FP!)

All packets of this connection go to FP2.
FP2 can track the flow state correctly in its isolated map.
```

### Detailed Flow

#### Step 1: Reader Orchestrator

```javascript
while (true) {
    const raw = new RawPacket();
    if (!reader.readNextPacket(raw)) break;
    
    const parsed = PacketParser.parse(raw);
    const job = createPacketJob(raw, parsed, id++);
    
    batch.push(job);
    if (batch.length === 1000) {
        lb_manager.processPackets(batch);
        batch = [];
    }
}
```

#### Step 2: Load Balancer Node

```javascript
processPackets(batch) {
    for (const job of batch) {
        // Hash to select Fast Path
        const fp_idx = this.hash(job.tuple.hashKey) % this.num_fps;
        
        // Push to FP's processing function
        this.fps[fp_idx].process(job);
    }
}
```

#### Step 3: Fast Path Execution

```javascript
process(job) {
    // Look up flow (each FP has its own flow map)
    const flow = this.flows.get(job.tuple.hashKey);
    
    // Classify (SNI extraction)
    this.classifyFlow(job, flow);
    
    // Check rules
    if (this.rule_manager.isBlocked(job.tuple.src_ip, flow.app_type, flow.sni)) {
        this.stats.dropped++;
        this.outputCb(job, PacketAction.DROP);
    } else {
        // Forward: push to output dispatcher
        this.outputCb(job, PacketAction.FORWARD);
    }
}
```

#### Step 4: Output IO

```javascript
writeOutputPacket(job) {
    this.output_buffer.push(headerBuffer);
    this.output_buffer.push(job.data);
    
    if (this.output_buffer.length >= 200) { // Flush every 100 packets
        const combined = Buffer.concat(this.output_buffer);
        fs.writeSync(this.output_fd, combined);
        this.output_buffer = [];
    }
}
```

---

## 7. Deep Dive: Each Component

### pcap_reader.js

**Purpose:** Read network captures saved by Wireshark

**Key structures:**
```javascript
class PcapGlobalHeader {
    constructor() {
        this.magic_number = 0;   // 0xa1b2c3d4 identifies PCAP
        this.version_major = 0;  // Usually 2
        this.version_minor = 0;  // Usually 4
        this.snaplen = 0;        // Max packet size captured
        this.network = 0;        // 1 = Ethernet
    }
}

class PcapPacketHeader {
    constructor() {
        this.ts_sec = 0;         // Timestamp (seconds)
        this.ts_usec = 0;        // Timestamp (microseconds)
        this.incl_len = 0;       // Bytes saved in file
        this.orig_len = 0;       // Original packet size
    }
}
```

**Key functions:**
- `open(filename)`: Open PCAP via `fs.openSync`, validate header
- `readNextPacket(raw)`: Read next packet into buffer slice
- `close()`: Clean up Handle

### packet_parser.js

**Purpose:** Extract protocol fields from raw bytes

**Key function:**
```javascript
static parse(raw) {
    // Data is a Node Buffer.
    parseEthernet(raw, parsed);  // Extract MACs, EtherType
    parseIPv4(raw, parsed);      // Extract IPs, protocol, TTL
    parseTCP(raw, parsed);       // Extract ports, flags, seq numbers
    // OR
    parseUDP(raw, parsed);       // Extract ports
    return parsed;
}
```

**Important concepts:**

*Network Byte Order:* Network protocols use big-endian (most significant byte first). Buffer naturally provides Big Endian methods out of the box so we don't have to bitshift:
```javascript
// Native Big Endian Short Translation
parsed.src_port = data.readUInt16BE(offset);

// Native Big Endian Long Translation
parsed.seq_number = data.readUInt32BE(offset + 4);
```

### sni_extractor.js

**Purpose:** Extract domain names from TLS and HTTP

**For TLS (HTTPS):**
```javascript
static extract(payload, length) {
    // 1. Verify TLS record header (payload[0] === 0x16)
    // 2. Verify Client Hello handshake (payload[5] === 0x01)
    // 3. Skip to extensions via length calculations
    // 4. Find SNI extension (type 0x0000) using readUInt16BE
    // 5. Extract host using payload.subarray(...).toString('utf-8')
}
```

**For HTTP:**
```javascript
static extract(payload, length) {
    // 1. Verify HTTP request (GET, POST, etc.) using String casting
    // 2. Search for "Host: " header
    // 3. Extract value until newline splitting
}
```

### types.js

**Purpose:** Define data constants used throughout

**FiveTuple:**
```javascript
class FiveTuple {
    constructor(src_ip, dst_ip, src_port, dst_port, protocol) {
        this.src_ip = src_ip;
        this.dst_ip = dst_ip;
        this.src_port = src_port;
        this.dst_port = dst_port;
        this.protocol = protocol;
    }
    
    get hashKey() {
        // Fast property retrieval string representation for JS Maps
        return `${this.src_ip}:${this.src_port}-${this.dst_ip}:${this.dst_port}-${this.protocol}`;
    }
}
```

**AppType:**
```javascript
const AppType = {
    UNKNOWN: 0,
    HTTP: 1,
    HTTPS: 2,
    DNS: 3,
    GOOGLE: 6,
    YOUTUBE: 8,
    FACEBOOK: 7,
    // ... more apps
};
```

**sniToAppType function:**
```javascript
function sniToAppType(sni) {
    if (sni.includes("youtube")) 
        return AppType.YOUTUBE;
    if (sni.includes("facebook")) 
        return AppType.FACEBOOK;
    // ... more patterns
}
```

---

## 8. How SNI Extraction Works

### The TLS Handshake

When you visit `https://www.youtube.com`:

```text
┌──────────┐                              ┌──────────┐
│  Browser │                              │  Server  │
└────┬─────┘                              └────┬─────┘
     │                                         │
     │ ──── Client Hello ─────────────────────►│
     │      (includes SNI: www.youtube.com)    │
     │                                         │
     │ ◄─── Server Hello ───────────────────── │
     │      (includes certificate)             │
     │                                         │
     │ ──── Key Exchange ─────────────────────►│
     │                                         │
     │ ◄═══ Encrypted Data ══════════════════► │
     │      (from here on, everything is       │
     │       encrypted - we can't see it)      │
```

**We can only extract SNI from the Client Hello!**

### TLS Client Hello Structure

```text
Byte 0:     Content Type = 0x16 (Handshake)
Bytes 1-2:  Version = 0x0301 (TLS 1.0)
Bytes 3-4:  Record Length

-- Handshake Layer --
Byte 5:     Handshake Type = 0x01 (Client Hello)
Bytes 6-8:  Handshake Length

-- Client Hello Body --
Bytes 9-10:  Client Version
Bytes 11-42: Random (32 bytes)
Byte 43:     Session ID Length (N)
Bytes 44 to 44+N: Session ID
... Cipher Suites ...
... Compression Methods ...

-- Extensions --
Bytes X-X+1: Extensions Length
For each extension:
    Bytes: Extension Type (2)
    Bytes: Extension Length (2)
    Bytes: Extension Data

-- SNI Extension (Type 0x0000) --
Extension Type: 0x0000
Extension Length: L
  SNI List Length: M
  SNI Type: 0x00 (hostname)
  SNI Length: K
  SNI Value: "www.youtube.com" ← THE GOAL!
```

### Our Extraction Code (Simplified)

```javascript
static extract(payload, length) {
    // Check TLS record header
    if (payload[0] !== 0x16) return undefined;  // Not handshake
    if (payload[5] !== 0x01) return undefined;  // Not Client Hello
    
    let offset = 43;  // Skip to session ID
    
    // Skip Session ID
    const session_len = payload[offset];
    offset += 1 + session_len;
    
    // Skip Cipher Suites
    const cipher_len = payload.readUInt16BE(offset);
    offset += 2 + cipher_len;
    
    // Skip Compression Methods
    const comp_len = payload[offset];
    offset += 1 + comp_len;
    
    // Read Extensions Length
    const ext_len = payload.readUInt16BE(offset);
    offset += 2;
    
    // Search for SNI extension
    const ext_end = offset + ext_len;
    while (offset + 4 <= ext_end) {
        const ext_type = payload.readUInt16BE(offset);
        const ext_data_len = payload.readUInt16BE(offset + 2);
        offset += 4;
        
        if (ext_type === 0x0000) {  // SNI!
            // Parse SNI structure
            const sni_len = payload.readUInt16BE(offset + 3);
            return payload.subarray(offset + 5, offset + 5 + sni_len).toString('utf8');
        }
        
        offset += ext_data_len;
    }
    
    return undefined;  // SNI not found
}
```

---

## 9. How Blocking Works

### Rule Types

| Rule Type | Example | What it Blocks |
|-----------|---------|----------------|
| IP | `192.168.1.50` | All traffic from this source |
| App | `YouTube` | All YouTube connections |
| Domain | `tiktok` | Any SNI containing "tiktok" |

### The Blocking Flow

```text
Packet arrives
      │
      ▼
┌─────────────────────────────────┐
│ Is source IP in blocked list?  │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Is app type in blocked list?   │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Does SNI match blocked domain? │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
            FORWARD
```

### Flow-Based Blocking

**Important:** We block at the *flow* level, not packet level using our `Connection` structures.

```text
Connection to YouTube:
  Packet 1 (SYN)           → No SNI yet, FORWARD
  Packet 2 (SYN-ACK)       → No SNI yet, FORWARD  
  Packet 3 (ACK)           → No SNI yet, FORWARD
  Packet 4 (Client Hello)  → SNI: www.youtube.com
                           → App: YOUTUBE (blocked!)
                           → Mark flow state as BLOCKED
                           → DROP this packet
  Packet 5 (Data)          → Flow is BLOCKED → DROP
  Packet 6 (Data)          → Flow is BLOCKED → DROP
  ...all subsequent packets → DROP
```

**Why this approach?**
- We can't identify the app until we see the Client Hello
- Once identified, we block all future packets of that flow
- The connection will fail/timeout on the client without unnecessary redundant deep-packet inspection iterations.

---

## 10. Building and Running

### Prerequisites

- **macOS/Linux/Windows** with Node.js installed
- **Node v18+ Recommended**
- No external libraries or NPM dependencies needed! Pure core `fs` and `crypto` modules.

### Running the System

**Basic usage:**
```bash
node src/main_dpi.js test_dpi.pcap output.pcap
```

**With active application blocking rules:**
```bash
node src/main_dpi.js test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook
```

**Configure threads (virtual simulated dispatch arrays):**
```bash
node src/main_dpi.js input.pcap output.pcap --lbs 4 --fps 4
# Creates 4 LB modules × 4 FP maps = 16 processing buckets
```

### Creating Test Data

```bash
node generate_test_pcap.js
# Creates test_dpi.pcap with diverse networking traffic samples
```

---

## 11. Understanding the Output

### Sample Output

```text
╔══════════════════════════════════════════════════════════════╗
║              DPI ENGINE v2.0 (Node.js)                        ║
╠══════════════════════════════════════════════════════════════╣
║ Load Balancers:  2    FPs per LB:  2    Total FPs:  4        ║
╚══════════════════════════════════════════════════════════════╝

[Rules] Blocked app: YouTube
[Rules] Blocked IP: 192.168.1.50

[Reader] Starting packet processing...
[FP0] BLOCKED packet: App YouTube
[FP3] BLOCKED packet: Domain www.tiktok.com
[Reader] Finished reading 77 packets

╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                        ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:                77                              ║
║ Total Bytes:                5738                              ║
║ TCP Packets:                  73                              ║
║ UDP Packets:                   4                              ║
╠══════════════════════════════════════════════════════════════╣
║ Forwarded:                    69                              ║
║ Dropped:                       8                              ║
╠══════════════════════════════════════════════════════════════╣
║ LOAD BALANCER STATISTICS                                      ║
║   LB Received:                77                              ║
║   LB Dispatched:              77                              ║
╠══════════════════════════════════════════════════════════════╣
║                   APPLICATION BREAKDOWN                       ║
╠══════════════════════════════════════════════════════════════╣
║ HTTPS                39  50.6% ##########                     ║
║ Unknown              16  20.8% ####                           ║
║ YouTube               4   5.2% # (BLOCKED)                    ║
║ DNS                   4   5.2% #                              ║
║ Facebook              3   3.9%                                ║
║ ...                                                           ║
╚══════════════════════════════════════════════════════════════╝

[Detected Domains/SNIs]
  - www.youtube.com -> YouTube
  - www.facebook.com -> Facebook
  - www.google.com -> Google
  - github.com -> GitHub
  ...
```

### What Each Section Means

| Section | Meaning |
|---------|---------|
| Configuration | Number of internal modules dispatched |
| Rules | Which blocking rules are active |
| Total Packets | Packets read from input file |
| Forwarded | Packets written to output file |
| Dropped | Packets blocked (not written) |
| Architecture Statistics | Work distribution across logical blocks |
| Application Breakdown | Traffic classification results |
| Detected SNIs | Actual domain names found |

---

## 12. Extending the Project

### Ideas for Improvement

1. **Add More App Signatures**
   ```javascript
   // In types.js
   if (sni.includes("twitch"))
       return AppType.TWITCH;
   ```

2. **Add Bandwidth Throttling**
   ```javascript
   // Instead of DROP, delay packets via Promises or queueing
   if (shouldThrottle(flow)) {
       await new Promise(resolve => setTimeout(resolve, 10)); // 10ms
   }
   ```

3. **Add Live Statistics Dashboard**
   ```javascript
   // Separate setTimeout hook printing stats every second
   setInterval(() => {
       console.log(engine.generateReport());
   }, 1000);
   ```

4. **Convert Simulated Pipeline to native Node `worker_threads`**
    - The structural `LoadBalancer` hashes connections across threads cleanly already. Simply migrate `FPProcess` to message posting boundaries and wrap the system callbacks with asynchronous IPC triggers.

5. **Add QUIC/HTTP3 Support**
   - QUIC uses UDP on port 443
   - SNI is in the Initial packet (encrypted differently)

6. **Add Persistent Rules**
   - Save rules to `rules.json` file
   - Load heavily aggregated patterns on startup

---

## Summary

This DPI engine demonstrates:

1. **Network Protocol Parsing** - Understanding packet structure using JS Buffers
2. **Deep Packet Inspection** - Looking inside encrypted connections
3. **Flow Tracking** - Managing stateful connection mappings natively in Maps
4. **Data Aggregation Architecture** - Dispatching states across logical event blocks for safety scale.

The key insight is that even HTTPS traffic leaks the destination domain in the TLS handshake, allowing system administrators to identify and govern application usage on any tech stack.

---

## Questions?

If you have questions about any part of this project, the code is well-commented and follows the same flow described in this document. Start with the simple version (`src/main_simple.js`) to understand the basic file parsing concepts, then verify orchestration methodologies inside (`src/main_dpi.js` and `src/dpi_engine.js`) to see how processing logic is isolated properly in Javascript APIs.

Happy learning! 🚀
