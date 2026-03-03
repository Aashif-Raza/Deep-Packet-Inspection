const { DPIEngine } = require('./dpi_engine');
const { AppType } = require('./types');

function printUsage() {
    console.log(`
╔══════════════════════════════════════════════════════════════╗
║                    DPI ENGINE v1.0 (Node.js)                  ║
║               Deep Packet Inspection System                   ║
╚══════════════════════════════════════════════════════════════╝

Usage: node main_dpi.js <input.pcap> <output.pcap> [options]

Arguments:
  input.pcap     Input PCAP file (captured user traffic)
  output.pcap    Output PCAP file (filtered traffic to internet)

Options:
  --block-ip <ip>        Block packets from source IP
  --block-app <app>      Block application (e.g., YouTube, Facebook)
  --block-domain <dom>   Block domain (supports wildcards: *.facebook.com)
  --rules <file>         Load blocking rules from file
  --lbs <n>              Number of load balancer threads (default: 2)
  --fps <n>              FP threads per LB (default: 2)
  --verbose              Enable verbose output

Examples:
  node main_dpi.js capture.pcap filtered.pcap
  node main_dpi.js capture.pcap filtered.pcap --block-app YouTube
  node main_dpi.js capture.pcap filtered.pcap --block-ip 192.168.1.50 --block-domain *.tiktok.com
  node main_dpi.js capture.pcap filtered.pcap --rules blocking_rules.txt

Supported Apps for Blocking:
  Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon,
  Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub
`);
}

function main() {
    const args = process.argv.slice(2);
    
    if (args.length < 2 || args[0] === '--help' || args[0] === '-h') {
        printUsage();
        process.exit(1);
    }
    
    const inputFile = args[0];
    const outputFile = args[1];
    
    const config = {
        num_load_balancers: 2,
        fps_per_lb: 2,
        rules_file: "",
        verbose: false
    };
    
    const blockIps = [];
    const blockApps = [];
    const blockDomains = [];
    
    for (let i = 2; i < args.length; i++) {
        const arg = args[i];
        if (arg === '--block-ip' && i + 1 < args.length) {
            blockIps.push(args[++i]);
        } else if (arg === '--block-app' && i + 1 < args.length) {
            blockApps.push(args[++i]);
        } else if (arg === '--block-domain' && i + 1 < args.length) {
            blockDomains.push(args[++i]);
        } else if (arg === '--rules' && i + 1 < args.length) {
            config.rules_file = args[++i];
        } else if (arg === '--lbs' && i + 1 < args.length) {
            config.num_load_balancers = parseInt(args[++i], 10);
        } else if (arg === '--fps' && i + 1 < args.length) {
            config.fps_per_lb = parseInt(args[++i], 10);
        } else if (arg === '--verbose') {
            config.verbose = true;
        }
    }
    
    const engine = new DPIEngine(config);
    
    if (!engine.initialize()) {
        console.error("Failed to initialize DPI engine");
        process.exit(1);
    }
    
    if (config.rules_file && !engine.loadRules(config.rules_file)) {
        console.error("Failed to load rules file. Proceeding anyway.");
    }
    
    for (const ip of blockIps) engine.blockIP(ip);
    for (const app of blockApps) engine.blockApp(app);
    for (const dom of blockDomains) engine.blockDomain(dom);
    
    if (!engine.processFile(inputFile, outputFile)) {
        console.error("Failed to process file");
        process.exit(1);
    }
    
    console.log("\nProcessing complete!");
    console.log(`Output written to: ${outputFile}`);
}

if (require.main === module) {
    main();
}
