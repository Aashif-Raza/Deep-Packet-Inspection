# Windows Setup Guide (Node.js)

This guide will help you set up and run the Node.js DPI Engine on Windows. Since the project has been fully migrated to JavaScript, you no longer need complex C++ compilers like Visual Studio or MSYS2.

---

## 🚀 Step 1: Install Node.js

1. Go to the official Node.js website: [https://nodejs.org/](https://nodejs.org/)
2. Download the **LTS (Long Term Support)** version for Windows (it covers the vast majority of users).
3. Run the `.msi` installer.
4. Follow the installation prompts. When asked, ensure the option to **Add to PATH** is selected (it usually is by default). You do *not* need to check the box to install "Tools for Native Modules" (like Python/Visual Studio Build Tools) for this project, as it uses pure JavaScript.
5. Finish the installation.

### Verify Installation:
Open **Command Prompt** or **PowerShell** and type:
```cmd
node --version
```
You should see a version number printed out (e.g., `v18.17.0` or higher).

---

## 🛠️ Step 2: Open the Project

1. Open **Command Prompt** or **PowerShell**.
2. Navigate to the folder where you saved the `packet_analyzer` project.
   ```cmd
   cd C:\path\to\packet_analyzer
   ```

*(Note: There are no NPM dependencies to install! The project uses built-in Node.js libraries exclusively.)*

---

## 🏃 Step 3: Run the Engine

### Generate Test Traffic
If you don't have a `.pcap` file to test with, you can generate a sample one:
```cmd
node generate_test_pcap.js
```
This will create `test_dpi.pcap` in your folder.

### Run the DPI Engine
You can run the full pipelined DPI Engine on the PCAP file like this:
```cmd
node src\main_dpi.js test_dpi.pcap output.pcap
```

### Run with Blocking Rules
You can simulate application blocking using flags:
```cmd
node src\main_dpi.js test_dpi.pcap output.pcap --block-app YouTube --block-domain tiktok.com --block-ip 192.168.1.50
```

---

## 🛠️ Troubleshooting

### Error: 'node' is not recognized as an internal or external command

**Cause:** Node.js is either not installed or not in your system's PATH.

**Fix:**
1. Re-run the Node.js installer and make sure **"Add to PATH"** is selected.
2. If you had the terminal open before installing Node.js, close it and open a **new** terminal window. Environment variables only update in new sessions.

### Program crashes when exploring large files (Memory Issues)

**Cause:** Node.js V8 engine has a default memory limit (typically ~1.5GB to 2GB) which might run out if parsing massive GB-sized PCAP files directly into memory Arrays.

**Fix:**
Run the process with increased memory allocation (e.g., 4GB):
```cmd
node --max-old-space-size=4096 src\main_dpi.js input.pcap output.pcap
```

### Cannot open output file

**Cause:** Another program (like Wireshark) is currently viewing the `output.pcap` file, locking it.

**Fix:**
Close the viewing program, or write to a different output name:
```cmd
node src\main_dpi.js test_dpi.pcap output_2.pcap
```

---

## Getting Wireshark Captures

To test with real traffic:

1. Download Wireshark: [https://www.wireshark.org/download.html](https://www.wireshark.org/download.html)
2. Install and open Wireshark.
3. Select your network interface (usually "Wi-Fi" or "Ethernet").
4. Browse some websites for 30 seconds.
5. Press the red square to stop capture.
6. **File → Save As** → Choose "Wireshark/tcpdump/... - pcap".
7. Save as `my_capture.pcap` in the `packet_analyzer` directory.
8. Run the DPI engine on it:
   ```cmd
   node src\main_dpi.js my_capture.pcap filtered.pcap
   ```

Happy inspecting! 🚀
