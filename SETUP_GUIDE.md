# 🚀 **Complete Setup Guide - Step by Step**

This guide will walk you through setting up and using the VoIP Analysis Tool. Follow each step carefully!

## 📋 **What You Need Before Starting**

- **Windows 10/11** (or Mac/Linux)
- **Python 3.7 or higher** (we'll check this)
- **A PCAP file** to analyze (we'll help you get one)
- **Basic computer skills** (opening folders, typing commands)

## 🔍 **Step 1: Check What You Have**

### **Check Python Installation**
1. **Open Command Prompt** (Press `Windows + R`, type `cmd`, press Enter)
2. **Type this command:**
   ```bash
   python --version
   ```
3. **You should see something like:** `Python 3.9.7` or higher
4. **If you see "python is not recognized":**
   - Download Python from [python.org](https://python.org)
   - Install it and **check "Add Python to PATH"** during installation

### **Check Git Installation**
1. **In Command Prompt, type:**
   ```bash
   git --version
   ```
2. **You should see something like:** `git version 2.33.0.windows.2`
3. **If not installed:** Download from [git-scm.com](https://git-scm.com)

## 📥 **Step 2: Download the Tool**

### **Method A: Using Git (Recommended)**
1. **Open Command Prompt**
2. **Navigate to your Desktop:**
   ```bash
   cd C:\Users\hi\Desktop
   ```
3. **Download the tool:**
   ```bash
   git clone https://github.com/Mitta-Abhilash-Reddy/VoIP-VirtualNumber-Forensics.git
   ```
4. **Enter the folder:**
   ```bash
   cd VoIP-VirtualNumber-Forensics
   ```

### **Method B: Manual Download**
1. **Go to:** [https://github.com/Mitta-Abhilash-Reddy/VoIP-VirtualNumber-Forensics](https://github.com/Mitta-Abhilash-Reddy/VoIP-VirtualNumber-Forensics)
2. **Click the green "Code" button**
3. **Click "Download ZIP"**
4. **Extract the ZIP file to your Desktop**
5. **Open Command Prompt and navigate to the folder**

## 🐍 **Step 3: Set Up Python Environment**

### **Create a Virtual Environment**
1. **Make sure you're in the tool folder:**
   ```bash
   cd C:\Users\hi\Desktop\VoIP-VirtualNumber-Forensics
   ```
2. **Create a Python environment:**
   ```bash
   python -m venv voip_env
   ```
3. **Activate the environment:**
   ```bash
   voip_env\Scripts\activate
   ```
4. **You should see:** `(voip_env)` at the beginning of your command line

### **Install Required Packages**
1. **With the environment activated, install packages:**
   ```bash
   pip install -r requirements.txt
   ```
2. **Wait for installation to complete** (this may take a few minutes)
3. **You should see:** `Successfully installed...` messages

## 📁 **Step 4: Prepare Your PCAP File**

### **What is a PCAP File?**
- **PCAP** = Packet Capture
- Contains network traffic data (like phone calls over the internet)
- Usually created by Wireshark or similar tools

### **Get a Sample PCAP File**
1. **Download a sample:** [Sample PCAP files](https://wiki.wireshark.org/SampleCaptures)
2. **Or use your own** if you have one
3. **Place the .pcap file in the tool folder**

### **Example File Structure**
```
VoIP-VirtualNumber-Forensics/
├── voip_analyzer.py
├── voip_utils.py
├── enhanced_voip_analyzer.py
├── example_usage.py
├── requirements.txt
├── README.md
├── your_file.pcap          ← Put your PCAP file here
└── voip_env/               ← Your Python environment
```

## 🎯 **Step 5: Run Your First Analysis**

### **Basic Analysis (Start Here)**
1. **Make sure your environment is activated:**
   ```bash
   voip_env\Scripts\activate
   ```
2. **Run basic analysis:**
   ```bash
   python voip_analyzer.py "your_file.pcap"
   ```
3. **Replace `your_file.pcap` with your actual filename**
4. **Example:**
   ```bash
   python voip_analyzer.py "aaa.pcap"
   ```

### **What You Should See**
- Progress bar showing analysis
- "Analysis complete. Found X calls"
- A summary table with call information
- Files created: `basic_analysis.json` and `basic_analysis.csv`

## 🚀 **Step 6: Advanced Analysis**

### **Enhanced Analysis (More Features)**
1. **With environment activated, run:**
   ```bash
   python enhanced_voip_analyzer.py "your_file.pcap"
   ```
2. **This will create a `reports` folder with:**
   - `call_analysis_report.txt` - Text summary
   - `enhanced_analysis_report.json` - Complete data
   - `network_topology.png` - Visual network map
   - `anomalies_report.txt` - Security alerts

### **Run All Examples**
```bash
python example_usage.py "your_file.pcap"
```

## 🛠️ **Step 7: Troubleshooting Common Problems**

### **Problem 1: "Module not found"**
**Solution:**
```bash
# Make sure you're in the right folder
cd C:\Users\hi\Desktop\VoIP-VirtualNumber-Forensics

# Activate environment
voip_env\Scripts\activate

# Install packages again
pip install -r requirements.txt
```

### **Problem 2: "PCAP file not found"**
**Solution:**
```bash
# Check what files you have
dir *.pcap

# Use the exact filename (including .pcap)
python voip_analyzer.py "exact_filename.pcap"
```

### **Problem 3: "Permission denied"**
**Solution:**
- Right-click Command Prompt
- Select "Run as administrator"
- Try the command again

### **Problem 4: "asdict not defined"**
**Solution:**
- This should be fixed in the latest version
- Make sure all `.py` files are in the same folder
- Check that you're using the latest code

## 📊 **Step 8: Understanding Your Results**

### **Basic Analysis Results**
- **JSON file:** Contains all call data in structured format
- **CSV file:** Can be opened in Excel for easy viewing
- **Console output:** Shows summary of what was found

### **Enhanced Analysis Results**
- **Text report:** Human-readable summary
- **Network topology:** Visual map of who called whom
- **Anomalies:** Unusual patterns that might need attention

### **What the Numbers Mean**
- **Call ID:** Unique identifier for each call
- **From/To:** Phone numbers involved
- **IP Addresses:** Internet addresses of callers
- **Locations:** Where calls originated from
- **Duration:** How long calls lasted

## 🔄 **Step 9: Running Analysis Again**

### **For Different Files**
1. **Place new PCAP file in the folder**
2. **Activate environment:**
   ```bash
   voip_env\Scripts\activate
   ```
3. **Run analysis:**
   ```bash
   python voip_analyzer.py "new_file.pcap"
   ```

### **For Same File with Different Options**
```bash
# Basic analysis
python voip_analyzer.py "file.pcap"

# Enhanced analysis
python enhanced_voip_analyzer.py "file.pcap"

# With verbose logging
python enhanced_voip_analyzer.py "file.pcap" --verbose
```

## 🎉 **Step 10: Success Checklist**

You've successfully set up the tool when you can:
- ✅ Open Command Prompt
- ✅ Navigate to the tool folder
- ✅ Activate the Python environment
- ✅ Install required packages
- ✅ Run basic analysis successfully
- ✅ See output files created
- ✅ Run enhanced analysis
- ✅ Generate network topology images

## 🆘 **Getting Help**

### **If Something Goes Wrong:**
1. **Check the error message carefully**
2. **Make sure you're in the right folder**
3. **Ensure environment is activated**
4. **Verify all packages are installed**
5. **Check that your PCAP file exists**

### **Common Commands to Remember:**
```bash
# Navigate to tool folder
cd C:\Users\hi\Desktop\VoIP-VirtualNumber-Forensics

# Activate environment
voip_env\Scripts\activate

# Install packages
pip install -r requirements.txt

# Run basic analysis
python voip_analyzer.py "your_file.pcap"

# Run enhanced analysis
python enhanced_voip_analyzer.py "your_file.pcap"
```

---

## 🎯 **Quick Reference Card**

| Step | Command | What It Does |
|------|---------|--------------|
| 1 | `cd Desktop\VoIP-VirtualNumber-Forensics` | Go to tool folder |
| 2 | `voip_env\Scripts\activate` | Activate Python environment |
| 3 | `pip install -r requirements.txt` | Install needed packages |
| 4 | `python voip_analyzer.py "file.pcap"` | Run basic analysis |
| 5 | `python enhanced_voip_analyzer.py "file.pcap"` | Run advanced analysis |

---

**🎉 Congratulations! You're now ready to analyze VoIP calls like a pro! 🎉**
