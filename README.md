# 🎯 VoIP Virtual Number Forensics Tool

A powerful Python tool for analyzing VoIP call packet captures (`.pcap` files) to decode virtual phone numbers and extract critical call information.

## 🌟 **What This Tool Does**

- **Decodes Virtual Numbers**: Identifies and extracts virtual phone numbers from VoIP calls
- **SIP Header Analysis**: Extracts key SIP headers (From, To, Call-ID, Contact, Via)
- **IP Geolocation**: Resolves IP addresses to geographical locations
- **Call Pattern Analysis**: Identifies call patterns, anomalies, and network topology
- **Comprehensive Reporting**: Generates detailed reports in JSON, CSV, and visual formats

## 🚀 **Quick Start Guide**

### **Step 1: Download the Tool**
```bash
git clone https://github.com/Mitta-Abhilash-Reddy/VoIP-VirtualNumber-Forensics.git
cd VoIP-VirtualNumber-Forensics
```

### **Step 2: Set Up Python Environment**

#### **Option A: Using Python Virtual Environment (Recommended)**
```bash
# Create a new folder for your project
mkdir voip_analysis_project
cd voip_analysis_project

# Copy all the .py files and requirements.txt to this folder

# Create Python virtual environment
python -m venv voip_env

# Activate the environment
# On Windows:
voip_env\Scripts\activate

# On Mac/Linux:
source voip_env/bin/activate

# Install required packages
pip install -r requirements.txt
```

#### **Option B: Using Conda (Alternative)**
```bash
# Create conda environment
conda create -n voip_analysis python=3.9
conda activate voip_analysis

# Install packages
pip install -r requirements.txt
```

### **Step 3: Prepare Your PCAP File**
- Place your `.pcap` file in the project folder
- Example: `my_voip_calls.pcap`

### **Step 4: Run the Analysis**

#### **Basic Analysis (Simple)**
```bash
python voip_analyzer.py "my_voip_calls.pcap"
```

#### **Enhanced Analysis (Advanced)**
```bash
python enhanced_voip_analyzer.py "my_voip_calls.pcap"
```

#### **Run All Examples**
```bash
python example_usage.py "my_voip_calls.pcap"
```

## 📊 **What You'll Get**

### **Basic Analysis Output:**
- `basic_analysis.json` - Detailed call data in JSON format
- `basic_analysis.csv` - Call data in spreadsheet format
- Console summary with call statistics

### **Enhanced Analysis Output:**
- `reports/call_analysis_report.txt` - Text summary
- `reports/enhanced_analysis_report.json` - Complete analysis data
- `reports/network_topology.png` - Visual network map
- `reports/anomalies_report.txt` - Security alerts

## 🔧 **Detailed Usage Instructions**

### **1. Basic VoIP Analysis**
```bash
# Simple analysis with basic output
python voip_analyzer.py "your_file.pcap"

# With custom output directory
python voip_analyzer.py "your_file.pcap" --output-dir "my_results"

# With GeoIP database (optional)
python voip_analyzer.py "your_file.pcap" --geoip-db "path/to/GeoLite2-City.mmdb"
```

### **2. Enhanced Analysis**
```bash
# Comprehensive analysis with all features
python enhanced_voip_analyzer.py "your_file.pcap"

# With verbose logging
python enhanced_voip_analyzer.py "your_file.pcap" --verbose

# Custom output directory
python enhanced_voip_analyzer.py "your_file.pcap" --output-dir "detailed_reports"
```

### **3. Programmatic Usage**
```python
from voip_analyzer import VoIPAnalyzer
from enhanced_voip_analyzer import EnhancedVoIPAnalyzer

# Basic analysis
analyzer = VoIPAnalyzer("your_file.pcap")
calls = analyzer.analyze_pcap()
analyzer.print_summary()

# Enhanced analysis
enhanced = EnhancedVoIPAnalyzer("your_file.pcap")
enhanced.generate_enhanced_report("my_reports")
```

## 📁 **File Structure**
```
VoIP-VirtualNumber-Forensics/
├── voip_analyzer.py              # Basic VoIP analysis
├── voip_utils.py                 # Utility functions
├── enhanced_voip_analyzer.py     # Advanced analysis
├── example_usage.py              # Usage examples
├── requirements.txt              # Python dependencies
├── README.md                     # This file
├── your_pcap_file.pcap          # Your PCAP file goes here
└── reports/                      # Generated reports (after running)
    ├── call_analysis_report.txt
    ├── enhanced_analysis_report.json
    ├── network_topology.png
    └── anomalies_report.txt
```

## 🎯 **Understanding the Output**

### **Call Information Extracted:**
- **Virtual Numbers**: Phone numbers used in calls
- **IP Addresses**: Caller and callee IP addresses
- **Geographic Locations**: Where calls originate from
- **Timestamps**: When calls were made
- **Duration**: How long calls lasted
- **Service Providers**: VoIP service information

### **Analysis Results:**
- **Call Patterns**: Peak hours, duration trends
- **Network Topology**: Visual map of call participants
- **Anomalies**: Unusual call patterns or security issues
- **Call Flows**: Complete SIP message sequences

## 🛠️ **Troubleshooting**

### **Common Issues:**

#### **1. "Module not found" Error**
```bash
# Make sure you're in the right directory
cd "C:\Users\hi\Desktop\cs project"

# Activate your environment
voip_env\Scripts\activate

# Install requirements again
pip install -r requirements.txt
```

#### **2. "PCAP file not found" Error**
```bash
# Check if your file exists
dir *.pcap

# Use the exact filename
python voip_analyzer.py "exact_filename.pcap"
```

#### **3. "Permission denied" Error**
```bash
# Run as administrator or check file permissions
# Make sure the PCAP file is not read-only
```

#### **4. "asdict not defined" Error**
```bash
# This should be fixed in the latest version
# If it happens, check that all files are in the same folder
```

### **Getting Help:**
1. Check that all `.py` files are in the same folder
2. Ensure your Python environment is activated
3. Verify all packages are installed: `pip list`
4. Check the log files for detailed error messages

## 🔒 **Security Considerations**

- **PCAP Files**: Only analyze files you trust
- **IP Addresses**: Be aware of privacy implications
- **Network Data**: Handle sensitive information carefully
- **Output Files**: Secure generated reports appropriately

## 📚 **Advanced Features**

### **Custom Analysis Workflows:**
```python
# Location-based analysis
from voip_utils import VoIPUtils
utils = VoIPUtils()

# Analyze calls from specific locations
location_calls = utils.analyze_call_patterns(calls_list)
print(f"Peak calling hour: {location_calls['time_patterns']['peak_hour']}")
```

### **Real-time Analysis:**
```python
# For future development
# The tool is designed to be modular for real-time packet capture
```

## 🤝 **Contributing**

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## 📄 **License**

This project is open source. Feel free to use, modify, and distribute.

## 🆘 **Support**

If you encounter issues:
1. Check the troubleshooting section above
2. Review the log files for error details
3. Ensure all dependencies are properly installed
4. Verify your PCAP file format

## 🎉 **Success Indicators**

You'll know it's working when you see:
- ✅ "Analysis complete. Found X calls"
- ✅ "Enhanced reports generated in reports directory"
- ✅ Files created in the `reports/` folder
- ✅ Network topology image generated
- ✅ No error messages in the console

---

**Happy VoIP Analysis! 🎯📞**
