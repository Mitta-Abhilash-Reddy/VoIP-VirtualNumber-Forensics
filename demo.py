#!/usr/bin/env python3
"""
Simple Demo Script for VoIP Analysis Tool
This script demonstrates basic functionality without requiring a PCAP file.
"""

import os
import sys
from datetime import datetime

def print_banner():
    """Print a nice banner"""
    print("=" * 60)
    print("🎯 VoIP Virtual Number Forensics Tool - DEMO")
    print("=" * 60)
    print()

def check_environment():
    """Check if the environment is set up correctly"""
    print("🔍 Checking your setup...")
    
    # Check Python version
    python_version = sys.version_info
    if python_version.major >= 3 and python_version.minor >= 7:
        print(f"✅ Python {python_version.major}.{python_version.minor}.{python_version.micro} - Good!")
    else:
        print(f"❌ Python {python_version.major}.{python_version.minor}.{python_version.micro} - Need Python 3.7+")
        return False
    
    # Check if required files exist
    required_files = [
        "voip_analyzer.py",
        "voip_utils.py", 
        "enhanced_voip_analyzer.py",
        "requirements.txt"
    ]
    
    missing_files = []
    for file in required_files:
        if os.path.exists(file):
            print(f"✅ {file} - Found!")
        else:
            print(f"❌ {file} - Missing!")
            missing_files.append(file)
    
    if missing_files:
        print(f"\n❌ Missing files: {', '.join(missing_files)}")
        return False
    
    # Check if virtual environment exists
    if os.path.exists("voip_env"):
        print("✅ Python virtual environment - Found!")
    else:
        print("⚠️  Python virtual environment - Not found (will create when needed)")
    
    print()
    return True

def show_usage_examples():
    """Show usage examples"""
    print("📚 How to use this tool:")
    print()
    
    print("1️⃣  Basic Analysis (Start here):")
    print("   python voip_analyzer.py \"your_file.pcap\"")
    print()
    
    print("2️⃣  Enhanced Analysis (More features):")
    print("   python enhanced_voip_analyzer.py \"your_file.pcap\"")
    print()
    
    print("3️⃣  Run All Examples:")
    print("   python example_usage.py \"your_file.pcap\"")
    print()
    
    print("4️⃣  Easy Mode (Windows):")
    print("   Double-click 'run_analysis.bat'")
    print()

def show_file_structure():
    """Show expected file structure"""
    print("📁 Your folder should look like this:")
    print()
    print("VoIP-VirtualNumber-Forensics/")
    print("├── voip_analyzer.py              # Basic analysis")
    print("├── voip_utils.py                 # Utility functions")
    print("├── enhanced_voip_analyzer.py     # Advanced analysis")
    print("├── example_usage.py              # Usage examples")
    print("├── requirements.txt              # Dependencies")
    print("├── README.md                     # Main documentation")
    print("├── SETUP_GUIDE.md                # Step-by-step setup")
    print("├── run_analysis.bat              # Easy Windows runner")
    print("├── demo.py                       # This demo script")
    print("├── your_file.pcap                # Your PCAP file here")
    print("└── voip_env/                     # Python environment")
    print()

def show_next_steps():
    """Show what to do next"""
    print("🚀 Next Steps:")
    print()
    print("1. Place your .pcap file in this folder")
    print("2. Open Command Prompt in this folder")
    print("3. Create Python environment:")
    print("   python -m venv voip_env")
    print("4. Activate environment:")
    print("   voip_env\\Scripts\\activate")
    print("5. Install packages:")
    print("   pip install -r requirements.txt")
    print("6. Run analysis:")
    print("   python voip_analyzer.py \"your_file.pcap\"")
    print()

def main():
    """Main demo function"""
    print_banner()
    
    if not check_environment():
        print("❌ Setup incomplete. Please check the missing files.")
        print("   Read SETUP_GUIDE.md for detailed instructions.")
        return
    
    print("🎉 Setup looks good! You're ready to analyze VoIP calls.")
    print()
    
    show_file_structure()
    show_usage_examples()
    show_next_steps()
    
    print("=" * 60)
    print("📖 For detailed instructions, read:")
    print("   - README.md (overview)")
    print("   - SETUP_GUIDE.md (step-by-step)")
    print("=" * 60)
    print()
    print("🎯 Happy VoIP Analysis!")

if __name__ == "__main__":
    main()
