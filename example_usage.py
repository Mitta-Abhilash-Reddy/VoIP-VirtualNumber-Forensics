#!/usr/bin/env python3
"""
Example Usage Script for VoIP Call Analyzer

This script demonstrates how to use the VoIP analyzer tools
programmatically for custom analysis workflows.

Author: VoIP Analysis Tool
Version: 1.0.0
"""

import os
import sys
import json
from datetime import datetime
from pathlib import Path
from dataclasses import asdict

# Add current directory to path for imports
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

try:
    from voip_analyzer import VoIPAnalyzer, CallData
    from voip_utils import VoIPUtils
    from enhanced_voip_analyzer import EnhancedVoIPAnalyzer
except ImportError as e:
    print(f"Error importing modules: {e}")
    print("Please ensure all required files are in the same directory")
    sys.exit(1)

def basic_analysis_example(pcap_file: str):
    """Demonstrate basic VoIP analysis"""
    print("=" * 60)
    print("BASIC VoIP ANALYSIS EXAMPLE")
    print("=" * 60)
    
    try:
        # Initialize basic analyzer
        analyzer = VoIPAnalyzer(pcap_file)
        
        # Analyze PCAP file
        print(f"Analyzing {pcap_file}...")
        calls = analyzer.analyze_pcap()
        
        if not calls:
            print("No VoIP calls found in the PCAP file.")
            return
        
        # Print summary
        print(f"\nFound {len(calls)} VoIP calls:")
        analyzer.print_summary()
        
        # Export results
        print("\nExporting results...")
        json_file = analyzer.export_to_json("basic_analysis.json")
        csv_file = analyzer.export_to_csv("basic_analysis.csv")
        
        print(f"Results exported to: {json_file} and {csv_file}")
        
        # Cleanup
        analyzer.cleanup()
        
    except Exception as e:
        print(f"Error in basic analysis: {e}")

def utility_functions_example(pcap_file: str):
    """Demonstrate utility functions"""
    print("\n" + "=" * 60)
    print("UTILITY FUNCTIONS EXAMPLE")
    print("=" * 60)
    
    try:
        # First get call data
        analyzer = VoIPAnalyzer(pcap_file)
        calls = analyzer.analyze_pcap()
        
        if not calls:
            print("No calls found for utility analysis")
            analyzer.cleanup()
            return
        
        # Convert to list of dictionaries
        calls_list = []
        for call in calls.values():
            # Import asdict locally to ensure it's available
            from dataclasses import asdict
            call_dict = asdict(call)
            calls_list.append(call_dict)
        
        # Initialize utilities
        utils = VoIPUtils()
        
        # Analyze call patterns
        print("Analyzing call patterns...")
        patterns = utils.analyze_call_patterns(calls_list)
        
        if patterns:
            print(f"Total calls: {patterns['total_calls']}")
            if 'duration_patterns' in patterns and patterns['duration_patterns']:
                duration_stats = patterns['duration_patterns']
                print(f"Average call duration: {duration_stats.get('avg', 0):.1f} seconds")
                print(f"Call duration range: {duration_stats.get('min', 0):.1f} - {duration_stats.get('max', 0):.1f} seconds")
        
        # Detect anomalies
        print("\nDetecting anomalies...")
        anomalies = utils.detect_anomalies(calls_list)
        
        if anomalies:
            print(f"Found {len(anomalies)} anomalies:")
            for anomaly in anomalies:
                print(f"  - {anomaly['description']}")
        else:
            print("No anomalies detected")
        
        # Create network topology
        print("\nCreating network topology...")
        try:
            G = utils.create_network_topology(calls_list)
            print(f"Network has {len(G.nodes())} nodes and {len(G.edges())} edges")
            
            # Visualize topology
            utils.visualize_network_topology(G, "example_topology.png")
            print("Network topology saved to example_topology.png")
            
        except Exception as e:
            print(f"Network topology creation failed: {e}")
        
        # Generate call report
        utils.generate_call_report(calls_list, "example_call_report.txt")
        print("Call report saved to example_call_report.txt")
        
        # Cleanup
        analyzer.cleanup()
        
    except Exception as e:
        print(f"Error in utility functions example: {e}")

def enhanced_analysis_example(pcap_file: str):
    """Demonstrate enhanced analysis capabilities"""
    print("\n" + "=" * 60)
    print("ENHANCED ANALYSIS EXAMPLE")
    print("=" * 60)
    
    try:
        # Initialize enhanced analyzer
        analyzer = EnhancedVoIPAnalyzer(pcap_file)
        
        # Perform enhanced analysis
        print("Performing enhanced analysis...")
        results = analyzer.perform_enhanced_analysis()
        
        if not results:
            print("No results from enhanced analysis")
            analyzer.cleanup()
            return
        
        # Print enhanced summary
        analyzer.print_enhanced_summary()
        
        # Generate comprehensive reports
        print("\nGenerating comprehensive reports...")
        analyzer.generate_enhanced_report("example_reports")
        
        print("Enhanced reports generated in 'example_reports' directory:")
        print("  - call_analysis_report.txt")
        print("  - enhanced_analysis_report.json")
        print("  - network_topology.png")
        print("  - anomalies_report.txt")
        
        # Cleanup
        analyzer.cleanup()
        
    except Exception as e:
        print(f"Error in enhanced analysis example: {e}")

def custom_analysis_example(pcap_file: str):
    """Demonstrate custom analysis workflow"""
    print("\n" + "=" * 60)
    print("CUSTOM ANALYSIS WORKFLOW EXAMPLE")
    print("=" * 60)
    
    try:
        # Initialize analyzer
        analyzer = VoIPAnalyzer(pcap_file)
        calls = analyzer.analyze_pcap()
        
        if not calls:
            print("No calls found for custom analysis")
            analyzer.cleanup()
            return
        
        # Custom analysis: Find calls from specific locations
        print("Performing custom location-based analysis...")
        
        # Group calls by location
        location_calls = {}
        for call in calls.values():
            location = call.caller_location or "Unknown"
            if location not in location_calls:
                location_calls[location] = []
            location_calls[location].append(call)
        
        # Analyze each location
        location_stats = {}
        for location, calls_list in location_calls.items():
            total_duration = sum(call.duration or 0 for call in calls_list)
            avg_duration = total_duration / len(calls_list) if calls_list else 0
            
            location_stats[location] = {
                'call_count': len(calls_list),
                'total_duration': total_duration,
                'avg_duration': avg_duration,
                'unique_numbers': len(set(call.from_number for call in calls_list))
            }
        
        # Print location statistics
        print("\nLocation-based call statistics:")
        for location, stats in location_stats.items():
            print(f"\n{location}:")
            print(f"  Calls: {stats['call_count']}")
            print(f"  Total Duration: {stats['total_duration']:.1f} seconds")
            print(f"  Average Duration: {stats['avg_duration']:.1f} seconds")
            print(f"  Unique Numbers: {stats['unique_numbers']}")
        
        # Save custom analysis
        custom_report = {
            'analysis_type': 'location_based_analysis',
            'timestamp': datetime.now().isoformat(),
            'pcap_file': pcap_file,
            'location_statistics': location_stats,
            'total_calls': len(calls)
        }
        
        with open('custom_location_analysis.json', 'w') as f:
            json.dump(custom_report, f, indent=2, default=str)
        
        print("\nCustom analysis saved to custom_location_analysis.json")
        
        # Cleanup
        analyzer.cleanup()
        
    except Exception as e:
        print(f"Error in custom analysis example: {e}")

def main():
    """Main function to run all examples"""
    print("VoIP Call Analyzer - Example Usage Script")
    print("This script demonstrates various ways to use the VoIP analyzer tools.\n")
    
    # Check if PCAP file is provided
    if len(sys.argv) < 2:
        print("Usage: python example_usage.py <pcap_file>")
        print("Example: python example_usage.py voip_calls.pcap")
        sys.exit(1)
    
    pcap_file = sys.argv[1]
    
    # Check if file exists
    if not os.path.exists(pcap_file):
        print(f"Error: PCAP file '{pcap_file}' not found")
        sys.exit(1)
    
    print(f"Using PCAP file: {pcap_file}")
    print(f"File size: {os.path.getsize(pcap_file) / (1024*1024):.2f} MB\n")
    
    try:
        # Run all examples
        basic_analysis_example(pcap_file)
        utility_functions_example(pcap_file)
        enhanced_analysis_example(pcap_file)
        custom_analysis_example(pcap_file)
        
        print("\n" + "=" * 60)
        print("ALL EXAMPLES COMPLETED SUCCESSFULLY!")
        print("=" * 60)
        print("\nGenerated files:")
        print("  - basic_analysis.json")
        print("  - basic_analysis.csv")
        print("  - example_topology.png")
        print("  - example_call_report.txt")
        print("  - example_reports/ (directory with enhanced reports)")
        print("  - custom_location_analysis.json")
        
    except KeyboardInterrupt:
        print("\n\nAnalysis interrupted by user")
    except Exception as e:
        print(f"\nUnexpected error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
