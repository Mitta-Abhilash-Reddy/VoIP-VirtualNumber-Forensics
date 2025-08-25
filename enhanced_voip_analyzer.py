#!/usr/bin/env python3
"""
Enhanced VoIP Call Analyzer - Advanced analysis with utility functions

This enhanced version integrates with voip_utils.py to provide:
- Advanced call flow analysis
- Network topology visualization
- Anomaly detection
- Pattern analysis
- Comprehensive reporting

Author: VoIP Analysis Tool
Version: 1.1.0
"""

import os
import sys
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional
from pathlib import Path
from dataclasses import asdict

try:
    from voip_analyzer import VoIPAnalyzer, CallData
    from voip_utils import VoIPUtils, CallFlow, RTPStats
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.layout import Layout
    from rich.text import Text
except ImportError as e:
    print(f"Error: Missing required dependency - {e}")
    print("Please ensure voip_analyzer.py and voip_utils.py are in the same directory")
    sys.exit(1)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('enhanced_voip_analyzer.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

class EnhancedVoIPAnalyzer(VoIPAnalyzer):
    """Enhanced VoIP analyzer with advanced analysis capabilities"""
    
    def __init__(self, pcap_file: str, geoip_db_path: Optional[str] = None):
        """Initialize the enhanced analyzer"""
        super().__init__(pcap_file, geoip_db_path)
        self.utils = VoIPUtils()
        self.call_flows: Dict[str, CallFlow] = {}
        self.anomalies: List[Dict] = []
        self.patterns: Dict = {}
        
    def perform_enhanced_analysis(self) -> Dict:
        """
        Perform comprehensive analysis including utilities
        
        Returns:
            Dictionary with all analysis results
        """
        logger.info("Starting enhanced VoIP analysis...")
        
        # First perform basic analysis
        calls = self.analyze_pcap()
        
        if not calls:
            logger.warning("No calls found for enhanced analysis")
            return {}
        
        # Convert calls to list of dictionaries for utility functions
        calls_list = []
        for call in calls.values():
            call_dict = {
                'call_id': call.call_id,
                'from_number': call.from_number,
                'to_number': call.to_number,
                'contact': call.contact,
                'via': call.via,
                'caller_ip': call.caller_ip,
                'callee_ip': call.callee_ip,
                'timestamp': call.timestamp,
                'duration': call.duration,
                'caller_location': call.caller_location,
                'callee_location': call.callee_location,
                'service_provider': call.service_provider,
                'sip_method': call.sip_method,
                'sip_response_code': call.sip_response_code
            }
            calls_list.append(call_dict)
        
        # Perform enhanced analysis
        results = {
            'basic_analysis': calls,
            'call_flows': self._analyze_call_flows(calls_list),
            'patterns': self._analyze_patterns(calls_list),
            'anomalies': self._detect_anomalies(calls_list),
            'network_topology': self._create_network_topology(calls_list)
        }
        
        logger.info("Enhanced analysis complete")
        return results
    
    def _analyze_call_flows(self, calls_list: List[Dict]) -> Dict[str, CallFlow]:
        """Analyze call flows for each call"""
        logger.info("Analyzing call flows...")
        
        # Group packets by call ID for flow analysis
        call_packets = {}
        for call in calls_list:
            call_id = call['call_id']
            if call_id not in call_packets:
                call_packets[call_id] = []
            
            # Create packet representation
            packet_data = {
                'timestamp': call['timestamp'],
                'method': call.get('sip_method', ''),
                'response_code': call.get('sip_response_code'),
                'call_id': call_id
            }
            call_packets[call_id].append(packet_data)
        
        # Analyze flows
        flows = {}
        for call_id, packets in call_packets.items():
            flow = self.utils.analyze_call_flow(packets)
            if flow:
                flows[call_id] = flow
        
        return flows
    
    def _analyze_patterns(self, calls_list: List[Dict]) -> Dict:
        """Analyze call patterns"""
        logger.info("Analyzing call patterns...")
        return self.utils.analyze_call_patterns(calls_list)
    
    def _detect_anomalies(self, calls_list: List[Dict]) -> List[Dict]:
        """Detect anomalies in call data"""
        logger.info("Detecting anomalies...")
        return self.utils.detect_anomalies(calls_list)
    
    def _create_network_topology(self, calls_list: List[Dict]):
        """Create network topology"""
        logger.info("Creating network topology...")
        try:
            return self.utils.create_network_topology(calls_list)
        except Exception as e:
            logger.warning(f"Failed to create network topology: {e}")
            return None
    
    def generate_enhanced_report(self, output_dir: str = "reports"):
        """Generate comprehensive analysis reports"""
        logger.info(f"Generating enhanced reports in {output_dir}")
        
        # Create output directory
        os.makedirs(output_dir, exist_ok=True)
        
        # Perform enhanced analysis
        results = self.perform_enhanced_analysis()
        
        if not results:
            logger.warning("No results to report")
            return
        
        # Generate basic call report
        calls_list = [asdict(call) for call in results['basic_analysis'].values()]
        self.utils.generate_call_report(calls_list, f"{output_dir}/call_analysis_report.txt")
        
        # Generate JSON report with all data
        json_report = {
            'analysis_timestamp': datetime.now().isoformat(),
            'pcap_file': str(self.pcap_file),
            'basic_analysis': {
                'total_calls': len(results['basic_analysis']),
                'calls': [asdict(call) for call in results['basic_analysis'].values()]
            },
            'call_flows': {
                call_id: {
                    'status': flow.status,
                    'duration': flow.duration,
                    'message_count': len(flow.messages)
                } for call_id, flow in results['call_flows'].items()
            },
            'patterns': results['patterns'],
            'anomalies': results['anomalies'],
            'network_topology': {
                'node_count': len(results['network_topology'].nodes()) if results['network_topology'] else 0,
                'edge_count': len(results['network_topology'].edges()) if results['network_topology'] else 0
            }
        }
        
        with open(f"{output_dir}/enhanced_analysis_report.json", 'w') as f:
            json.dump(json_report, f, indent=2, default=str)
        
        # Generate network topology visualization
        if results['network_topology']:
            self.utils.visualize_network_topology(
                results['network_topology'], 
                f"{output_dir}/network_topology.png"
            )
        
        # Generate anomaly report
        if results['anomalies']:
            self._generate_anomaly_report(results['anomalies'], f"{output_dir}/anomalies_report.txt")
        
        logger.info(f"Enhanced reports generated in {output_dir}")
    
    def _generate_anomaly_report(self, anomalies: List[Dict], output_file: str):
        """Generate detailed anomaly report"""
        try:
            with open(output_file, 'w') as f:
                f.write("VoIP Call Anomalies Report\n")
                f.write("=" * 40 + "\n\n")
                f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Total Anomalies Detected: {len(anomalies)}\n\n")
                
                # Group anomalies by type
                anomaly_types = {}
                for anomaly in anomalies:
                    anomaly_type = anomaly['type']
                    if anomaly_type not in anomaly_types:
                        anomaly_types[anomaly_type] = []
                    anomaly_types[anomaly_type].append(anomaly)
                
                # Report each type
                for anomaly_type, type_anomalies in anomaly_types.items():
                    f.write(f"{anomaly_type.upper().replace('_', ' ')} ANOMALIES\n")
                    f.write("-" * 30 + "\n")
                    f.write(f"Count: {len(type_anomalies)}\n\n")
                    
                    for anomaly in type_anomalies:
                        f.write(f"Description: {anomaly['description']}\n")
                        if 'call_id' in anomaly:
                            f.write(f"Call ID: {anomaly['call_id']}\n")
                        if 'value' in anomaly:
                            f.write(f"Value: {anomaly['value']}\n")
                        if 'expected_range' in anomaly:
                            f.write(f"Expected Range: {anomaly['expected_range']}\n")
                        f.write("\n")
                
                f.write("=" * 40 + "\n")
                f.write("End of Anomalies Report\n")
            
            logger.info(f"Anomaly report saved to {output_file}")
            
        except Exception as e:
            logger.error(f"Error generating anomaly report: {e}")
    
    def print_enhanced_summary(self):
        """Print enhanced analysis summary"""
        if not hasattr(self, 'utils') or not self.calls:
            # Fall back to basic summary
            super().print_summary()
            return
        
        # Perform enhanced analysis if not already done
        if not hasattr(self, 'patterns'):
            results = self.perform_enhanced_analysis()
        else:
            results = {
                'patterns': self.patterns,
                'anomalies': self.anomalies,
                'call_flows': self.call_flows
            }
        
        console = Console()
        
        # Basic call summary
        console.print(Panel.fit(
            f"[bold cyan]VoIP Analysis Summary[/bold cyan]\n"
            f"Total Calls: [bold green]{len(self.calls)}[/bold green]\n"
            f"PCAP File: [yellow]{self.pcap_file.name}[/yellow]",
            title="Overview"
        ))
        
        # Pattern analysis
        if results.get('patterns'):
            patterns = results['patterns']
            console.print(Panel.fit(
                f"[bold magenta]Call Patterns[/bold magenta]\n"
                f"Peak Hour: [green]{max(patterns.get('time_patterns', {}).get('hourly_distribution', {}).items(), key=lambda x: x[1], default=(0, 0))[0]}:00[/green]\n"
                f"Peak Day: [green]{max(patterns.get('time_patterns', {}).get('daily_distribution', {}).items(), key=lambda x: x[1], default=(0, 0))[0]}[/green]\n"
                f"Avg Duration: [green]{patterns.get('duration_patterns', {}).get('avg', 0):.1f}s[/green]",
                title="Patterns"
            ))
        
        # Anomalies
        if results.get('anomalies'):
            anomalies = results['anomalies']
            console.print(Panel.fit(
                f"[bold red]Anomalies Detected[/bold red]\n"
                f"Total: [red]{len(anomalies)}[/red]\n"
                f"Types: [yellow]{', '.join(set(a['type'] for a in anomalies))}[/yellow]",
                title="Security Alerts"
            ))
        
        # Call flows
        if results.get('call_flows'):
            flows = results['call_flows']
            completed_calls = sum(1 for flow in flows.values() if flow.status == "Completed")
            failed_calls = sum(1 for flow in flows.values() if flow.status == "Failed")
            
            console.print(Panel.fit(
                f"[bold blue]Call Flow Analysis[/bold blue]\n"
                f"Completed: [green]{completed_calls}[/green]\n"
                f"Failed: [red]{failed_calls}[/red]\n"
                f"Established: [yellow]{len(flows) - completed_calls - failed_calls}[/yellow]",
                title="Call Status"
            ))


def main():
    """Main function for enhanced analyzer"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="Enhanced VoIP Call Analyzer - Advanced analysis with utilities"
    )
    parser.add_argument(
        "pcap_file",
        help="Path to the PCAP file to analyze"
    )
    parser.add_argument(
        "--geoip-db",
        help="Path to GeoIP2 database file (optional)"
    )
    parser.add_argument(
        "--output-dir",
        default="reports",
        help="Output directory for reports (default: reports)"
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose logging"
    )
    
    args = parser.parse_args()
    
    # Set logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    try:
        # Initialize enhanced analyzer
        analyzer = EnhancedVoIPAnalyzer(args.pcap_file, args.geoip_db)
        
        # Generate enhanced reports
        analyzer.generate_enhanced_report(args.output_dir)
        
        # Print enhanced summary
        analyzer.print_enhanced_summary()
        
        # Cleanup
        analyzer.cleanup()
        
        print(f"\nEnhanced analysis complete! Reports saved in '{args.output_dir}' directory.")
        
    except Exception as e:
        logger.error(f"Enhanced analysis failed: {e}")
        print(f"Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()

