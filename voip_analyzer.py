#!/usr/bin/env python3
"""
VoIP Call Analyzer - Decodes virtual numbers and analyzes VoIP call data from PCAP files

This tool parses VoIP call packet captures (.pcap files) to extract:
- Virtual phone numbers from SIP headers
- Call metadata (timestamps, duration, Call-ID)
- IP addresses and geographical locations
- Service provider information
- Call flow analysis

Author: VoIP Analysis Tool
Version: 1.0.0
"""

import os
import sys
import json
import csv
import logging
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, asdict
from pathlib import Path

try:
    import pyshark
    import requests
    import geoip2.database
    import pandas as pd
    from rich.console import Console
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from colorama import init, Fore, Style
except ImportError as e:
    print(f"Error: Missing required dependency - {e}")
    print("Please install required packages: pip install -r requirements.txt")
    sys.exit(1)

# Initialize colorama for cross-platform colored output
init(autoreset=True)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('voip_analyzer.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

@dataclass
class CallData:
    """Data structure for storing call information"""
    call_id: str
    from_number: str
    to_number: str
    contact: str
    via: str
    caller_ip: str
    callee_ip: str
    timestamp: datetime
    duration: Optional[float] = None
    caller_location: Optional[str] = None
    callee_location: Optional[str] = None
    service_provider: Optional[str] = None
    sip_method: Optional[str] = None
    sip_response_code: Optional[int] = None

class VoIPAnalyzer:
    """Main class for analyzing VoIP calls from PCAP files"""
    
    def __init__(self, pcap_file: str, geoip_db_path: Optional[str] = None):
        """
        Initialize the VoIP analyzer
        
        Args:
            pcap_file: Path to the PCAP file to analyze
            geoip_db_path: Optional path to GeoIP2 database for location resolution
        """
        self.pcap_file = Path(pcap_file)
        if not self.pcap_file.exists():
            raise FileNotFoundError(f"PCAP file not found: {pcap_file}")
        
        self.calls: Dict[str, CallData] = {}
        self.console = Console()
        
        # Initialize GeoIP database if provided
        self.geoip_reader = None
        if geoip_db_path and os.path.exists(geoip_db_path):
            try:
                self.geoip_reader = geoip2.database.Reader(geoip_db_path)
                logger.info(f"Loaded GeoIP database: {geoip_db_path}")
            except Exception as e:
                logger.warning(f"Failed to load GeoIP database: {e}")
        
        # Alternative: Use free IP geolocation API
        self.use_api_geolocation = self.geoip_reader is None
        
    def extract_sip_headers(self, packet) -> Optional[Dict[str, str]]:
        """
        Extract SIP headers from a packet
        
        Args:
            packet: Pyshark packet object
            
        Returns:
            Dictionary of SIP headers or None if not a SIP packet
        """
        try:
            if hasattr(packet, 'sip'):
                headers = {}
                sip_layer = packet.sip
                
                # Extract common SIP headers
                for field in ['from', 'to', 'call_id', 'contact', 'via', 'cseq']:
                    if hasattr(sip_layer, field):
                        value = getattr(sip_layer, field)
                        if value:
                            headers[field] = str(value)
                
                # Extract SIP method and response code
                if hasattr(sip_layer, 'method'):
                    headers['method'] = str(sip_layer.method)
                elif hasattr(sip_layer, 'response_code'):
                    headers['response_code'] = int(sip_layer.response_code)
                
                # Extract IP addresses
                if hasattr(packet, 'ip'):
                    headers['src_ip'] = packet.ip.src
                    headers['dst_ip'] = packet.ip.dst
                
                return headers
        except Exception as e:
            logger.debug(f"Error extracting SIP headers: {e}")
        
        return None
    
    def extract_phone_number(self, header_value: str) -> str:
        """
        Extract phone number from SIP header value
        
        Args:
            header_value: Raw header value (e.g., "sip:+1234567890@domain.com")
            
        Returns:
            Extracted phone number
        """
        try:
            # Remove SIP: prefix if present
            if header_value.startswith('sip:'):
                header_value = header_value[4:]
            
            # Extract number before @ symbol
            if '@' in header_value:
                number = header_value.split('@')[0]
            else:
                number = header_value
            
            # Remove common prefixes and clean up
            number = number.replace('+', '').replace('tel:', '')
            
            # Remove any remaining non-digit characters except + and -
            import re
            number = re.sub(r'[^\d+\-]', '', number)
            
            return number if number else "Unknown"
        except Exception as e:
            logger.debug(f"Error extracting phone number from '{header_value}': {e}")
            return "Unknown"
    
    def resolve_ip_location(self, ip_address: str) -> Optional[str]:
        """
        Resolve IP address to geographical location
        
        Args:
            ip_address: IP address to resolve
            
        Returns:
            Location string or None if resolution fails
        """
        try:
            # Try local GeoIP database first
            if self.geoip_reader:
                try:
                    response = self.geoip_reader.city(ip_address)
                    location_parts = []
                    if response.city.name:
                        location_parts.append(response.city.name)
                    if response.subdivisions.most_specific.name:
                        location_parts.append(response.subdivisions.most_specific.name)
                    if response.country.name:
                        location_parts.append(response.country.name)
                    
                    return ", ".join(location_parts) if location_parts else None
                except Exception as e:
                    logger.debug(f"GeoIP database lookup failed for {ip_address}: {e}")
            
            # Fallback to free API
            if self.use_api_geolocation:
                try:
                    response = requests.get(f"http://ip-api.com/json/{ip_address}", timeout=5)
                    if response.status_code == 200:
                        data = response.json()
                        if data.get('status') == 'success':
                            location_parts = []
                            if data.get('city'):
                                location_parts.append(data['city'])
                            if data.get('regionName'):
                                location_parts.append(data['regionName'])
                            if data.get('country'):
                                location_parts.append(data['country'])
                            
                            return ", ".join(location_parts) if location_parts else None
                except Exception as e:
                    logger.debug(f"API geolocation failed for {ip_address}: {e}")
            
        except Exception as e:
            logger.debug(f"Error resolving IP location for {ip_address}: {e}")
        
        return None
    
    def analyze_pcap(self) -> Dict[str, CallData]:
        """
        Analyze the PCAP file and extract call information
        
        Returns:
            Dictionary of call data indexed by Call-ID
        """
        logger.info(f"Starting analysis of PCAP file: {self.pcap_file}")
        
        try:
            # Open PCAP file with pyshark
            capture = pyshark.FileCapture(str(self.pcap_file), display_filter='sip')
            
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=self.console
            ) as progress:
                task = progress.add_task("Analyzing SIP packets...", total=None)
                
                for packet in capture:
                    progress.update(task, description=f"Processing packet {packet.number}")
                    
                    # Extract SIP headers
                    headers = self.extract_sip_headers(packet)
                    if not headers:
                        continue
                    
                    # Extract call ID
                    call_id = headers.get('call_id', 'unknown')
                    if call_id == 'unknown':
                        continue
                    
                    # Create or update call data
                    if call_id not in self.calls:
                        self.calls[call_id] = CallData(
                            call_id=call_id,
                            from_number=self.extract_phone_number(headers.get('from', '')),
                            to_number=self.extract_phone_number(headers.get('to', '')),
                            contact=headers.get('contact', ''),
                            via=headers.get('via', ''),
                            caller_ip=headers.get('src_ip', ''),
                            callee_ip=headers.get('dst_ip', ''),
                            timestamp=datetime.fromtimestamp(float(packet.sniff_timestamp)),
                            sip_method=headers.get('method', ''),
                            sip_response_code=headers.get('response_code')
                        )
                        
                        # Resolve IP locations
                        if self.calls[call_id].caller_ip:
                            self.calls[call_id].caller_location = self.resolve_ip_location(
                                self.calls[call_id].caller_ip
                            )
                        if self.calls[call_id].callee_ip:
                            self.calls[call_id].callee_location = self.resolve_ip_location(
                                self.calls[call_id].callee_ip
                            )
                        
                        # Extract service provider from domain
                        contact = headers.get('contact', '')
                        if '@' in contact:
                            domain = contact.split('@')[1]
                            self.calls[call_id].service_provider = domain
                    
                    # Update existing call data if needed
                    else:
                        existing_call = self.calls[call_id]
                        if headers.get('method') == 'BYE':
                            # Calculate call duration if we have start and end times
                            if existing_call.timestamp:
                                end_time = datetime.fromtimestamp(float(packet.sniff_timestamp))
                                duration = (end_time - existing_call.timestamp).total_seconds()
                                existing_call.duration = duration
                
                progress.update(task, description="Analysis complete!")
            
            capture.close()
            logger.info(f"Analysis complete. Found {len(self.calls)} calls.")
            
        except Exception as e:
            logger.error(f"Error analyzing PCAP file: {e}")
            raise
        
        return self.calls
    
    def export_to_json(self, output_file: str = "voip_calls.json") -> str:
        """
        Export call data to JSON format
        
        Args:
            output_file: Output file path
            
        Returns:
            Path to the exported file
        """
        try:
            # Convert datetime objects to ISO format for JSON serialization
            export_data = []
            for call in self.calls.values():
                call_dict = asdict(call)
                call_dict['timestamp'] = call.timestamp.isoformat()
                export_data.append(call_dict)
            
            with open(output_file, 'w') as f:
                json.dump(export_data, f, indent=2, default=str)
            
            logger.info(f"Exported {len(export_data)} calls to {output_file}")
            return output_file
            
        except Exception as e:
            logger.error(f"Error exporting to JSON: {e}")
            raise
    
    def export_to_csv(self, output_file: str = "voip_calls.csv") -> str:
        """
        Export call data to CSV format
        
        Args:
            output_file: Output file path
            
        Returns:
            Path to the exported file
        """
        try:
            # Convert calls to list of dictionaries
            export_data = []
            for call in self.calls.values():
                call_dict = asdict(call)
                call_dict['timestamp'] = call.timestamp.isoformat()
                export_data.append(call_dict)
            
            # Create DataFrame and export to CSV
            df = pd.DataFrame(export_data)
            df.to_csv(output_file, index=False)
            
            logger.info(f"Exported {len(export_data)} calls to {output_file}")
            return output_file
            
        except Exception as e:
            logger.error(f"Error exporting to CSV: {e}")
            raise
    
    def print_summary(self):
        """Print a summary of the analysis results"""
        if not self.calls:
            self.console.print("No calls found in the PCAP file.", style="red")
            return
        
        # Create summary table
        table = Table(title="VoIP Call Analysis Summary")
        table.add_column("Call ID", style="cyan")
        table.add_column("From", style="green")
        table.add_column("To", style="green")
        table.add_column("Caller IP", style="yellow")
        table.add_column("Location", style="blue")
        table.add_column("Duration", style="magenta")
        table.add_column("Provider", style="white")
        
        for call in self.calls.values():
            duration_str = f"{call.duration:.1f}s" if call.duration else "N/A"
            location = call.caller_location or "Unknown"
            provider = call.service_provider or "Unknown"
            
            table.add_row(
                call.call_id[:20] + "..." if len(call.call_id) > 20 else call.call_id,
                call.from_number,
                call.to_number,
                call.caller_ip,
                location,
                duration_str,
                provider
            )
        
        self.console.print(table)
        
        # Print statistics
        total_calls = len(self.calls)
        calls_with_duration = sum(1 for call in self.calls.values() if call.duration)
        calls_with_location = sum(1 for call in self.calls.values() if call.caller_location)
        
        self.console.print(f"\n[bold]Statistics:[/bold]")
        self.console.print(f"Total calls: {total_calls}")
        self.console.print(f"Calls with duration: {calls_with_duration}")
        self.console.print(f"Calls with location: {calls_with_location}")
    
    def cleanup(self):
        """Clean up resources"""
        if self.geoip_reader:
            self.geoip_reader.close()


def main():
    """Main function for command-line usage"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="VoIP Call Analyzer - Decode virtual numbers and analyze VoIP call data from PCAP files"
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
        "--output-format",
        choices=["json", "csv", "both"],
        default="both",
        help="Output format for results (default: both)"
    )
    parser.add_argument(
        "--output-prefix",
        default="voip_calls",
        help="Prefix for output files (default: voip_calls)"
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
        # Initialize analyzer
        analyzer = VoIPAnalyzer(args.pcap_file, args.geoip_db)
        
        # Analyze PCAP file
        calls = analyzer.analyze_pcap()
        
        if not calls:
            print("No VoIP calls found in the PCAP file.")
            return
        
        # Print summary
        analyzer.print_summary()
        
        # Export results
        if args.output_format in ["json", "both"]:
            json_file = f"{args.output_prefix}.json"
            analyzer.export_to_json(json_file)
            print(f"\nResults exported to: {json_file}")
        
        if args.output_format in ["csv", "both"]:
            csv_file = f"{args.output_prefix}.csv"
            analyzer.export_to_csv(csv_file)
            print(f"Results exported to: {csv_file}")
        
        # Cleanup
        analyzer.cleanup()
        
    except Exception as e:
        logger.error(f"Analysis failed: {e}")
        print(f"Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
