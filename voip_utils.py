#!/usr/bin/env python3
"""
VoIP Utilities - Additional analysis functions for VoIP call data

This module provides utility functions for:
- Call flow analysis and visualization
- RTP packet analysis
- Service provider detection and classification
- Call pattern analysis
- Network topology mapping

Author: VoIP Analysis Tool
Version: 1.0.0
"""

import re
import json
import logging
from typing import Dict, List, Optional, Tuple, Set
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from dataclasses import dataclass
import networkx as nx
import matplotlib.pyplot as plt

logger = logging.getLogger(__name__)

@dataclass
class CallFlow:
    """Represents a complete call flow with all SIP messages"""
    call_id: str
    messages: List[Dict]
    start_time: datetime
    end_time: Optional[datetime] = None
    duration: Optional[float] = None
    status: str = "Unknown"

@dataclass
class RTPStats:
    """RTP statistics for a call"""
    call_id: str
    packet_count: int
    bytes_transferred: int
    jitter: float
    packet_loss: float
    codec: str
    sample_rate: int

class VoIPUtils:
    """Utility class for advanced VoIP analysis"""
    
    @staticmethod
    def analyze_call_flow(sip_packets: List[Dict]) -> CallFlow:
        """
        Analyze SIP packets to reconstruct call flow
        
        Args:
            sip_packets: List of SIP packet data
            
        Returns:
            CallFlow object with reconstructed call flow
        """
        if not sip_packets:
            return None
        
        # Sort packets by timestamp
        sorted_packets = sorted(sip_packets, key=lambda x: x['timestamp'])
        
        call_id = sip_packets[0].get('call_id', 'unknown')
        start_time = sorted_packets[0]['timestamp']
        end_time = sorted_packets[-1]['timestamp']
        duration = (end_time - start_time).total_seconds()
        
        # Determine call status based on SIP messages
        status = "Unknown"
        methods = [p.get('method', '') for p in sip_packets if p.get('method')]
        response_codes = [p.get('response_code', 0) for p in sip_packets if p.get('response_code')]
        
        if 'BYE' in methods:
            status = "Completed"
        elif any(code >= 400 for code in response_codes):
            status = "Failed"
        elif any(code >= 200 and code < 300 for code in response_codes):
            status = "Established"
        
        return CallFlow(
            call_id=call_id,
            messages=sorted_packets,
            start_time=start_time,
            end_time=end_time,
            duration=duration,
            status=status
        )
    
    @staticmethod
    def detect_service_provider(contact_header: str, via_header: str) -> Dict[str, str]:
        """
        Detect service provider information from SIP headers
        
        Args:
            contact_header: Contact header value
            via_header: Via header value
            
        Returns:
            Dictionary with provider information
        """
        provider_info = {
            'domain': None,
            'provider_name': None,
            'provider_type': None,
            'confidence': 'low'
        }
        
        # Extract domain from contact header
        if contact_header and '@' in contact_header:
            domain = contact_header.split('@')[1].split(':')[0]
            provider_info['domain'] = domain
            
            # Try to extract provider name from domain
            if domain:
                # Remove common TLDs and subdomains
                clean_domain = re.sub(r'\.(com|net|org|co|uk|de|fr|it|es|ca|au|jp|cn|in|br|ru)$', '', domain)
                clean_domain = re.sub(r'^(www\.|sip\.|voip\.)', '', clean_domain)
                
                if clean_domain:
                    provider_info['provider_name'] = clean_domain.title()
                    provider_info['confidence'] = 'medium'
        
        # Extract additional info from Via header
        if via_header:
            via_domain = re.search(r'@([^:]+)', via_header)
            if via_domain:
                via_domain = via_domain.group(1)
                if via_domain != provider_info['domain']:
                    provider_info['confidence'] = 'high'
        
        # Classify provider type based on domain patterns
        if provider_info['domain']:
            domain_lower = provider_info['domain'].lower()
            if any(keyword in domain_lower for keyword in ['twilio', 'plivo', 'nexmo', 'bandwidth']):
                provider_info['provider_type'] = 'CPaaS'
            elif any(keyword in domain_lower for keyword in ['skype', 'whatsapp', 'telegram', 'discord']):
                provider_info['provider_type'] = 'Messaging Platform'
            elif any(keyword in domain_lower for keyword in ['asterisk', 'freeswitch', 'kamailio']):
                provider_info['provider_type'] = 'Open Source PBX'
            elif any(keyword in domain_lower for keyword in ['cisco', 'avaya', 'mitel']):
                provider_info['provider_type'] = 'Enterprise PBX'
            else:
                provider_info['provider_type'] = 'Unknown'
        
        return provider_info
    
    @staticmethod
    def analyze_call_patterns(calls: List[Dict]) -> Dict[str, any]:
        """
        Analyze patterns in call data
        
        Args:
            calls: List of call data dictionaries
            
        Returns:
            Dictionary with pattern analysis results
        """
        if not calls:
            return {}
        
        # Time-based patterns
        call_times = [call['timestamp'] for call in calls if call.get('timestamp')]
        hourly_distribution = Counter()
        daily_distribution = Counter()
        
        for timestamp in call_times:
            if isinstance(timestamp, str):
                try:
                    timestamp = datetime.fromisoformat(timestamp)
                except:
                    continue
            
            hourly_distribution[timestamp.hour] += 1
            daily_distribution[timestamp.weekday()] += 1
        
        # Duration patterns
        durations = [call['duration'] for call in calls if call.get('duration')]
        duration_stats = {}
        if durations:
            duration_stats = {
                'min': min(durations),
                'max': max(durations),
                'avg': sum(durations) / len(durations),
                'median': sorted(durations)[len(durations)//2]
            }
        
        # Geographic patterns
        locations = [call.get('caller_location') for call in calls if call.get('caller_location')]
        location_distribution = Counter(locations)
        
        # Service provider patterns
        providers = [call.get('service_provider') for call in calls if call.get('service_provider')]
        provider_distribution = Counter(providers)
        
        return {
            'total_calls': len(calls),
            'time_patterns': {
                'hourly_distribution': dict(hourly_distribution),
                'daily_distribution': dict(daily_distribution)
            },
            'duration_patterns': duration_stats,
            'geographic_patterns': dict(location_distribution),
            'provider_patterns': dict(provider_distribution)
        }
    
    @staticmethod
    def create_network_topology(calls: List[Dict]) -> nx.Graph:
        """
        Create network topology graph from call data
        
        Args:
            calls: List of call data dictionaries
            
        Returns:
            NetworkX graph object
        """
        G = nx.Graph()
        
        for call in calls:
            caller_ip = call.get('caller_ip')
            callee_ip = call.get('callee_ip')
            
            if caller_ip and callee_ip:
                # Add nodes
                if not G.has_node(caller_ip):
                    G.add_node(caller_ip, 
                              location=call.get('caller_location', 'Unknown'),
                              calls=1)
                else:
                    G.nodes[caller_ip]['calls'] += 1
                
                if not G.has_node(callee_ip):
                    G.add_node(callee_ip,
                              location=call.get('callee_location', 'Unknown'),
                              calls=1)
                else:
                    G.nodes[callee_ip]['calls'] += 1
                
                # Add edge
                if G.has_edge(caller_ip, callee_ip):
                    G[caller_ip][callee_ip]['weight'] += 1
                else:
                    G.add_edge(caller_ip, callee_ip, weight=1, call_id=call.get('call_id'))
        
        return G
    
    @staticmethod
    def visualize_network_topology(G: nx.Graph, output_file: str = "network_topology.png"):
        """
        Visualize network topology
        
        Args:
            G: NetworkX graph object
            output_file: Output file path for the visualization
        """
        try:
            plt.figure(figsize=(12, 8))
            
            # Use spring layout for better visualization
            pos = nx.spring_layout(G, k=1, iterations=50)
            
            # Draw nodes
            nx.draw_networkx_nodes(G, pos, 
                                  node_size=[G.nodes[node]['calls'] * 100 for node in G.nodes()],
                                  node_color='lightblue',
                                  alpha=0.7)
            
            # Draw edges
            nx.draw_networkx_edges(G, pos, alpha=0.5)
            
            # Draw labels
            nx.draw_networkx_labels(G, pos, font_size=8)
            
            plt.title("VoIP Network Topology")
            plt.axis('off')
            plt.tight_layout()
            plt.savefig(output_file, dpi=300, bbox_inches='tight')
            plt.close()
            
            logger.info(f"Network topology saved to {output_file}")
            
        except Exception as e:
            logger.error(f"Error creating network visualization: {e}")
    
    @staticmethod
    def generate_call_report(calls: List[Dict], output_file: str = "call_analysis_report.txt"):
        """
        Generate a comprehensive call analysis report
        
        Args:
            calls: List of call data dictionaries
            output_file: Output file path for the report
        """
        try:
            with open(output_file, 'w') as f:
                f.write("VoIP Call Analysis Report\n")
                f.write("=" * 50 + "\n\n")
                f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Total Calls Analyzed: {len(calls)}\n\n")
                
                # Summary statistics
                f.write("SUMMARY STATISTICS\n")
                f.write("-" * 20 + "\n")
                
                if calls:
                    # Time range
                    timestamps = [call.get('timestamp') for call in calls if call.get('timestamp')]
                    if timestamps:
                        start_time = min(timestamps)
                        end_time = max(timestamps)
                        f.write(f"Analysis Period: {start_time} to {end_time}\n")
                    
                    # Duration statistics
                    durations = [call.get('duration') for call in calls if call.get('duration')]
                    if durations:
                        f.write(f"Average Call Duration: {sum(durations)/len(durations):.2f} seconds\n")
                        f.write(f"Total Call Time: {sum(durations)/3600:.2f} hours\n")
                    
                    # Geographic distribution
                    locations = [call.get('caller_location') for call in calls if call.get('caller_location')]
                    if locations:
                        location_counts = Counter(locations)
                        f.write(f"Unique Locations: {len(location_counts)}\n")
                        f.write("Top Locations:\n")
                        for location, count in location_counts.most_common(5):
                            f.write(f"  {location}: {count} calls\n")
                    
                    # Service providers
                    providers = [call.get('service_provider') for call in calls if call.get('service_provider')]
                    if providers:
                        provider_counts = Counter(providers)
                        f.write(f"Unique Service Providers: {len(provider_counts)}\n")
                        f.write("Top Providers:\n")
                        for provider, count in provider_counts.most_common(5):
                            f.write(f"  {provider}: {count} calls\n")
                
                f.write("\n" + "=" * 50 + "\n")
                f.write("End of Report\n")
            
            logger.info(f"Call analysis report saved to {output_file}")
            
        except Exception as e:
            logger.error(f"Error generating call report: {e}")
    
    @staticmethod
    def detect_anomalies(calls: List[Dict]) -> List[Dict]:
        """
        Detect anomalous patterns in call data
        
        Args:
            calls: List of call data dictionaries
            
        Returns:
            List of detected anomalies
        """
        anomalies = []
        
        if not calls:
            return anomalies
        
        # Calculate baseline statistics
        durations = [call.get('duration', 0) for call in calls if call.get('duration')]
        if durations:
            avg_duration = sum(durations) / len(durations)
            std_duration = (sum((d - avg_duration) ** 2 for d in durations) / len(durations)) ** 0.5
            
            # Detect unusually long/short calls
            for call in calls:
                if call.get('duration'):
                    duration = call['duration']
                    if abs(duration - avg_duration) > 2 * std_duration:
                        anomalies.append({
                            'type': 'unusual_duration',
                            'call_id': call.get('call_id'),
                            'value': duration,
                            'expected_range': f"{avg_duration - 2*std_duration:.1f} - {avg_duration + 2*std_duration:.1f}",
                            'description': f"Call duration {duration:.1f}s is outside normal range"
                        })
        
        # Detect calls from unusual locations
        location_counts = Counter([call.get('caller_location') for call in calls if call.get('caller_location')])
        if location_counts:
            total_calls = len(calls)
            for location, count in location_counts.items():
                if count == 1 and total_calls > 10:  # Single call from location with many total calls
                    anomalies.append({
                        'type': 'unusual_location',
                        'location': location,
                        'call_count': count,
                        'description': f"Single call from unusual location: {location}"
                    })
        
        # Detect rapid successive calls (potential DoS)
        if len(calls) > 1:
            sorted_calls = sorted(calls, key=lambda x: x.get('timestamp', datetime.min))
            for i in range(1, len(sorted_calls)):
                prev_time = sorted_calls[i-1].get('timestamp')
                curr_time = sorted_calls[i].get('timestamp')
                
                if prev_time and curr_time:
                    time_diff = (curr_time - prev_time).total_seconds()
                    if time_diff < 1:  # Less than 1 second between calls
                        anomalies.append({
                            'type': 'rapid_succession',
                            'call_id': sorted_calls[i].get('call_id'),
                            'time_diff': time_diff,
                            'description': f"Call made {time_diff:.2f}s after previous call"
                        })
        
        return anomalies


def main():
    """Test function for the utility module"""
    print("VoIP Utilities Module")
    print("This module provides utility functions for VoIP analysis.")
    print("Import and use the functions in your main analysis script.")


if __name__ == "__main__":
    main()
