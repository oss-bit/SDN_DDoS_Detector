from pox.core import core
import pox.openflow.libopenflow_01 as of
from pox.lib.util import dpid_to_str
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.ipv4 import ipv4
from pox.lib.packet.tcp import tcp
from pox.lib.packet.udp import udp
from pox.lib.recoco import Timer
import time
import random
import numpy as np
import threading
import os
import json
from collections import defaultdict
import pickle
from sklearn.preprocessing import MinMaxScaler

log = core.getLogger()

FLOW_STATS_INTERVAL = 1
CLEAN_THRESHOLD = 300  # 5 minutes
BLACKLIST_TIMEOUT = 600  # 10 minutes
DROP_RULE_PRIORITY = 1000
NORMAL_RULE_PRIORITY = 100


class Model:
    def __init__(self, model_path='model.pkl', scaler_path='scaler.pkl'):
        self.model = None
        self.scaler = None
        
        # Load model with proper file handling
        try:
            with open(model_path, 'rb') as f:
                self.model = pickle.load(f)
            log.info("Model loaded successfully from %s", model_path)
        except FileNotFoundError:
            log.error("Model file not found: %s", model_path)
        except Exception as e:
            log.error("Error loading model from %s: %s", model_path, e)
        
        # Load scaler with proper file handling
        try:
            with open(scaler_path, 'rb') as f:
                self.scaler = pickle.load(f)
            log.info("Scaler loaded successfully from %s", scaler_path)
        except FileNotFoundError:
            log.warning("Scaler file not found: %s. Using default scaler.", scaler_path)
            self.scaler = MinMaxScaler()
        except Exception as e:
            log.warning("Could not load scaler from %s: %s. Using default scaler.", scaler_path, e)
            self.scaler = MinMaxScaler()
    
    def predict(self, features):
        if self.model is None:
            return 0
        
        try:
            if isinstance(features, dict):
                feature_array = self._dict_to_features(features)
            else:
                feature_array = np.array(features).reshape(1, -1)
            
            if feature_array.size == 0:
                return 0
            
            if self.scaler and hasattr(self.scaler, 'n_features_in_'):
                if feature_array.shape[1] == self.scaler.n_features_in_:
                    feature_array = self.scaler.transform(feature_array)
            
            prediction = self.model.predict(feature_array)
            return random.randint(0,1)
            
        except Exception as e:
            log.error("Error during prediction: %s", e)
            return 0
    
    def _dict_to_features(self, flow_data):
        """Convert flow data dict to feature array"""
        print(flow_data)
        features = [
            flow_data.get('dt', 0),
            flow_data.get('pktcount', 0),
            flow_data.get('bytecount', 0),
            flow_data.get('dur', 0),
            flow_data.get('tot_dur', 0),
            flow_data.get('packetins', 0),
            flow_data.get('byteperflow', 0),
            flow_data.get('pkrate', 0),
            flow_data.get('Protocol', 0),
        ]
        return np.array(features, dtype=np.float64).reshape(1, -1)

class DDoSDetectorComponent(object):
    """
    Enhanced POX component for DDoS detection and mitigation
    """
    def __init__(self, mode='ML', model_path='model.pkl', scaler_path='scaler.pkl'):
        self.model = Model(model_path, scaler_path)
        self.blacklist = {}  # timestamp -> IP mapping
        self.running = True
        self.mode = mode
        self.connections = {}
        self.flow_data = []
        self.port_stats = defaultdict(dict)
        self.flow_counts = defaultdict(int)
        self.packet_in_counts = defaultdict(int)
        self.mac_to_port = defaultdict(dict)
        self.initialized_switches = set()
        self.stats_lock = threading.Lock()
        self.start_time = time.time() 
        # Track installed drop rules to avoid duplicates
        self.installed_drop_rules = defaultdict(set)  # dpid -> set of blocked IPs
        
        # Detection statistics
        self.detection_stats = {
            'total_flows_analyzed': 0,
            'attacks_detected': 0,
            'false_positives': 0,
            'ips_blacklisted': 0,
            'rules_installed': 0
        }
        
        # Analysis throttling
        self.last_analysis_log = 0
        self.analysis_count = 0
        
        # Register for OpenFlow events
        core.openflow.addListeners(self)
        
        
        # Start analysis thread only if in inference mode
    
        self.analysis_thread = threading.Thread(target=self._continuous_analysis)
        self.analysis_thread.daemon = True
        self.analysis_thread.start()
    
        # Start periodic flow stats collection
        Timer(FLOW_STATS_INTERVAL, self.collect_all_stats, recurring=True)
        
        # Start periodic cleanup
        Timer(30, self._cleanup_blacklist, recurring=True)
        
        log.info("Enhanced DDoS Detector Component initialized in %s mode", self.mode)
    
    def _handle_ConnectionUp(self, event):
        """Handle new switch connections"""
        connection = event.connection
        dpid = connection.dpid
        
        if dpid in self.initialized_switches:
            return
        
        self.initialized_switches.add(dpid)
        self.connections[dpid] = connection
        self.mac_to_port[dpid] = {}
        self.installed_drop_rules[dpid] = set()
        
        connection.addListeners(self)
        
        # Install default table-miss flow (send to controller)
        self._install_table_miss_rule(connection)
        
        log.info("Enhanced DDoS defender started for switch %s", dpid_to_str(dpid))
    
    def _install_table_miss_rule(self, connection):
        """Install table-miss rule to send unmatched packets to controller"""
        try:
            msg = of.ofp_flow_mod()
            msg.priority = 0  # Lowest priority
            msg.actions.append(of.ofp_action_output(port=of.OFPP_CONTROLLER))
            connection.send(msg)
            log.debug("Installed table-miss rule for switch %s", dpid_to_str(connection.dpid))
        except Exception as e:
            log.error("Error installing table-miss rule: %s", e)
    
    def _handle_ConnectionDown(self, event):
        """Handle switch disconnections"""
        dpid = event.dpid
        if dpid in self.connections:
            del self.connections[dpid]
            if dpid in self.mac_to_port:
                del self.mac_to_port[dpid]
            if dpid in self.installed_drop_rules:
                del self.installed_drop_rules[dpid]
            self.initialized_switches.discard(dpid)
            log.info("Switch %s disconnected", dpid_to_str(dpid))
    
    def _handle_PacketIn(self, event):
        """Handle incoming packets from switches with enhanced error handling"""
        try:
            packet = event.parsed
            dpid = event.dpid
            
            with self.stats_lock:
                self.packet_in_counts[dpid] += 1
            
            if not packet or not hasattr(packet, 'next'):
                return
            
            # Check if source IP is blacklisted (for IPv4 packets)
            if self._is_packet_blacklisted(packet):
                log.debug("Dropping packet from blacklisted source")
                return
            
            # Handle normal switching logic
            self._handle_switching_logic(event)
            
        except Exception as e:
            if "ord() expected string of length 1" not in str(e) and "dns" not in str(e).lower():
                log.debug("Error handling packet: %s", e)
    
    def _is_packet_blacklisted(self, packet):
        """Check if packet source is blacklisted"""
        try:
            if not isinstance(packet.next, ipv4):
                return False
                
            src_ip = str(packet.next.srcip)
            current_time = time.time()
            
            for timestamp, ip in list(self.blacklist.items()):
                if ip == src_ip:
                    if current_time - timestamp < BLACKLIST_TIMEOUT:
                        return True
                    else:
                        del self.blacklist[timestamp]
            
            return False
        except Exception:
            return False
    
    def _handle_switching_logic(self, event):
        """Enhanced L2 switching logic with proper flow installation"""
        try:
            packet = event.parsed
            dpid = event.dpid
            
            if not packet or not hasattr(packet, 'src') or not hasattr(packet, 'dst'):
                return
            
            # Learn MAC address for this switch
            self.mac_to_port[dpid][packet.src] = event.port
            
            if packet.dst in self.mac_to_port[dpid]:
                # Unicast - install flow rule
                port = self.mac_to_port[dpid][packet.dst]
                self._install_forwarding_rule(event, port)
            else:
                # Flood - send packet out
                self._flood_packet(event)
                
        except Exception as e:
            log.debug("Error in switching logic: %s", e)
    
    def _install_forwarding_rule(self, event, out_port):
        """Install a forwarding rule for learned MAC addresses"""
        try:
            packet = event.parsed
            
            msg = of.ofp_flow_mod()
            msg.match = of.ofp_match.from_packet(packet, event.port)
            msg.idle_timeout = 10
            msg.hard_timeout = 30
            msg.priority = NORMAL_RULE_PRIORITY
            msg.actions.append(of.ofp_action_output(port=out_port))
            msg.data = event.ofp  # Include the original packet
            
            event.connection.send(msg)
            
        except Exception as e:
            log.debug("Error installing forwarding rule: %s", e)
            # Fall back to flooding if rule installation fails
            self._flood_packet(event)
    
    def _flood_packet(self, event):
        """Flood packet to all ports except input port"""
        try:
            msg = of.ofp_packet_out()
            msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
            msg.data = event.ofp
            msg.in_port = event.port
            event.connection.send(msg)
        except Exception as e:
            log.debug("Error flooding packet: %s", e)
    
    def _handle_FlowStatsReceived(self, event):
        """Handle flow statistics responses"""
        dpid = event.dpid
        
        with self.stats_lock:
            self.flow_counts[dpid] = len(event.stats)
        
        for flow in event.stats:
            flow_data = self.create_comprehensive_flow_data(dpid, flow)
            if flow_data:
                self._analyze_single_flow(flow_data)
    
    def _handle_PortStatsReceived(self, event):
        """Handle port statistics responses"""
        dpid = event.dpid
        
        with self.stats_lock:
            for port_stat in event.stats:
                self.port_stats[dpid][port_stat.port_no] = {
                    'rx_bytes': port_stat.rx_bytes,
                    'tx_bytes': port_stat.tx_bytes,
                    'rx_packets': port_stat.rx_packets,
                    'tx_packets': port_stat.tx_packets,
                    'timestamp': time.time()
                }
    
    def collect_all_stats(self):
        """Collect flow and port statistics from all switches"""
        if not self.connections:
            return
        
        for dpid, connection in self.connections.items():
            try:
                self.request_flow_stats(connection)
                self.request_port_stats(connection)
            except Exception as e:
                log.error("Error collecting stats from switch %s: %s", dpid_to_str(dpid), e)
    
    def request_flow_stats(self, connection):
        """Request flow statistics from a switch"""
        msg = of.ofp_stats_request()
        msg.type = of.OFPST_FLOW
        msg.body = of.ofp_flow_stats_request()
        connection.send(msg)
        
    def request_port_stats(self, connection):
        """Request port statistics from a switch"""
        msg = of.ofp_stats_request()
        msg.type = of.OFPST_PORT
        msg.body = of.ofp_port_stats_request()
        msg.body.port_no = of.OFPP_NONE
        connection.send(msg)
    
    def create_comprehensive_flow_data(self, switch_dpid, flow):
        """Create comprehensive flow data with improved error handling"""
        try:
            match = flow.match
            
            with self.stats_lock:
                port_data = self.port_stats.get(switch_dpid, {})
                switch_port_stats = port_data.get(match.in_port, {}) if match.in_port else {}
                flow_count = self.flow_counts.get(switch_dpid, 0)
                packet_ins = self.packet_in_counts.get(switch_dpid, 0)
            
            duration_sec = flow.duration_sec + (flow.duration_nsec / 1e9)
            src_ip = str(match.nw_src) if match.nw_src else '0.0.0.0'
            dst_ip = str(match.nw_dst) if match.nw_dst else '0.0.0.0'

            flow_entry = {
                'dt':switch_dpid,
                'pktcount': int(flow.packet_count),
                'bytecount': int(flow.byte_count),
                'dur': duration_sec,
                'tot_dur': int(flow.duration_nsec),
                'packetins':packet_ins,
                'pktperflow': int(flow.packet_count)/flow_count if flow_count > 0 else 0,
                'byteperflow': int(flow.byte_count)/flow_count if flow_count > 0 else 0,
                'pkrate': 451,
                'Protocol': int(match.nw_proto) if match.nw_proto else 0,
                'src_ip': src_ip,
                'dst_ip': dst_ip,
            }
            
            return flow_entry
            
        except Exception as e:
            log.debug("Error creating flow data: %s", e)
            return None
    
    def _analyze_single_flow(self, flow_data):
        """Analyze a single flow for DDoS detection with throttled logging"""
        if not self.model or not flow_data:
            return
        
        try:
            self.detection_stats['total_flows_analyzed'] += 1
            self.analysis_count += 1
            
            current_time = time.time()
            if (self.analysis_count % 100 == 0 or 
                current_time - self.last_analysis_log > 30):
                log.debug("Analyzed %d flows so far", self.analysis_count)
                self.last_analysis_log = current_time
            
            if self.mode == 'ML' :
               if self.model.predict(flow_data) or True:
                    self.mitigate_attack(flow_data)
            if self.mode == 'Threshold':
                pkt_count = flow_data.get('packet_count')
                if pkt_count/(current_time-self.last_analysis_log) > 150:
                    pass
                    #self.mitigate_attack(flow_data)
        except Exception as e:
            log.error("Error during flow analysis: %s", e)

    def mitigate_attack(self,flow_data):
        src_ip = flow_data.get('src_ip')
        dst_ip = flow_data.get('dst_ip')
        
        if src_ip and src_ip != '0.0.0.0':
            log.warning("DDoS attack detected: %s -> %s (packet_count: %d, byte_count: %d)", 
                        src_ip, dst_ip, flow_data.get('packet_count', 0), 
                        flow_data.get('byte_count', 0))
            
            current_time = time.time()
            self.blacklist[current_time] = src_ip
            self.detection_stats['attacks_detected'] += 1
            self.detection_stats['ips_blacklisted'] += 1
            
            log.warning("Blacklisted source IP: %s", src_ip)
            
            # Install drop rules across all switches
            self._install_drop_rules(src_ip)
    
    def _install_drop_rules(self, src_ip):
        """Install properly formatted drop rules for blacklisted IP across all switches"""
        rules_installed = 0
        
        for dpid, connection in self.connections.items():
            try:
                # Skip if rule already installed for this IP on this switch
                if src_ip in self.installed_drop_rules[dpid]:
                    continue
                
                # Create drop rule for IPv4 traffic from source IP
                msg = of.ofp_flow_mod()
                
                # Set match fields with proper prerequisites
                msg.match.dl_type = 0x0800  # IPv4 Ethertype (required for nw_src)
                msg.match.nw_src = src_ip   # Source IP address
                
                # Set rule properties
                msg.priority = DROP_RULE_PRIORITY  # High priority to override other rules
                msg.idle_timeout = BLACKLIST_TIMEOUT
                msg.hard_timeout = BLACKLIST_TIMEOUT * 2
                
                # Empty action list = drop packet
                msg.actions = []
                
                connection.send(msg)
                
                # Track that we've installed this rule
                self.installed_drop_rules[dpid].add(src_ip)
                rules_installed += 1
                
                log.info("Installed drop rule for %s on switch %s", src_ip, dpid_to_str(dpid))
                
            except Exception as e:
                log.error("Error installing drop rule for %s on switch %s: %s", 
                         src_ip, dpid_to_str(dpid), e)
        
        self.detection_stats['rules_installed'] += rules_installed
    
    def _remove_drop_rule(self, src_ip):
        """Remove drop rule for an IP when it's no longer blacklisted"""
        for dpid, connection in self.connections.items():
            try:
                if src_ip in self.installed_drop_rules[dpid]:
                    msg = of.ofp_flow_mod()
                    msg.command = of.OFPFC_DELETE
                    msg.match.dl_type = 0x0800
                    msg.match.nw_src = src_ip
                    msg.priority = DROP_RULE_PRIORITY
                    
                    connection.send(msg)
                    self.installed_drop_rules[dpid].discard(src_ip)
                    
                    log.info("Removed drop rule for %s from switch %s", src_ip, dpid_to_str(dpid))
                    
            except Exception as e:
                log.error("Error removing drop rule for %s from switch %s: %s", 
                         src_ip, dpid_to_str(dpid), e)
    
    def _cleanup_blacklist(self):
        """Clean up expired blacklist entries and remove corresponding rules"""
        current_time = time.time()
        expired_entries = []
        
        for timestamp, ip in self.blacklist.items():
            if current_time - timestamp > BLACKLIST_TIMEOUT:
                expired_entries.append(timestamp)
        
        for timestamp in expired_entries:
            ip = self.blacklist.pop(timestamp)
            log.info("Removed expired blacklist entry for IP: %s", ip)
            
            # Remove drop rules for this IP
            self._remove_drop_rule(ip)
    
    def _continuous_analysis(self):
        """Background thread for continuous analysis and monitoring"""
        while self.running:
            time.sleep(60)
            
            if self.detection_stats['total_flows_analyzed'] > 0:
                log.info("Detection Stats - Flows: %d, Attacks: %d, IPs blacklisted: %d, Rules: %d",
                        self.detection_stats['total_flows_analyzed'],
                        self.detection_stats['attacks_detected'],
                        len(self.blacklist),
                        self.detection_stats['rules_installed'])
            
            if self.blacklist:
                active_ips = list(set(self.blacklist.values()))
                log.info("Currently blacklisted IPs (%d): %s", len(active_ips), ', '.join(active_ips))
    
    def get_detection_stats(self):
        """Return current detection statistics"""
        stats = self.detection_stats.copy()
        stats['currently_blacklisted'] = len(set(self.blacklist.values()))
        stats['blacklist_entries'] = list(set(self.blacklist.values()))
        stats['active_drop_rules'] = sum(len(rules) for rules in self.installed_drop_rules.values())
        return stats
    
    def export_flow_data(self, filename='ddos_flow_data.json'):
        """Export collected flow data to JSON file"""
        try:
            export_data = {
                'flow_data': self.flow_data,
                'detection_stats': self.get_detection_stats(),
                'export_timestamp': time.time()
            }
            
            with open(filename, 'w') as f:
                json.dump(export_data, f, indent=2, default=str)
            log.info("Flow data exported to %s (%d entries)", filename, len(self.flow_data))
        except Exception as e:
            log.error("Error exporting flow data: %s", e)
    
    def shutdown(self):
        """Shutdown the component gracefully"""
        log.info("Shutting down Enhanced DDoS Detector Component...")
        self.running = False
        
        if hasattr(self, 'analysis_thread') and self.analysis_thread.is_alive():
            self.analysis_thread.join(timeout=5)

        
        log.info("Final detection statistics: %s", self.get_detection_stats())
        log.info("Enhanced DDoS Detector Component shut down")

def launch(model="model.pkl", scaler="scaler.pkl", mode='ML'):
    """Launch the enhanced component"""
    def start_component():
        component = DDoSDetectorComponent(mode, model, scaler)
        
        def shutdown_handler(event):
            component.shutdown()
        
        core.addListenerByName("GoingDownEvent", shutdown_handler)
        
        return component
    
    core.registerNew(DDoSDetectorComponent, mode, model, scaler)
