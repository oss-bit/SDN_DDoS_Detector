# Integrating ML for DDoS Detection in Mininet

This guide explains how to integrate a machine learning model for DDoS attack detection with your Mininet + POX environment and how to simulate attacks for testing.

## 1. Building the ML-Enhanced POX Controller

First, let's create a custom POX module that integrates ML capabilities for DDoS detection:

```python
#!/usr/bin/env python

"""
ddos_detector.py: A POX module that uses ML to detect DDoS attacks
"""

from pox.core import core
import pox.openflow.libopenflow_01 as of
from pox.lib.util import dpid_to_str
from pox.lib.packet.ethernet import ethernet
from pox.lib.packet.ipv4 import ipv4
from pox.lib.packet.tcp import tcp
from pox.lib.packet.udp import udp
import time
import threading
import numpy as np
import pickle
import os

log = core.getLogger()

# Feature window size in seconds
WINDOW_SIZE = 5

class FlowFeature:
    """Store features for a specific flow"""
    def __init__(self):
        self.packet_count = 0
        self.byte_count = 0
        self.start_time = time.time()
        self.last_time = time.time()
        self.intervals = []
        self.packet_sizes = []
        
    def add_packet(self, packet_size):
        """Add a packet to this flow"""
        current_time = time.time()
        
        # If not first packet, calculate interval
        if self.packet_count > 0:
            self.intervals.append(current_time - self.last_time)
            
        self.packet_count += 1
        self.byte_count += packet_size
        self.packet_sizes.append(packet_size)
        self.last_time = current_time
        
    def get_features(self):
        """Extract ML features from collected data"""
        duration = time.time() - self.start_time
        
        # Calculate packet rate
        packet_rate = self.packet_count / duration if duration > 0 else 0
        
        # Calculate byte rate (bandwidth usage)
        byte_rate = self.byte_count / duration if duration > 0 else 0
        
        # Calculate average packet size
        avg_packet_size = np.mean(self.packet_sizes) if self.packet_sizes else 0
        
        # Calculate variance in packet size
        var_packet_size = np.var(self.packet_sizes) if len(self.packet_sizes) > 1 else 0
        
        # Calculate average inter-arrival time
        avg_interval = np.mean(self.intervals) if self.intervals else 0
        
        # Calculate variance in inter-arrival time
        var_interval = np.var(self.intervals) if len(self.intervals) > 1 else 0
        
        return [packet_rate, byte_rate, avg_packet_size, 
                var_packet_size, avg_interval, var_interval]

class DDoSDetector:
    """ML-based DDoS detector for POX"""
    
    def __init__(self, model_path="ml_model.pkl"):
        # Load the ML model
        try:
            with open(model_path, 'rb') as f:
                self.model = pickle.load(f)
            log.info("Successfully loaded ML model from %s", model_path)
        except Exception as e:
            log.error("Failed to load ML model: %s", e)
            self.model = None
            
        # Flow table: (src_ip, dst_ip, src_port, dst_port, protocol) -> FlowFeature
        self.flow_table = {}
        
        # Blacklisted IPs
        self.blacklist = set()
        
        # Start analysis thread
        self.running = True
        self.thread = threading.Thread(target=self._analyze_flows)
        self.thread.daemon = True
        self.thread.start()
    
    def process_packet(self, packet, parsed_packet):
        """Process a packet and update flow features"""
        # Extract flow information
        if isinstance(parsed_packet.next, ipv4):
            ip_packet = parsed_packet.next
            src_ip = ip_packet.srcip
            dst_ip = ip_packet.dstip
            protocol = ip_packet.protocol
            
            src_port = 0
            dst_port = 0
            
            # Extract transport layer info
            if protocol == 6 and isinstance(ip_packet.next, tcp):  # TCP
                tcp_packet = ip_packet.next
                src_port = tcp_packet.srcport
                dst_port = tcp_packet.dstport
            elif protocol == 17 and isinstance(ip_packet.next, udp):  # UDP
                udp_packet = ip_packet.next
                src_port = udp_packet.srcport
                dst_port = udp_packet.dstport
                
            # Create flow key
            flow_key = (src_ip, dst_ip, src_port, dst_port, protocol)
            
            # Check if source IP is blacklisted
            if src_ip in self.blacklist:
                return True  # Indicate that packet is from a blacklisted source
            
            # Update flow features
            if flow_key not in self.flow_table:
                self.flow_table[flow_key] = FlowFeature()
                
            self.flow_table[flow_key].add_packet(len(packet))
            
        return False  # Indicate that packet is not from a blacklisted source
    
    def _analyze_flows(self):
        """Periodically analyze flows for DDoS detection"""
        while self.running:
            time.sleep(WINDOW_SIZE)
            
            if not self.model:
                continue
                
            current_time = time.time()
            
            # Group flows by destination IP
            dst_ip_flows = {}
            for (src_ip, dst_ip, _, _, _), flow in list(self.flow_table.items()):
                if current_time - flow.last_time > WINDOW_SIZE * 2:
                    # Remove expired flows
                    del self.flow_table[(src_ip, dst_ip, _, _, _)]
                    continue
                    
                if dst_ip not in dst_ip_flows:
                    dst_ip_flows[dst_ip] = []
                dst_ip_flows[dst_ip].append((src_ip, flow))
            
            # Analyze each destination
            for dst_ip, flows in dst_ip_flows.items():
                if len(flows) < 3:
                    continue  # Skip destinations with too few flows
                    
                # Extract features across all flows to this destination
                all_features = []
                for _, flow in flows:
                    all_features.append(flow.get_features())
                
                X = np.array(all_features)
                
                # Calculate aggregated features
                agg_features = [
                    np.mean(X[:, 0]),  # Mean packet rate
                    np.mean(X[:, 1]),  # Mean byte rate
                    np.std(X[:, 0]),   # Std dev of packet rate
                    len(flows),        # Number of source IPs
                    np.mean(X[:, 4]),  # Mean interval time
                ]
                
                # Make prediction
                try:
                    is_attack = self.model.predict([agg_features])[0]
                    if is_attack == 1:
                        log.warning("DDoS attack detected targeting %s", dst_ip)
                        
                        # Blacklist the top sources by packet rate
                        packet_rates = [(src_ip, flow.get_features()[0]) for src_ip, flow in flows]
                        packet_rates.sort(key=lambda x: x[1], reverse=True)
                        
                        # Blacklist top 70% of sources
                        num_to_blacklist = max(1, int(len(packet_rates) * 0.7))
                        for i in range(num_to_blacklist):
                            src_ip = packet_rates[i][0]
                            self.blacklist.add(src_ip)
                            log.warning("Blacklisted %s (packet rate: %.2f pps)", 
                                      src_ip, packet_rates[i][1])
                except Exception as e:
                    log.error("Error during prediction: %s", e)
    
    def shutdown(self):
        """Stop the analysis thread"""
        self.running = False
        self.thread.join()

class DDoSDefender(object):
    """
    A component that integrates with POX OpenFlow to defend against DDoS
    """
    def __init__(self, connection, detector):
        self.connection = connection
        self.detector = detector
        connection.addListeners(self)
        self.mac_to_port = {}
        log.debug("DDoS defender initialized for %s", dpid_to_str(connection.dpid))
        
    def _handle_PacketIn(self, event):
        packet = event.parsed
        
        # Learn MAC to port mapping
        self.mac_to_port[packet.src] = event.port
        
        # Process packet for DDoS detection
        is_blacklisted = self.detector.process_packet(event.data, packet)
        
        if is_blacklisted:
            # Drop packet from blacklisted source
            log.debug("Dropping packet from blacklisted source")
            return
            
        if packet.dst in self.mac_to_port:
            # Forward packet to known destination
            port = self.mac_to_port[packet.dst]
            log.debug("Installing flow for %s.%i -> %s.%i", 
                     packet.src, event.port, packet.dst, port)
                     
            msg = of.ofp_flow_mod()
            msg.match = of.ofp_match.from_packet(packet, event.port)
            msg.idle_timeout = 10
            msg.hard_timeout = 30
            msg.actions.append(of.ofp_action_output(port=port))
            msg.data = event.ofp
            self.connection.send(msg)
        else:
            # Flood packet if destination unknown
            log.debug("Flooding %s -> %s", packet.src, packet.dst)
            msg = of.ofp_packet_out()
            msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
            msg.data = event.ofp
            self.connection.send(msg)

# Global detector object
detector = None

def launch(model="ml_model.pkl"):
    """
    Start the DDoS detection component
    """
    global detector
    
    # Initialize detector
    detector = DDoSDetector(model_path=model)
    
    def start_defender(event):
        log.debug("Controlling %s", dpid_to_str(event.dpid))
        DDoSDefender(event.connection, detector)
    
    core.openflow.addListenerByName("ConnectionUp", start_defender)
    
    # Register shutdown handler
    def shutdown():
        if detector:
            detector.shutdown()
    core.addListenerByName("GoingDownEvent", lambda _: shutdown())
```

Save this as `~/pox/ext/ddos_detector.py`.

## 2. Training an ML Model for DDoS Detection

Here's a simple script to train a model that can be used with our POX module:

```python
#!/usr/bin/env python

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import pickle

# This is a simplified example. Ideally, you would use a real dataset.
def generate_synthetic_data(n_samples=1000):
    """Generate synthetic data for DDoS detection"""
    # Features: [mean_pkt_rate, mean_byte_rate, std_pkt_rate, num_sources, mean_interval]
    X = np.zeros((n_samples, 5))
    y = np.zeros(n_samples)
    
    # Normal traffic
    for i in range(n_samples // 2):
        X[i, 0] = np.random.uniform(1, 50)  # Mean packet rate (1-50 pps)
        X[i, 1] = np.random.uniform(100, 1500) * X[i, 0]  # Mean byte rate
        X[i, 2] = np.random.uniform(0.1, 5)  # Std dev of packet rate
        X[i, 3] = np.random.randint(1, 10)  # Number of source IPs
        X[i, 4] = np.random.uniform(0.01, 1.0)  # Mean interval time
        y[i] = 0  # Normal
    
    # DDoS traffic
    for i in range(n_samples // 2, n_samples):
        X[i, 0] = np.random.uniform(100, 1000)  # Mean packet rate (100-1000 pps)
        X[i, 1] = np.random.uniform(50, 500) * X[i, 0]  # Mean byte rate
        X[i, 2] = np.random.uniform(5, 50)  # Std dev of packet rate
        X[i, 3] = np.random.randint(10, 100)  # Number of source IPs
        X[i, 4] = np.random.uniform(0.001, 0.1)  # Mean interval time
        y[i] = 1  # Attack
    
    return X, y

def train_model():
    """Train and save a DDoS detection model"""
    # Generate or load your data
    X, y = generate_synthetic_data(2000)
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42)
    
    # Train model
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)
    
    # Evaluate model
    y_pred = model.predict(X_test)
    print(classification_report(y_test, y_pred))
    
    # Save model
    with open('ml_model.pkl', 'wb') as f:
        pickle.dump(model, f)
    
    print("Model saved to ml_model.pkl")

if __name__ == "__main__":
    train_model()
```

Save this as `train_model.py` and execute it to generate a model:

```bash
python train_model.py
```

Move the generated model to your POX directory:

```bash
cp ml_model.pkl ~/pox/
```

## 3. Running the ML-Enhanced POX Controller

```bash
cd ~/pox
./pox.py log.level --DEBUG openflow.of_01 ddos_detector --model=ml_model.pkl
```

## 4. Simulating DDoS Attacks in Mininet

Now let's create a script to simulate various types of DDoS attacks in Mininet:

```python
#!/usr/bin/env python

from mininet.net import Mininet
from mininet.node import Controller, RemoteController
from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.link import TCLink
from mininet.topo import Topo
import time
import threading
import random
import argparse

class DDoSTestTopo(Topo):
    """Topology for testing DDoS attacks"""
    
    def build(self):
        # Create switches
        core = self.addSwitch('s1')
        edge1 = self.addSwitch('s2')
        edge2 = self.addSwitch('s3')
        
        # Create victim servers
        server1 = self.addHost('server1', ip='10.0.0.10/24')
        server2 = self.addHost('server2', ip='10.0.0.20/24')
        
        # Create legitimate clients
        for i in range(1, 4):
            client = self.addHost(f'h{i}', ip=f'10.0.0.{100+i}/24')
            self.addLink(client, edge1)
        
        # Create potential attackers
        for i in range(1, 21):
            attacker = self.addHost(f'attacker{i}', ip=f'10.0.1.{i}/24')
            self.addLink(attacker, edge2)
        
        # Connect switches
        self.addLink(edge1, core)
        self.addLink(edge2, core)
        self.addLink(server1, core)
        self.addLink(server2, core)

def launch_attack(net, attack_type, target_ip, duration):
    """Launch a specific DDoS attack"""
    print(f"Launching {attack_type} attack against {target_ip} for {duration} seconds")
    
    # Get attackers
    attackers = [host for host in net.hosts if 'attacker' in host.name]
    
    # Start attack threads
    threads = []
    for attacker in attackers:
        if attack_type == "syn_flood":
            t = threading.Thread(target=syn_flood_attack, 
                               args=(attacker, target_ip, duration))
        elif attack_type == "udp_flood":
            t = threading.Thread(target=udp_flood_attack, 
                               args=(attacker, target_ip, duration))
        elif attack_type == "http_flood":
            t = threading.Thread(target=http_flood_attack, 
                               args=(attacker, target_ip, duration))
        elif attack_type == "smurf":
            t = threading.Thread(target=smurf_attack, 
                               args=(attacker, target_ip, duration))
        else:
            print(f"Unknown attack type: {attack_type}")
            return
            
        threads.append(t)
        t.daemon = True
        t.start()
    
    # Wait for attack to finish
    for t in threads:
        t.join()
    
    print("Attack completed")

def syn_flood_attack(attacker, target_ip, duration):
    """Simulate SYN flood attack"""
    cmd = (f"timeout {duration} hping3 -S --flood -V -p 80 "
          f"-a {get_random_ip()} {target_ip} &> /dev/null &")
    attacker.cmd(cmd)
    
def udp_flood_attack(attacker, target_ip, duration):
    """Simulate UDP flood attack"""
    cmd = (f"timeout {duration} hping3 --udp -p 53 --flood "
          f"-a {get_random_ip()} {target_ip} &> /dev/null &")
    attacker.cmd(cmd)
    
def http_flood_attack(attacker, target_ip, duration):
    """Simulate HTTP flood attack"""
    cmd = (f"timeout {duration} ab -n 1000000 -c 100 http://{target_ip}/ "
          f"&> /dev/null &")
    attacker.cmd(cmd)
    
def smurf_attack(attacker, target_ip, duration):
    """Simulate Smurf attack (ICMP broadcast)"""
    broadcast = ".".join(target_ip.split(".")[0:3] + ["255"])
    cmd = (f"timeout {duration} hping3 --icmp --flood -V "
          f"-a {target_ip} {broadcast} &> /dev/null &")
    attacker.cmd(cmd)
    
def get_random_ip():
    """Generate a random IP for spoofing"""
    return f"192.168.{random.randint(1,254)}.{random.randint(1,254)}"

def start_normal_traffic(net, target_ip):
    """Generate normal background traffic"""
    clients = [host for host in net.hosts if host.name.startswith('h')]
    
    for client in clients:
        # Simulate HTTP requests at random intervals
        cmd = (f"while true; do curl -s http://{target_ip}/ > /dev/null; "
              f"sleep $(awk 'BEGIN{{print 0.1+rand()*2}}'); done &")
        client.cmd(cmd)

def start_servers(net):
    """Start web servers on server hosts"""
    for server in [net.get('server1'), net.get('server2')]:
        server.cmd("python -m SimpleHTTPServer 80 &> /dev/null &")
        # Install required tools
        server.cmd("apt-get update && apt-get install -y tcpdump &> /dev/null")

def install_attack_tools(net):
    """Install tools needed for attacks"""
    for host in net.hosts:
        if 'attacker' in host.name:
            host.cmd("apt-get update &> /dev/null")
            host.cmd("apt-get install -y hping3 apache2-utils &> /dev/null")

def main():
    parser = argparse.ArgumentParser(description='DDoS Attack Simulator for Mininet')
    parser.add_argument('--attack', type=str, default='syn_flood',
                      choices=['syn_flood', 'udp_flood', 'http_flood', 'smurf'],
                      help='Type of DDoS attack to simulate')
    parser.add_argument('--duration', type=int, default=30,
                      help='Duration of attack in seconds')
    parser.add_argument('--target', type=str, default='server1',
                      choices=['server1', 'server2'],
                      help='Target server')
    args = parser.parse_args()
    
    setLogLevel('info')
    
    # Create topology
    topo = DDoSTestTopo()
    
    # Create Mininet with remote controller
    net = Mininet(topo=topo, controller=RemoteController('c0', ip='127.0.0.1', port=6633),
                link=TCLink)
    
    try:
        net.start()
        
        print("Installing attack tools (this may take a while)...")
        install_attack_tools(net)
        
        print("Starting web servers...")
        start_servers(net)
        
        # Get target IP
        target = net.get(args.target)
        target_ip = target.IP()
        
        print("Starting normal background traffic...")
        start_normal_traffic(net, target_ip)
        
        # Give some time for normal traffic to establish
        time.sleep(5)
        
        # Launch attack in a separate thread so CLI can be used
        attack_thread = threading.Thread(target=launch_attack, 
                                       args=(net, args.attack, target_ip, args.duration))
        attack_thread.daemon = True
        attack_thread.start()
        
        # Start CLI
        CLI(net)
        
        # Clean up
        net.stop()
        
    except Exception as e:
        print(f"Error: {e}")
        net.stop()

if __name__ == '__main__':
    main()
```

Save this as `ddos_simulator.py`.

## 5. Install Required Dependencies

```bash
# Install required packages for attack simulation
sudo apt-get update
sudo apt-get install -y python-sklearn python-numpy python-pandas hping3 apache2-utils tcpdump
```

## 6. Running the Complete Setup

1. **Start the ML-enhanced POX controller**:
   ```bash
   cd ~/pox
   ./pox.py log.level --DEBUG openflow.of_01 ddos_detector --model=ml_model.pkl
   ```

2. **In another terminal, start the Mininet simulation**:
   ```bash
   sudo python ddos_simulator.py --attack=syn_flood --duration=60 --target=server1
   ```

3. **Monitor traffic with Wireshark** (from Mininet CLI):
   ```
   mininet> server1 wireshark &
   ```

4. **Observe attack detection** in the POX controller terminal.

## 7. Creating Your Own ML Model

Instead of using synthetic data, you can build a more accurate model using real network traffic data. Here's a basic workflow:

1. **Collect normal traffic data**:
   ```bash
   # Run Mininet with normal traffic and capture packets
   sudo python ddos_simulator.py
   mininet> server1 tcpdump -i server1-eth0 -w normal_traffic.pcap
   ```

2. **Collect attack traffic data**:
   ```bash
   # Run Mininet with attack traffic and capture packets
   sudo python ddos_simulator.py --attack=syn_flood
   mininet> server1 tcpdump -i server1-eth0 -w attack_traffic.pcap
   ```

3. **Extract features from pcap files using a tool like tshark**:
   ```bash
   tshark -r normal_traffic.pcap -T fields -e ip.src -e ip.dst -e _ws.col.Time -e frame.len > normal_features.csv
   tshark -r attack_traffic.pcap -T fields -e ip.src -e ip.dst -e _ws.col.Time -e frame.len > attack_features.csv
   ```

4. **Process the data and train your model**:
   ```python
   import pandas as pd
   import numpy as np
   from sklearn.ensemble import RandomForestClassifier
   import pickle

   # Process the CSV files to extract the same features as in our detector
   def process_pcap_csv(filename, label):
       # Code to process pcap CSV and extract features
       # ...
       return features, labels

   # Load and process data
   normal_X, normal_y = process_pcap_csv('normal_features.csv', 0)
   attack_X, attack_y = process_pcap_csv('attack_features.csv', 1)
   
   # Combine datasets
   X = np.vstack((normal_X, attack_X))
   y = np.hstack((normal_y, attack_y))
   
   # Train model
   model = RandomForestClassifier(n_estimators=100, random_state=42)
   model.fit(X, y)
   
   # Save model
   with open('real_traffic_model.pkl', 'wb') as f:
       pickle.dump(model, f)
   ```

## 8. Advanced Attack Types to Try

Modify the `ddos_simulator.py` script to include these attack types:

1. **Slowloris Attack**:
   ```python
   def slowloris_attack(attacker, target_ip, duration):
       """Simulate Slowloris attack"""
       cmd = (f"timeout {duration} slowhttptest -c 1000 -H -g -o slowloris "
             f"-i 10 -r 200 -t GET -u http://{target_ip}/ "
             f"-x 24 -p 3 &> /dev/null &")
       attacker.cmd(cmd)
   ```

2. **DNS Amplification**:
   ```python
   def dns_amplification(attacker, target_ip, duration):
       """Simulate DNS amplification attack"""
       dns_server = "8.8.8.8"  # Example DNS server
       cmd = (f"timeout {duration} hping3 --udp -p 53 --flood "
             f"-a {target_ip} -d 60 {dns_server} &> /dev/null &")
       attacker.cmd(cmd)
   ```

3. **ICMP Flood**:
   ```python
   def icmp_flood(attacker, target_ip, duration):
       """Simulate ICMP flood attack"""
       cmd = (f"timeout {duration} hping3 --icmp --flood "
             f"-a {get_random_ip()} {target_ip} &> /dev/null &")
       attacker.cmd(cmd)
   ```

## 9. Additional Features for the ML Model

To improve detection accuracy, consider adding these features:

```python
def get_features(self):
    """Extended feature extraction"""
    # Basic features
    basic_features = super().get_features()
    
    # Calculate entropy of source ports
    if len(self.src_ports) > 1:
        port_counts = Counter(self.src_ports)
        port_probs = [count/len(self.src_ports) for count in port_counts.values()]
        port_entropy = -sum(p * math.log2(p) for p in port_probs)
    else:
        port_entropy = 0
    
    # Calculate ratio of SYN to other flags
    flag_ratio = self.syn_count / max(1, self.total_flags - self.syn_count)
    
    # Calculate proportion of ICMP traffic
    icmp_ratio = self.icmp_count / max(1, self.packet_count)
    
    # Add new features to basic features
    return basic_features + [port_entropy, flag_ratio, icmp_ratio]
```

## 10. Mitigation Strategies in POX

Enhance the `DDoSDefender` class with these mitigation techniques:

```python
def mitigate_attack(self, attack_type, target_ip, attacking_ips):
    """Implement mitigation based on attack type"""
    if attack_type == "syn_flood" or attack_type == "http_flood":
        # Install rate limiting rules
        for attacker_ip in attacking_ips:
            self._install_rate_limit(attacker_ip, target_ip)
    elif attack_type == "udp_flood" or attack_type == "dns_amplification":
        # Block UDP traffic from attackers
        for attacker_ip in attacking_ips:
            self._block_udp_traffic(attacker_ip, target_ip)
    else:
        # Default: block all traffic from attackers
        for attacker_ip in attacking_ips:
            self._block_ip(attacker_ip)

def _install_rate_limit(self, src_ip, dst_ip, rate_limit=100):
    """Install flow rule to rate limit traffic"""
    # OpenFlow doesn't natively support rate limiting
    # This is an alternative approach using short timeouts
    match = of.ofp_match()
    match.dl_type = 0x800  # IPv4
    match.nw_src = src_ip
    match.nw_dst = dst_ip
    
    msg = of.ofp_flow_mod()
    msg.match = match
    msg.idle_timeout = 1  # Very short timeout
    msg.hard_timeout = 2
    msg.priority = 65535  # Highest priority
    msg.actions.append(of.ofp_action_output(port=of.OFPP_NORMAL))
    self.connection.send(msg)
    
    log.info(f"Installed rate limiting for {src_ip} -> {dst_ip}")

def _block_ip(self, ip_address):
    """Block all traffic from an IP address"""
    match = of.ofp_match()
    match.dl_type = 0x800  # IPv4
    match.nw_src = ip_address
    
    msg = of.ofp_flow_mod()
    msg.match = match
    msg.idle_timeout = 30
    msg.hard_timeout = 60
    msg.priority = 65535  # Highest priority
    # No actions means drop
    self.connection.send(msg)
    
    log.info(f"Blocked all traffic from {ip_address}")
```
