from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.link import TCLink, Intf
import time
import threading
import random
import argparse
from Network_architecture import DDosTestNetwork
import traceback
import os
import sys


def get_random_ip():
    return f"10.0.0.{random.randint(1,254)}"  # Use same subnet as mininet default

    
def syn_flood_attack(attacker, target_ip, duration):
    print(f"Starting SYN flood from {attacker.name} to {target_ip}")
    # Use actual attacker IP instead of spoofed IP for OpenFlow visibility
    cmd = f"timeout {duration} hping3 -S -p 80 --faster -c 10000 {target_ip} &"
    print(f"Command: {cmd}")
    result = attacker.cmd(cmd)
    print(f"SYN flood result from {attacker.name}: {result}")


def udp_flood_attack(attacker, target_ip, duration):
    print(f"Starting UDP flood from {attacker.name} to {target_ip}")
    # Use actual attacker IP for OpenFlow visibility
    cmd = f"timeout {duration} hping3 --udp -p 53 --faster -c 5000 {target_ip} &"
    print(f"Command: {cmd}")
    result = attacker.cmd(cmd)
    print(f"UDP flood result from {attacker.name}: {result}")


def http_flood_attack(attacker, target_ip, duration):
    print(f"Starting HTTP flood from {attacker.name} to {target_ip}")
    # Reduced concurrency and requests for better flow visibility
    cmd = f"timeout {duration} ab -n 1000 -c 10 http://{target_ip}/ &"
    print(f"Command: {cmd}")
    result = attacker.cmd(cmd)
    print(f"HTTP flood result from {attacker.name}: {result}")


def icmp_flood_attack(attacker, target_ip, duration):
    print(f"Starting ICMP flood from {attacker.name} to {target_ip}")
    cmd = f"timeout {duration} hping3 --icmp --faster -c 5000 {target_ip} &"
    print(f"Command: {cmd}")
    result = attacker.cmd(cmd)
    print(f"ICMP flood result from {attacker.name}: {result}")

    
def start_normal_traffic(net, target_ip):
    """Generate normal background traffic"""
    print(f"Starting normal traffic to {target_ip}")
    clients = [host for host in net.hosts if host.name.startswith('h')]
    
    for i, client in enumerate(clients):
        # Stagger the requests to create varied traffic patterns
        delay = i * 2
        cmd = f"(sleep {delay}; while true; do curl -s --connect-timeout 2 http://{target_ip}/ > /dev/null 2>&1; sleep $(awk 'BEGIN{{print 1+rand()*3}}'); done) &"
        print(f"Starting normal traffic from {client.name}")
        client.cmd(cmd)
        
        # Also add some ping traffic for ICMP flows
        ping_cmd = f"(sleep {delay + 1}; while true; do ping -c 1 -W 1 {target_ip} > /dev/null 2>&1; sleep 5; done) &"
        client.cmd(ping_cmd)


def start_servers(net):
    """Start HTTP servers on server nodes"""
    servers = [host for host in net.hosts if 'server' in host.name.lower()]
    print(f"Starting servers on: {[s.name for s in servers]}")
    
    for server in servers:
        # Kill any existing servers
        server.cmd("pkill -f 'python.*SimpleHTTPServer'")
        server.cmd("pkill -f 'python.*http.server'")
        
        # Start HTTP server
        server.cmd("cd /tmp && python -m SimpleHTTPServer 80 > /tmp/server.log 2>&1 &")
        print(f"Started HTTP server on {server.name} ({server.IP()})")
        
        # Test if server is responding
        time.sleep(1)
        result = server.cmd("netstat -ln | grep :80")
        if result:
            print(f"Server {server.name} is listening on port 80")
        else:
            print(f"WARNING: Server {server.name} may not be listening properly")


def install_attack_tools(net):
    """Install required tools on attacker nodes"""
    attackers = [host for host in net.hosts if 'attacker' in host.name.lower()]
    print(f"Installing tools on attackers: {[a.name for a in attackers]}")
    
    for attacker in attackers:
        print(f"Installing tools on {attacker.name}...")
    
        result = attacker.cmd("apt-get install -y hping3 apache2-utils curl > /dev/null 2>&1")
        # Verify installation
        hping_check = attacker.cmd("which hping3")
        ab_check = attacker.cmd("which ab")
        if hping_check.strip() and ab_check.strip():
            print(f"Tools installed successfully on {attacker.name}")
        else:
            print(f"WARNING: Tool installation may have failed on {attacker.name}")


def add_phone_to_network(net, interface, ip_address, switch_name='s1'):
    """
    Add phone interface to Mininet network
    FIXED VERSION - keeps existing IP scheme and properly integrates phone
    """
    print(f"\n{'='*60}")
    print(f"Adding phone to network on {switch_name}")
    print(f"Phone IP: {ip_address}, Interface: {interface}")
    print(f"{'='*60}\n")
    
    switch = net.get(switch_name)
    if not switch:
        print(f"ERROR: Switch {switch_name} not found!")
        return False

    # Step 1: Bring interface up and flush any existing IPs
    print(f"Step 1: Preparing interface {interface}...")
    os.system(f"ip link set {interface} down")
    time.sleep(0.5)
    os.system(f"ip addr flush dev {interface}")
    os.system(f"ip link set {interface} up")
    time.sleep(1)
    
    # Step 2: Attach phone interface to OVS switch
    try:
        print(f"Step 2: Attaching {interface} to {switch.name}...")
        # Use ovs-vsctl to add port (more reliable than Intf for physical interfaces)
        cmd = f"ovs-vsctl add-port {switch.name} {interface}"
        result = os.system(cmd)
        if result != 0:
            print(f"ERROR: Failed to add port {interface} to {switch.name}")
            return False
        print(f"Successfully attached {interface} to {switch.name}")
        
        # Verify the port was added
        ports = os.popen(f"ovs-vsctl list-ports {switch.name}").read()
        if interface in ports:
            print(f"✓ Verified: {interface} is now a port on {switch.name}")
        else:
            print(f"✗ Warning: {interface} not found in switch ports")
            
    except Exception as e:
        print(f"ERROR: Failed to attach interface: {e}")
        traceback.print_exc()
        return False

    # Step 3: Configure OVS switch to operate in normal L2 mode
    print(f"Step 3: Configuring switch {switch.name}...")
    os.system(f"ovs-vsctl set Bridge {switch.name} stp_enable=false")
    os.system(f"ovs-ofctl add-flow {switch.name} priority=0,actions=normal")
    
    # Step 4: Ensure all Mininet hosts are on the same subnet
    print(f"Step 4: Verifying network configuration...")
    phone_subnet = '.'.join(ip_address.split('.')[:3])
    print(f"Phone subnet: {phone_subnet}.0/24")
    
    # Check if hosts are already in correct subnet (they should be from topology)
    for host in net.hosts:
        host_ip = host.IP()
        host_subnet = '.'.join(host_ip.split('.')[:3])
        if host_subnet != phone_subnet:
            print(f"WARNING: {host.name} is in wrong subnet: {host_ip}")
            print(f"  This might cause connectivity issues!")
        else:
            print(f"✓ {host.name}: {host_ip} (correct subnet)")

    # Step 5: Disable any firewall rules that might block traffic
    print(f"Step 5: Configuring firewall rules...")
    os.system("iptables -P FORWARD ACCEPT")
    os.system(f"iptables -A FORWARD -i {interface} -j ACCEPT")
    os.system(f"iptables -A FORWARD -o {interface} -j ACCEPT")
    
    # Step 6: Send gratuitous ARP from hosts to discover phone
    print(f"Step 6: Refreshing ARP tables...")
    time.sleep(2)
    
    # Ping phone from multiple hosts to populate ARP tables
    test_hosts = ['h2', 'h3', 'attacker1']
    for host_name in test_hosts:
        host = net.get(host_name)
        if host:
            print(f"Sending ARP request from {host_name} to phone...")
            # Use arping if available, otherwise ping
            arping_result = host.cmd(f"arping -c 2 -I {host.name}-eth0 {ip_address} 2>&1")
            if "Unicast reply" in arping_result or "reply from" in arping_result:
                print(f"✓ {host_name} can reach phone via ARP")
            else:
                # Try regular ping as fallback
                ping_result = host.cmd(f'ping -c 2 -W 2 {ip_address}')
                if 'bytes from' in ping_result or '0% packet loss' in ping_result:
                    print(f"✓ {host_name} can ping phone")
                else:
                    print(f"✗ {host_name} cannot reach phone yet")

    # Step 7: Final connectivity test
    print(f"\nStep 7: Final connectivity test...")
    test_host = net.get('h2')
    if test_host:
        print(f"Testing connectivity from h2 ({test_host.IP()}) to phone ({ip_address})...")
        ping_result = test_host.cmd(f'ping -c 4 -W 3 {ip_address}')
        print(f"\nPing result:\n{ping_result}")
        
        if 'bytes from' in ping_result and '0% packet loss' in ping_result:
            print(f"\n✓✓✓ SUCCESS: Phone {ip_address} is reachable from Mininet network! ✓✓✓\n")
            return True
        else:
            print(f"\n✗ Phone is not yet reachable. Troubleshooting info:")
            print(f"\n1. Check phone ARP table on h2:")
            print(test_host.cmd(f"arp -n | grep {ip_address}"))
            print(f"\n2. Check OVS flows on {switch.name}:")
            os.system(f"ovs-ofctl dump-flows {switch.name} | head -20")
            print(f"\n3. Check if phone interface is actually up:")
            os.system(f"ip link show {interface}")
            return False
    
    return False


def clean_up_iptables(interface, switch_name='s1'):
    """Clean up iptables rules and OVS ports"""
    print("Cleaning up network configuration...")
    
    # Remove iptables rules
    os.system(f'iptables -D FORWARD -i {interface} -j ACCEPT 2>/dev/null')
    os.system(f'iptables -D FORWARD -o {interface} -j ACCEPT 2>/dev/null')
    
    # Remove interface from OVS switch
    os.system(f'ovs-vsctl del-port {switch_name} {interface} 2>/dev/null')
    print("Cleanup complete")

    
def simulate_attack(interface, ip_address):
    """
    Main function to simulate DDoS attack
    
    Args:
        interface: Phone interface name
        ip_address: Phone IP address
    """
    setLogLevel('info')
    
    print(f"\n{'='*60}")
    print(f"=== DDoS Simulation Configuration ===")
    print(f"{'='*60}")
    print(f"Phone Interface: {interface}")
    print(f"Phone IP: {ip_address}")
    print(f"Controller: 127.0.0.1:6633")
    print(f"{'='*60}\n")
    
    topo = DDosTestNetwork()
    net = Mininet(topo=topo, 
                  controller=RemoteController("c0", ip='127.0.0.1', port=6633), 
                  link=TCLink,
                  autoSetMacs=True,
                  autoStaticArp=False)  # Changed to False to allow dynamic ARP
    try:
        print("Starting network...")
        net.start()
        
        # Wait for network to stabilize
        print("Waiting for network to stabilize...")
        time.sleep(3)
        
        # Add phone AFTER network has started
        print("\nIntegrating phone into network...")
        if not add_phone_to_network(net, interface, ip_address, switch_name='s1'):
            print("\nWARNING: Phone integration had issues, but continuing...")
            print("You may need to manually troubleshoot connectivity\n")
        
        print("\nInstalling attack tools...")
        install_attack_tools(net)
        
        print("\nStarting servers...")
        start_servers(net)
        
        print("\n" + "=" * 60)
        print("Network is ready!")
        print("=" * 60)
        print("\nUseful commands:")
        print(f"  Test phone:    h2 ping -c 3 {ip_address}")
        print(f"  HTTP test:     h2 curl http://{ip_address}:8080")
        print(f"  SYN flood:     attacker1 hping3 -S -p 8080 --faster {ip_address} &")
        print(f"  HTTP flood:    attacker1 ab -n 10000 -c 100 http://{ip_address}:8080/ &")
        print(f"  Monitor:       s1 tcpdump -i any host {ip_address}")
        print(f"  Check ARP:     h2 arp -n")
        print(f"  OVS flows:     sh ovs-ofctl dump-flows s1")
        print(f"  Stop attacks:  attacker1 pkill hping3")
        print("=" * 60 + "\n")
        
        # Start CLI for interactive use
        CLI(net)
        
    except Exception as e:
        print(f"\nError occurred: {e}")
        traceback.print_exc()
    finally:
        print("\nStopping network...")
        net.stop()
        clean_up_iptables(interface, 's1')
        print("Cleanup complete")


if __name__ == '__main__':
    if len(sys.argv) != 3:
        print("Usage: sudo python DDosSimulator.py <interface> <phone_ip>")
        print("Example: sudo python DDosSimulator.py enx020c00543c34 192.168.42.202")
        sys.exit(1)
    
    interface = sys.argv[1]
    ip_address = sys.argv[2]
    
    # Verify interface exists
    result = os.popen(f'ip link show {interface}').read()
    if interface not in result:
        print(f"ERROR: Interface {interface} not found!")
        print("Available interfaces:")
        os.system('ip link show')
        sys.exit(1)
    
    simulate_attack(interface, ip_address)
