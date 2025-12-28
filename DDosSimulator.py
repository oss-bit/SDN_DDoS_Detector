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

def simulate_attack():
        
    topo = DDosTestNetwork()
    net = Mininet(topo=topo, 
                  controller=RemoteController("c0", ip='127.0.0.1', port=6633), 
                  link=TCLink,
                  autoSetMacs=True,
                  autoStaticArp=True)
    try:
        print("Starting network...")
        net.start()
        print("\nInstalling attack tools...")
        install_attack_tools(net)
        
        print("\nStarting servers...")
        start_servers(net)
        
        print("\n" + "=" * 60)
        print("Network is ready!")
        print("=" * 60)
        print("\nUseful commands:")
        print("  Test phone:    h2 ping -c 3 {ip_address}")
        print("  HTTP test:     h2 curl http://{ip_address}:8080")
        print("  SYN flood:     attacker1 hping3 -S -p 8080 --faster {ip_address} &")
        print("  HTTP flood:    attacker1 ab -n 10000 -c 100 http://{ip_address}:8080/ &")
        print("  Monitor:       s1 tcpdump -i any host {ip_address}")
        print("  Stop attacks:  attacker1 pkill hping3")
        print("=" * 60 + "\n")
        
        # Start CLI for interactive use
        CLI(net)
        
    except Exception as e:
        print(f"\nError occurred: {e}")
        traceback.print_exc()
    finally:
        print("\nStopping network...")
        net.stop()


if __name__ == '__main__': 
    simulate_attack()
