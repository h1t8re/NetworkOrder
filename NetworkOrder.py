import subprocess
from scan_for_hosts import *
from scapy.all import ARP, Ether, srp

def runcommand(command=[], input_data=b'', timeout="5"):
	try:
		proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
		std_out, std_err = proc.communicate(input=b''+input_data)
	except FileNotFoundError:
		print("Error running command")
	proc.kill()
	return std_out, std_err

def send_arp_packet(target_ip, interface=None):
	arp_request = ARP(pdst=target_ip)
	broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
	packet = broadcast / arp_request
	answered, unanswered = srp(packet, timeout=2, iface=interface, verbose=False)
	for sent, received in answered:
		return received.hwsrc

def get_interface_info(interface):
	host_info = []
	std_out, std_err = runcommand(["ip", "addr", "show", interface])
	for line in std_out.split(b'\n'):
		line = line.strip()
		words = line.split(b' ')
		if b'link/ether' in line:
			host_info.append({'link/ether': words[1]})
		elif b'inet' and b'.' in line:
			host_info.append({'inet': words[1].split(b'/')[0]})
	return host_info

def remove_FAILED_from_arp_cache():
	std_out, std_err = runcommand(["ip","neigh"])
	arp_entries = std_out.split(b'\n')
	for arp_entry in arp_entries:
		if b'FAILED' in arp_entry:
			arp_entry = arp_entry.split(b' ')
			std_out, std_err = runcommand(["ip", "neigh", "del", arp_entry[0].decode("utf-8"), arp_entry[1].decode("utf-8"), arp_entry[2].decode("utf-8")])

def resolve_duplication(up_host, up_hosts, iface):
	for (x,y) in up_hosts:
		if up_host[1] == y:
			print("Resolving duplication of "+y, end="\n")
			print("\t between " + x + " and "+up_host[0], end='\n\n')
			hwsrc  = send_arp_packet(up_host[0], iface)
			hwsrc1 = send_arp_packet(x, iface)
			runcommand(["ip", "neigh", "del", up_host[0]])
			runcommand(["ip", "neigh", "del", x])
			runcommand(["ip", "neigh", "add", up_host[0], "lladdr", hwsrc])
			runcommand(["ip", "neigh", "add", x, "lladdr", hwsrc1])

def network_order():
	print("Running Network Order ..")
	up_hosts = []
	interfaces = socket.if_nameindex()
	interface = interfaces[2][1]
	interface_info = get_interface_info(interface)
	network_ip = interface_info[1].get("inet")
	for up_host in scan_for_hosts(network_ip.decode('utf-8'), interface):
		remove_FAILED_from_arp_cache()
		if up_host[1] not in [y for (x,y) in up_hosts]:
			up_hosts.append(up_host)
		else:
			resolve_duplication(up_host, up_hosts, interface)
	return up_hosts

def main():
	while True:
		#try:
		hosts = network_order()
		#except:
		#	continue
if __name__ == "__main__":
	main()
