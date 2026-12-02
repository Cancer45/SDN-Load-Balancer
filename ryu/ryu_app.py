from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet
from ryu.lib.packet import ethernet
from ryu.lib.packet import arp

vIP = "10.0.0.100"
vMAC = "00:00:00:00:00:fe"

CATCH_ALL = 0
VIP = 1
VMAC = 2
VIP_ARP = 3

ETH_LEN = 6
IPV4_LEN = 4

class SwitchingHub(app_manager.RyuApp):
    def __init__(self, *args, **kwargs):
        super(SwitchingHub, self).__init__(*args, **kwargs)
        self.srv_macs = [ "00:00:00:00:00:01",  "00:00:00:00:00:02",  "00:00:00:00:00:03",  "00:00:00:00:00:04" ]
        self.srv_ips = [ "10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14" ]
        self.srv_count = len(srv_macs)

        self.srv_ports = {}
        self.ports_resolved = False

        self.connections = {}
        self.conn_count = 0

    def get_pkt_info(pkt):
        eth = pkt.get_protocol(ethernet.ethernet)
        arp = pkt.get_protocol(arp.arp)
        ip = pkt.get_protocol(ipv4.ipv4)

        if arp:
            return (eth.src, arp.src_ip, eth.dst, arp.dst_ip) 
        else:
            return (eth.src, ip.src, eth.dst, ip.dst)

    def add_flow(datapath, match, priority, actions):
        ofproto = datapath.ofproto
        ofproto_parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                             actions)]

        mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                match=match, instructions=inst)
        datapath.send_msg(mod)

    def write_srv_client_flows(connection):
        c_pkt_actions = [parser.OFPActionOutput(connection[srv_port])]
        srv_pkt_actions = [parser.OFPActionOutput(connection[c_port])]

        c_match = parser.OFPMatch(in_port=connection[c_port], 
                                  eth_dst=connection[srv_mac])

        srv_match = parser.OFPMatch(in_port=connection[srv_port], 
                                  eth_dst=connection[c_mac])

        self.add_flow(datapath, 100, c_match, c_pkt_actions)
        self.add_flow(datapath, 100, srv_match, srv_pkt_actions)

    def add_connection(self, c_port, c_mac, c_ip):
        srv_index = self.conn_count % self.srv_count

        srv_mac = srv_macs[srv_index]
        srv_port = srv_ports.get(srv_mac)
        srv_ip = srv_ips[srv_index]

        connections[c_mac] = { 
                                conn_id: self.conn_count, 
                                c_port: c_port,
                                c_mac: c_mac,
                                c_ip: c_ip,
                                srv_port: srv_port,
                                srv_mac: srv_macs[srv_index],
                                srv_ip: srv_ips[srv_index],
                                fin_seen: False
                             }
        conn_count+=1
        return connections[c_mac]

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match_all = parser.OFPMatch()
        match_vIP = parser.OFPMatch(ipv4_dst=vIP)
        match_vMAC = parser.OFPMatch(eth_dst=vMAC)
        match_vIP_ARP = parser.OFPMatch(arp_op=ARP_REQUEST, arp_tpa=vIP)

        actions = [parser.ActionOutput(ofproto.OFPP_CONTROLLER,
                                       ofproto.OFPCML_NO_BUFFER)]

        
        self.add_flow(datapath, match_all, 0, actions, cookie=CATCH_ALL)
        self.add_flow(datapath, match_vIP, 10, actions, cookie=VIP)
        self.add_flow(datapath, match_vMAC, 10, actions, cookie=VMAC)
        self.add_flow(datapath, match_vIP_ARP, 10, actions, cookie=VIP_ARP)

    #PACKET-IN scenarios:
        #client ARP for Virtual IP:
            #reply with VMAC
        #client packet to VIP/VMAC:
            #if no connection:
                #create new connection
                #assign server
            #if srv port: write flows, out=srv_port
            #Packet-Out
        #srv packet to client(no flow):
            #record client
            
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        dpid = datapath.id
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        src_mac, src_ip, dst_mac, dst_ip = get_pkt_info(pkt)

        #client to VIP or VMAC
        if msg.cookie == VIP or msg.cookie == VMAC:
            connection = connections.get(src_mac)
            if connection is None:
                connection = add_connection(in_port, src_mac, 
                                            src_ip)
            
            srv_port = srv_ports.get(src_mac)
            if srv_port is None:
                out_port = ofproto.OFPP_FLOOD
            else:
                out_port = srv_port
                write_srv_client_flows(connection)

            actions = [parser.OFPActionOutput(out_port)]
            out_data = msg.data

        #client ARP for Virtual IP
        elif msg.cookie == VIP_ARP:
            pkt = packet.Packet(msg.data)
            arp_pkt = pkt.get_protocol(arp.arp)
            src_ip = arp_pkt.src_ip
            dst_ip = arp_pkt.dst_ip

            ethernet_reply = ethernet.ethernet(dst=src_mac,
                                  src=VMAC,
                                  ethertype=ether.ETH_TYPE_ARP)

            arp_reply = arp.arp(hwtype=arp.ARP_HW_TYPE_ETHERNET, proto=ETH_TYPE_IP,
                                hlen=ETH_LEN, plen=IPV4_LEN, opcode=arp.ARP_REPLY,
                                src_mac=VMAC, src_ip=dst_ip,
                                dst_mac=src_mac, dst_ip=src_ip)

            reply = packet.Packet()
            reply.add_protocol(ethernet_reply)
            reply.add_protocol(arp_reply)
            reply.serialize()

            actions = [parser.OFPActionOutput(in_port)]
            out_data = reply.data

        elif src_mac in self.srv_macs:
            srv_ports[src_mac] = in_port
            self.connections[dst_mac][srv_port] = in_port
            connection = self.connections[dst_mac][in_port]
            write_srv_client_flows(connection)

            c_port = connection[c_port]
            actions = [parser.OFPActionOutput(c_port)]
            out_data = msg.data

        else: return
        out = parser.OFPPacketOut(datapath=datapath,
                                  buffer_id=ofproto.OFP_NO_BUFFER,
                                  in_port=in_port, actions=actions,
                                  data=out_data)
        datapath.send_msg(out)
