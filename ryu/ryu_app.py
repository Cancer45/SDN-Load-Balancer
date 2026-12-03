from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.ofproto import ether
from ryu.lib.packet import ethernet, arp, ipv4, packet

vIP = "10.0.0.100"
vMAC = "00:00:00:00:00:fe"

CATCH_ALL_CKE = 1
VIP_CKE = 2
VMAC_CKE = 3
VIP_ARP_CKE = 4

ETH_LEN = 6
IPV4_LEN = 4

#FIN = 1
#FINACK = 17
#RST = 4
#RSTACK = 20

class LoadBalancer(app_manager.RyuApp):
    def __init__(self, *args, **kwargs):
        super(LoadBalancer, self).__init__(*args, **kwargs)
        self.srv_macs = [ "02:00:00:00:00:01",  "02:00:00:00:00:02",
                         "02:00:00:00:00:03",  "02:00:00:00:00:04" ]
        self.srv_ips = [ "10.0.0.11", "10.0.0.12",
                        "10.0.0.13", "10.0.0.14" ]
        self.srv_count = len(srv_macs)

        self.srv_ports = {}

        self.connections = {}
        self.conn_count = 0

    def _get_pkt_info(pkt):
        eth_pkt = pkt.get_protocol(ethernet.ethernet)
        arp_pkt = pkt.get_protocol(arp.arp)
        ip_pkt = pkt.get_protocol(ipv4.ipv4)

        if arp_pkt:
            return (eth_pkt.src, arp_pkt.src_ip,
                    eth_pkt.dst, arp_pkt.dst_ip) 
        else:
            return (eth_pkt.src, ip_pkt.src,
                    eth_pkt.dst, ip_pkt.dst)

    def _arp_exchange(src_mac=vMAC, src_ip=vIP, dst_mac, dst_ip, req=False):
        ethernet_arp = ethernet.ethernet(dst=dst_mac,
                              src=src_mac,
                              ethertype=ether.ETH_TYPE_ARP)

        if req:
            opcode = arp.ARP_REQUEST
        else:
            opcode = arp.ARP_REPLY

        arp_pkt = arp.arp(hwtype=arp.ARP_HW_TYPE_ETHERNET, proto=ether.ETH_TYPE_IP,
                            hlen=ETH_LEN, plen=IPV4_LEN, opcode=opcode,
                            src_mac=vMAC, src_ip=dst_ip,
                            dst_mac=src_mac, dst_ip=src_ip)

        pkt = packet.Packet()
        pkt.add_protocol(ethernet_reply)
        pkt.add_protocol(arp_reply)
        pkt.serialize()

    def _add_flow(datapath, match, priority, actions, cookie=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                             actions)]

        mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                match=match, instructions=inst, cookie=cookie)
        datapath.send_msg(mod)

    def _write_srv_client_flows(self, datapath, connection):
        parser = datapath.ofproto_parser

        c_match = parser.OFPMatch(in_port=connection[c_port], 
                                  eth_dst=connection[vMAC])

        srv_match = parser.OFPMatch(in_port=connection["srv_port"], 
                                  eth_dst=connection["c_mac"])

        c_pkt_actions = [parser.OFPActionOutput(connection["srv_port"]),
                         parser.OFPActionSetField(eth_dst=connection["srv_mac"],
                                                  ipv4_dst=connection["srv_ip"])]

        srv_pkt_actions = [parser.OFPActionOutput(connection["c_port"]),
                           parser.OFPActionSetField(eth_dst=connection["c_mac"],
                                                    ipv4_dst=connection["c_ip"])]

        self.self._add_flow(datapath, c_match, 100, c_pkt_actions,
                            cookie=conn_id)
        self.self._add_flow(datapath, srv_match, 100, srv_pkt_actions,
                            cookie=conn_id)

    def _add_connection(self, c_port, c_mac, c_ip):
        srv_index = self.conn_count % self.srv_count

        srv_mac = self.srv_macs[srv_index]
        srv_port = self.srv_ports.get(connection["srv_mac"])
        srv_ip = self.srv_ips[srv_index]

        self.connections[c_mac] = { 
                                "conn_id": self.conn_count, 
                                "c_port": c_port,
                                "c_mac": c_mac,
                                "c_ip": c_ip,
                                "srv_port": srv_port,
                                "srv_mac": srv_mac,
                                "srv_ip": srv_ip,
                                #"fin_seen": False
                             }
        self.conn_count+=1
        return self.connections[c_mac]

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match_all = parser.OFPMatch()
        match_vIP = parser.OFPMatch(ipv4_dst=vIP, eth_dst=vIP)
        match_vMAC = parser.OFPMatch(eth_dst=vMAC)
        match_vIP_ARP = parser.OFPMatch(arp_op=arp.ARP_REQUEST, arp_tpa=vIP)

        #match_FIN = parser.OFPMatch(tcp_flags=FIN)
        #match_FINACK = parser.OFPMatch(tcp_flags=FINACK)
        #match_RST = parser.OFPMatch(tcp_flags=RST)
        #match_RSTACK = parser.OFPMatch(tcp_flags=RSTACK)

        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                       ofproto.OFPCML_NO_BUFFER)]

        self.self._add_flow(datapath, match_all, 0, actions, cookie=CATCH_ALL_CKE)
        self.self._add_flow(datapath, match_vIP, 10, actions, cookie=VIP_CKE)
        self.self._add_flow(datapath, match_vMAC, 10, actions, cookie=VMAC_CKE)
        self.self._add_flow(datapath, match_vIP_ARP, 10, actions, cookie=VIP_ARP_CKE)

        #self.self._add_flow(datapath, match_FIN, 10, actions, cookie=FIN)
        #self.self._add_flow(datapath, match_FINACK, 10, actions, cookie=FINACK)
        #self.self._add_flow(datapath, match_RST, 10, actions, cookie=RST)
        #self.self._add_flow(datapath, match_RSTACK, 10, actions, cookie=RSTACK)

        log_msg = "SWITCH-FEATURES HANDLER: ADDED DEFAULT FLOWS"
        self.logger.info(log_msg)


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
            #record srv port
            #add flows
            
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        dpid = datapath.id
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        src_mac, src_ip, dst_mac, dst_ip = self._get_pkt_info(pkt)

        log_msg = "PACKET-IN: PKT from: (%s, %s)"
        self.logger.info(log_msg, src_mac, src_ip)

        #client to VIP or VMAC
        if msg.cookie == VIP_CKE or msg.cookie == VMAC_CKE:
            log_msg = "--> PKT for VIP/VMAC"
            self.logger.info(log_msg)

            connection = self.connections.get(src_mac)
            if connection is None:
                connection = self._add_connection(in_port, src_mac, 
                                            src_ip)
                log_msg = "--> NEW CONNECTION from: (%s, %s)"
                self.logger.info(log_msg, src_mac, src_ip)
            
            srv_port = self.srv_ports.get(connection["srv_mac"])
            if srv_port is None:
                out_port = ofproto.OFPP_FLOOD

                log_msg = "--> NO SRV PORT for: (%s, %s) -> FLOODING"
                self.logger.info(log_msg, src_mac, src_ip)
            else:
                out_port = srv_port
                self._write_srv_client_flows(datapath, connection)

                log_msg = "--> YES SRV PORT for: (%s, %s) -> WRITING FLOWS"
                self.logger.info(log_msg, src_mac, src_ip)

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

            log_msg = "--> PKT for VIP/VMAC (%s, %s) OUT to SRV"
            self.logger.info(log_msg, src_mac, src_ip)

        #client ARP for Virtual IP
        elif msg.cookie == VIP_ARP_CKE:
            if src_ip in self.srv_ips: return
            log_msg = "--> ARP(VIP) PKT from (%s, %s)"
            self.logger.info(log_msg, src_mac, src_ip)

            ethernet_reply = ethernet.ethernet(dst=src_mac,
                                  src=vMAC,
                                  ethertype=ether.ETH_TYPE_ARP)

            arp_reply = arp.arp(hwtype=arp.ARP_HW_TYPE_ETHERNET, proto=ether.ETH_TYPE_IP,
                                hlen=ETH_LEN, plen=IPV4_LEN, opcode=arp.ARP_REPLY,
                                src_mac=vMAC, src_ip=dst_ip,
                                dst_mac=src_mac, dst_ip=src_ip)

            reply = packet.Packet()
            reply.add_protocol(ethernet_reply)
            reply.add_protocol(arp_reply)
            reply.serialize()

            actions = [parser.OFPActionOutput(in_port)]
            out_data = reply.data

            log_msg = "--> ARP reply OUT to (%s, %s)"
            self.logger.info(log_msg, src_mac, src_ip)

        else: return
        out = parser.OFPPacketOut(datapath=datapath,
                                  buffer_id=ofproto.OFP_NO_BUFFER,
                                  in_port=in_port, actions=actions,
                                  data=out_data)
        datapath.send_msg(out)
