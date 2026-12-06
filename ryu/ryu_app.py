from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from os_ken.controller.handler import set_ev_cls
from os_ken.ofproto import ofproto_v1_3
from os_ken.ofproto import ether, inet
from os_ken.lib.packet import ethernet, arp, ipv4, tcp, packet

vIP = "10.0.0.100"
vMAC = "00:00:00:00:00:fe"

CATCH_ALL_CKE = 1
VIP_CKE = 2
VMAC_CKE = 3
VIP_ARP_CKE = 4

ETH_LEN = 6
IPV4_LEN = 4

# TCP flag bits
FIN = 0x01
SYN = 0x02
RST = 0x04
ACK = 0x10

COOKIE_MASK = 0xffffffffffffffff

class LoadBalancer(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(LoadBalancer, self).__init__(*args, **kwargs)
        self.srv_macs = [ "02:00:00:00:00:01",  "02:00:00:00:00:02",
                         "02:00:00:00:00:03",  "02:00:00:00:00:04" ]
        self.srv_ips = [ "10.0.0.11", "10.0.0.12",
                        "10.0.0.13", "10.0.0.14" ]
        self.srv_count = len(self.srv_macs)

        self.srv_ports = {}

        # key: (c_mac, c_ip, c_tport, s_tport); ports are 0 for non-TCP
        self.connections = {}
        # closed connections, kept to deliver the last ACK / retransmits
        self.closed = {}
        self.conn_count = 0
        # servers whose switch port went down (removed from round robin)
        self.down_macs = set()

    def _get_pkt_info(self, pkt):
        eth_pkt = pkt.get_protocol(ethernet.ethernet)
        arp_pkt = pkt.get_protocol(arp.arp)
        ip_pkt = pkt.get_protocol(ipv4.ipv4)

        ethertype = eth_pkt.ethertype

        if arp_pkt:
            return (eth_pkt.src, arp_pkt.src_ip,
                    eth_pkt.dst, arp_pkt.dst_ip, ethertype)
        elif ip_pkt:
            return (eth_pkt.src, ip_pkt.src,
                    eth_pkt.dst, ip_pkt.dst, ethertype)
        else:
            # neither ARP nor IPv4 (LLDP, IPv6, ...)
            return (eth_pkt.src, None, eth_pkt.dst, None, ethertype)

    def _arp_exchange(self, dst_mac, dst_ip, src_mac=vMAC, src_ip=vIP,
                      req=False):
        if req:
            opcode = arp.ARP_REQUEST
            eth_dst = "ff:ff:ff:ff:ff:ff"
            arp_dst_mac = "00:00:00:00:00:00"
        else:
            opcode = arp.ARP_REPLY
            eth_dst = dst_mac
            arp_dst_mac = dst_mac

        ethernet_arp = ethernet.ethernet(dst=eth_dst,
                              src=src_mac,
                              ethertype=ether.ETH_TYPE_ARP)

        arp_pkt = arp.arp(hwtype=arp.ARP_HW_TYPE_ETHERNET, proto=ether.ETH_TYPE_IP,
                            hlen=ETH_LEN, plen=IPV4_LEN, opcode=opcode,
                            src_mac=src_mac, src_ip=src_ip,
                            dst_mac=arp_dst_mac, dst_ip=dst_ip)

        pkt = packet.Packet()
        pkt.add_protocol(ethernet_arp)
        pkt.add_protocol(arp_pkt)
        pkt.serialize()
        return pkt

    def _packet_out(self, datapath, in_port, actions, data):
        parser = datapath.ofproto_parser
        out = parser.OFPPacketOut(datapath=datapath,
                                  buffer_id=datapath.ofproto.OFP_NO_BUFFER,
                                  in_port=in_port, actions=actions,
                                  data=data)
        datapath.send_msg(out)

    # broadcast an ARP request to find a server's port
    def _send_arp_req(self, datapath, srv_ip):
        ofproto = datapath.ofproto
        arp_req = self._arp_exchange(None, srv_ip, vMAC, vIP, True)
        actions = [datapath.ofproto_parser.OFPActionOutput(ofproto.OFPP_FLOOD)]
        self._packet_out(datapath, ofproto.OFPP_CONTROLLER, actions,
                         arp_req.data)

    def _add_flow(self, datapath, match, actions, priority=0,
                  cookie=0, i_time=0, table_id=0, goto=0, apply_later=False):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # goto must point to a later table
        if goto and goto <= table_id: return -1

        if apply_later:
            action_app = ofproto.OFPIT_WRITE_ACTIONS
        else:
            action_app = ofproto.OFPIT_APPLY_ACTIONS

        inst = [parser.OFPInstructionActions(action_app, actions)]
        if goto:
            inst.append(parser.OFPInstructionGotoTable(table_id=goto))

        mod = parser.OFPFlowMod(datapath=datapath, cookie=cookie,
                                table_id=table_id,
                                idle_timeout=i_time, priority=priority,
                                match=match, instructions=inst)

        datapath.send_msg(mod)

    # cookie=0 deletes every flow covered by match
    def _remove_flow(self, datapath, match, cookie=0, table_id=None):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        if table_id is None:
            table_id = ofproto.OFPTT_ALL

        mod = parser.OFPFlowMod(
            datapath=datapath,
            cookie=cookie,
            cookie_mask=COOKIE_MASK if cookie else 0,
            table_id=table_id,
            command=ofproto.OFPFC_DELETE,
            out_port=ofproto.OFPP_ANY,
            out_group=ofproto.OFPG_ANY,
            match=match,
        )
        datapath.send_msg(mod)

    # header rewrites, client -> server
    def _to_srv_actions(self, parser, connection):
        return [parser.OFPActionSetField(eth_dst=connection["srv_mac"]),
                parser.OFPActionSetField(ipv4_dst=connection["srv_ip"]),
                parser.OFPActionOutput(connection["srv_port"])]

    # header rewrites, server -> client (hide the real server)
    def _to_client_actions(self, parser, connection):
        return [parser.OFPActionSetField(eth_src=vMAC),
                parser.OFPActionSetField(ipv4_src=vIP),
                parser.OFPActionOutput(connection["c_port"])]

    def _write_srv_client_flows(self, datapath, connection):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        cookie = connection["cookie"]

        c_fields = dict(in_port=connection["c_port"],
                        eth_type=ether.ETH_TYPE_IP,
                        eth_src=connection["c_mac"], eth_dst=vMAC,
                        ip_proto=inet.IPPROTO_TCP,
                        ipv4_src=connection["c_ip"], ipv4_dst=vIP,
                        tcp_src=connection["c_tport"],
                        tcp_dst=connection["s_tport"])

        srv_fields = dict(in_port=connection["srv_port"],
                          eth_type=ether.ETH_TYPE_IP,
                          eth_src=connection["srv_mac"],
                          eth_dst=connection["c_mac"],
                          ip_proto=inet.IPPROTO_TCP,
                          ipv4_src=connection["srv_ip"],
                          ipv4_dst=connection["c_ip"],
                          tcp_src=connection["s_tport"],
                          tcp_dst=connection["c_tport"])

        ctrl_actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                               ofproto.OFPCML_NO_BUFFER)]

        # table 1: copy FIN/RST to the controller. Installed before the
        # table 0 flows. The packet is still forwarded by its action set.
        for fields in (c_fields, srv_fields):
            # (value, mask): match the bit whatever other flags are set
            FIN_match = parser.OFPMatch(tcp_flags=(FIN, FIN), **fields)
            RST_match = parser.OFPMatch(tcp_flags=(RST, RST), **fields)

            self._add_flow(datapath, FIN_match, ctrl_actions,
                           100, cookie, table_id=1)
            self._add_flow(datapath, RST_match, ctrl_actions,
                           101, cookie, table_id=1)

        # table 0: rewrite + forward (runs after table 1)
        self._add_flow(datapath, parser.OFPMatch(**c_fields),
                       self._to_srv_actions(parser, connection),
                       100, cookie, goto=1, apply_later=True)

        self._add_flow(datapath, parser.OFPMatch(**srv_fields),
                       self._to_client_actions(parser, connection),
                       100, cookie, goto=1, apply_later=True)

    def _add_connection(self, key, c_port):
        c_mac, c_ip, c_tport, s_tport = key
        # round robin over the servers that are still up
        live = [i for i in range(self.srv_count)
                if self.srv_macs[i] not in self.down_macs]
        if not live:
            return None
        srv_index = live[self.conn_count % len(live)]

        srv_mac = self.srv_macs[srv_index]
        srv_ip = self.srv_ips[srv_index]
        self.conn_count+=1

        self.connections[key] = {
                                "key": key,
                                # shifted so it never equals a *_CKE value
                                "cookie": self.conn_count << 5,
                                "c_port": c_port,
                                "c_mac": c_mac,
                                "c_ip": c_ip,
                                "c_tport": c_tport,
                                "s_tport": s_tport,
                                "srv_port": self.srv_ports.get(srv_mac),
                                "srv_mac": srv_mac,
                                "srv_ip": srv_ip,
                                "fin_seen": set()
                             }
        return self.connections[key]

    def _close_connection(self, datapath, connection):
        parser = datapath.ofproto_parser
        key = connection["key"]
        self._remove_flow(datapath, parser.OFPMatch(),
                          cookie=connection["cookie"])
        self.closed[key] = self.connections.pop(key)
        self.logger.info("--> CONNECTION CLOSED: %s", key)

    # side is "client" or "srv"
    def _track_close(self, datapath, connection, bits, side):
        # ignore late packets of an already closed connection
        if self.connections.get(connection["key"]) is not connection:
            return

        if bits & RST:
            self._close_connection(datapath, connection)
        elif bits & FIN:
            connection["fin_seen"].add(side)
            # close only once both sides have sent FIN
            if len(connection["fin_seen"]) == 2:
                self._close_connection(datapath, connection)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # clear flows and state left over from an earlier session
        self._remove_flow(datapath, parser.OFPMatch())
        self.srv_ports.clear()
        self.connections.clear()
        self.closed.clear()
        self.down_macs.clear()

        match_all = parser.OFPMatch()
        match_vIP = parser.OFPMatch(eth_type=ether.ETH_TYPE_IP, ipv4_dst=vIP)
        match_vMAC = parser.OFPMatch(eth_dst=vMAC)
        match_ARP_req = parser.OFPMatch(eth_type=ether.ETH_TYPE_ARP,
                                        arp_op=arp.ARP_REQUEST, arp_tpa=vIP)

        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                       ofproto.OFPCML_NO_BUFFER)]

        self._add_flow(datapath, match_all, actions, 0, CATCH_ALL_CKE)
        self._add_flow(datapath, match_vIP, actions, 10, VIP_CKE)
        self._add_flow(datapath, match_vMAC, actions, 10, VMAC_CKE)
        self._add_flow(datapath, match_ARP_req, actions, 10, VIP_ARP_CKE)
        # table 1 miss: do nothing, so the action set from table 0 runs
        self._add_flow(datapath, match_all, [], 0, table_id=1)

        log_msg = "SWITCH-FEATURES HANDLER: ADDED DEFAULT FLOWS"
        self.logger.info(log_msg)

    # a server link going down/up (server removed / restored)
    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def port_status_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        port_no = msg.desc.port_no

        mac = None
        for m, p in self.srv_ports.items():
            if p == port_no:
                mac = m
        if mac is None:
            return

        is_down = (msg.reason == ofproto.OFPPR_DELETE or
                   bool(msg.desc.state & ofproto.OFPPS_LINK_DOWN) or
                   bool(msg.desc.config & ofproto.OFPPC_PORT_DOWN))

        if is_down and mac not in self.down_macs:
            # srv_ports keeps the mac->port mapping so "up" can find it
            self.down_macs.add(mac)
            # drop flows + state of connections pinned to this server;
            # the clients' retransmitted SYNs get a live server
            for key, conn in list(self.connections.items()):
                if conn["srv_mac"] == mac:
                    self._remove_flow(datapath, datapath.ofproto_parser.OFPMatch(),
                                      cookie=conn["cookie"])
                    self.connections.pop(key)
            self.logger.info("--> SERVER DOWN: %s (port %s)", mac, port_no)
        elif not is_down and mac in self.down_macs:
            self.down_macs.discard(mac)
            self._send_arp_req(datapath, self.srv_ips[self.srv_macs.index(mac)])
            self.logger.info("--> SERVER UP: %s", mac)

    @set_ev_cls(ofp_event.EventOFPStateChange, MAIN_DISPATCHER)
    def send_srv_arps(self, ev):
        datapath = ev.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        match_ARP_rep = parser.OFPMatch(eth_type=ether.ETH_TYPE_ARP,
                                        arp_op=arp.ARP_REPLY, arp_tpa=vIP)
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                       ofproto.OFPCML_NO_BUFFER)]
        self._add_flow(datapath, match_ARP_rep, actions, 10, VIP_ARP_CKE)
        # make sure the flow is in place before replies arrive
        datapath.send_msg(parser.OFPBarrierRequest(datapath))

        for i in range(self.srv_count):
            self._send_arp_req(datapath, self.srv_ips[i])

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        pkt_out = False

        table_id = msg.table_id
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        src_mac, src_ip, dst_mac, dst_ip, ethertype = self._get_pkt_info(pkt)

        # drop anything that is not ARP or IPv4
        if src_ip is None: return

        log_msg = "PACKET-IN: PKT from: (%s, %s)"
        self.logger.info(log_msg, src_mac, src_ip)

        # learn/refresh server ports from any server packet
        if src_mac in self.srv_macs:
            self.srv_ports[src_mac] = in_port

        tcp_pkt = pkt.get_protocol(tcp.tcp)
        bits = tcp_pkt.bits if tcp_pkt else 0
        c_tport, s_tport = 0, 0

        # find the connection this packet belongs to (if any)
        from_srv = (ethertype == ether.ETH_TYPE_IP and
                    src_mac in self.srv_macs)
        if from_srv:
            if tcp_pkt:
                c_tport, s_tport = tcp_pkt.dst_port, tcp_pkt.src_port
            key = (dst_mac, dst_ip, c_tport, s_tport)
        else:
            if tcp_pkt:
                c_tport, s_tport = tcp_pkt.src_port, tcp_pkt.dst_port
            key = (src_mac, src_ip, c_tport, s_tport)

        connection = self.connections.get(key) or self.closed.get(key)
        if from_srv and connection and connection["srv_mac"] != src_mac:
            connection = None

        #FIN/RST copy from table 1: the switch already forwarded the packet
        if table_id == 1:
            if connection:
                self._track_close(datapath, connection, bits,
                                  "srv" if from_srv else "client")
            return

        elif ethertype == ether.ETH_TYPE_ARP and dst_ip == vIP:
            arp_pkt = pkt.get_protocol(arp.arp)

            #server reply to our request: port was learned above
            if src_mac in self.srv_macs:
                log_msg = "--> SRV (%s, %s) is on port %s"
                self.logger.info(log_msg, src_mac, src_ip, in_port)

            #client ARP for Virtual IP
            elif arp_pkt.opcode == arp.ARP_REQUEST:
                log_msg = "--> ARP(VIP) PKT from (%s, %s)"
                self.logger.info(log_msg, src_mac, src_ip)

                arp_reply = self._arp_exchange(src_mac, src_ip, vMAC,
                                               vIP, False)

                out_actions = [parser.OFPActionOutput(in_port)]
                out_data = arp_reply.data
                # a packet can't be output to its in_port by number
                in_port = ofproto.OFPP_CONTROLLER
                pkt_out = True

                log_msg = "--> ARP reply OUT to (%s, %s)"
                self.logger.info(log_msg, src_mac, src_ip)

        #client to VIP or VMAC
        elif (ethertype == ether.ETH_TYPE_IP and dst_ip == vIP and
              dst_mac == vMAC and not from_srv):
            log_msg = "--> PKT for VIP/VMAC"
            self.logger.info(log_msg)

            new_syn = bool(bits & SYN) and not bits & ACK
            #new connection only on a TCP SYN (or any non-TCP packet)
            if key not in self.connections and (new_syn or not tcp_pkt):
                self.closed.pop(key, None)
                connection = self._add_connection(key, in_port)
                if connection is None:
                    self.logger.info("--> NO LIVE SERVER, dropping")
                    return
                log_msg = "--> NEW CONNECTION from: (%s, %s)"
                self.logger.info(log_msg, src_mac, src_ip)

            # stray packet of an unknown connection
            if connection is None: return

            connection["c_port"] = in_port
            srv_port = self.srv_ports.get(connection["srv_mac"])
            #ask again if srv port unknown; the client will retransmit
            if srv_port is None:
                log_msg = "--> NO SRV PORT for: (%s, %s) -> SENDING ARP"
                self.logger.info(log_msg, src_mac, src_ip)
                self._send_arp_req(datapath, connection["srv_ip"])
                return

            connection["srv_port"] = srv_port
            #write flows for live TCP connections only
            if tcp_pkt and key in self.connections and not bits & (FIN | RST):
                self._write_srv_client_flows(datapath, connection)
                log_msg = "--> YES SRV PORT for: (%s, %s) -> WRITING FLOWS"
                self.logger.info(log_msg, src_mac, src_ip)

            out_actions = self._to_srv_actions(parser, connection)
            out_data = msg.data
            pkt_out = True
            self._track_close(datapath, connection, bits, "client")

            log_msg = "--> PKT for VIP/VMAC (%s, %s) OUT to SRV"
            self.logger.info(log_msg, src_mac, src_ip)

        #server to client, with no flow (yet or any more)
        elif from_srv and connection:
            out_actions = self._to_client_actions(parser, connection)
            out_data = msg.data
            pkt_out = True
            self._track_close(datapath, connection, bits, "srv")

        #everything else (e.g. servers ARPing for clients): flood
        elif dst_ip != vIP:
            out_actions = [parser.OFPActionOutput(ofproto.OFPP_FLOOD)]
            out_data = msg.data
            pkt_out = True

        if pkt_out:
            self._packet_out(datapath, in_port, out_actions, out_data)
