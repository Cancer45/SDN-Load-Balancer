import mininet.node
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import CPULimitedHost, OVSSwitch, RemoteController
from mininet.topo import Topo

IPREF = "10.0.0.{0}/24"

class CustomNet(Topo):
    def build(self, n=8):
        clients = (n/2, 1)
        servers = (n/2, 11)

        self.srv_macs = [ "02:00:00:00:00:01",  "02:00:00:00:00:02",
                         "02:00:00:00:00:03",  "02:00:00:00:00:04" ]

        self.addSwitch("sw1")

        c_count, c_start = clients
        s_count, s_start = servers

        for i in range(0, c_count):
            self.addHost("cl{0}".format(i), ip=IPREF.format(i + c_start))
            self.addHost("srv{0}".format(i), ip=IPREF.format(i + s_start), mac=srv_macs[i])

            self.addLink("cl{0}".format(i), "sw1", cls=TCLink, bw=10, delay="5ms", loss=10)
            self.addLink("srv{0}".format(i), "sw1", cls=TCLink, bw=10, delay="5ms", loss=10)

def run_net():
    topo = CustomNet()
    net = Mininet(
            topo=topo,
            host=CPULimitedHost,
            switch=OVSSwitch,
            controller=lambda name: RemoteController(name, ip="127.0.0.1", port=6653),
            autoSetMacs=True,
            )
    net.start()

    for host in net.hosts:
        host.setCPUFrac(f=0.25)

    CLI(net)
    net.stop()

if __name__ == "__main__":
    setLogLevel("info")
    run_net()
