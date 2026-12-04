import time
from mininet.net import Mininet
from mininet.node import CPULimitedHost, OVSSwitch, RemoteController
from mininet.topo import Topo
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel

IPREF = "10.0.0.{0}/24"
SERVER_PORT = 8000
TARGET_IP = "10.0.0.100"
CONTROLLER_IP = "192.168.56.1"
CONTROLLER_PORT = 6653

NUM_SECTIONS = 10
REQUESTS_PER_CLIENT_PER_SECTION = 100
LOSS_LEVELS = [0, 2, 5]


class CustomNet(Topo):
    def build(self, n=8):
        self.srv_macs = [
            "02:00:00:00:00:01",
            "02:00:00:00:00:02",
            "02:00:00:00:00:03",
            "02:00:00:00:00:04",
        ]
        self.cl_macs = [
            "02:00:00:00:00:05",
            "02:00:00:00:00:06",
            "02:00:00:00:00:07",
            "02:00:00:00:00:08",
        ]

        clients = (n // 2, 1)
        servers = (n // 2, 11)

        self.addSwitch("sw1")

        c_count, c_start = clients

    s_count, s_start = servers

        for i in range(0, c_count):
            cl_mac = self.cl_macs[i] if i < len(self.cl_macs) else "02:00:00:00:00:{0:02x}".format(i + 5)
            srv_mac = self.srv_macs[i] if i < len(self.srv_macs) else "02:00:00:00:00:{0:02x}".format(i + 1)

            self.addHost(
                "cl{0}".format(i),
                ip=IPREF.format(i + c_start),
                mac=cl_mac,
            )
            self.addHost(
                "srv{0}".format(i),
                ip=IPREF.format(i + s_start),
                mac=srv_mac,
            )

            self.addLink("cl{0}".format(i), "sw1", cls=TCLink, bw=10, delay="5ms", loss=0)
            self.addLink("srv{0}".format(i), "sw1", cls=TCLink, bw=10, delay="5ms", loss=0)


def start_servers(net, port=SERVER_PORT):
    for h in net.hosts:
        if h.name.startswith("srv"):
            cmd = (
                "if command -v python3 >/dev/null 2>&1; then "
                "python3 -m http.server {0} >/tmp/{1}_http.log 2>&1 & "
                "else "
                "python -m SimpleHTTPServer {0} >/tmp/{1}_http.log 2>&1 & "
                "fi"
            ).format(port, h.name)
            h.cmd(cmd)


def stop_servers(net):
    for h in net.hosts:
        if h.name.startswith("srv"):
            h.cmd("pkill -f 'http\\.server|SimpleHTTPServer' 2>/dev/null || true")

def set_link_loss(net, loss_pct):
    """Apply loss_pct (0, 2, or 5) dynamically across all TCLinks in the network."""
    for link in net.links:
        if hasattr(link, "config"):
            link.config(bw=10, delay="5ms", loss=loss_pct)


def parse_curl_line(line):
    parts = line.strip().split()
    kv = {}
    for p in parts:
        if "=" in p:
            k, v = p.split("=", 1)
            kv[k] = v

    ttfb = float(kv["ttfb"].rstrip("s"))
    total = float(kv["total"].rstrip("s"))
    return {"raw": line.strip(), "ttfb": ttfb, "total": total}


def mean_and_std(values):
    n = len(values)
    if n == 0:
        return (0.0, 0.0)
    mean = sum(values) / float(n)
    if n == 1:
        return (mean, 0.0)
    variance = sum((x - mean) ** 2 for x in values) / float(n - 1)
    std = variance ** 0.5
    return (mean, std)


def run_section(
    net,
    section_num,
    total_sections,
    loss_pct,
    loss_history,
    req_count=100,

  pause_sec=0.05,
    port=SERVER_PORT,
    target_ip=TARGET_IP,
):
    set_link_loss(net, loss_pct)

    clients = sorted([h for h in net.hosts if h.name.startswith("cl")], key=lambda h: h.name)
    target_url = "http://{0}:{1}/".format(target_ip, port)

    print("\n==========================================")
    print("SECTION {0} / {1} | loss={2}% ({3} req/client = {4} total)".format(
        section_num, total_sections, loss_pct, req_count, req_count * len(clients)
    ))
    print("==========================================")

    for cl in clients:
        write_out_fmt = (
            "client={0} target=%{{url_effective}} code=%{{http_code}} "
            "ttfb=%{{time_starttransfer}}s total=%{{time_total}}s "
            "bytes=%{{size_download}} speed=%{{speed_download}}B/s\\n"
        ).format(cl.name)
        curl_cmd = "curl -s -o /dev/null -w '{0}' '{1}'".format(write_out_fmt, target_url)
        loop_cmd = (
            "for i in $(seq 1 {0}); do {1}; "
            "if [ \"$i\" -lt {0} ]; then sleep {2}; fi; done"
        ).format(req_count, curl_cmd, pause_sec)
        cl.sendCmd(loop_cmd)

    parsed_by_client = {}
    after_first_ttfb = []
    after_first_total = []

    for cl in clients:
        raw_out = cl.waitOutput() or ""
        lines = [ln.strip() for ln in raw_out.splitlines() if ln.strip().startswith("client=")]
        records = [parse_curl_line(ln) for ln in lines]
        parsed_by_client[cl.name] = records


  for r in records[1:]:
            after_first_ttfb.append(r["ttfb"])
            after_first_total.append(r["total"])
            loss_history[loss_pct]["ttfb"].append(r["ttfb"])
            loss_history[loss_pct]["total"].append(r["total"])

    # 1. Print only the first and last packet per client (8 lines total for 4 clients)
    print("\n[First & Last Packet Per Client - 8 lines | loss={0}%]".format(loss_pct))
    for cl in clients:
        records = parsed_by_client[cl.name]
        if not records:
            print("client={0} <no records>".format(cl.name))
            continue
        print(records[0]["raw"])
        print(records[-1]["raw"])

    # 2. Per-client mean & std excluding the very first value (records[1:])
    print("\n[Per-Client Stats Excluding First Value | loss={0}%]".format(loss_pct))
    for cl in clients:
        records = parsed_by_client[cl.name]
        rest = records[1:] if len(records) > 1 else []
        rest_ttfb = [r["ttfb"] for r in rest]
        rest_total = [r["total"] for r in rest]

        ttfb_mean, ttfb_std = mean_and_std(rest_ttfb)
        total_mean, total_std = mean_and_std(rest_total)

        print(
            "{0} (n={1}, loss={2}%): ttfb mean={3:.6f}s std={4:.6f}s | "
            "total mean={5:.6f}s std={6:.6f}s".format(
                cl.name, len(rest), loss_pct, ttfb_mean, ttfb_std, total_mean, total_std
            )
        )

    # 3. Section-wide mean & std excluding each client's very first value
    sec_ttfb_mean, sec_ttfb_std = mean_and_std(after_first_ttfb)
    sec_total_mean, sec_total_std = mean_and_std(after_first_total)


 print("\n[Section {0} Overall Stats Excluding First Value (n={1} packets | loss={2}%)]".format(
        section_num, len(after_first_total), loss_pct
    ))
    print(
        "ALL CLIENTS (loss={0}%): ttfb mean={1:.6f}s std={2:.6f}s | "
        "total mean={3:.6f}s std={4:.6f}s".format(
            loss_pct, sec_ttfb_mean, sec_ttfb_std, sec_total_mean, sec_total_std
        )
    )

    # 4. Mean & std per packet loss rate across all sections run so far for that loss level
    print("\n[Cumulative Stats By Packet Loss Rate (Excluding First Value)]")
    for lvl in LOSS_LEVELS:
        lvl_ttfb = loss_history[lvl]["ttfb"]
        lvl_total = loss_history[lvl]["total"]
        if not lvl_total:
            print("loss={0}%: no samples yet".format(lvl))
            continue
        l_ttfb_mean, l_ttfb_std = mean_and_std(lvl_ttfb)
        l_total_mean, l_total_std = mean_and_std(lvl_total)
        print(
            "loss={0}% (n={1}): ttfb mean={2:.6f}s std={3:.6f}s | "
            "total mean={4:.6f}s std={5:.6f}s".format(
                lvl, len(lvl_total), l_ttfb_mean, l_ttfb_std, l_total_mean, l_total_std
            )
        )


def run_sim(
    net,
    sections=NUM_SECTIONS,
    requests_per_client=REQUESTS_PER_CLIENT_PER_SECTION,
    pause_sec=0.05,
    port=SERVER_PORT,
    target_ip=TARGET_IP,
):

 time.sleep(2)
    loss_history = {lvl: {"ttfb": [], "total": []} for lvl in LOSS_LEVELS}

    for sec in range(1, sections + 1):
        loss_pct = LOSS_LEVELS[(sec - 1) % len(LOSS_LEVELS)]
        run_section(
            net=net,
            section_num=sec,
            total_sections=sections,
            loss_pct=loss_pct,
            loss_history=loss_history,
            req_count=requests_per_client,
            pause_sec=pause_sec,
            port=port,
            target_ip=target_ip,
        )
        print(
            "\n--- Section {0}/{1} (loss={2}%) complete. Entering Mininet CLI (type 'exit' to continue) ---".format(
                sec, sections, loss_pct
            )
        )
        CLI(net)


def run_net():
    topo = CustomNet()
    net = Mininet(
        topo=topo,
        host=CPULimitedHost,
        switch=lambda name, **kwargs: OVSSwitch(name, protocols="OpenFlow13", **kwargs),
        controller=lambda name, **kwargs: RemoteController(
            name, ip=CONTROLLER_IP, port=CONTROLLER_PORT, **kwargs
        ),
        autoSetMacs=True,
    )
    net.start()


    for host in net.hosts:
        host.setCPUFrac(f=0.25)

    start_servers(net, SERVER_PORT)
    try:
        run_sim(
            net,
            sections=NUM_SECTIONS,
            requests_per_client=REQUESTS_PER_CLIENT_PER_SECTION,
            pause_sec=0.05,
            port=SERVER_PORT,
            target_ip=TARGET_IP,
        )
    finally:
        stop_servers(net)
        net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    run_net()
