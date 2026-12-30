/* Included inside namespace netstack by netstack_stack.h. */
/* Each guest keeps its own virtual AP, DHCP and ARP domain. Proxy ARP lets
 * even guests with identical factory MACs exchange unmodified IPv4 datagrams.
 * Only the local emulator endpoints listen on host UDP, never the guest ports. */
static const u8 LAN_LOOPBACK[4] = {127, 0, 0, 1};
static const int LAN_FIRST = 100;

bool NetStack::join_udp_lan(const UdpLanConfig &cfg) {
    int base = cfg.base, count = cfg.count, node = cfg.node;
    if (!gateway || ip.size() != 4 || net_out_ || lan_socket_ != BK_BAD_SOCK || count < 2 || count > 32
        || cfg.delay_ms < 0 || cfg.delay_ms > 60000 || cfg.drop_every < 0 || cfg.drop_every > 65535
        || cfg.duplicate_every < 0 || cfg.duplicate_every > 65535
        || node < 1 || node > count || base < 1024 || base > 65536 - count) return false;
    lan_socket_ = udp_bind("127.0.0.1", base + node - 1);
    if (lan_socket_ == BK_BAD_SOCK) return false;
    lan_ = cfg;
    log(strf("[LAN] node %d/%d, DHCP %s, loopback port %d", node, count,
             ip2str(ip.substr(0, 3) + (char)(LAN_FIRST + node - 1)).c_str(), base + node - 1));
    return true;
}

int NetStack::lan_host(const Bytes &addr) const {
    if (lan_socket_ == BK_BAD_SOCK || addr.size() != 4 || addr.compare(0, 3, ip, 0, 3)) return -1;
    int index = (u8)addr[3] - LAN_FIRST;
    return index >= 0 && index < lan_.count ? index : -1;
}

static bool lan_multicast(const Bytes &dst) { return ((u8)dst[0] & 0xf0) == 0xe0; }
static bool lan_broadcast(const Bytes &dst, const Bytes &gateway) {
    return dst == Bytes(4, (char)255) || ((u8)dst[3] == 255 && !dst.compare(0, 3, gateway, 0, 3));
}

bool NetStack::lan_send(const Bytes &pkt) {
    if (lan_host(pkt.substr(12, 4)) != (lan_.node - 1) || pkt.size() > 1500
        || (rdbe16(pkt, 6) & 0x3fff)) return false;
    int port = rdbe16(pkt, ((u8)pkt[0] & 15) * 4 + 2);
    if (port == 67 || port == 68) return false; // DHCP stays on this AP
    Bytes dst = pkt.substr(16, 4);
    int target = lan_host(dst);
    if (target < 0 && !lan_multicast(dst) && !lan_broadcast(dst, ip)) return false;
    // Separate simulator datagrams from other local UDP traffic.
    Bytes wire = "BKUL" + be16((u16)lan_.base) + (char)lan_.count + pkt;
    for (int i = 0; i < lan_.count; ++i) {
        if (i == (lan_.node - 1) || (target >= 0 && target != i)) continue;
        if (sock_sendto(lan_socket_, wire.data(), (int)wire.size(), LAN_LOOPBACK, lan_.base + i) < 0)
            log(strf("[LAN] send to node %d failed", i + 1));
    }
    return true;
}

void NetStack::lan_poll() {
    // Bound work per tick. The guest Wi-Fi RX path and its lwIP stack process
    // the original IP/UDP headers, including the sender's address and checksum.
    for (int i = 0; i < 32; ++i) {
        char buf[1508];
        u8 from[4];
        int port;
        int n = sock_recvfrom(lan_socket_, buf, sizeof(buf), from, &port);
        if (n < 0) break;
        if (!link_ || device_mac_.size() != 6 || n < 35 || n > 1507
            || memcmp(from, LAN_LOOPBACK, 4) || port < lan_.base || port >= lan_.base + lan_.count
            || port == lan_.base + (lan_.node - 1)) continue;
        if (memcmp(buf, "BKUL", 4) || (u8)buf[4] != (lan_.base >> 8)
            || (u8)buf[5] != (lan_.base & 255) || (u8)buf[6] != lan_.count) continue;
        n -= 7;
        Bytes pkt(buf + 7, n);
        int ihl = ((u8)pkt[0] & 15) * 4;
        if (((u8)pkt[0] >> 4) != 4 || ihl < 20 || ihl + 8 > n || (u8)pkt[9] != IP_UDP
            || rdbe16(pkt, 2) != n || (rdbe16(pkt, 6) & 0x3fff) || rdbe16(pkt, ihl + 4) != n - ihl
            || lan_host(pkt.substr(12, 4)) != port - lan_.base) continue;
        Bytes dst = pkt.substr(16, 4), mac;
        if (lan_multicast(dst)) {
            mac = Bytes("\x01\x00\x5e", 3) + (char)(dst[1] & 127) + dst.substr(2);
        } else if (lan_broadcast(dst, ip)) mac = BCAST_MAC();
        else if (dst == device_ip_) mac = device_mac_;
        else continue;

        ++lan_received_;
        if (lan_.drop_every && lan_received_ % lan_.drop_every == 0) {
            log(strf("[LAN] dropping datagram %u", lan_received_));
            continue;
        }
        int copies = (lan_.duplicate_every && lan_received_ % lan_.duplicate_every == 0) ? 2 : 1;
        for (int copy = 0; copy < copies; ++copy) {
            if (!lan_.delay_ms) send_eth(mac, ETH_IP, pkt);
            else if (lan_pending_.size() < 256) {
                Delivery d = {now_us_ + (u64)lan_.delay_ms * 1000, mac, pkt};
                lan_pending_.push_back(d);
            } else log("[LAN] delay queue full, dropping datagram");
        }
    }
    while (!lan_pending_.empty() && lan_pending_.front().due <= now_us_) {
        Delivery d = lan_pending_.front();
        lan_pending_.pop_front();
        if (link_) send_eth(d.mac, ETH_IP, d.packet);
    }
}
