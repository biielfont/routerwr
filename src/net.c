#define _GNU_SOURCE
#include "net.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <fcntl.h>
#include <linux/if_addr.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

static int g_sock = -1;

int net_open(void)
{
    if (g_sock >= 0)
        return 0;
    g_sock = socket(AF_INET, SOCK_DGRAM, 0);
    return g_sock >= 0 ? 0 : -1;
}

void net_close(void)
{
    if (g_sock >= 0) {
        close(g_sock);
        g_sock = -1;
    }
}

int net_if_present(const char *osname)
{
    return osname != NULL && if_nametoindex(osname) != 0;
}

static int ifioctl(unsigned long req, struct ifreq *ifr)
{
    if (net_open() != 0)
        return -1;
    return ioctl(g_sock, req, ifr);
}

int net_if_up(const char *osname)
{
    struct ifreq ifr;
    if (!rw_hw_allowed()) { errno = EPERM; return -1; }

    memset(&ifr, 0, sizeof(ifr));
    rw_strlcpy(ifr.ifr_name, osname, IFNAMSIZ);
    if (ifioctl(SIOCGIFFLAGS, &ifr) != 0)
        return -1;
    ifr.ifr_flags = (short)(ifr.ifr_flags | IFF_UP);
    return ifioctl(SIOCSIFFLAGS, &ifr);
}

int net_if_down(const char *osname)
{
    struct ifreq ifr;
    if (!rw_hw_allowed()) { errno = EPERM; return -1; }

    memset(&ifr, 0, sizeof(ifr));
    rw_strlcpy(ifr.ifr_name, osname, IFNAMSIZ);
    if (ifioctl(SIOCGIFFLAGS, &ifr) != 0)
        return -1;
    ifr.ifr_flags = (short)(ifr.ifr_flags & ~IFF_UP);
    return ifioctl(SIOCSIFFLAGS, &ifr);
}

int net_if_set_mtu(const char *osname, int mtu)
{
    struct ifreq ifr;
    if (!rw_hw_allowed()) { errno = EPERM; return -1; }

    memset(&ifr, 0, sizeof(ifr));
    rw_strlcpy(ifr.ifr_name, osname, IFNAMSIZ);
    ifr.ifr_mtu = mtu;
    return ifioctl(SIOCSIFMTU, &ifr);
}

int net_if_rename(const char *oldname, const char *newname)
{
    struct ifreq ifr;
    if (!rw_hw_allowed()) { errno = EPERM; return -1; }

    memset(&ifr, 0, sizeof(ifr));
    rw_strlcpy(ifr.ifr_name, oldname, IFNAMSIZ);
    rw_strlcpy(ifr.ifr_newname, newname, IFNAMSIZ);
    return ifioctl(SIOCSIFNAME, &ifr);
}

static int read_uint_file(const char *path, uint64_t *value)
{
    char buf[64];
    char *end = NULL;
    unsigned long long v;

    if (rw_read_file(path, buf, sizeof(buf)) < 0)
        return -1;
    errno = 0;
    v = strtoull(buf, &end, 10);
    if (errno != 0 || end == buf)
        return -1;
    *value = (uint64_t)v;
    return 0;
}

int net_if_stat(const char *osname, rw_ifstat *st)
{
    struct ifreq ifr;
    char path[256];
    char buf[64];

    memset(st, 0, sizeof(*st));
    rw_strlcpy(st->osname, osname, sizeof(st->osname));
    if (net_open() != 0)
        return -1;
    st->present = net_if_present(osname);
    if (!st->present)
        return -1;

    memset(&ifr, 0, sizeof(ifr));
    rw_strlcpy(ifr.ifr_name, osname, IFNAMSIZ);
    if (ioctl(g_sock, SIOCGIFFLAGS, &ifr) == 0)
        st->up = (ifr.ifr_flags & IFF_UP) ? 1 : 0;
    if (ioctl(g_sock, SIOCGIFMTU, &ifr) == 0)
        st->mtu = ifr.ifr_mtu;
    if (ioctl(g_sock, SIOCGIFHWADDR, &ifr) == 0) {
        unsigned char *m = (unsigned char *)ifr.ifr_hwaddr.sa_data;
        snprintf(st->mac, sizeof(st->mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                 m[0], m[1], m[2], m[3], m[4], m[5]);
    }

    snprintf(path, sizeof(path), "/sys/class/net/%s/operstate", osname);
    if (rw_read_file(path, buf, sizeof(buf)) > 0) {
        rw_trim(buf);
        rw_strlcpy(st->operstate, buf, sizeof(st->operstate));
    }
    snprintf(path, sizeof(path), "/sys/class/net/%s/speed", osname);
    if (rw_read_file(path, buf, sizeof(buf)) > 0) {
        st->speed = atoi(buf);
        if (st->speed < 0)
            st->speed = 0;
    }
    snprintf(path, sizeof(path), "/sys/class/net/%s/duplex", osname);
    if (rw_read_file(path, buf, sizeof(buf)) > 0)
        st->duplex = rw_starts(buf, "full");

    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_bytes", osname);
    read_uint_file(path, &st->rx_bytes);
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/tx_bytes", osname);
    read_uint_file(path, &st->tx_bytes);
    return 0;
}

int net_bridge_create(const char *name)
{
    if (!rw_hw_allowed()) { errno = EPERM; return -1; }
    if (net_open() != 0)
        return -1;
    if (ioctl(g_sock, SIOCBRADDBR, name) != 0)
        return errno == EEXIST ? 0 : -1;
    return 0;
}

int net_bridge_delete(const char *name)
{
    if (!rw_hw_allowed()) { errno = EPERM; return -1; }
    if (net_open() != 0)
        return -1;
    if (ioctl(g_sock, SIOCBRDELBR, name) != 0)
        return errno == ENOENT ? 0 : -1;
    return 0;
}

int net_bridge_add_port(const char *bridge, const char *ifname)
{
    struct ifreq ifr;
    int idx;
    if (!rw_hw_allowed()) { errno = EPERM; return -1; }

    idx = (int)if_nametoindex(ifname);
    if (idx == 0)
        return -1;
    if (net_open() != 0)
        return -1;
    memset(&ifr, 0, sizeof(ifr));
    rw_strlcpy(ifr.ifr_name, bridge, IFNAMSIZ);
    ifr.ifr_ifindex = idx;
    return ioctl(g_sock, SIOCBRADDIF, &ifr);
}

int net_bridge_del_port(const char *bridge, const char *ifname)
{
    struct ifreq ifr;
    int idx;
    if (!rw_hw_allowed()) { errno = EPERM; return -1; }

    idx = (int)if_nametoindex(ifname);
    if (idx == 0)
        return -1;
    if (net_open() != 0)
        return -1;
    memset(&ifr, 0, sizeof(ifr));
    rw_strlcpy(ifr.ifr_name, bridge, IFNAMSIZ);
    ifr.ifr_ifindex = idx;
    return ioctl(g_sock, SIOCBRDELIF, &ifr);
}

int net_vlan_create(const char *parent, int vid, const char *name)
{
    struct vlan_ioctl_args args;
    if (!rw_hw_allowed()) { errno = EPERM; return -1; }
    char created[IFNAMSIZ];
    int tries;
    int i;

    if (net_open() != 0)
        return -1;
    snprintf(created, sizeof(created), "%s.%d", parent, vid);
    created[IFNAMSIZ - 1] = '\0';

    memset(&args, 0, sizeof(args));
    rw_strlcpy(args.device1, parent, sizeof(args.device1));
    args.cmd = ADD_VLAN_CMD;
    args.u.VID = (unsigned short)vid;
    if (ioctl(g_sock, SIOCSIFVLAN, &args) != 0) {
        if (errno != EEXIST)
            return -1;
    }

    /* The kernel may name it parent.vid. Rename it to the requested name. */
    if (strcmp(created, name) == 0)
        return 0;
    for (tries = 0; tries < 20; tries++) {
        if (net_if_present(created))
            break;
        usleep(10000);
    }
    if (!net_if_present(created)) {
        /* Try vlan<id> as some drivers name it that way. */
        snprintf(created, sizeof(created), "vlan%d", vid);
        if (!net_if_present(created))
            return -1;
    }
    net_if_down(created);
    if (net_if_rename(created, name) != 0) {
        int saved = errno;
        net_vlan_delete(name);
        errno = saved;
        return -1;
    }
    for (i = 0; i < 20; i++) {
        if (net_if_present(name))
            return 0;
        usleep(10000);
    }
    return net_if_present(name) ? 0 : -1;
}

int net_vlan_delete(const char *name)
{
    struct vlan_ioctl_args args;
    if (!rw_hw_allowed()) { errno = EPERM; return -1; }

    if (net_open() != 0)
        return -1;
    memset(&args, 0, sizeof(args));
    rw_strlcpy(args.device1, name, sizeof(args.device1));
    args.cmd = DEL_VLAN_CMD;
    if (ioctl(g_sock, SIOCSIFVLAN, &args) != 0)
        return errno == ENODEV || errno == ENOENT ? 0 : -1;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Netlink helpers                                                     */
/* ------------------------------------------------------------------ */

static int nl_talk(struct nlmsghdr *nlh)
{
    struct sockaddr_nl nladdr;
    char buf[4096];
    int fd;
    int ret = 0;

    fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0)
        return -errno;
    memset(&nladdr, 0, sizeof(nladdr));
    nladdr.nl_family = AF_NETLINK;
    nlh->nlmsg_seq = (unsigned)time(NULL);
    if (sendto(fd, nlh, nlh->nlmsg_len, 0,
               (struct sockaddr *)&nladdr, sizeof(nladdr)) < 0) {
        ret = -errno;
        close(fd);
        return ret;
    }
    for (;;) {
        ssize_t len = recv(fd, buf, sizeof(buf), 0);
        struct nlmsghdr *h;
        if (len < 0) {
            if (errno == EINTR)
                continue;
            ret = -errno;
            break;
        }
        for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)len);
             h = NLMSG_NEXT(h, len)) {
            if (h->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(h);
                ret = err->error;
                goto done;
            }
            if (h->nlmsg_type == NLMSG_DONE) {
                ret = 0;
                goto done;
            }
        }
    }
done:
    close(fd);
    return ret;
}

static void nl_addattr(struct nlmsghdr *nlh, size_t maxlen, int type,
                       const void *data, size_t alen)
{
    size_t len = RTA_LENGTH(alen);
    struct rtattr *rta;

    if (NLMSG_ALIGN(nlh->nlmsg_len) + RTA_ALIGN(len) > maxlen)
        return;
    rta = (struct rtattr *)((char *)nlh + NLMSG_ALIGN(nlh->nlmsg_len));
    rta->rta_type = (unsigned short)type;
    rta->rta_len = (unsigned short)len;
    if (alen)
        memcpy(RTA_DATA(rta), data, alen);
    nlh->nlmsg_len = (unsigned)(NLMSG_ALIGN(nlh->nlmsg_len) + RTA_ALIGN(len));
}

static int parse_cidr4(const char *s, struct in_addr *addr, int *prefix,
                       char *err, size_t errn)
{
    char tmp[64];
    char *slash;

    if (s == NULL)
        goto bad;
    if (strchr(s, ':') != NULL) {
        if (err)
            snprintf(err, errn, "IPv6 is not implemented yet");
        return -1;
    }
    rw_strlcpy(tmp, s, sizeof(tmp));
    slash = strchr(tmp, '/');
    if (slash != NULL) {
        *slash = '\0';
        *prefix = atoi(slash + 1);
        if (*prefix < 0 || *prefix > 32)
            goto bad;
    } else {
        *prefix = 32;
    }
    if (inet_pton(AF_INET, tmp, addr) != 1)
        goto bad;
    return 0;
bad:
    if (err)
        snprintf(err, errn, "bad IPv4 address: %s", s ? s : "");
    return -1;
}

int net_ip_add(const char *ifname, const char *cidr, char *err, size_t errn)
{
    struct {
        struct nlmsghdr nlh;
        struct ifaddrmsg ifa;
        char attrs[256];
    } req;
    struct in_addr addr;
    int prefix;
    unsigned idx;
    int ret;

    if (!rw_hw_allowed()) {
        if (err)
            snprintf(err, errn, "hardware access is disabled (run as init or set ROUTERWR_HW=1)");
        return -1;
    }
    if (parse_cidr4(cidr, &addr, &prefix, err, errn) != 0)
        return -1;
    idx = if_nametoindex(ifname);
    if (idx == 0) {
        if (err)
            snprintf(err, errn, "interface %s does not exist", ifname);
        return -1;
    }
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
    req.nlh.nlmsg_type = RTM_NEWADDR;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK;
    req.ifa.ifa_family = AF_INET;
    req.ifa.ifa_prefixlen = (unsigned char)prefix;
    req.ifa.ifa_index = idx;
    nl_addattr(&req.nlh, sizeof(req), IFA_LOCAL, &addr, sizeof(addr));
    nl_addattr(&req.nlh, sizeof(req), IFA_ADDRESS, &addr, sizeof(addr));
    ret = nl_talk(&req.nlh);
    if (ret == -EEXIST)
        return 0;
    if (ret != 0) {
        if (err)
            snprintf(err, errn, "%s", strerror(-ret));
        return -1;
    }
    return 0;
}

int net_ip_del(const char *ifname, const char *cidr, char *err, size_t errn)
{
    struct {
        struct nlmsghdr nlh;
        struct ifaddrmsg ifa;
        char attrs[256];
    } req;
    struct in_addr addr;
    int prefix;
    unsigned idx;
    int ret;

    if (!rw_hw_allowed()) {
        if (err)
            snprintf(err, errn, "hardware access is disabled");
        return -1;
    }
    if (parse_cidr4(cidr, &addr, &prefix, err, errn) != 0)
        return -1;
    idx = if_nametoindex(ifname);
    if (idx == 0) {
        if (err)
            snprintf(err, errn, "interface %s does not exist", ifname);
        return -1;
    }
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
    req.nlh.nlmsg_type = RTM_DELADDR;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.ifa.ifa_family = AF_INET;
    req.ifa.ifa_prefixlen = (unsigned char)prefix;
    req.ifa.ifa_index = idx;
    nl_addattr(&req.nlh, sizeof(req), IFA_LOCAL, &addr, sizeof(addr));
    nl_addattr(&req.nlh, sizeof(req), IFA_ADDRESS, &addr, sizeof(addr));
    ret = nl_talk(&req.nlh);
    if (ret == -EADDRNOTAVAIL || ret == -ENOENT)
        return 0;
    if (ret != 0) {
        if (err)
            snprintf(err, errn, "%s", strerror(-ret));
        return -1;
    }
    return 0;
}

static int route_talk(int type, const char *dst, const char *gateway,
                      const char *iface, int metric, int blackhole, int flags,
                      char *err, size_t errn)
{
    struct {
        struct nlmsghdr nlh;
        struct rtmsg rtm;
        char attrs[512];
    } req;
    struct in_addr daddr, gwaddr;
    int prefix = 0;
    int has_gw = 0;
    unsigned oif = 0;
    int ret;

    memset(&req, 0, sizeof(req));
    memset(&daddr, 0, sizeof(daddr));
    if (dst != NULL && strcmp(dst, "0.0.0.0/0") != 0 && strcmp(dst, "0.0.0.0") != 0) {
        if (parse_cidr4(dst, &daddr, &prefix, err, errn) != 0)
            return -1;
    }
    if (!blackhole && gateway != NULL && gateway[0] != '\0' &&
        strcmp(gateway, "0.0.0.0") != 0) {
        if (strchr(gateway, ':') != NULL) {
            if (err)
                snprintf(err, errn, "IPv6 gateways are not implemented yet");
            return -1;
        }
        if (inet_pton(AF_INET, gateway, &gwaddr) != 1) {
            if (err)
                snprintf(err, errn, "bad gateway: %s", gateway);
            return -1;
        }
        has_gw = 1;
    }
    if (!blackhole && iface != NULL && iface[0] != '\0') {
        oif = if_nametoindex(iface);
        if (oif == 0) {
            if (type == RTM_DELROUTE)
                return 0;
            if (err)
                snprintf(err, errn, "interface %s does not exist", iface);
            return -1;
        }
    }
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
    req.nlh.nlmsg_type = (unsigned short)type;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (unsigned short)flags;
    req.rtm.rtm_family = AF_INET;
    req.rtm.rtm_dst_len = (unsigned char)prefix;
    req.rtm.rtm_table = RT_TABLE_MAIN;
    req.rtm.rtm_protocol = RTPROT_STATIC;
    req.rtm.rtm_scope = (blackhole || has_gw) ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
    req.rtm.rtm_type = blackhole ? RTN_BLACKHOLE : RTN_UNICAST;
    if (prefix > 0)
        nl_addattr(&req.nlh, sizeof(req), RTA_DST, &daddr, sizeof(daddr));
    if (has_gw)
        nl_addattr(&req.nlh, sizeof(req), RTA_GATEWAY, &gwaddr, sizeof(gwaddr));
    if (oif != 0)
        nl_addattr(&req.nlh, sizeof(req), RTA_OIF, &oif, sizeof(oif));
    if (metric > 0) {
        uint32_t prio = (uint32_t)metric;
        nl_addattr(&req.nlh, sizeof(req), RTA_PRIORITY, &prio, sizeof(prio));
    }
    ret = nl_talk(&req.nlh);
    if (ret == -EEXIST && type == RTM_NEWROUTE)
        return 0;
    if (type == RTM_DELROUTE &&
        (ret == -ESRCH || ret == -ENOENT || ret == -EADDRNOTAVAIL))
        return 0;
    if (ret != 0) {
        if (err)
            snprintf(err, errn, "%s", strerror(-ret));
        return -1;
    }
    return 0;
}

int net_route_add(const char *dst, const char *gateway, const char *iface,
                  int metric, int blackhole, char *err, size_t errn)
{
    if (!rw_hw_allowed()) {
        if (err)
            snprintf(err, errn, "hardware access is disabled");
        return -1;
    }
    return route_talk(RTM_NEWROUTE, dst, gateway, iface, metric, blackhole,
                      NLM_F_CREATE | NLM_F_REPLACE, err, errn);
}

int net_route_del(const char *dst, const char *gateway, const char *iface,
                  int metric, int blackhole, char *err, size_t errn)
{
    if (!rw_hw_allowed()) {
        if (err)
            snprintf(err, errn, "hardware access is disabled");
        return -1;
    }
    return route_talk(RTM_DELROUTE, dst, gateway, iface, metric, blackhole,
                      0, err, errn);
}

int net_if_is_up(const char *osname)
{
    struct ifreq ifr;

    if (osname == NULL || osname[0] == '\0' || !net_if_present(osname))
        return 0;
    if (net_open() != 0)
        return 0;
    memset(&ifr, 0, sizeof(ifr));
    rw_strlcpy(ifr.ifr_name, osname, IFNAMSIZ);
    if (ioctl(g_sock, SIOCGIFFLAGS, &ifr) != 0)
        return 0;
    return (ifr.ifr_flags & IFF_UP) != 0;
}

/* ------------------------------------------------------------------ */
/* ICMP ping                                                           */
/* ------------------------------------------------------------------ */

static uint16_t icmp_checksum(const void *data, size_t len)
{
    const uint16_t *p = data;
    uint32_t sum = 0;

    while (len > 1) {
        sum += *p++;
        len -= 2;
    }
    if (len == 1)
        sum += *(const uint8_t *)p;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static double now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

int net_iface_ipv4(const char *osname, uint32_t *ip, int *prefix)
{
    struct ifaddrs *list = NULL, *ifa;
    int found = -1;

    if (getifaddrs(&list) != 0)
        return -1;
    for (ifa = list; ifa != NULL; ifa = ifa->ifa_next) {
        struct sockaddr_in *sin;
        uint32_t mask;
        int p;

        if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != AF_INET)
            continue;
        if (strcmp(ifa->ifa_name, osname) != 0)
            continue;
        sin = (struct sockaddr_in *)ifa->ifa_addr;
        *ip = ntohl(sin->sin_addr.s_addr);
        mask = ifa->ifa_netmask ?
               ntohl(((struct sockaddr_in *)ifa->ifa_netmask)->sin_addr.s_addr) :
               0xffffff00u;
        p = rw_mask_to_prefix(mask);
        *prefix = p < 0 ? 24 : p;
        found = 0;
        break;
    }
    freeifaddrs(list);
    return found;
}

int net_iface_mac(const char *osname, unsigned char mac[6])
{
    struct ifreq ifr;
    int fd;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    memset(&ifr, 0, sizeof(ifr));
    rw_strlcpy(ifr.ifr_name, osname, IFNAMSIZ);
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) != 0) {
        close(fd);
        return -1;
    }
    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
    close(fd);
    return 0;
}

int net_socket_bind_device(int fd, const char *osname)
{
    if (osname == NULL || osname[0] == '\0')
        return -1;
    return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, osname,
                      (socklen_t)strlen(osname) + 1);
}

int net_arp_list(rw_arp_entry *out, int max)
{
    FILE *f;
    char line[256];
    int n = 0;

    if (out == NULL || max <= 0)
        return 0;
    f = fopen("/proc/net/arp", "r");
    if (f == NULL)
        return 0;
    if (fgets(line, sizeof(line), f) == NULL) {
        fclose(f);
        return 0;
    }
    while (fgets(line, sizeof(line), f) != NULL && n < max) {
        char ip[32], hw[32], mask[32], dev[32];
        unsigned int hwtype = 0, flags = 0;
        if (sscanf(line, "%31s 0x%x 0x%x %31s %31s %31s",
                   ip, &hwtype, &flags, hw, mask, dev) != 6)
            continue;
        (void)hwtype;
        memset(&out[n], 0, sizeof(out[n]));
        rw_strlcpy(out[n].ip, ip, sizeof(out[n].ip));
        rw_strlcpy(out[n].mac, hw, sizeof(out[n].mac));
        rw_strlcpy(out[n].device, dev, sizeof(out[n].device));
        out[n].flags = (int)flags;
        n++;
    }
    fclose(f);
    return n;
}

int net_arp_print(FILE *out)
{
    FILE *f;
    char line[256];

    if (out == NULL)
        return -1;
    f = fopen("/proc/net/arp", "r");
    if (f == NULL)
        return -1;
    while (fgets(line, sizeof(line), f) != NULL)
        fputs(line, out);
    fclose(f);
    return 0;
}

int net_neigh_add(const char *ifname, const char *ip,
                  const unsigned char mac[6], char *err, size_t errn)
{
    struct {
        struct nlmsghdr nlh;
        struct ndmsg ndm;
        char attrs[128];
    } req;
    struct in_addr addr;
    unsigned idx;
    int ret;

    if (!rw_hw_allowed()) {
        if (err)
            snprintf(err, errn, "hardware access is disabled");
        return -1;
    }
    if (inet_pton(AF_INET, ip, &addr) != 1) {
        if (err)
            snprintf(err, errn, "bad IPv4 address: %s", ip);
        return -1;
    }
    idx = if_nametoindex(ifname);
    if (idx == 0) {
        if (err)
            snprintf(err, errn, "interface %s does not exist", ifname);
        return -1;
    }
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
    req.nlh.nlmsg_type = RTM_NEWNEIGH;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK;
    req.ndm.ndm_family = AF_INET;
    req.ndm.ndm_ifindex = (int)idx;
    req.ndm.ndm_state = NUD_PERMANENT;
    nl_addattr(&req.nlh, sizeof(req), NDA_DST, &addr, sizeof(addr));
    nl_addattr(&req.nlh, sizeof(req), NDA_LLADDR, mac, 6);
    ret = nl_talk(&req.nlh);
    if (ret != 0) {
        if (err)
            snprintf(err, errn, "%s", strerror(-ret));
        return -1;
    }
    return 0;
}

int net_ping(const char *host, int count, int timeout_ms)
{
    struct sockaddr_in dst;
    struct timeval tv;
    char packet[64];
    char recvbuf[1024];
    struct icmphdr *icmp;
    int fd;
    int sent = 0, received = 0;
    int seq;
    int i;
    uint16_t ident;
    double total = 0.0, min = 0.0, max = 0.0;

    if (count <= 0)
        count = 4;
    if (timeout_ms <= 0)
        timeout_ms = 1000;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    if (inet_pton(AF_INET, host, &dst.sin_addr) != 1) {
        printf("invalid address: %s\n", host);
        return 0;
    }
    fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (fd < 0) {
        printf("ping: cannot open raw socket: %s\n", strerror(errno));
        return 0;
    }
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ident = (uint16_t)(getpid() & 0xffff);

    printf("  SEQ HOST                                     SIZE TTL TIME  STATUS\n");
    for (seq = 0; seq < count; seq++) {
        double t0, dt;
        ssize_t n;
        struct sockaddr_in from;
        socklen_t fromlen = sizeof(from);
        int ihl;
        struct iphdr *iph;
        struct icmphdr *reply;

        memset(packet, 0, sizeof(packet));
        icmp = (struct icmphdr *)packet;
        icmp->type = ICMP_ECHO;
        icmp->code = 0;
        icmp->un.echo.id = htons(ident);
        icmp->un.echo.sequence = htons((uint16_t)seq);
        for (i = 0; i < 32; i++)
            packet[sizeof(struct icmphdr) + i] = (char)('a' + (i % 26));
        icmp->checksum = 0;
        icmp->checksum = icmp_checksum(packet, sizeof(struct icmphdr) + 32);

        t0 = now_ms();
        if (sendto(fd, packet, sizeof(struct icmphdr) + 32, 0,
                   (struct sockaddr *)&dst, sizeof(dst)) < 0) {
            printf("ping: send failed: %s\n", strerror(errno));
            break;
        }
        sent++;
        n = recvfrom(fd, recvbuf, sizeof(recvbuf), 0,
                     (struct sockaddr *)&from, &fromlen);
        if (n <= 0) {
            printf("%5d %-40s %4s %3s %-5s %s\n", seq, host, "-", "-", "-", "timeout");
            continue;
        }
        dt = now_ms() - t0;
        iph = (struct iphdr *)recvbuf;
        ihl = iph->ihl * 4;
        if (n < ihl + (ssize_t)sizeof(struct icmphdr))
            continue;
        reply = (struct icmphdr *)(recvbuf + ihl);
        if (reply->type != ICMP_ECHOREPLY ||
            reply->un.echo.id != htons(ident) ||
            reply->un.echo.sequence != htons((uint16_t)seq))
            continue;
        received++;
        total += dt;
        if (received == 1 || dt < min)
            min = dt;
        if (dt > max)
            max = dt;
        {
            char hostbuf[48];
            rw_strlcpy(hostbuf, host, sizeof(hostbuf));
            printf("%5d %-40s %4d %3d %-5.1fms\n", seq, hostbuf,
                   32 + 8, iph->ttl, dt);
        }
    }
    {
        double loss = sent ? 100.0 * (double)(sent - received) / (double)sent : 0.0;
        printf("    sent=%d received=%d packet-loss=%.0f%%", sent, received, loss);
        if (received > 0)
            printf(" min-rtt=%.0fms avg-rtt=%.0fms max-rtt=%.0fms",
                   min, total / received, max);
        printf("\n");
    }
    close(fd);
    return received;
}

int net_ping_gateway(const char *ifname, const char *gateway, int timeout_ms)
{
    struct sockaddr_in dst;
    char packet[32];
    char recvbuf[1024];
    struct icmphdr *icmp;
    struct timeval tv;
    double deadline;
    uint16_t ident;
    int fd, n, i;

    if (gateway == NULL || inet_pton(AF_INET, gateway, &dst.sin_addr) != 1)
        return -1;
    if (timeout_ms <= 0)
        timeout_ms = 600;
    fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (fd < 0)
        return -1;
    if (ifname != NULL && ifname[0] != '\0') {
        if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname,
                       (socklen_t)strlen(ifname) + 1) != 0) {
            close(fd);
            return -1;
        }
    }
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    inet_pton(AF_INET, gateway, &dst.sin_addr);
    memset(packet, 0, sizeof(packet));
    icmp = (struct icmphdr *)packet;
    icmp->type = ICMP_ECHO;
    icmp->code = 0;
    ident = (uint16_t)((getpid() ^ 0x5257) & 0xffff);
    icmp->un.echo.id = htons(ident);
    icmp->un.echo.sequence = htons(1);
    for (i = 0; i < 8; i++)
        packet[sizeof(struct icmphdr) + i] = (char)(0x40 + i);
    icmp->checksum = 0;
    icmp->checksum = icmp_checksum(packet, sizeof(struct icmphdr) + 8);
    if (sendto(fd, packet, sizeof(struct icmphdr) + 8, 0,
               (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        close(fd);
        return -1;
    }
    deadline = now_ms() + timeout_ms;
    for (;;) {
        struct pollfd pfd;
        double remain = deadline - now_ms();
        int wait_ms;
        struct sockaddr_in from;
        socklen_t fromlen = sizeof(from);
        int ihl;
        struct iphdr *iph;
        struct icmphdr *reply;

        if (remain <= 0)
            break;
        wait_ms = (int)remain;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        n = poll(&pfd, 1, wait_ms);
        if (n <= 0) {
            if (n < 0 && errno == EINTR)
                continue;
            break;
        }
        n = (int)recvfrom(fd, recvbuf, sizeof(recvbuf), 0,
                          (struct sockaddr *)&from, &fromlen);
        if (n <= 0)
            continue;
        if (from.sin_addr.s_addr != dst.sin_addr.s_addr)
            continue;
        iph = (struct iphdr *)recvbuf;
        ihl = iph->ihl * 4;
        if (n < ihl + (int)sizeof(struct icmphdr))
            continue;
        reply = (struct icmphdr *)(recvbuf + ihl);
        if (reply->type == ICMP_ECHOREPLY &&
            reply->un.echo.id == htons(ident) &&
            reply->un.echo.sequence == htons(1)) {
            close(fd);
            return 0;
        }
    }
    close(fd);
    return -1;
}

int net_ip_forward_set(int enabled)
{
    if (!rw_hw_allowed())
        return -1;
    return rw_write_file("/proc/sys/net/ipv4/ip_forward", enabled ? "1" : "0");
}

int net_ip_forward_enable(void)
{
    return net_ip_forward_set(1);
}

/* ------------------------------------------------------------------ */
/* Kernel modules                                                      */
/* ------------------------------------------------------------------ */

static int find_module(const char *name, char *out, size_t outn)
{
    struct utsname u;
    char dir[256];
    char path[512];

    snprintf(path, sizeof(path), "/lib/modules/%s.ko", name);
    if (rw_file_exists(path)) {
        rw_strlcpy(out, path, outn);
        return 0;
    }
    if (uname(&u) != 0)
        return -1;
    snprintf(dir, sizeof(dir), "/lib/modules/%s", u.release);
    snprintf(path, sizeof(path), "%s/%s.ko", dir, name);
    if (rw_file_exists(path)) {
        rw_strlcpy(out, path, outn);
        return 0;
    }
    snprintf(path, sizeof(path), "%s/kernel/net/%s.ko", dir, name);
    if (rw_file_exists(path)) {
        rw_strlcpy(out, path, outn);
        return 0;
    }
    return -1;
}

static void load_module(const char *name)
{
    char path[512];
    int fd;

    if (find_module(name, path, sizeof(path)) != 0)
        return;
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return;
    if (syscall(SYS_finit_module, fd, "", 0) != 0) {
        if (errno != EEXIST)
            rw_log(1, "system", "cannot load module %s: %s", name, strerror(errno));
    }
    close(fd);
}

void net_module_init(void)
{
    static const char *mods[] = {
        "libcrc32c",
        "llc", "stp", "garp", "bridge", "8021q",
        "x_tables", "ip_tables", "iptable_filter",
        "nf_defrag_ipv4", "nf_defrag_ipv6", "nf_conntrack",
        "nf_nat", "iptable_nat", "xt_nat", "xt_MASQUERADE",
        "ipt_MASQUERADE", "nf_reject_ipv4",
        "ipt_REJECT", "xt_tcpudp", "xt_state",
        NULL
    };
    int i;

    for (i = 0; mods[i] != NULL; i++)
        load_module(mods[i]);
}
