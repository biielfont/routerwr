#define _GNU_SOURCE
#include "net.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <fcntl.h>
#include <linux/errqueue.h>
#include <linux/if_addr.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/icmp6.h>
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

/* Fast path for the periodic traffic poll: presence, link state and byte
 * counters with a single ioctl and two counter reads per interface instead of
 * the full net_if_stat() (MTU, MAC, speed, duplex, operstate). */
int net_if_counters(const char *osname, int *present, int *up,
                    uint64_t *rx_bytes, uint64_t *tx_bytes)
{
    struct ifreq ifr;
    char path[256];

    *present = 0;
    *up = 0;
    *rx_bytes = 0;
    *tx_bytes = 0;
    if (net_open() != 0)
        return -1;
    memset(&ifr, 0, sizeof(ifr));
    rw_strlcpy(ifr.ifr_name, osname, IFNAMSIZ);
    if (ioctl(g_sock, SIOCGIFFLAGS, &ifr) != 0)
        return -1;
    *present = 1;
    *up = (ifr.ifr_flags & IFF_UP) ? 1 : 0;
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_bytes", osname);
    read_uint_file(path, rx_bytes);
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/tx_bytes", osname);
    read_uint_file(path, tx_bytes);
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

#if defined(__GNUC__)
__attribute__((noinline))
#endif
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

/* ------------------------------------------------------------------ */
/* IPv6 (netlink)                                                      */
/* ------------------------------------------------------------------ */

static int parse_cidr6(const char *s, struct in6_addr *addr, int *prefix,
                       char *err, size_t errn)
{
    char tmp[128];
    char *slash;
    char *end;

    if (s == NULL)
        goto bad;
    if (strlen(s) >= sizeof(tmp))
        goto bad;
    rw_strlcpy(tmp, s, sizeof(tmp));
    slash = strchr(tmp, '/');
    if (slash != NULL) {
        long p;
        *slash = '\0';
        if (slash[1] == '\0')
            goto bad;
        p = strtol(slash + 1, &end, 10);
        if (*end != '\0' || p < 0 || p > 128)
            goto bad;
        *prefix = (int)p;
    } else {
        *prefix = 128;
    }
    if (inet_pton(AF_INET6, tmp, addr) != 1)
        goto bad;
    return 0;
bad:
    if (err)
        snprintf(err, errn, "bad IPv6 address: %s", s ? s : "");
    return -1;
}

int net_ip6_add(const char *ifname, const char *cidr, char *err, size_t errn)
{
    struct {
        struct nlmsghdr nlh;
        struct ifaddrmsg ifa;
        char attrs[256];
    } req;
    struct in6_addr addr;
    int prefix;
    unsigned idx;
    int ret;

    if (!rw_hw_allowed()) {
        if (err)
            snprintf(err, errn, "hardware access is disabled (run as init or set ROUTERWR_HW=1)");
        return -1;
    }
    if (parse_cidr6(cidr, &addr, &prefix, err, errn) != 0)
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
    req.ifa.ifa_family = AF_INET6;
    req.ifa.ifa_prefixlen = (unsigned char)prefix;
    req.ifa.ifa_index = idx;
    if (IN6_IS_ADDR_LINKLOCAL(&addr) || IN6_IS_ADDR_MULTICAST(&addr))
        req.ifa.ifa_scope = RT_SCOPE_LINK;
    else if (IN6_IS_ADDR_LOOPBACK(&addr))
        req.ifa.ifa_scope = RT_SCOPE_HOST;
    else
        req.ifa.ifa_scope = RT_SCOPE_UNIVERSE;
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

int net_ip6_del(const char *ifname, const char *cidr, char *err, size_t errn)
{
    struct {
        struct nlmsghdr nlh;
        struct ifaddrmsg ifa;
        char attrs[256];
    } req;
    struct in6_addr addr;
    int prefix;
    unsigned idx;
    int ret;

    if (!rw_hw_allowed()) {
        if (err)
            snprintf(err, errn, "hardware access is disabled");
        return -1;
    }
    if (parse_cidr6(cidr, &addr, &prefix, err, errn) != 0)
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
    req.ifa.ifa_family = AF_INET6;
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

static int route6_talk(int type, const char *dst, const char *gateway,
                       const char *iface, int metric, int blackhole, int flags,
                       char *err, size_t errn)
{
    struct {
        struct nlmsghdr nlh;
        struct rtmsg rtm;
        char attrs[512];
    } req;
    struct in6_addr daddr, gwaddr;
    int prefix = 0;
    int has_gw = 0;
    unsigned oif = 0;
    int ret;

    memset(&req, 0, sizeof(req));
    memset(&daddr, 0, sizeof(daddr));
    if (dst != NULL && strcmp(dst, "::/0") != 0 && strcmp(dst, "::") != 0) {
        if (parse_cidr6(dst, &daddr, &prefix, err, errn) != 0)
            return -1;
    }
    if (!blackhole && gateway != NULL && gateway[0] != '\0' &&
        strcmp(gateway, "::") != 0) {
        if (inet_pton(AF_INET6, gateway, &gwaddr) != 1) {
            if (err)
                snprintf(err, errn, "bad IPv6 gateway: %s", gateway);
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
    req.rtm.rtm_family = AF_INET6;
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

int net_route6_add(const char *dst, const char *gateway, const char *iface,
                   int metric, int blackhole, char *err, size_t errn)
{
    if (!rw_hw_allowed()) {
        if (err)
            snprintf(err, errn, "hardware access is disabled");
        return -1;
    }
    return route6_talk(RTM_NEWROUTE, dst, gateway, iface, metric, blackhole,
                       NLM_F_CREATE | NLM_F_REPLACE, err, errn);
}

int net_route6_del(const char *dst, const char *gateway, const char *iface,
                   int metric, int blackhole, char *err, size_t errn)
{
    if (!rw_hw_allowed()) {
        if (err)
            snprintf(err, errn, "hardware access is disabled");
        return -1;
    }
    return route6_talk(RTM_DELROUTE, dst, gateway, iface, metric, blackhole,
                       0, err, errn);
}

/* Main-table IPv6 routes via netlink RTM_GETROUTE dump. */
int net_route6_list(rw_ipv6_route_live *out, int max)
{
    struct {
        struct nlmsghdr nlh;
        struct rtmsg rtm;
    } req;
    struct sockaddr_nl nladdr;
    char buf[8192];
    int fd, n = 0;

    if (out == NULL || max <= 0)
        return 0;
    if (!rw_hw_allowed())
        return 0;
    fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0)
        return 0;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
    req.nlh.nlmsg_type = RTM_GETROUTE;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = (unsigned)time(NULL) ^ 0x7236u;
    req.rtm.rtm_family = AF_INET6;
    memset(&nladdr, 0, sizeof(nladdr));
    nladdr.nl_family = AF_NETLINK;
    if (sendto(fd, &req, req.nlh.nlmsg_len, 0,
               (struct sockaddr *)&nladdr, sizeof(nladdr)) < 0) {
        close(fd);
        return 0;
    }
    for (;;) {
        ssize_t len = recv(fd, buf, sizeof(buf), 0);
        struct nlmsghdr *h;

        if (len <= 0)
            break;
        for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)len);
             h = NLMSG_NEXT(h, len)) {
            struct rtmsg *rtm;
            struct rtattr *rta;
            int alen;
            char dst[64] = "::/0", gw[64] = "", dev[32] = "";
            int metric = 0;

            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR)
                goto done;
            if (h->nlmsg_type != RTM_NEWROUTE)
                continue;
            if (n >= max)
                goto done;
            rtm = (struct rtmsg *)NLMSG_DATA(h);
            if (rtm->rtm_family != AF_INET6 || rtm->rtm_table != RT_TABLE_MAIN)
                continue;
            alen = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(*rtm)));
            for (rta = (struct rtattr *)((char *)rtm + NLMSG_ALIGN(sizeof(*rtm)));
                 RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen)) {
                if (rta->rta_type == RTA_DST && RTA_PAYLOAD(rta) >= 16) {
                    char ip[64];
                    if (inet_ntop(AF_INET6, RTA_DATA(rta), ip, sizeof(ip)) != NULL)
                        snprintf(dst, sizeof(dst), "%.45s/%u", ip,
                                 (unsigned)rtm->rtm_dst_len);
                } else if (rta->rta_type == RTA_GATEWAY &&
                           RTA_PAYLOAD(rta) >= 16) {
                    inet_ntop(AF_INET6, RTA_DATA(rta), gw, sizeof(gw));
                } else if (rta->rta_type == RTA_OIF &&
                           RTA_PAYLOAD(rta) >= sizeof(int)) {
                    int idx = *(int *)RTA_DATA(rta);
                    if_indextoname((unsigned)idx, dev);
                } else if (rta->rta_type == RTA_PRIORITY &&
                           RTA_PAYLOAD(rta) >= sizeof(unsigned)) {
                    metric = (int)(*(unsigned *)RTA_DATA(rta));
                }
            }
            memset(&out[n], 0, sizeof(out[n]));
            rw_strlcpy(out[n].dst, dst, sizeof(out[n].dst));
            rw_strlcpy(out[n].gateway, gw, sizeof(out[n].gateway));
            rw_strlcpy(out[n].iface, dev, sizeof(out[n].iface));
            out[n].metric = metric;
            out[n].proto = (int)rtm->rtm_protocol;
            n++;
        }
    }
done:
    close(fd);
    return n;
}

int net_ipv6_forward_set(int enabled)
{
    char path[128];
    int failed = 0;

    if (!rw_hw_allowed())
        return -1;
    /* Global switch plus every existing interface so a newly created
     * interface also inherits forwarding via the "default" key. */
    if (rw_write_file("/proc/sys/net/ipv6/conf/all/forwarding",
                      enabled ? "1" : "0") != 0)
        failed = -1;
    rw_write_file("/proc/sys/net/ipv6/conf/default/forwarding",
                  enabled ? "1" : "0");
    {
        struct ifaddrs *list = NULL, *ifa;
        if (getifaddrs(&list) == 0) {
            for (ifa = list; ifa != NULL; ifa = ifa->ifa_next) {
                if (ifa->ifa_name == NULL)
                    continue;
                snprintf(path, sizeof(path),
                         "/proc/sys/net/ipv6/conf/%s/forwarding",
                         ifa->ifa_name);
                rw_write_file(path, enabled ? "1" : "0");
            }
            freeifaddrs(list);
        }
    }
    return failed;
}

int net_ipv6_accept_ra_set(int enabled)
{
    int failed = 0;

    if (!rw_hw_allowed())
        return -1;
    if (rw_write_file("/proc/sys/net/ipv6/conf/all/accept_ra",
                      enabled ? "1" : "0") != 0)
        failed = -1;
    rw_write_file("/proc/sys/net/ipv6/conf/default/accept_ra",
                  enabled ? "1" : "0");
    return failed;
}

/* Live IPv6 addresses from the kernel (getifaddrs). Link-local addresses are
 * included; callers decide whether to show them. */
int net_ipv6_addr_list(rw_ipv6_live *out, int max)
{
    struct ifaddrs *list = NULL, *ifa;
    int n = 0;

    if (out == NULL || max <= 0)
        return 0;
    if (getifaddrs(&list) != 0)
        return 0;
    for (ifa = list; ifa != NULL && n < max; ifa = ifa->ifa_next) {
        struct sockaddr_in6 *sin6;
        struct in6_addr mask;
        int p = 0, b;
        const unsigned char *mbytes;

        if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != AF_INET6)
            continue;
        sin6 = (struct sockaddr_in6 *)ifa->ifa_addr;
        memset(&out[n], 0, sizeof(out[n]));
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, out[n].address,
                      sizeof(out[n].address)) == NULL)
            continue;
        rw_strlcpy(out[n].iface, ifa->ifa_name ? ifa->ifa_name : "",
                   sizeof(out[n].iface));
        memset(&mask, 0, sizeof(mask));
        if (ifa->ifa_netmask != NULL &&
            ifa->ifa_netmask->sa_family == AF_INET6)
            mask = ((struct sockaddr_in6 *)ifa->ifa_netmask)->sin6_addr;
        mbytes = (const unsigned char *)&mask;
        for (b = 0; b < 16; b++) {
            unsigned char v = mbytes[b];
            while (v & 0x80) { p++; v <<= 1; }
            if (mbytes[b] != 0xff)
                break;
        }
        out[n].prefix = p;
        n++;
    }
    freeifaddrs(list);
    return n;
}

static const char *ndp_state_name(unsigned short st)
{
    if (st & NUD_PERMANENT) return "permanent";
    if (st & NUD_REACHABLE) return "reachable";
    if (st & NUD_STALE) return "stale";
    if (st & NUD_DELAY) return "delay";
    if (st & NUD_PROBE) return "probe";
    if (st & NUD_FAILED) return "failed";
    if (st & NUD_NOARP) return "noarp";
    if (st & NUD_INCOMPLETE) return "incomplete";
    return "none";
}

/* IPv6 neighbour (NDP) cache via netlink RTM_GETNEIGH dump. */
int net_ndp_list(rw_ndp_entry *out, int max)
{
    struct {
        struct nlmsghdr nlh;
        struct ndmsg ndm;
    } req;
    struct sockaddr_nl nladdr;
    char buf[8192];
    int fd, n = 0;

    if (out == NULL || max <= 0)
        return 0;
    if (!rw_hw_allowed())
        return 0;
    fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0)
        return 0;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
    req.nlh.nlmsg_type = RTM_GETNEIGH;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = (unsigned)time(NULL) ^ 0x6e64u;
    req.ndm.ndm_family = AF_INET6;
    memset(&nladdr, 0, sizeof(nladdr));
    nladdr.nl_family = AF_NETLINK;
    if (sendto(fd, &req, req.nlh.nlmsg_len, 0,
               (struct sockaddr *)&nladdr, sizeof(nladdr)) < 0) {
        close(fd);
        return 0;
    }
    for (;;) {
        ssize_t len = recv(fd, buf, sizeof(buf), 0);
        struct nlmsghdr *h;
        if (len <= 0)
            break;
        for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)len);
             h = NLMSG_NEXT(h, len)) {
            struct ndmsg *ndm;
            struct rtattr *rta;
            int alen;
            char ip[64] = "", mac[32] = "", dev[32] = "";
            int have_ip = 0;

            if (h->nlmsg_type == NLMSG_DONE)
                goto done;
            if (h->nlmsg_type == NLMSG_ERROR)
                goto done;
            if (h->nlmsg_type != RTM_NEWNEIGH)
                continue;
            if (n >= max)
                goto done;
            ndm = (struct ndmsg *)NLMSG_DATA(h);
            if (ndm->ndm_family != AF_INET6)
                continue;
            alen = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(*ndm)));
            for (rta = (struct rtattr *)((char *)ndm + NLMSG_ALIGN(sizeof(*ndm)));
                 RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen)) {
                if (rta->rta_type == NDA_DST && RTA_PAYLOAD(rta) >= 16) {
                    if (inet_ntop(AF_INET6, RTA_DATA(rta), ip, sizeof(ip)) != NULL)
                        have_ip = 1;
                } else if (rta->rta_type == NDA_LLADDR &&
                           RTA_PAYLOAD(rta) >= 6) {
                    const unsigned char *m = RTA_DATA(rta);
                    snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
                             m[0], m[1], m[2], m[3], m[4], m[5]);
                } else if (rta->rta_type == NDA_IFINDEX &&
                           RTA_PAYLOAD(rta) >= sizeof(int)) {
                    int idx = *(int *)RTA_DATA(rta);
                    if_indextoname((unsigned)idx, dev);
                }
            }
            if (!have_ip)
                continue;
            if (dev[0] == '\0')
                if_indextoname(ndm->ndm_ifindex, dev);
            memset(&out[n], 0, sizeof(out[n]));
            rw_strlcpy(out[n].address, ip, sizeof(out[n].address));
            rw_strlcpy(out[n].mac, mac[0] ? mac : "(incomplete)",
                       sizeof(out[n].mac));
            rw_strlcpy(out[n].iface, dev, sizeof(out[n].iface));
            rw_strlcpy(out[n].state, ndp_state_name(ndm->ndm_state),
                       sizeof(out[n].state));
            n++;
        }
    }
done:
    close(fd);
    return n;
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
    if (host != NULL && strchr(host, ':') != NULL)
        return net_ping6(host, count, timeout_ms);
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
}

int net_ping6(const char *host, int count, int timeout_ms)
{
    struct sockaddr_in6 dst;
    struct timeval tv;
    unsigned char packet[64];
    unsigned char recvbuf[1024];
    struct icmp6_hdr *icmp6;
    int fd;
    int sent = 0, received = 0;
    int seq, i;
    uint16_t ident;
    double total = 0.0, min = 0.0, max = 0.0;

    if (count <= 0)
        count = 4;
    if (timeout_ms <= 0)
        timeout_ms = 1000;
    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    if (inet_pton(AF_INET6, host, &dst.sin6_addr) != 1) {
        printf("invalid address: %s\n", host);
        return 0;
    }
    fd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    if (fd < 0) {
        printf("ping: cannot open raw socket: %s\n", strerror(errno));
        return 0;
    }
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    {
        int one = 1;
        setsockopt(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &one, sizeof(one));
    }
    ident = (uint16_t)(getpid() & 0xffff);

    printf("  SEQ HOST                                     SIZE HOPS TIME  STATUS\n");
    for (seq = 0; seq < count; seq++) {
        double t0, dt;
        ssize_t n;
        struct sockaddr_in6 from;
        struct iovec iov;
        struct msghdr msg;
        unsigned char ctrl[128];
        int hops = -1;
        struct cmsghdr *cm;

        memset(packet, 0, sizeof(packet));
        icmp6 = (struct icmp6_hdr *)packet;
        icmp6->icmp6_type = ICMP6_ECHO_REQUEST;
        icmp6->icmp6_code = 0;
        icmp6->icmp6_id = htons(ident);
        icmp6->icmp6_seq = htons((uint16_t)seq);
        for (i = 0; i < 32; i++)
            packet[sizeof(struct icmp6_hdr) + i] = (unsigned char)('a' + (i % 26));

        t0 = now_ms();
        if (sendto(fd, packet, sizeof(struct icmp6_hdr) + 32, 0,
                   (struct sockaddr *)&dst, sizeof(dst)) < 0) {
            printf("ping: send failed: %s\n", strerror(errno));
            break;
        }
        sent++;
        {
            double deadline = t0 + timeout_ms;
            int got = 0;
            for (;;) {
                double remain = deadline - now_ms();
                struct pollfd pfd;
                int pr;
                if (remain <= 0)
                    break;
                pfd.fd = fd;
                pfd.events = POLLIN;
                pfd.revents = 0;
                pr = poll(&pfd, 1, (int)remain);
                if (pr <= 0) {
                    if (pr < 0 && errno == EINTR)
                        continue;
                    break;
                }
                memset(&from, 0, sizeof(from));
                memset(&msg, 0, sizeof(msg));
                iov.iov_base = recvbuf;
                iov.iov_len = sizeof(recvbuf);
                msg.msg_name = &from;
                msg.msg_namelen = sizeof(from);
                msg.msg_iov = &iov;
                msg.msg_iovlen = 1;
                msg.msg_control = ctrl;
                msg.msg_controllen = sizeof(ctrl);
                n = recvmsg(fd, &msg, 0);
                if (n < (ssize_t)sizeof(struct icmp6_hdr))
                    continue;
                icmp6 = (struct icmp6_hdr *)recvbuf;
                if (icmp6->icmp6_type != ICMP6_ECHO_REPLY ||
                    icmp6->icmp6_id != htons(ident) ||
                    icmp6->icmp6_seq != htons((uint16_t)seq))
                    continue;
                /* Raw ICMPv6 sockets see replies from every host; only
                 * accept the one coming from the pinged address. */
                if (memcmp(&from.sin6_addr, &dst.sin6_addr,
                           sizeof(dst.sin6_addr)) != 0)
                    continue;
                got = 1;
                break;
            }
            if (!got) {
                printf("%5d %-40s %4s %4s %-5s %s\n", seq, host, "-", "-", "-", "timeout");
                continue;
            }
        }
        for (cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == IPPROTO_IPV6 &&
                cm->cmsg_type == IPV6_HOPLIMIT)
                memcpy(&hops, CMSG_DATA(cm), sizeof(hops));
        }
        dt = now_ms() - t0;
        if (n < (ssize_t)sizeof(struct icmp6_hdr))
            continue;
        icmp6 = (struct icmp6_hdr *)recvbuf;
        if (icmp6->icmp6_type != ICMP6_ECHO_REPLY ||
            icmp6->icmp6_id != htons(ident) ||
            icmp6->icmp6_seq != htons((uint16_t)seq))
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
            printf("%5d %-40s %4d %4d %-5.1fms\n", seq, hostbuf, 32 + 8, hops, dt);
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

int net_ping_gateway6(const char *ifname, const char *gateway, int timeout_ms)
{
    struct sockaddr_in6 dst;
    struct icmp6_hdr req;
    unsigned char recvbuf[1024];
    uint16_t ident;
    int fd, i;

    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    if (gateway == NULL || inet_pton(AF_INET6, gateway, &dst.sin6_addr) != 1)
        return -1;
    if (timeout_ms <= 0)
        timeout_ms = 600;
    fd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    if (fd < 0)
        return -1;
    if (ifname != NULL && ifname[0] != '\0') {
        unsigned idx = if_nametoindex(ifname);
        if (idx == 0 ||
            setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname,
                       (socklen_t)strlen(ifname) + 1) != 0) {
            close(fd);
            return -1;
        }
        if (IN6_IS_ADDR_LINKLOCAL(&dst.sin6_addr))
            dst.sin6_scope_id = idx;
    }
    memset(&req, 0, sizeof(req));
    req.icmp6_type = ICMP6_ECHO_REQUEST;
    req.icmp6_code = 0;
    ident = (uint16_t)((getpid() ^ 0x5256) & 0xffff);
    req.icmp6_id = htons(ident);
    req.icmp6_seq = htons(1);
    {
        unsigned char pkt[sizeof(req) + 8];
        memcpy(pkt, &req, sizeof(req));
        for (i = 0; i < 8; i++)
            pkt[sizeof(req) + i] = (unsigned char)(0x40 + i);
        if (sendto(fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&dst,
                   sizeof(dst)) < 0) {
            close(fd);
            return -1;
        }
    }
    {
        double deadline = now_ms() + timeout_ms;
        for (;;) {
            struct pollfd pfd;
            double remain = deadline - now_ms();
            int n;
            struct sockaddr_in6 from;
            socklen_t fromlen = sizeof(from);
            struct icmp6_hdr *reply;

            if (remain <= 0)
                break;
            pfd.fd = fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            n = poll(&pfd, 1, (int)remain);
            if (n <= 0) {
                if (n < 0 && errno == EINTR)
                    continue;
                break;
            }
            n = (int)recvfrom(fd, recvbuf, sizeof(recvbuf), 0,
                              (struct sockaddr *)&from, &fromlen);
            if (n < (int)sizeof(struct icmp6_hdr))
                continue;
            reply = (struct icmp6_hdr *)recvbuf;
            if (reply->icmp6_type == ICMP6_ECHO_REPLY &&
                reply->icmp6_id == htons(ident) &&
                reply->icmp6_seq == htons(1) &&
                memcmp(&from.sin6_addr, &dst.sin6_addr,
                       sizeof(dst.sin6_addr)) == 0) {
                close(fd);
                return 0;
            }
        }
    }
    close(fd);
    return -1;
}

int net_ra_send(const rw_ra_params *p, char *err, size_t errn)
{
    struct sockaddr_in6 dst;
    unsigned char pkt[384];
    unsigned char mac[6];
    struct in6_addr prefix;
    int plen = 64, len = 16, hops = 255, ifindex;
    int have_prefix = 0;
    int fd;
    uint32_t u32;
    uint16_t u16;

    if (p == NULL || p->iface[0] == '\0')
        return -1;
    ifindex = (int)if_nametoindex(p->iface);
    if (ifindex == 0) {
        if (err)
            snprintf(err, errn, "interface %s does not exist", p->iface);
        return -1;
    }
    memset(&prefix, 0, sizeof(prefix));
    if (p->prefix[0] != '\0') {
        char tmp[96];
        char *slash;
        long v;

        rw_strlcpy(tmp, p->prefix, sizeof(tmp));
        slash = strchr(tmp, '/');
        plen = p->prefix_len;
        if (slash != NULL) {
            *slash = '\0';
            v = strtol(slash + 1, NULL, 10);
            if (v < 0 || v > 128) {
                if (err)
                    snprintf(err, errn, "bad prefix length");
                return -1;
            }
            plen = (int)v;
        }
        if (inet_pton(AF_INET6, tmp, &prefix) != 1 || plen < 0 || plen > 128) {
            if (err)
                snprintf(err, errn, "bad IPv6 prefix");
            return -1;
        }
        have_prefix = 1;
    }
    fd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    if (fd < 0) {
        if (err)
            snprintf(err, errn, "%s", strerror(errno));
        return -1;
    }
    setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops));
    setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &ifindex, sizeof(ifindex));
    setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, p->iface,
               (socklen_t)strlen(p->iface) + 1);

    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 134; /* Router Advertisement */
    pkt[1] = 0;
    pkt[4] = (unsigned char)(p->hop_limit & 0xff);
    pkt[5] = (unsigned char)((p->managed ? 0x80 : 0) | (p->other ? 0x40 : 0));
    if (!strcmp(p->preference, "high"))
        pkt[5] |= 0x08; /* Prf = 01 */
    else if (!strcmp(p->preference, "low"))
        pkt[5] |= 0x18; /* Prf = 11 */
    u16 = (uint16_t)(p->ra_lifetime < 0 ? 0 : p->ra_lifetime);
    pkt[6] = (unsigned char)(u16 >> 8);
    pkt[7] = (unsigned char)(u16 & 0xff);
    u32 = (uint32_t)p->reachable_time;
    pkt[8] = (unsigned char)(u32 >> 24);
    pkt[9] = (unsigned char)(u32 >> 16);
    pkt[10] = (unsigned char)(u32 >> 8);
    pkt[11] = (unsigned char)(u32 & 0xff);
    u32 = (uint32_t)p->retrans_time;
    pkt[12] = (unsigned char)(u32 >> 24);
    pkt[13] = (unsigned char)(u32 >> 16);
    pkt[14] = (unsigned char)(u32 >> 8);
    pkt[15] = (unsigned char)(u32 & 0xff);

    if (p->mtu > 0 && len + 8 <= (int)sizeof(pkt)) {
        pkt[len] = 5; /* MTU option */
        pkt[len + 1] = 1;
        u32 = (uint32_t)p->mtu;
        pkt[len + 4] = (unsigned char)(u32 >> 24);
        pkt[len + 5] = (unsigned char)(u32 >> 16);
        pkt[len + 6] = (unsigned char)(u32 >> 8);
        pkt[len + 7] = (unsigned char)(u32 & 0xff);
        len += 8;
    }
    if (net_iface_mac(p->iface, mac) == 0 && len + 8 <= (int)sizeof(pkt)) {
        int nonzero = 0, k;
        for (k = 0; k < 6; k++)
            nonzero |= mac[k];
        if (nonzero) {
            pkt[len] = 1; /* Source Link-Layer Address option */
            pkt[len + 1] = 1;
            memcpy(pkt + len + 2, mac, 6);
            len += 8;
        }
    }
    if (have_prefix && len + 32 <= (int)sizeof(pkt)) {
        pkt[len] = 3; /* Prefix Information option */
        pkt[len + 1] = 4;
        pkt[len + 2] = (unsigned char)plen;
        pkt[len + 3] = (unsigned char)((p->on_link ? 0x80 : 0) |
                                       (p->autonomous ? 0x40 : 0));
        u32 = (uint32_t)(p->valid_lifetime < 0 ? 0 : p->valid_lifetime);
        pkt[len + 4] = (unsigned char)(u32 >> 24);
        pkt[len + 5] = (unsigned char)(u32 >> 16);
        pkt[len + 6] = (unsigned char)(u32 >> 8);
        pkt[len + 7] = (unsigned char)(u32 & 0xff);
        u32 = (uint32_t)(p->preferred_lifetime < 0 ? 0 : p->preferred_lifetime);
        pkt[len + 8] = (unsigned char)(u32 >> 24);
        pkt[len + 9] = (unsigned char)(u32 >> 16);
        pkt[len + 10] = (unsigned char)(u32 >> 8);
        pkt[len + 11] = (unsigned char)(u32 & 0xff);
        memcpy(pkt + len + 16, &prefix, 16);
        len += 32;
    }
    /* Recursive DNS Server option (RDNSS, RFC 8106): type 25, length 3
     * (8-byte units), reserved, lifetime, one IPv6 address. */
    if (p->rdnss[0] != '\0' && len + 24 <= (int)sizeof(pkt)) {
        struct in6_addr dns;
        if (inet_pton(AF_INET6, p->rdnss, &dns) == 1) {
            pkt[len] = 25;
            pkt[len + 1] = 3;
            u32 = (uint32_t)(p->dns_lifetime < 0 ? 0 : p->dns_lifetime);
            pkt[len + 4] = (unsigned char)(u32 >> 24);
            pkt[len + 5] = (unsigned char)(u32 >> 16);
            pkt[len + 6] = (unsigned char)(u32 >> 8);
            pkt[len + 7] = (unsigned char)(u32 & 0xff);
            memcpy(pkt + len + 8, &dns, 16);
            len += 24;
        }
    }
    /* DNS Search List option (DNSSL, RFC 8106): type 31, labels in DNS wire
     * format, padded with zeros to a multiple of 8 bytes. */
    if (p->dnssl[0] != '\0') {
        unsigned char wire[136];
        const char *s = p->dnssl;
        int wl = 0, total, padded;

        while (*s == '.')
            s++;
        while (*s != '\0' && wl < (int)sizeof(wire) - 2) {
            const char *dot = strchr(s, '.');
            size_t lab = dot != NULL ? (size_t)(dot - s) : strlen(s);
            if (lab == 0) {
                s++;
                continue;
            }
            if (lab > 63)
                break;
            wire[wl++] = (unsigned char)lab;
            memcpy(wire + wl, s, lab);
            wl += (int)lab;
            if (dot == NULL)
                break;
            s = dot + 1;
        }
        wire[wl++] = 0;
        padded = (wl + 7) & ~7;
        total = 8 + padded;
        if (wl > 1 && total <= 255 * 8 && len + total <= (int)sizeof(pkt)) {
            memset(wire + wl, 0, (size_t)(padded - wl));
            pkt[len] = 31;
            pkt[len + 1] = (unsigned char)(total / 8);
            u32 = (uint32_t)(p->dns_lifetime < 0 ? 0 : p->dns_lifetime);
            pkt[len + 4] = (unsigned char)(u32 >> 24);
            pkt[len + 5] = (unsigned char)(u32 >> 16);
            pkt[len + 6] = (unsigned char)(u32 >> 8);
            pkt[len + 7] = (unsigned char)(u32 & 0xff);
            memcpy(pkt + len + 8, wire, (size_t)padded);
            len += total;
        }
    }

    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    inet_pton(AF_INET6, "ff02::1", &dst.sin6_addr);
    dst.sin6_scope_id = (unsigned)ifindex;
    if (sendto(fd, pkt, (size_t)len, 0, (struct sockaddr *)&dst,
               sizeof(dst)) < 0) {
        if (err)
            snprintf(err, errn, "%s", strerror(errno));
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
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

/* Resolves a dotted quad or a hostname to an IPv4 address. Returns 0 on
 * success. */
static int resolve_v4(const char *host, struct in_addr *out)
{
    struct addrinfo hints, *res = NULL;

    if (inet_pton(AF_INET, host, out) == 1)
        return 0;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || res == NULL)
        return -1;
    *out = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
    freeaddrinfo(res);
    return 0;
}

/* Sends one ICMP echo request to a host (IPv4 address or hostname). Returns 0
 * when the host answered before timeout_ms. Used by /tool netwatch. */
int net_probe_host(const char *host, int timeout_ms)
{
    struct in_addr addr;
    char ip[32];

    if (host == NULL || host[0] == '\0')
        return -1;
    if (inet_pton(AF_INET, host, &addr) == 1)
        return net_ping_gateway(NULL, host, timeout_ms);
    if (resolve_v4(host, &addr) != 0)
        return -1;
    if (inet_ntop(AF_INET, &addr, ip, sizeof(ip)) == NULL)
        return -1;
    return net_ping_gateway(NULL, ip, timeout_ms);
}

/* UDP traceroute: sends UDP probes with an increasing TTL and listens for
 * ICMP Time Exceeded / Port Unreachable with a raw ICMP socket. Each probe
 * uses its own destination port so late replies never match the wrong probe. */
/* Drain the socket error queue. Returns 1 and fills router/reached when an
 * ICMP Time Exceeded or Destination Unreachable for our probe was found.
 * Uses IP_RECVERR on the UDP socket, so traceroute works without
 * CAP_NET_RAW (root) like the old raw-socket version needed. */
static int tr_drain_err(int fd, const struct in_addr *target,
                        struct in_addr *router, int *reached)
{
    int found = 0;

    for (;;) {
        char cbuf[512];
        char data[64];
        struct iovec iov;
        struct msghdr msg;
        struct sockaddr_in from;
        struct cmsghdr *cm;
        ssize_t n;

        memset(&msg, 0, sizeof(msg));
        memset(&from, 0, sizeof(from));
        iov.iov_base = data;
        iov.iov_len = sizeof(data);
        msg.msg_name = &from;
        msg.msg_namelen = sizeof(from);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        n = recvmsg(fd, &msg, MSG_ERRQUEUE);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        for (cm = CMSG_FIRSTHDR(&msg); cm != NULL;
             cm = CMSG_NXTHDR(&msg, cm)) {
            struct sock_extended_err *ee;
            const struct sockaddr *off;
            struct in_addr offaddr;

            if (cm->cmsg_level != IPPROTO_IP ||
                cm->cmsg_type != IP_RECVERR ||
                cm->cmsg_len < CMSG_LEN(sizeof(*ee)))
                continue;
            ee = (struct sock_extended_err *)CMSG_DATA(cm);
            if (ee->ee_origin != SO_EE_ORIGIN_ICMP)
                continue;
            if (ee->ee_type != ICMP_TIME_EXCEEDED &&
                ee->ee_type != ICMP_DEST_UNREACH)
                continue;
            off = (const struct sockaddr *)(ee + 1);
            if ((const char *)off + sizeof(struct sockaddr_in) <=
                    cbuf + msg.msg_controllen &&
                off->sa_family == AF_INET) {
                offaddr = ((const struct sockaddr_in *)off)->sin_addr;
            } else if (from.sin_family == AF_INET) {
                offaddr = from.sin_addr;
            } else {
                continue;
            }
            if ((ee->ee_type == ICMP_DEST_UNREACH &&
                 ee->ee_code == ICMP_PORT_UNREACH) ||
                (ee->ee_type == ICMP_DEST_UNREACH &&
                 offaddr.s_addr == target->s_addr))
                *reached = 1;
            *router = offaddr;
            found = 1;
        }
    }
    return found;
}

int net_traceroute(const char *host, int hop_limit, int probes, int timeout_ms)
{
    struct sockaddr_in dst;
    struct sockaddr_in target;
    int sfd;
    int ttl;
    int one = 1;

    if (hop_limit <= 0)
        hop_limit = 30;
    if (hop_limit > 64)
        hop_limit = 64;
    if (probes <= 0)
        probes = 3;
    if (probes > 10)
        probes = 10;
    if (timeout_ms <= 0)
        timeout_ms = 1000;
    memset(&dst, 0, sizeof(dst));
    memset(&target, 0, sizeof(target));
    target.sin_family = AF_INET;
    if (host == NULL || resolve_v4(host, &target.sin_addr) != 0)
        return -2;
    {
        char ipbuf[48];
        inet_ntop(AF_INET, &target.sin_addr, ipbuf, sizeof(ipbuf));
        printf("traceroute to %s (%s), %d hops max, %d probe(s)\n",
               host, ipbuf, hop_limit, probes);
    }
    sfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sfd < 0) {
        printf("traceroute: cannot open socket: %s\n", strerror(errno));
        return -1;
    }
    if (setsockopt(sfd, IPPROTO_IP, IP_RECVERR, &one, sizeof(one)) != 0) {
        printf("traceroute: cannot enable ICMP error reporting: %s\n",
               strerror(errno));
        close(sfd);
        return -1;
    }
    printf("  # ADDRESS                          LOSS SENT   AVG  STATUS\n");
    for (ttl = 1; ttl <= hop_limit; ttl++) {
        int sent = 0, got = 0, reached = 0;
        double sum = 0.0;
        char addr[48] = "";
        int p;

        setsockopt(sfd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
        for (p = 0; p < probes; p++) {
            char payload = (char)(0x50 + p);
            uint16_t dport = htons((uint16_t)(33434 + ttl * 16 + p));
            double deadline, t0;
            int answered = 0;

            /* Discard stale ICMP errors from earlier probes. */
            tr_drain_err(sfd, &target.sin_addr, &(struct in_addr){0}, &reached);
            reached = 0;
            memset(&dst, 0, sizeof(dst));
            dst.sin_family = AF_INET;
            dst.sin_addr = target.sin_addr;
            dst.sin_port = dport;
            t0 = now_ms();
            if (sendto(sfd, &payload, 1, 0, (struct sockaddr *)&dst,
                       sizeof(dst)) < 0)
                continue;
            sent++;
            deadline = t0 + timeout_ms;
            while (!answered) {
                struct pollfd pfd;
                double remain = deadline - now_ms();
                int wait_ms;
                int n;
                struct in_addr router = {0};

                if (remain <= 0)
                    break;
                wait_ms = (int)remain;
                if (wait_ms < 1)
                    wait_ms = 1;
                pfd.fd = sfd;
                pfd.events = POLLIN | POLLERR;
                pfd.revents = 0;
                n = poll(&pfd, 1, wait_ms);
                if (n < 0 && errno == EINTR)
                    continue;
                if (n <= 0)
                    break;
                if (!(pfd.revents & (POLLERR | POLLIN)))
                    continue;
                if (tr_drain_err(sfd, &target.sin_addr, &router, &reached)) {
                    inet_ntop(AF_INET, &router, addr, sizeof(addr));
                    got++;
                    sum += now_ms() - t0;
                    answered = 1;
                } else if (!(pfd.revents & POLLERR)) {
                    char tmp[64];
                    if (recv(sfd, tmp, sizeof(tmp), 0) < 0 && errno != EAGAIN)
                        break;
                }
            }
        }
        if (sent == 0) {
            printf("%3d %-32s %3s %4d %6s  %s\n", ttl, "send failed", "-", 0,
                   "-", "");
            break;
        }
        if (got > 0) {
            printf("%3d %-32s %3.0f%% %4d %5.1fms%s\n", ttl, addr,
                   100.0 * (double)(sent - got) / (double)sent, sent,
                   sum / (double)got, reached ? "  reached" : "");
        } else {
            printf("%3d %-32s 100%% %4d %6s  timeout\n", ttl, "*", sent, "-");
        }
        if (reached)
            break;
    }
    close(sfd);
    return 0;
}

int net_wol(const char *mac, const char *ifname, const char *address)
{
    unsigned int m[6];
    unsigned char pkt[102];
    struct sockaddr_in dst;
    int fd, i;
    char macbuf[32];

    if (mac == NULL ||
        sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x", &m[0], &m[1], &m[2], &m[3],
               &m[4], &m[5]) != 6)
        return -2;
    memset(pkt, 0xff, 6);
    for (i = 0; i < 16; i++)
        pkt[6 + i * 6 + 0] = (unsigned char)m[0],
        pkt[6 + i * 6 + 1] = (unsigned char)m[1],
        pkt[6 + i * 6 + 2] = (unsigned char)m[2],
        pkt[6 + i * 6 + 3] = (unsigned char)m[3],
        pkt[6 + i * 6 + 4] = (unsigned char)m[4],
        pkt[6 + i * 6 + 5] = (unsigned char)m[5];
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        printf("wol: cannot create socket: %s\n", strerror(errno));
        return -1;
    }
    {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
    }
    if (ifname != NULL && ifname[0] != '\0' &&
        net_socket_bind_device(fd, ifname) != 0) {
        printf("wol: cannot bind to %s: %s\n", ifname, strerror(errno));
        close(fd);
        return -1;
    }
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(9);
    if (address == NULL || address[0] == '\0')
        address = "255.255.255.255";
    if (inet_pton(AF_INET, address, &dst.sin_addr) != 1) {
        close(fd);
        return -3;
    }
    if (sendto(fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&dst,
               sizeof(dst)) != (ssize_t)sizeof(pkt)) {
        printf("wol: send failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    close(fd);
    snprintf(macbuf, sizeof(macbuf), "%02x:%02x:%02x:%02x:%02x:%02x",
             m[0], m[1], m[2], m[3], m[4], m[5]);
    printf("wake-on-lan: magic packet sent to %s (%s)\n", macbuf, address);
    if (ifname != NULL && ifname[0] != '\0')
        printf("  interface: %s\n", ifname);
    return 0;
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
