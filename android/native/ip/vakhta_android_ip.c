#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

/*
 * Android 11+ (targetSdk >= 30) SELinux denies `bind` and `nlmsg_readpriv`
 * (RTM_GETLINK) on `netlink_route_socket` for `untrusted_app`, causing
 * upstream iproute2 `ip` to fail with "Cannot bind netlink socket: Permission
 * denied". This compact Android-native `ip` utility uses Bionic's getifaddrs()
 * (non-binding RTM_GETADDR + SIOCGIFNAME/SIOCGIFFLAGS) and non-binding
 * RTM_GETROUTE (with /proc/net/route fallback) to implement `ip addr`,
 * `ip link`, and `ip route` (including -br/-brief, -c/-color, -4, -6).
 */

#define C_RESET "\033[0m"
#define C_IFACE "\033[1;36m"
#define C_UP "\033[32m"
#define C_DOWN "\033[31m"
#define C_INET "\033[35m"
#define C_INET6 "\033[34m"

typedef struct {
    int family;
    char addr[INET6_ADDRSTRLEN];
    int prefix;
} AddrEntry;

typedef struct {
    char name[IFNAMSIZ];
    unsigned int index;
    unsigned int flags;
    int mtu;
    AddrEntry *addrs;
    size_t addr_count;
    size_t addr_cap;
} IfaceEntry;

static int prefix_from_mask(const struct sockaddr *mask, int family) {
    if (!mask) return family == AF_INET ? 32 : 128;
    const uint8_t *bytes = NULL;
    size_t len = 0;
    if (family == AF_INET) {
        bytes = (const uint8_t *)&((const struct sockaddr_in *)mask)->sin_addr;
        len = 4;
    } else if (family == AF_INET6) {
        bytes = (const uint8_t *)&((const struct sockaddr_in6 *)mask)->sin6_addr;
        len = 16;
    } else {
        return 0;
    }
    int bits = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t b = bytes[i];
        while (b & 0x80) {
            bits++;
            b <<= 1;
        }
    }
    return bits;
}

static IfaceEntry *find_or_add_iface(
    IfaceEntry **list,
    size_t *count,
    size_t *cap,
    const char *name,
    unsigned int flags,
    int ioctl_fd
) {
    for (size_t i = 0; i < *count; i++) {
        if (strcmp((*list)[i].name, name) == 0) {
            (*list)[i].flags |= flags;
            return &(*list)[i];
        }
    }
    if (*count == *cap) {
        size_t ncap = *cap == 0 ? 16 : (*cap * 2);
        IfaceEntry *nlist = realloc(*list, ncap * sizeof(IfaceEntry));
        if (!nlist) return NULL;
        *list = nlist;
        *cap = ncap;
    }
    IfaceEntry *e = &(*list)[(*count)++];
    memset(e, 0, sizeof(*e));
    snprintf(e->name, sizeof(e->name), "%s", name);
    e->index = if_nametoindex(name);
    e->flags = flags;
    e->mtu = 0;
    if (ioctl_fd >= 0) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
        if (ioctl(ioctl_fd, SIOCGIFMTU, &ifr) == 0) {
            e->mtu = ifr.ifr_mtu;
        }
        if (ioctl(ioctl_fd, SIOCGIFFLAGS, &ifr) == 0) {
            e->flags = (unsigned int)ifr.ifr_flags;
        }
    }
    return e;
}

static void add_addr(IfaceEntry *e, int family, const char *addr_str, int prefix) {
    if (e->addr_count == e->addr_cap) {
        size_t ncap = e->addr_cap == 0 ? 4 : (e->addr_cap * 2);
        AddrEntry *na = realloc(e->addrs, ncap * sizeof(AddrEntry));
        if (!na) return;
        e->addrs = na;
        e->addr_cap = ncap;
    }
    AddrEntry *a = &e->addrs[e->addr_count++];
    a->family = family;
    snprintf(a->addr, sizeof(a->addr), "%s", addr_str);
    a->prefix = prefix;
}

static int cmp_iface(const void *a, const void *b) {
    const IfaceEntry *ia = (const IfaceEntry *)a;
    const IfaceEntry *ib = (const IfaceEntry *)b;
    if (ia->index != ib->index) return ia->index < ib->index ? -1 : 1;
    return strcmp(ia->name, ib->name);
}

static const char *operstate(unsigned int flags) {
    if (flags & IFF_LOOPBACK) return "UNKNOWN";
    if ((flags & IFF_UP) && (flags & IFF_RUNNING)) return "UP";
    if (flags & IFF_UP) return "UNKNOWN";
    return "DOWN";
}

static void format_flags(unsigned int flags, char *buf, size_t len) {
    buf[0] = '\0';
    struct {
        unsigned int bit;
        const char *name;
    } table[] = {
        {IFF_LOOPBACK, "LOOPBACK"},
        {IFF_BROADCAST, "BROADCAST"},
        {IFF_POINTOPOINT, "POINTOPOINT"},
        {IFF_MULTICAST, "MULTICAST"},
        {IFF_NOARP, "NOARP"},
        {IFF_UP, "UP"},
        {IFF_RUNNING, "LOWER_UP"},
    };
    size_t pos = 0;
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if (flags & table[i].bit) {
            pos += (size_t)snprintf(
                buf + pos,
                pos < len ? len - pos : 0,
                "%s%s",
                pos > 0 ? "," : "",
                table[i].name
            );
        }
    }
}

static int cmd_addr_or_link(bool link_only, bool brief, bool color, int family_filter, const char *dev_filter) {
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) {
        perror("getifaddrs");
        return 1;
    }

    int ioctl_fd = socket(AF_INET, SOCK_DGRAM, 0);
    IfaceEntry *ifaces = NULL;
    size_t count = 0, cap = 0;

    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name) continue;
        if (dev_filter && strcmp(ifa->ifa_name, dev_filter) != 0) continue;

        IfaceEntry *e = find_or_add_iface(&ifaces, &count, &cap, ifa->ifa_name, ifa->ifa_flags, ioctl_fd);
        if (!e || !ifa->ifa_addr) continue;

        int fam = ifa->ifa_addr->sa_family;
        if (fam != AF_INET && fam != AF_INET6) continue;
        if (family_filter != AF_UNSPEC && fam != family_filter) continue;

        char buf[INET6_ADDRSTRLEN];
        const void *src = (fam == AF_INET)
            ? (const void *)&((const struct sockaddr_in *)ifa->ifa_addr)->sin_addr
            : (const void *)&((const struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr;
        if (inet_ntop(fam, src, buf, sizeof(buf))) {
            int pfx = prefix_from_mask(ifa->ifa_netmask, fam);
            add_addr(e, fam, buf, pfx);
        }
    }

    if (ioctl_fd >= 0) close(ioctl_fd);
    freeifaddrs(ifap);

    if (count > 1) qsort(ifaces, count, sizeof(IfaceEntry), cmp_iface);

    for (size_t i = 0; i < count; i++) {
        IfaceEntry *e = &ifaces[i];
        const char *st = operstate(e->flags);
        const char *st_col = color ? (strcmp(st, "UP") == 0 ? C_UP : (strcmp(st, "DOWN") == 0 ? C_DOWN : "")) : "";
        const char *st_end = (color && st_col[0]) ? C_RESET : "";

        if (brief) {
            if (color) {
                printf("%s%-16s%s %s%-14s%s", C_IFACE, e->name, C_RESET, st_col, st, st_end);
            } else {
                printf("%-16s %-14s", e->name, st);
            }
            if (!link_only) {
                for (size_t j = 0; j < e->addr_count; j++) {
                    const AddrEntry *a = &e->addrs[j];
                    if (color) {
                        printf(" %s%s/%d%s", a->family == AF_INET ? C_INET : C_INET6, a->addr, a->prefix, C_RESET);
                    } else {
                        printf(" %s/%d", a->addr, a->prefix);
                    }
                }
            }
            putchar('\n');
        } else {
            char fl[128];
            format_flags(e->flags, fl, sizeof(fl));
            if (color) {
                printf("%u: %s%s%s: <%s> mtu %d state %s%s%s\n",
                       e->index, C_IFACE, e->name, C_RESET, fl, e->mtu, st_col, st, st_end);
            } else {
                printf("%u: %s: <%s> mtu %d state %s\n", e->index, e->name, fl, e->mtu, st);
            }
            if (!link_only) {
                for (size_t j = 0; j < e->addr_count; j++) {
                    const AddrEntry *a = &e->addrs[j];
                    const char *kw = a->family == AF_INET ? "inet" : "inet6";
                    if (color) {
                        printf("    %s %s%s/%d%s %s\n",
                               kw, a->family == AF_INET ? C_INET : C_INET6, a->addr, a->prefix, C_RESET, e->name);
                    } else {
                        printf("    %s %s/%d %s\n", kw, a->addr, a->prefix, e->name);
                    }
                }
            }
        }
        free(e->addrs);
    }
    free(ifaces);
    return 0;
}

static int cmd_route_netlink(int family_filter, bool color) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0) return -1;

    /* Do NOT call bind(): Android 11+ SELinux denies netlink_route_socket bind.
     * Kernel netlink_autobind() assigns a portid on sendto(). */
    struct {
        struct nlmsghdr nlh;
        struct rtmsg rtm;
    } req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
    req.nlh.nlmsg_type = RTM_GETROUTE;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = 1;
    req.rtm.rtm_family = (unsigned char)(family_filter == AF_UNSPEC ? AF_INET : family_filter);

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;

    if (sendto(fd, &req, req.nlh.nlmsg_len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        close(fd);
        return -1;
    }

    char buf[32768];
    bool printed_any = false;
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        for (struct nlmsghdr *nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, (unsigned int)n); nlh = NLMSG_NEXT(nlh, n)) {
            if (nlh->nlmsg_type == NLMSG_DONE) {
                close(fd);
                return printed_any ? 0 : 0;
            }
            if (nlh->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(nlh);
                if (err->error != 0) {
                    close(fd);
                    return -1;
                }
                continue;
            }
            if (nlh->nlmsg_type != RTM_NEWROUTE) continue;
            struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(nlh);
            if (rtm->rtm_table != RT_TABLE_MAIN) continue;

            int fam = rtm->rtm_family;
            if (fam != AF_INET && fam != AF_INET6) continue;

            char dst_s[INET6_ADDRSTRLEN] = "";
            char gw_s[INET6_ADDRSTRLEN] = "";
            char src_s[INET6_ADDRSTRLEN] = "";
            char dev_s[IFNAMSIZ] = "";

            int attrlen = (int)(nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*rtm)));
            for (struct rtattr *rta = RTM_RTA(rtm); RTA_OK(rta, attrlen); rta = RTA_NEXT(rta, attrlen)) {
                if (rta->rta_type == RTA_DST) {
                    inet_ntop(fam, RTA_DATA(rta), dst_s, sizeof(dst_s));
                } else if (rta->rta_type == RTA_GATEWAY) {
                    inet_ntop(fam, RTA_DATA(rta), gw_s, sizeof(gw_s));
                } else if (rta->rta_type == RTA_PREFSRC) {
                    inet_ntop(fam, RTA_DATA(rta), src_s, sizeof(src_s));
                } else if (rta->rta_type == RTA_OIF) {
                    unsigned int oif = *(const unsigned int *)RTA_DATA(rta);
                    if_indextoname(oif, dev_s);
                }
            }

            if (rtm->rtm_dst_len == 0) {
                printf("default");
            } else {
                const char *col = color ? (fam == AF_INET ? C_INET : C_INET6) : "";
                const char *end = color ? C_RESET : "";
                printf("%s%s/%u%s", col, dst_s, rtm->rtm_dst_len, end);
            }
            if (gw_s[0]) printf(" via %s", gw_s);
            if (dev_s[0]) {
                if (color) printf(" dev %s%s%s", C_IFACE, dev_s, C_RESET);
                else printf(" dev %s", dev_s);
            }
            if (src_s[0]) printf(" src %s", src_s);
            putchar('\n');
            printed_any = true;
        }
    }
    close(fd);
    return 0;
}

static int cmd_route_proc(bool color) {
    FILE *f = fopen("/proc/net/route", "r");
    if (!f) {
        perror("/proc/net/route");
        return 1;
    }
    char line[512];
    if (!fgets(line, sizeof(line), f)) {
        fclose(f);
        return 0;
    }
    while (fgets(line, sizeof(line), f)) {
        char iface[IFNAMSIZ];
        unsigned long dest = 0, gw = 0, mask = 0;
        unsigned int flags = 0;
        int refcnt = 0, use = 0, metric = 0;
        if (sscanf(line, "%15s %lx %lx %x %d %d %d %lx", iface, &dest, &gw, &flags, &refcnt, &use, &metric, &mask) < 8) {
            continue;
        }
        if (!(flags & 1)) continue; /* RTF_UP */
        struct in_addr d = { .s_addr = (uint32_t)dest };
        struct in_addr g = { .s_addr = (uint32_t)gw };
        struct sockaddr_in m;
        memset(&m, 0, sizeof(m));
        m.sin_family = AF_INET;
        m.sin_addr.s_addr = (uint32_t)mask;
        int pfx = prefix_from_mask((struct sockaddr *)&m, AF_INET);
        char ds[INET_ADDRSTRLEN], gs[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &d, ds, sizeof(ds));
        inet_ntop(AF_INET, &g, gs, sizeof(gs));
        if (dest == 0 && mask == 0) {
            printf("default");
        } else if (color) {
            printf("%s%s/%d%s", C_INET, ds, pfx, C_RESET);
        } else {
            printf("%s/%d", ds, pfx);
        }
        if (gw != 0) printf(" via %s", gs);
        if (color) printf(" dev %s%s%s", C_IFACE, iface, C_RESET);
        else printf(" dev %s", iface);
        if (metric > 0) printf(" metric %d", metric);
        putchar('\n');
    }
    fclose(f);
    return 0;
}

static void usage(void) {
    fprintf(stderr, "Usage: ip [ -br | -brief ] [ -c | -color ] [ -4 | -6 ] { addr | link | route } [ show [ dev ] ]\n");
}

int main(int argc, char **argv) {
    bool brief = false;
    bool color = false;
    int family = AF_UNSPEC;
    int i = 1;

    while (i < argc && argv[i][0] == '-') {
        const char *arg = argv[i];
        if (strcmp(arg, "-br") == 0 || strcmp(arg, "-brief") == 0 || strcmp(arg, "--brief") == 0) {
            brief = true;
        } else if (strcmp(arg, "-c") == 0 || strcmp(arg, "-color") == 0 || strcmp(arg, "--color") == 0 ||
                   strcmp(arg, "-c=always") == 0 || strcmp(arg, "-color=always") == 0 ||
                   strcmp(arg, "--color=always") == 0) {
            color = true;
        } else if (strcmp(arg, "-c=auto") == 0 || strcmp(arg, "-color=auto") == 0 ||
                   strcmp(arg, "--color=auto") == 0) {
            color = isatty(STDOUT_FILENO) != 0;
        } else if (strcmp(arg, "-c=never") == 0 || strcmp(arg, "-color=never") == 0 ||
                   strcmp(arg, "--color=never") == 0) {
            color = false;
        } else if (strcmp(arg, "-4") == 0) {
            family = AF_INET;
        } else if (strcmp(arg, "-6") == 0) {
            family = AF_INET6;
        } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage();
            return 0;
        } else if (strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0) {
            printf("ip utility, vakhta-android-ip (Bionic getifaddrs/netlink)\n");
            return 0;
        } else {
            fprintf(stderr, "ip: unsupported option '%s'\n", arg);
            return 2;
        }
        i++;
    }

    if (i >= argc) {
        usage();
        return 1;
    }

    const char *obj = argv[i++];
    const char *dev = NULL;
    if (i < argc && (strcmp(argv[i], "show") == 0 || strcmp(argv[i], "list") == 0 || strcmp(argv[i], "ls") == 0)) {
        i++;
    }
    if (i < argc && strcmp(argv[i], "dev") == 0) {
        i++;
    }
    if (i < argc) {
        dev = argv[i];
    }

    if (strncmp(obj, "a", 1) == 0 && (strcmp(obj, "a") == 0 || strcmp(obj, "addr") == 0 || strcmp(obj, "address") == 0)) {
        return cmd_addr_or_link(false, brief, color, family, dev);
    }
    if (strncmp(obj, "l", 1) == 0 && (strcmp(obj, "l") == 0 || strcmp(obj, "link") == 0)) {
        return cmd_addr_or_link(true, brief, color, family, dev);
    }
    if (strncmp(obj, "r", 1) == 0 && (strcmp(obj, "r") == 0 || strcmp(obj, "route") == 0 || strcmp(obj, "ro") == 0)) {
        if (cmd_route_netlink(family, color) == 0) return 0;
        return cmd_route_proc(color);
    }

    fprintf(stderr, "ip: object \"%s\" is not supported inside Android's SELinux sandbox (try: ip -br -c addr | ip link | ip route)\n", obj);
    return 1;
}
