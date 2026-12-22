// SPDX-License-Identifier: GPL-2.0
/*
 * Minimal DHCP server for the failsafe Web UI
 *
 * Assigns an IPv4 address to a host connected to the device while the
 * failsafe HTTP server is running, so there's no need to configure a
 * static IP on the host manually.
 */

#include <linux/types.h>
#include <linux/string.h>
#include <linux/stddef.h>
#include <asm/byteorder.h>
#include <time.h>
#include <stdio.h>
#include <net.h>
#include <linux/if_ether.h>

#include "dhcpd.h"

#define DHCP_SERVER_PORT	67
#define DHCP_CLIENT_PORT	68

#define DHCP_MAGIC_COOKIE	0x63825363

#define DHCP_OP_REQUEST		1
#define DHCP_OP_REPLY		2

#define DHCP_HTYPE_ETHER	1
#define DHCP_HLEN_ETHER		6

#define DHCP_MSG_DISCOVER	1
#define DHCP_MSG_OFFER		2
#define DHCP_MSG_REQUEST	3
#define DHCP_MSG_DECLINE	4
#define DHCP_MSG_ACK		5
#define DHCP_MSG_NAK		6
#define DHCP_MSG_RELEASE	7
#define DHCP_MSG_INFORM		8

#define DHCP_OPT_PAD		0
#define DHCP_OPT_SUBNET		1
#define DHCP_OPT_ROUTER		3
#define DHCP_OPT_DNS		6
#define DHCP_OPT_REQUEST_IP	50
#define DHCP_OPT_LEASE_TIME	51
#define DHCP_OPT_MSG_TYPE	53
#define DHCP_OPT_SERVER_ID	54
#define DHCP_OPT_END		255

#define DHCP_LEASE_TIME_SEC	3600
#define DHCP_LEASE_TIME_MS	(DHCP_LEASE_TIME_SEC * 1000UL)
#define DHCP_MIN_MSG_LEN	300
#define DHCP_POOL_MAX		100

#define DHCP_LEASE_MAX		16

struct dhcp_msg {
	u8		op;
	u8		htype;
	u8		hlen;
	u8		hops;
	__be32		xid;
	__be16		secs;
	__be16		flags;
	struct in_addr	ciaddr;
	struct in_addr	yiaddr;
	struct in_addr	siaddr;
	struct in_addr	giaddr;
	u8		chaddr[16];
	u8		sname[64];
	u8		file[128];
	u8		magic[4];
	u8		options[312];
} __attribute__((packed));

#define DHCP_MSG_OPTS_OFFSET	offsetof(struct dhcp_msg, options)

struct dhcp_request_info {
	u8		msg_type;
	u32		requested_ip;	/* host byte order */
	__be32		server_id;
};

struct dhcp_lease {
	u8		chaddr[6];
	u32		ip;		/* host byte order */
	ulong		expires;	/* get_timer(0) value in ms */
	bool		used;
};

static struct dhcp_lease dhcp_leases[DHCP_LEASE_MAX];
static u32 dhcp_pool_start;
static u32 dhcp_pool_end;
static __be32 dhcp_netmask;
static bool dhcp_active;

static inline bool dhcp_time_expired(ulong expires)
{
	return (long)(get_timer(0) - expires) >= 0;
}

static bool dhcp_pool_init(void)
{
	u32 ip = ntohl(net_ip.s_addr);
	u32 mask = ntohl(net_netmask.s_addr);
	u32 net, bcast, first, last, size, start;

	if (!ip)
		return false;

	if (!mask)
		mask = 0xffffff00U;

	if (mask == 0xffffffffU)
		return false;

	net = ip & mask;
	bcast = net | ~mask;

	if (bcast <= net + 1)
		return false;

	first = net + 1;
	last = bcast - 1;
	size = last - first + 1;

	/* Prefer the conventional net.100 - net.199 range */
	if (size > DHCP_POOL_MAX && last - net >= DHCP_POOL_MAX)
		start = net + DHCP_POOL_MAX;
	else
		start = first;

	dhcp_pool_start = start;
	dhcp_pool_end = last;
	if (dhcp_pool_end - dhcp_pool_start + 1 > DHCP_POOL_MAX)
		dhcp_pool_end = dhcp_pool_start + DHCP_POOL_MAX - 1;

	dhcp_netmask = htonl(mask);

	return dhcp_pool_start <= dhcp_pool_end;
}

static struct dhcp_lease *dhcp_lease_find_mac(const u8 *mac)
{
	int i;

	for (i = 0; i < DHCP_LEASE_MAX; i++) {
		if (dhcp_leases[i].used &&
		    !memcmp(dhcp_leases[i].chaddr, mac, 6))
			return &dhcp_leases[i];
	}

	return NULL;
}

static bool dhcp_ip_in_use(u32 ip, const u8 *mac)
{
	int i;

	for (i = 0; i < DHCP_LEASE_MAX; i++) {
		struct dhcp_lease *l = &dhcp_leases[i];

		if (!l->used || l->ip != ip)
			continue;
		if (!memcmp(l->chaddr, mac, 6))
			continue;
		if (!dhcp_time_expired(l->expires))
			return true;
	}

	return false;
}

static struct dhcp_lease *dhcp_lease_get_slot(void)
{
	struct dhcp_lease *expired = NULL;
	int i;

	for (i = 0; i < DHCP_LEASE_MAX; i++) {
		if (!dhcp_leases[i].used)
			return &dhcp_leases[i];
		if (!expired && dhcp_time_expired(dhcp_leases[i].expires))
			expired = &dhcp_leases[i];
	}

	return expired;
}

static struct dhcp_lease *dhcp_lease_bind(const u8 *mac, u32 ip)
{
	struct dhcp_lease *l;
	u32 server_ip = ntohl(net_ip.s_addr);

	if (!dhcp_active || ip < dhcp_pool_start || ip > dhcp_pool_end ||
	    ip == server_ip)
		return NULL;

	if (dhcp_ip_in_use(ip, mac))
		return NULL;

	l = dhcp_lease_find_mac(mac);
	if (!l) {
		l = dhcp_lease_get_slot();
		if (!l)
			return NULL;
		memset(l, 0, sizeof(*l));
		l->used = true;
		memcpy(l->chaddr, mac, 6);
	}

	if (l->ip != ip) {
		__be32 addr = htonl(ip);

		printf("DHCP: leased %pI4 to %pM\n", &addr, mac);
		l->ip = ip;
	}

	l->expires = get_timer(0) + DHCP_LEASE_TIME_MS;

	return l;
}

static struct dhcp_lease *dhcp_lease_alloc(const u8 *mac, u32 req_ip)
{
	struct dhcp_lease *l;
	u32 ip, server_ip = ntohl(net_ip.s_addr);

	if (req_ip) {
		l = dhcp_lease_bind(mac, req_ip);
		if (l)
			return l;
	}

	l = dhcp_lease_find_mac(mac);
	if (l && l->ip >= dhcp_pool_start && l->ip <= dhcp_pool_end &&
	    l->ip != server_ip) {
		l->expires = get_timer(0) + DHCP_LEASE_TIME_MS;
		return l;
	}

	for (ip = dhcp_pool_start; ip <= dhcp_pool_end; ip++) {
		if (ip == server_ip)
			continue;
		l = dhcp_lease_bind(mac, ip);
		if (l)
			return l;
	}

	return NULL;
}

static void dhcp_lease_release(const u8 *mac, u32 ip)
{
	struct dhcp_lease *l = dhcp_lease_find_mac(mac);

	if (l && (!ip || l->ip == ip))
		l->used = false;
}

static void dhcp_parse_options(const u8 *opts, int optlen,
			       struct dhcp_request_info *info)
{
	int i = 0;

	while (i < optlen) {
		u8 code = opts[i];
		u8 len;
		__be32 v;

		if (code == DHCP_OPT_PAD) {
			i++;
			continue;
		}

		if (code == DHCP_OPT_END)
			break;

		if (i + 1 >= optlen)
			break;

		len = opts[i + 1];
		if (i + 2 + len > optlen)
			break;

		switch (code) {
		case DHCP_OPT_MSG_TYPE:
			if (len >= 1)
				info->msg_type = opts[i + 2];
			break;
		case DHCP_OPT_REQUEST_IP:
			if (len >= 4) {
				memcpy(&v, opts + i + 2, 4);
				info->requested_ip = ntohl(v);
			}
			break;
		case DHCP_OPT_SERVER_ID:
			if (len >= 4)
				memcpy(&info->server_id, opts + i + 2, 4);
			break;
		}

		i += 2 + len;
	}
}

static void dhcp_send_reply(struct dhcp_msg *req, u8 msg_type,
			    u32 yiaddr, bool inform)
{
	struct dhcp_msg *rep;
	uchar *pkt, *iphdr;
	const u8 *eth_dest;
	struct in_addr dest;
	u8 *opt;
	u32 val;
	int eth_hdr_size, dhcplen;
	bool broadcast;

	broadcast = (msg_type == DHCP_MSG_NAK);
	if (!broadcast) {
		if (req->ciaddr.s_addr) {
			dest = req->ciaddr;
			eth_dest = req->chaddr;
		} else if ((ntohs(req->flags) & 0x8000) || !yiaddr) {
			broadcast = true;
		} else {
			dest.s_addr = htonl(yiaddr);
			eth_dest = req->chaddr;
		}
	}

	if (broadcast) {
		dest.s_addr = 0xffffffff;
		eth_dest = net_bcast_ethaddr;
	}

	pkt = net_tx_packet;
	memset(pkt, 0, PKTSIZE);

	eth_hdr_size = net_set_ether(pkt, eth_dest, PROT_IP);
	iphdr = pkt + eth_hdr_size;
	rep = (struct dhcp_msg *)(iphdr + IP_UDP_HDR_SIZE);

	rep->op = DHCP_OP_REPLY;
	rep->htype = DHCP_HTYPE_ETHER;
	rep->hlen = DHCP_HLEN_ETHER;
	rep->xid = req->xid;
	if (yiaddr)
		rep->yiaddr.s_addr = htonl(yiaddr);
	net_copy_ip(&rep->siaddr, &net_ip);
	net_copy_ip(&rep->giaddr, &req->giaddr);
	if (msg_type != DHCP_MSG_NAK)
		net_copy_ip(&rep->ciaddr, &req->ciaddr);
	memcpy(rep->chaddr, req->chaddr, 6);

	rep->magic[0] = 0x63;
	rep->magic[1] = 0x82;
	rep->magic[2] = 0x53;
	rep->magic[3] = 0x63;

	opt = rep->options;
	*opt++ = DHCP_OPT_MSG_TYPE;
	*opt++ = 1;
	*opt++ = msg_type;

	*opt++ = DHCP_OPT_SERVER_ID;
	*opt++ = 4;
	memcpy(opt, &net_ip.s_addr, 4);
	opt += 4;

	if (msg_type != DHCP_MSG_NAK) {
		if (!inform) {
			val = htonl(DHCP_LEASE_TIME_SEC);
			*opt++ = DHCP_OPT_LEASE_TIME;
			*opt++ = 4;
			memcpy(opt, &val, 4);
			opt += 4;
		}

		*opt++ = DHCP_OPT_SUBNET;
		*opt++ = 4;
		memcpy(opt, &dhcp_netmask, 4);
		opt += 4;

		*opt++ = DHCP_OPT_ROUTER;
		*opt++ = 4;
		memcpy(opt, &net_ip.s_addr, 4);
		opt += 4;

		*opt++ = DHCP_OPT_DNS;
		*opt++ = 4;
		memcpy(opt, &net_ip.s_addr, 4);
		opt += 4;
	}

	*opt++ = DHCP_OPT_END;

	dhcplen = opt - (u8 *)rep;
	if (dhcplen < DHCP_MIN_MSG_LEN)
		dhcplen = DHCP_MIN_MSG_LEN;
	if (dhcplen > (int)sizeof(*rep))
		dhcplen = sizeof(*rep);

	net_set_udp_header(iphdr, dest, DHCP_CLIENT_PORT, DHCP_SERVER_PORT,
			   dhcplen);
	net_send_packet(pkt, eth_hdr_size + IP_UDP_HDR_SIZE + dhcplen);
}

static void dhcpd_handler(uchar *pkt, unsigned dport, struct in_addr sip,
			  unsigned sport, unsigned len)
{
	struct dhcp_msg *req = (struct dhcp_msg *)pkt;
	struct dhcp_request_info info;
	struct dhcp_lease *l;
	const u8 *mac;
	__be32 cookie = htonl(DHCP_MAGIC_COOKIE);
	u32 req_ip;
	int optlen;

	if (dport != DHCP_SERVER_PORT || sport != DHCP_CLIENT_PORT)
		return;

	(void)sip;

	if (len < DHCP_MSG_OPTS_OFFSET)
		return;

	if (req->op != DHCP_OP_REQUEST || req->htype != DHCP_HTYPE_ETHER ||
	    req->hlen != DHCP_HLEN_ETHER)
		return;

	if (memcmp(req->magic, &cookie, 4))
		return;

	if (is_zero_ethaddr(req->chaddr))
		return;

	memset(&info, 0, sizeof(info));
	optlen = len - DHCP_MSG_OPTS_OFFSET;
	if (optlen > (int)sizeof(req->options))
		optlen = sizeof(req->options);

	dhcp_parse_options(req->options, optlen, &info);

	if (!info.msg_type)
		return;

	mac = req->chaddr;

	switch (info.msg_type) {
	case DHCP_MSG_DISCOVER:
		l = dhcp_lease_alloc(mac, info.requested_ip);
		if (!l)
			return;
		dhcp_send_reply(req, DHCP_MSG_OFFER, l->ip, false);
		break;

	case DHCP_MSG_REQUEST:
		if (info.server_id && info.server_id != net_ip.s_addr)
			return;

		req_ip = info.requested_ip;
		if (!req_ip)
			req_ip = ntohl(req->ciaddr.s_addr);
		if (!req_ip)
			return;

		l = dhcp_lease_bind(mac, req_ip);
		if (!l) {
			dhcp_send_reply(req, DHCP_MSG_NAK, 0, false);
			break;
		}
		dhcp_send_reply(req, DHCP_MSG_ACK, l->ip, false);
		break;

	case DHCP_MSG_RELEASE:
		req_ip = info.requested_ip;
		if (!req_ip)
			req_ip = ntohl(req->ciaddr.s_addr);
		dhcp_lease_release(mac, req_ip);
		break;

	case DHCP_MSG_DECLINE:
		dhcp_lease_release(mac, info.requested_ip);
		break;

	case DHCP_MSG_INFORM:
		dhcp_send_reply(req, DHCP_MSG_ACK, 0, true);
		break;

	default:
		break;
	}
}

void dhcpd_start(void)
{
	struct in_addr start, end;

	memset(dhcp_leases, 0, sizeof(dhcp_leases));
	dhcp_active = false;

	if (!dhcp_pool_init()) {
		printf("DHCP: failed to determine address pool (ip %pI4, mask %pI4)\n",
		       &net_ip, &net_netmask);
		return;
	}

	start.s_addr = htonl(dhcp_pool_start);
	end.s_addr = htonl(dhcp_pool_end);

	dhcp_active = true;
	net_set_udp_handler(dhcpd_handler);
	printf("DHCP: serving %pI4 - %pI4\n", &start, &end);
}

void dhcpd_stop(void)
{
	dhcp_active = false;
	net_set_udp_handler(NULL);
}
