// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * xfrm4_output.c - Common IPsec encapsulation code for IPv4.
 * Copyright (c) 2004 Herbert Xu <herbert@gondor.apana.org.au>
 */

#include <linux/if_ether.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/netfilter_ipv4.h>
#include <net/dst.h>
#include <net/ip.h>
#include <net/xfrm.h>
#include <net/icmp.h>

static int __xfrm4_output_finish(struct net *net, struct sock *sk,
				 struct sk_buff *skb)
{
	int err = xfrm_output(sk, skb);

	/* ip_do_fragment() stops at any non-zero result. NET_XMIT_CN means
	 * the fragment was queued, so it is not a failure.
	 */
	if (err > 0)
		err = net_xmit_errno(err);

	return err;
}

static int __xfrm4_output(struct net *net, struct sock *sk, struct sk_buff *skb)
{
	struct xfrm_state *x = skb_dst(skb)->xfrm;
	unsigned int mtu;

#ifdef CONFIG_NETFILTER
	if (!x) {
		IPCB(skb)->flags |= IPSKB_REROUTED;
		return dst_output(net, sk, skb);
	}
#endif

	if (x->props.mode != XFRM_MODE_TUNNEL ||
	    !(x->props.extra_flags & XFRM_SA_XFLAG_INNER_FRAG) ||
	    skb_is_gso(skb))
		return xfrm_output(sk, skb);

	/* Sockets that ignore the learned PMTU keep outer fragmentation */
	if (sk && sk_fullsock(sk) && !ip_sk_use_pmtu(sk))
		return xfrm_output(sk, skb);

	/* Non-initial fragments carry no ports (RFC 4301 7.1) */
	if (x->sel.sport_mask || x->sel.dport_mask)
		return xfrm_output(sk, skb);

	mtu = dst_mtu(skb_dst(skb));
	if (skb->len <= mtu)
		return xfrm_output(sk, skb);

	/* Only fragment packets that allow it; DF ones keep the old path */
	if (ip_hdr(skb)->frag_off & htons(IP_DF))
		return xfrm_output(sk, skb);

	/* Packets with IPv4 options keep the old path */
	if (ip_hdr(skb)->ihl != 5)
		return xfrm_output(sk, skb);

	/* ip_do_fragment() can take the outer route's learned PMTU from the
	 * xfrm dst, which does not include the ESP overhead.
	 */
	if (!IPCB(skb)->frag_max_size || IPCB(skb)->frag_max_size > mtu)
		IPCB(skb)->frag_max_size = mtu;

	return ip_do_fragment(net, sk, skb, __xfrm4_output_finish);
}

int xfrm4_output(struct net *net, struct sock *sk, struct sk_buff *skb)
{
	return NF_HOOK_COND(NFPROTO_IPV4, NF_INET_POST_ROUTING,
			    net, sk, skb, skb->dev, skb_dst_dev(skb),
			    __xfrm4_output,
			    !(IPCB(skb)->flags & IPSKB_REROUTED));
}

void xfrm4_local_error(struct sk_buff *skb, u32 mtu)
{
	struct sock *sk = skb_to_full_sk(skb);
	struct iphdr *hdr;

	if (!sk)
		return;

	hdr = skb->encapsulation ? inner_ip_hdr(skb) : ip_hdr(skb);
	ip_local_error(sk, EMSGSIZE, hdr->daddr, inet_sk(sk)->inet_dport, mtu);
}
