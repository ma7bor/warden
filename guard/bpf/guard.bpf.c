// SPDX-License-Identifier: GPL-2.0-only OR MIT
//
// WARDEN guard: cgroup BPF programs that let processes in the agent's cgroup
// open network connections only to warden-proxy.
//
//   cgroup/connect4, connect6  TCP/UDP connect: only the proxy address passes
//   cgroup/sendmsg4, sendmsg6  unconnected UDP sends (DNS included): refused
//   cgroup/sock_create         raw, packet and ICMP sockets: refused
//
// Returning 0 makes the syscall fail with EPERM. Each refusal is counted.
// Self-contained (no libbpf headers) so it builds with a bare clang.

#include <linux/bpf.h>
#include <linux/types.h>

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define BE32(x) __builtin_bswap32(x)
#else
#define BE32(x) (x)
#endif

#define HAS_IP4 1u
#define HAS_IP6 2u

/* Written by warden-guard as [u32; 7]. Addresses and port in network order;
 * the port sits in the low 16 bits, as in bpf_sock_addr.user_port.
 * Entry 0 is the proxy; entry 1 an optional loopback model endpoint (flags 0
 * when unset). Nothing else is reachable. */
struct config {
	__u32 flags;
	__u32 ip4;
	__u32 port;
	__u32 ip6[4];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct config);
} config SEC(".maps");

enum { CONNECT4, CONNECT6, SENDMSG, SOCK_CREATE, COUNTERS };

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, COUNTERS);
	__type(key, __u32);
	__type(value, __u64);
} denied SEC(".maps");

static __always_inline int deny(__u32 what)
{
	__u64 *n = bpf_map_lookup_elem(&denied, &what);
	if (n)
		__sync_fetch_and_add(n, 1);
	return 0;
}

static __always_inline struct config *entry(__u32 key)
{
	return bpf_map_lookup_elem(&config, &key);
}

static __always_inline int match4(struct bpf_sock_addr *ctx, __u32 key)
{
	struct config *c = entry(key);
	/* An unset entry must never match 0.0.0.0, which Linux treats as local. */
	return c && (c->flags & HAS_IP4) && ctx->user_ip4 == c->ip4 && ctx->user_port == c->port;
}

static __always_inline int match6(struct bpf_sock_addr *ctx, __u32 key)
{
	struct config *c = entry(key);
	if (!c || !c->flags || ctx->user_port != c->port)
		return 0;
	/* ::ffff:a.b.c.d reaches the IPv4 address it carries, so judge it as that. */
	if ((c->flags & HAS_IP4) && ctx->user_ip6[0] == 0 && ctx->user_ip6[1] == 0 &&
	    ctx->user_ip6[2] == BE32(0xffff) && ctx->user_ip6[3] == c->ip4)
		return 1;
	return (c->flags & HAS_IP6) && ctx->user_ip6[0] == c->ip6[0] &&
	       ctx->user_ip6[1] == c->ip6[1] && ctx->user_ip6[2] == c->ip6[2] &&
	       ctx->user_ip6[3] == c->ip6[3];
}

SEC("cgroup/connect4")
int connect4(struct bpf_sock_addr *ctx)
{
	if (match4(ctx, 0) || match4(ctx, 1))
		return 1;
	return deny(CONNECT4);
}

SEC("cgroup/connect6")
int connect6(struct bpf_sock_addr *ctx)
{
	if (match6(ctx, 0) || match6(ctx, 1))
		return 1;
	return deny(CONNECT6);
}

/* The proxy speaks TCP only, so no UDP datagram may leave with its own address. */
SEC("cgroup/sendmsg4")
int sendmsg4(struct bpf_sock_addr *ctx)
{
	return deny(SENDMSG);
}

SEC("cgroup/sendmsg6")
int sendmsg6(struct bpf_sock_addr *ctx)
{
	return deny(SENDMSG);
}

#define AF_PACKET 17
#define SOCK_DGRAM 2
#define SOCK_RAW 3
#define IPPROTO_ICMP 1
#define IPPROTO_ICMPV6 58

/* Raw, packet and ICMP ("ping") sockets bypass connect/sendmsg checks. */
SEC("cgroup/sock_create")
int sock_create(struct bpf_sock *sk)
{
	if (sk->type == SOCK_RAW || sk->family == AF_PACKET)
		return deny(SOCK_CREATE);
	if (sk->type == SOCK_DGRAM && (sk->protocol == IPPROTO_ICMP || sk->protocol == IPPROTO_ICMPV6))
		return deny(SOCK_CREATE);
	return 1;
}

char _license[] SEC("license") = "Dual MIT/GPL";
