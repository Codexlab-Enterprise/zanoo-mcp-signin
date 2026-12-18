/**
 * Which IP addresses a server may fetch client metadata from.
 * Only public unicast addresses are allowed (SSRF protection).
 * Pure TypeScript so it runs everywhere; no Node `net` needed.
 */

type V4Range = [number, number]; // [network, prefix length]

const V4_BLOCKED: Array<[string, number]> = [
  ["0.0.0.0", 8], // "this network"
  ["10.0.0.0", 8], // private
  ["100.64.0.0", 10], // carrier-grade NAT
  ["127.0.0.0", 8], // loopback
  ["169.254.0.0", 16], // link-local, cloud metadata (169.254.169.254)
  ["172.16.0.0", 12], // private
  ["192.0.0.0", 24], // IETF protocol assignments
  ["192.0.2.0", 24], // documentation
  ["192.88.99.0", 24], // 6to4 relay
  ["192.168.0.0", 16], // private
  ["198.18.0.0", 15], // benchmarking
  ["198.51.100.0", 24], // documentation
  ["203.0.113.0", 24], // documentation
  ["224.0.0.0", 4], // multicast
  ["240.0.0.0", 4], // reserved, broadcast
];

function v4ToInt(s: string): number | null {
  const p = s.split(".");
  if (p.length !== 4) return null;
  let n = 0;
  for (const part of p) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const v = Number(part);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}

const V4_RANGES: V4Range[] = V4_BLOCKED.map(([a, len]) => [v4ToInt(a)!, len]);

function v4Blocked(n: number): boolean {
  return V4_RANGES.some(([net, len]) => {
    const mask = len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0;
    return ((n & mask) >>> 0) === ((net & mask) >>> 0);
  });
}

/** Parses an IPv6 address (with optional embedded IPv4 tail) into 8 16-bit groups. */
function v6Groups(s: string): number[] | null {
  let addr = s.toLowerCase();
  if (addr.startsWith("[") && addr.endsWith("]")) addr = addr.slice(1, -1);
  const zone = addr.indexOf("%");
  if (zone >= 0) addr = addr.slice(0, zone);
  // An embedded IPv4 tail (::ffff:127.0.0.1) becomes two hex groups (::ffff:7f00:1).
  const lastColon = addr.lastIndexOf(":");
  const maybeV4 = addr.slice(lastColon + 1);
  if (maybeV4.includes(".")) {
    const n = v4ToInt(maybeV4);
    if (n === null) return null;
    addr = `${addr.slice(0, lastColon + 1)}${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const parse = (h: string) => (h === "" ? [] : h.split(":"));
  const head = parse(halves[0]!);
  const rest = halves.length === 2 ? parse(halves[1]!) : [];
  if (halves.length === 2 && head.length + rest.length > 7) return null;
  const groups = halves.length === 2 ? [...head, ...Array(8 - head.length - rest.length).fill("0"), ...rest] : head;
  if (groups.length !== 8) return null;
  const out: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    out.push(parseInt(g, 16));
  }
  return out;
}

function v6Blocked(g: number[]): boolean {
  const [a, b] = [g[0]!, g[1]!];
  const allZeroTo = (i: number) => g.slice(0, i).every((x) => x === 0);
  if (g.every((x) => x === 0)) return true; // ::
  if (allZeroTo(7) && g[7] === 1) return true; // ::1
  // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d): judge the IPv4 part.
  if (allZeroTo(5) && (g[5] === 0xffff || g[5] === 0)) return v4Blocked(((g[6]! << 16) | g[7]!) >>> 0);
  if (a === 0x64 && b === 0xff9b) return true; // NAT64 64:ff9b::/96 and 64:ff9b:1::/48
  if (a === 0x100 && b === 0 && g[2] === 0 && g[3] === 0) return true; // discard 100::/64
  if (a === 0x2001 && b < 0x200) return true; // 2001::/23 IETF special (incl. Teredo)
  if (a === 0x2001 && b === 0xdb8) return true; // documentation
  if (a === 0x2002) return true; // 6to4 (embeds IPv4)
  if ((a & 0xfe00) === 0xfc00) return true; // unique local fc00::/7 (incl. fd00:ec2::254)
  if ((a & 0xffc0) === 0xfe80) return true; // link-local
  if ((a & 0xffc0) === 0xfec0) return true; // old site-local
  if ((a & 0xff00) === 0xff00) return true; // multicast
  return false;
}

export type IpKind = 4 | 6 | 0;

export function ipKind(s: string): IpKind {
  if (v4ToInt(s) !== null) return 4;
  if (s.includes(":") && v6Groups(s) !== null) return 6;
  return 0;
}

/** True if a fetch to this IP address must be refused. Anything that isn't a valid IP is refused too. */
export function isBlockedAddress(ip: string): boolean {
  const n4 = v4ToInt(ip);
  if (n4 !== null) return v4Blocked(n4);
  const g = v6Groups(ip);
  if (g) return v6Blocked(g);
  return true;
}
