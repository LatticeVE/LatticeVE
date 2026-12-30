import ipaddr from 'ipaddr.js';

function block(cidr: string) {
  const [address, prefix] = ipaddr.IPv4.parseCIDR(cidr);
  const count = 2 ** (32 - prefix);
  const start = address.toByteArray().reduce((n, byte) => n * 256 + byte, 0);
  return { start, end: start + count, prefix, count };
}

// Use unsigned address intervals, not a count of active leases. Network and
// broadcast addresses belong to the subnet and cannot be allocated twice.
export function addressPlan(cidr: string, subnets: { ipv4_cidr?: string }[]) {
  if (!cidr) return { total: 0, allocated: 0, suggestion: undefined };
  let parent: ReturnType<typeof block>;
  try {
    parent = block(cidr);
  } catch {
    return { total: 0, allocated: 0, suggestion: undefined };
  }
  const occupied = subnets.flatMap(s => s.ipv4_cidr ? [block(s.ipv4_cidr)] : []).sort((a,b) => a.start - b.start);
  let allocated = 0;
  let cursor = parent.start;
  let suggestion: string | undefined;
  const format = (n: number) => [24, 16, 8, 0].map(shift => (n >>> shift) & 255).join('.');
  // Suggest an aligned /24, or a smaller subnet for a smaller VPC.
  const prefix = Math.max(parent.prefix, 24);
  const size = 2 ** (32 - prefix);
  for (const range of occupied) {
    allocated += range.count;
    if (cursor + size <= range.start) suggestion ??= `${format(cursor)}/${prefix}`;
    cursor = Math.max(cursor, Math.ceil(range.end / size) * size);
  }
  if (cursor + size <= parent.end) suggestion ??= `${format(cursor)}/${prefix}`;
  return { total: parent.count, allocated, suggestion };
}

export function validateSubnet(cidr: string, parentCIDR: string, subnets: { ipv4_cidr?: string }[]) {
  const range = block(cidr);
  const parent = block(parentCIDR);
  if (range.start < parent.start || range.end > parent.end) return `Choose a subnet inside ${parentCIDR}.`;
  for (const s of subnets) {
    if (!s.ipv4_cidr) continue;
    const other = block(s.ipv4_cidr);
    if (range.start < other.end && other.start < range.end) return `This subnet overlaps ${s.ipv4_cidr}.`;
  }
}
