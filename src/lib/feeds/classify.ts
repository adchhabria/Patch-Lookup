import type { PlatformType } from "../types.ts";

const NETWORK_KEYWORDS = [
  "cisco",
  "ios_xe",
  "ios xe",
  "nx-os",
  "fortinet",
  "fortios",
  "fortigate",
  "fortimanager",
  "palo alto",
  "paloaltonetworks",
  "pan-os",
  "juniper",
  "junos",
  "f5",
  "big-ip",
  "ivanti",
  "sonicwall",
  "citrix",
  "netscaler",
  "mikrotik",
  "aruba",
  "zyxel",
  "ubiquiti",
  "checkpoint",
  "sophos",
  "barracuda",
  "watchguard",
  "firewall",
  "vpn",
  "router",
];

const LINUX_KEYWORDS = [
  "ubuntu",
  "debian",
  "red hat",
  "redhat",
  "rhel",
  "centos",
  "rocky",
  "almalinux",
  "alpine",
  "suse",
  "opensuse",
  "fedora",
  "linux_kernel",
  "linux kernel",
  "canonical",
  "linux",
];

const MACOS_KEYWORDS = ["apple", "macos", "mac os", "ipados", "ios", "safari"];
const WINDOWS_KEYWORDS = ["microsoft", "windows"];

export function classifyPlatform(...hints: Array<string | null | undefined>): PlatformType {
  const combined = hints
    .filter((h): h is string => Boolean(h))
    .join(" ")
    .toLowerCase();

  if (!combined) return "unknown";
  if (NETWORK_KEYWORDS.some((kw) => combined.includes(kw))) return "network";
  if (LINUX_KEYWORDS.some((kw) => combined.includes(kw))) return "linux";
  if (MACOS_KEYWORDS.some((kw) => combined.includes(kw))) return "macos";
  if (WINDOWS_KEYWORDS.some((kw) => combined.includes(kw))) return "windows";
  return "application";
}
