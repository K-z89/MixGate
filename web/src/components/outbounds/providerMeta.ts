export const AUTO_PROVIDER_IDS = ['nordvpn', 'surfshark', 'mullvad'] as const;

export const IMPORT_PRESET_IDS = [
  'airvpn',
  'hideme',
  'cryptostorm',
  'trustzone',
  'xeovo',
  'k1vpn',
  'protonvpn',
  'windscribe',
  'generic',
] as const;

export const PROVIDER_NAMES: Record<string, string> = {
  nordvpn: 'NordVPN',
  surfshark: 'Surfshark',
  mullvad: 'Mullvad',
  airvpn: 'AirVPN',
  hideme: 'hide.me',
  cryptostorm: 'Cryptostorm',
  trustzone: 'Trust.Zone',
  xeovo: 'Xeovo',
  k1vpn: 'K1VPN',
  protonvpn: 'Proton VPN',
  windscribe: 'Windscribe',
  generic: 'WireGuard',
  tor: 'Tor',
  warp: 'Cloudflare WARP',
};

export function providerDisplayName(id: string): string {
  return PROVIDER_NAMES[id.toLowerCase()] ?? id;
}

export function flagEmoji(countryCode: string): string {
  const code = countryCode.trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) return '';
  return String.fromCodePoint(...[...code].map((ch) => 0x1f1e6 + ch.charCodeAt(0) - 65));
}
