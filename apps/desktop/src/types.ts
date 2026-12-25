export interface StatusDto {
  unlocked: boolean;
  store_mode: string | null;
  relay_url: string | null;
  routing_hex: string | null;
  fingerprint: string | null;
  fingerprint_display: string | null;
  transport_connected: boolean;
  peer_routing_hex: string | null;
  peer_trust: string;
  session_state: string;
  session_id_hex: string | null;
  pending_count: number;
}

export interface ContactDto {
  routing_hex: string;
  fingerprint: string;
  verified: boolean;
}

export interface ReceivedMessage {
  from_hex: string;
  text: string;
}

export type StoreMode = "passphrase" | "keyring";
