import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { ContactDto, ReceivedMessage, StatusDto, StoreMode } from "./types";

// Thin IPC wrappers. No cryptography happens in the webview: every
// security-relevant operation is a Rust command in src-tauri/src/main.rs.

export const api = {
  appStatus: () => invoke<StatusDto>("app_status"),
  createIdentity: (mode: StoreMode, passphrase?: string) =>
    invoke<StatusDto>("create_identity", { mode, passphrase: passphrase ?? null }),
  unlockIdentity: (passphrase?: string) =>
    invoke<StatusDto>("unlock_identity", { passphrase: passphrase ?? null }),
  connectRelay: (url: string, token: string) =>
    invoke<StatusDto>("connect_relay", { url, token }),
  disconnect: () => invoke<StatusDto>("disconnect"),
  startHandshake: (peerRoutingHex: string) =>
    invoke<StatusDto>("start_handshake", { peerRoutingHex }),
  sendMessage: (text: string) => invoke<StatusDto>("send_message", { text }),
  listContacts: () => invoke<ContactDto[]>("list_contacts"),
  listMessages: () => invoke<ReceivedMessage[]>("list_messages"),
  listEvents: () => invoke<string[]>("list_events"),
  markVerified: (peerRoutingHex: string, fingerprint: string) =>
    invoke<StatusDto>("mark_verified", { peerRoutingHex, fingerprint }),
  resetTrust: (peerRoutingHex: string) =>
    invoke<StatusDto>("reset_trust", { peerRoutingHex }),
  resetSession: () => invoke<StatusDto>("reset_session"),
  migrateToKeyring: (passphrase: string) =>
    invoke<StatusDto>("migrate_to_keyring", { passphrase }),
  migrateToPassphrase: (passphrase: string) =>
    invoke<StatusDto>("migrate_to_passphrase", { passphrase }),
};

export async function onChanged(callback: () => void): Promise<() => void> {
  try {
    const unlisten = await listen("wsup-changed", () => callback());
    return unlisten;
  } catch {
    return () => undefined;
  }
}
