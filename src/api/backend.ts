import { Channel, invoke } from "@tauri-apps/api/core";

/**
 * Typed wrappers over Tauri commands exposed by the Rust backend.
 * Command names must match #[tauri::command] fns in src-tauri/src/commands.rs.
 */

export interface CoreStatus {
  /** The VPN is on (the core may also run for a WireGuard tunnel alone). */
  vpn: boolean;
  health: boolean | null;
  checked_ago: number | null;
  uptime: number | null;
  profile_name: string | null;
  tun: boolean;
  tun_up: boolean | null;
  capture_up: boolean | null;
  running: boolean;
  pid: number | null;
}

export async function coreStart(): Promise<void> {
  await invoke("core_start");
}

export async function coreStop(): Promise<void> {
  await invoke("core_stop");
}

export async function coreRestart(): Promise<void> {
  await invoke("core_restart");
}

export async function coreStatus(): Promise<CoreStatus> {
  return await invoke<CoreStatus>("core_status");
}

export async function getVersion(): Promise<string> {
  return await invoke<string>("app_version");
}

/** Running under the All in One host — it owns autostart. */
export async function isHosted(): Promise<boolean> {
  return await invoke<boolean>("is_hosted");
}

// ---- settings ----

export interface Settings {
  dns_doh: boolean;
  block_quic: boolean;
  auto_switch: boolean;
  startup_ping: boolean;
  startup_update: boolean;
  experimental: boolean;
  capture_tun: boolean;
  /** Local proxy port (the system proxy points here; port + 1 is reserved). */
  proxy_port: number;
  /** Stream every connection from the core into the log console (heavy). */
  verbose_logs: boolean;
  /** Network interface for direct traffic (e.g. another VPN's tunnel); null = automatic. */
  direct_interface: string | null;
  /** Reach the VPN server through `direct_interface` too (ignored while it's automatic). */
  proxy_via_direct_interface: boolean;
  /** TUN + direct_interface: programs whose traffic goes straight to the ISP. */
  tun_bypass_processes: string[];
  /** Same for addresses: IPs, CIDRs or domains. */
  tun_bypass_addresses: string[];
  /** Built-in WireGuard: direct traffic through the tunnel (else through the ISP). */
  wg_direct_via_tunnel: boolean;
  /** Built-in WireGuard: reach the VPN server through the tunnel. */
  wg_vpn_over_tunnel: boolean;
  /** Domains / IPs that go through the ISP, past the tunnel and the VPN. */
  provider_list: string[];
  /** Services (catalog ids) that go through the ISP, past the tunnel and the VPN. */
  provider_services: string[];
  /** Force IPv4 only even on a network with IPv6 (without IPv6 it's automatic). */
  ipv4_only: boolean;
  /** TUN: point the system proxy at the client too. */
  tun_system_proxy: boolean;
  /** TUN + experimental: endpoint-independent NAT for UDP (games see "moderate" NAT). */
  udp_independent_nat: boolean;
  /** The migration to the built-in tunnel was accepted. */
  wg_migrated: boolean;
}

// ---- built-in WireGuard ----

export interface WgInterface {
  private_key: string;
  addresses: string[];
  dns: string[];
  mtu: number | null;
  listen_port: number | null;
  extra: [string, string][];
}

export interface WgPeer {
  public_key: string;
  preshared_key: string | null;
  endpoint: string | null;
  allowed_ips: string[];
  persistent_keepalive: number | null;
  extra: [string, string][];
}

export interface WgTunnel {
  id: string;
  name: string;
  interface: WgInterface;
  peers: WgPeer[];
}

export interface WgStore {
  tunnels: WgTunnel[];
  active: string | null;
}

export interface WgStatus {
  running: string | null;
  endpoint: string | null;
  connections: number;
  upload: number;
  download: number;
  /** Why the chosen tunnel is held off right now (another copy running, not answering). */
  suspended: string | null;
  /** The connection can be checked: internet through the tunnel, or its own networks. */
  checkable: boolean;
  /** "internet": a test URL through the tunnel; "networks": hosts behind it. */
  check_kind: "internet" | "networks" | null;
  /** The last check through the tunnel answered (null: not checked yet). */
  alive: boolean | null;
  checked_ago: number | null;
  /** What the last check found (who answered, or why there's no connection). */
  detail: string | null;
}

export interface WgMigration {
  interface: string;
  direct_via_tunnel: boolean;
  vpn_over_tunnel: boolean;
  provider_list: string[];
}

export const wgList = () => invoke<WgStore>("wg_list");
export const wgImport = (text: string, name: string) => invoke<WgTunnel>("wg_import", { text, name });
export const wgUpdate = (tunnel: WgTunnel) => invoke<void>("wg_update", { tunnel });
export const wgUpdateConf = (id: string, text: string) => invoke<WgTunnel>("wg_update_conf", { id, text });
export const wgExport = (id: string) => invoke<string>("wg_export", { id });
export const wgRemove = (id: string) => invoke<void>("wg_remove", { id });
export const wgSetActive = (id: string | null) => invoke<void>("wg_set_active", { id });
export const wgRestart = () => invoke<void>("wg_restart");
export const wgStatus = (light = false) => invoke<WgStatus>("wg_status", { light });
/** Check the tunnel now: what answered (rejects with why not). */
export const wgCheck = () => invoke<string>("wg_check");
export const wgMigrationOffer = () => invoke<WgMigration | null>("wg_migration_offer");
export const wgMigrate = () => invoke<void>("wg_migrate");

/** Names of the system's active network interfaces. */
export async function networkInterfaces(): Promise<string[]> {
  return await invoke<string[]>("network_interfaces");
}

export async function isAdmin(): Promise<boolean> {
  return await invoke<boolean>("is_admin");
}

export async function relaunchAdmin(): Promise<void> {
  await invoke("relaunch_admin");
}

export async function settingsGet(): Promise<Settings> {
  return await invoke<Settings>("settings_get");
}

export async function settingsSet(settings: Settings): Promise<void> {
  await invoke("settings_set", { settings });
}

export type TrayState = "connected" | "error" | "idle";

export async function traySetState(state: TrayState): Promise<void> {
  await invoke("tray_set_state", { state });
}

// ---- profiles ----

export interface Profile {
  id: string;
  name: string;
  protocol: string;
  server: string;
  port: number;
  /** sing-box outbound (only the fields the UI reads are typed). */
  outbound?: {
    transport?: { type?: string };
    tls?: { enabled?: boolean; reality?: { enabled?: boolean } };
    flow?: string;
  };
  link?: string | null;
  /** Id of the subscription the profile came from. */
  subscription?: string | null;
}

export interface ImportResult {
  added: Profile[];
  skipped_duplicates: number;
  errors: string[];
  /** The active profile's server changed or vanished — reconnect to apply. */
  active_changed: boolean;
}

export interface Subscription {
  id: string;
  url: string;
  name: string;
  /** Bytes / unix seconds from the panel's subscription-userinfo header. */
  info?: { upload: number; download: number; total: number; expire?: number | null } | null;
  updated_at: number;
  auto_switch: boolean;
}

export async function subscriptionsList(): Promise<Subscription[]> {
  return await invoke<Subscription[]>("subscriptions_list");
}

export async function subscriptionUpdate(id: string): Promise<ImportResult> {
  return await invoke<ImportResult>("subscription_update", { id });
}

export async function subscriptionSetAuto(id: string, enabled: boolean): Promise<void> {
  await invoke("subscription_set_auto", { id, enabled });
}

export async function subscriptionRemove(id: string): Promise<void> {
  await invoke("subscription_remove", { id });
}

export async function profilesList(): Promise<Profile[]> {
  return await invoke<Profile[]>("profiles_list");
}

export async function profilesActive(): Promise<string | null> {
  return await invoke<string | null>("profiles_active");
}

export async function profilesImport(text: string): Promise<ImportResult> {
  return await invoke<ImportResult>("profiles_import", { text });
}

export async function profilesRemove(id: string): Promise<void> {
  await invoke("profiles_remove", { id });
}

export type PingResult =
  | { status: "ok"; ms: number }
  | { status: "partial"; ms: number; note: string }
  | { status: "fail"; reason: string };

/** Test every profile through its own server, past the active VPN. Keys: profile ids. */
export function profilesPingAll(
  subscriptionId: string | null,
  onResult: (id: string, result: PingResult) => void,
) {
  const progress = new Channel<[string, PingResult]>();
  progress.onmessage = ([id, result]) => onResult(id, result);
  return invoke<Record<string, PingResult>>("profiles_ping_all", { subscriptionId, progress });
}

export type ServiceRecommendation = {
  profile_id: string;
  profile_name: string;
  download_ms: number;
  tested: number;
  passed: number;
  service_checked: boolean;
};

export const recommendServiceServer = (serviceId: string) =>
  invoke<ServiceRecommendation>("recommend_service_server", { serviceId });

export async function profilesSetActive(id: string | null): Promise<void> {
  await invoke("profiles_set_active", { id });
}

// ---- routing ----

export type RuleAction = "proxy" | "direct" | "block";

export interface RoutingRule {
  kind: string; // domain | domain_suffix | domain_keyword | ip_cidr
  value: string;
  action: RuleAction;
}

export interface ServiceSel {
  id: string;
  action: RuleAction;
  /** Route this service through a specific profile instead of the active one. */
  profile?: string | null;
}

export interface Service {
  id: string;
  name: string;
  icon: string;
  domains: string[];
  ip_cidrs: string[];
  /** Community geosite list backing the service (complete, auto-updated). */
  geosite?: string | null;
}

export interface ProgramRule {
  executable: string;
  action: RuleAction;
  profile?: string | null;
}
export interface Program { path: string; system: boolean }
export interface Flow {
  id: string;
  program: string;
  route: "vpn" | "direct" | "wg" | "other";
  upload: number;
  download: number;
}
export interface TrafficSnapshot { running: boolean; tun: boolean; flows: Flow[] }
export const programTraffic = () => invoke<TrafficSnapshot>("program_traffic");
export const programList = () => invoke<Program[]>("program_list");
export const programPick = () => invoke<string>("program_pick");

export interface RoutingConfig {
  programs: ProgramRule[];
  mode: string; // global | direct | rule
  rules: RoutingRule[];
  services: ServiceSel[];
  final_action: RuleAction;
  /** Rule mode: the antifilter.download lists go through the VPN. */
  antifilter: boolean;
}

export interface RoutingSnapshot {
  config: RoutingConfig;
  catalog: Service[];
}

export async function routingGet(): Promise<RoutingSnapshot> {
  return await invoke<RoutingSnapshot>("routing_get");
}

export async function routingSetConfig(config: RoutingConfig): Promise<void> {
  await invoke("routing_set_config", { config });
}

export async function serviceUpsert(service: Service): Promise<void> {
  await invoke("service_upsert", { service });
}

export async function serviceRemove(id: string): Promise<void> {
  await invoke("service_remove", { id });
}

/** Открыть https-ссылку в браузере пользователя (не от имени администратора). */
export async function openUrl(url: string): Promise<void> {
  await invoke("open_url", { url });
}

export async function servicesLibrary(): Promise<Service[]> {
  return await invoke<Service[]>("services_library");
}

/** Download the service library from GitHub now and apply it to the user's services
 *  (it also updates itself every 6 h). */
export async function servicesLibraryRefresh(): Promise<ServicesRefreshResult> {
  return await invoke<ServicesRefreshResult>("services_library_refresh");
}

export interface ServicesRefreshResult {
  ok: boolean;
  message: string;
  /** The user's services changed: the running tunnel needs a reload. */
  changed: boolean;
}

export interface GeoRefreshResult {
  ok: boolean;
  message: string;
}

/** Re-download geo lists; the result says what really happened. */
export async function geoRefresh(): Promise<GeoRefreshResult> {
  return await invoke<GeoRefreshResult>("geo_refresh");
}

// ---- system proxy ----

export interface SysProxyStatus {
  /** Our port while the app manages the system proxy (connected, not TUN). */
  applied_port: number | null;
  /** The OS system proxy currently points at our port. */
  ours: boolean;
  /** Human-readable current OS setting. */
  current: string;
}

export async function sysproxyStatus(): Promise<SysProxyStatus> {
  return await invoke<SysProxyStatus>("sysproxy_status");
}

export async function sysproxyReapply(): Promise<void> {
  await invoke("sysproxy_reapply");
}

// ---- diagnostics ----

export interface DiagStep {
  id: string;
  label: string;
  status: "ok" | "warn" | "fail" | "skip";
  detail: string;
  ms: number | null;
}

export interface DiagReport {
  steps: DiagStep[];
  verdict: string;
}

export async function diagRun(targets?: string[]): Promise<DiagReport> {
  return await invoke<DiagReport>("diag_run", { targets: targets ?? null });
}

// Serialize settings patches and merge each against the last saved backend snapshot.
let settingsQueue: Promise<unknown> = Promise.resolve();
export function settingsPatch(patch: Partial<Settings>): Promise<Settings> {
  const next = settingsQueue.then(async () => {
    const settings = { ...await settingsGet(), ...patch };
    await settingsSet(settings);
    return settings;
  });
  settingsQueue = next.catch(() => {});
  return next;
}
