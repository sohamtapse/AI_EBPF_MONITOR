export type Channel = "EXEC" | "OPEN" | "NET_TCP" | "FORK" | "EXIT";
export const CHANNELS: Channel[] = ["EXEC", "OPEN", "NET_TCP", "FORK", "EXIT"];

export interface EventRow {
  id: number;
  ts: string;
  ts_epoch: number;
  event_type: Channel;
  pid: number;
  ppid: number | null;
  comm: string;
  container_id: string;
  filename: string | null;
  argv: string | null;
  open_flags: number | null;
  dst_ip: string | null;
  dst_port: number | null;
  hostname: string | null;
}

export interface RateBucket {
  t: number;
  total: number;
  by: Record<string, number>;
}

export interface TriageEntry {
  ts: string;
  pid: number;
  comm: string;
  container_id: string;
  local_score: number;
  local_reasons: string[];
  llm_score: number | null;
  category: string | null;
  explanation: string | null;
  latency_ms: number | null;
  queue_ms?: number | null;
  e2e_ms?: number | null;
  prompt_tokens: number;
  output_tokens: number;
  error: string | null;
}

export interface StageLatency {
  n: number;
  n_kept?: number;
  mean_ms?: number;
  p50_ms?: number;
  p95_ms?: number;
  p99_ms?: number;
  max_ms?: number;
}

export interface OverheadSnapshot {
  pid: number;
  started: number;
  written: number;
  uptime_s: number;
  latency: Record<string, StageLatency>;
  event_loss?: Record<string, { received: number; lost: number; loss_pct: number }>;
  process: {
    cpu_seconds: number;
    cpu_pct_one_core: number;
    cpu_pct_all_cores: number;
    rss_kb?: number;
    peak_rss_kb?: number;
    threads?: number;
  };
  perf_buffers: {
    bytes_total: number;
    buffers: Record<string, { pages_per_cpu: number; bytes_total: number }>;
  };
}

export interface ProbeStat {
  id: number;
  name: string;
  run_cnt: number;
  run_time_ms: number;
  avg_ns: number;
  cpu_pct_one_core: number;
  bytes_memlock: number;
}

export interface OverheadRun {
  ts: string;
  label: string;
  monitor_running: boolean;
  ncpu: number;
  kernel: string;
  params: { execs: number; files: number; connects: number; repeat: number };
  wall_s: number;
  workload: Record<string, { ops_per_s_median: number; ops_per_s_runs?: number[] }>;
  monitor_process?: { cpu_s: number; cpu_pct_one_core: number; vmrss?: number; vmhwm?: number };
  probes?: ProbeStat[];
  probes_total?: { run_cnt: number; run_time_ms: number; cpu_pct_one_core: number; cpu_pct_all_cores: number };
  kernel_memory?: { prog_bytes: number; map_bytes: number; maps: Record<string, number> };
}

export interface ScenarioDef {
  name: string;
  label: "malicious" | "variant" | "benign";
}

export interface ScenarioResult extends ScenarioDef {
  start: number | null;
  end: number | null;
  ran: boolean;
  flagged: boolean;
  maxLocal: number;
  maxLlm: number | null;
  category: string;
  alerted: boolean;
  calls: number;
  records: TriageEntry[];
}

export type JobKind = "scenarios" | "evaluate" | "overhead-run" | "overhead-report";
export type JobStatus = "running" | "succeeded" | "failed" | "stopped";

export interface Job {
  id: string;
  kind: JobKind;
  title: string;
  command: string;
  status: JobStatus;
  startedAt: number;
  endedAt: number | null;
  exitCode: number | null;
  note?: string;
}

export interface Status {
  host: { hostname: string; kernel: string; cpus: number };
  monitor: { running: boolean; pid: number | null; since: number | null };
  sudo: boolean;
  llm: {
    url: string;
    model: string;
    reachable: boolean;
    loaded: boolean | null;
    error?: string;
  };
  snapshot: OverheadSnapshot | null;
  snapshotFresh: boolean;
  files: Record<string, { exists: boolean; mtime: number | null }>;
  threshold: number;
}

export type LogKind = "event" | "alert" | "telemetry" | "system" | "compiler";

export interface LogLine {
  n: number;
  kind: LogKind;
  time: string | null;
  channel: string | null;
  text: string;
}

/* ── network ───────────────────────────────────────────────────── */

export const SERVICES: Record<number, string> = {
  20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
  110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS", 465: "SMTPS", 587: "SMTP",
  993: "IMAPS", 1883: "MQTT", 2379: "etcd", 3306: "MySQL", 3389: "RDP", 4444: "Metasploit",
  5432: "PostgreSQL", 6379: "Redis", 6443: "K8s API", 8080: "HTTP alt", 8443: "HTTPS alt",
  8888: "LLM API", 9001: "Tor", 27017: "MongoDB",
};

export interface NetFlow {
  src: string;
  dst: string;
  sport: number;
  dport: number;
  proto: string;
  dir: "in" | "out";
  packets: number;
  bytes: number;
  idle_s: number;
  src_host: string;
  dst_host: string;
}

export interface NetStats {
  pid: number;
  written: number;
  window_s: number;
  window: { pkts_in: number; pkts_out: number; bytes_in: number; bytes_out: number };
  total: { pkts_in: number; pkts_out: number; bytes_in: number; bytes_out: number };
  active_flows: number;
  unique_flows: number;
  tcp_flows: number;
  udp_flows: number;
  proto_pkts: Record<string, number>;
  top_dst_ips: { ip: string; host: string; packets: number }[];
  top_src_ips: { ip: string; host: string; packets: number }[];
  top_dst_ports: { port: number; service: string; packets: number }[];
  flows: NetFlow[];
  dns: { domain: string; ips: string[]; count: number; first: number; last: number }[];
  history: { t: number; pkts_in: number; pkts_out: number; bytes_in: number; bytes_out: number }[];
}

export interface NetworkResponse {
  windowS: number;
  start: number | null;
  end: number | null;
  live: boolean;
  statsLive: boolean;
  stats: NetStats | null;
  connects: number;
  destinations: {
    host: string;
    ip: string;
    port: number;
    service: string;
    connects: number;
    processes: string[];
    first: number;
    last: number;
  }[];
  domains: { domain: string; ips: string[]; lookups: number; connects: number; last: number }[];
  urls: { url: string; count: number; comm: string; pid: number; last: number }[];
  processes: { comm: string; connects: number }[];
  recent: {
    t: number;
    pid: number;
    comm: string;
    ip: string;
    port: number;
    host: string;
    argv: string;
    container: string;
  }[];
}
