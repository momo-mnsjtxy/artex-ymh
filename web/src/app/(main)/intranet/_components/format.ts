import type { Credential, ShellSession, TunnelInfo } from "@/lib/types";

// 内网作战页共用的小工具。

/** fmtTime 把 RFC3339 时间格式化为 zh-CN 短格式；空值/非法值原样兜底。 */
export function fmtTime(ts: string | undefined | null): string {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/** fmtBytes 人类可读文件大小。 */
export function fmtBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

/** 拓扑选中主机命中会话：host_asset_id 可能是节点 id，也可能是该主机的 IP，两者都算命中。 */
export function sessionMatchesHost(s: ShellSession, hostId: string, hostIp: string): boolean {
  if (s.host_asset_id === hostId) return true;
  return hostIp.length > 0 && s.host_asset_id === hostIp;
}

/** 隧道归属主机：后端只给 via_session_id（这条隧道经哪条会话出去），按该主机的会话 id 集命中；
 *  该字段缺失（历史数据）时按目标 IP / 入口 IP 兜底。 */
export function tunnelMatchesHost(
  t: TunnelInfo,
  hostId: string,
  hostIp: string,
  hostSessionIds: ReadonlySet<string>,
): boolean {
  if (t.via_session_id && hostSessionIds.has(t.via_session_id)) return true;
  if (t.via_session_id === hostId) return true;
  if (hostIp.length === 0) return false;
  return t.target_host === hostIp || t.listen_host === hostIp;
}

/** 凭据归属主机：凭据表没有宿主字段，只能拿 source（来源描述，常带 IP/主机名）做子串兜底。 */
export function credentialMatchesHost(c: Credential, hostId: string, hostIp: string): boolean {
  const source = c.source ?? "";
  return (hostIp.length > 0 && source.includes(hostIp)) || (hostId.length > 0 && source.includes(hostId));
}
