// 隧道存活口径的唯一来源。前后端只认这一处判定，避免总览与台账各算一套。
//
// 口径取自后端状态机常量 TunnelAlive（db/tunnels.go 的 TunnelAlive），
// 状态机是 deploying → alive → (error → 重拉 → alive)×N → stopped：
// 只有 alive 的隧道此刻真的能过流量，deploying 未就绪、error 已断、stopped 已拆。
//
// 不再认 active / up：这两个词后端从没落过库，是前端早年拼出来的并集口径，
// 只会把非存活隧道算进「活跃」，所以总览计数与台账标记统一收窄到 alive。
export const TUNNEL_ALIVE = "alive";

export function isTunnelAlive(state: string): boolean {
  return state === TUNNEL_ALIVE;
}
