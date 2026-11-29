"use client";

import * as React from "react";

import { CrosshairIcon, Loader2Icon, NetworkIcon, RefreshCwIcon, TerminalIcon, XIcon } from "lucide-react";
import { useDefaultLayout } from "react-resizable-panels";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useIsLg } from "@/hooks/use-lg";
import { api } from "@/lib/api";
import { isTunnelAlive } from "@/lib/tunnel-state";
import type { Credential, IntranetTopology, ShellSession, Task, TunnelInfo } from "@/lib/types";
import { cn } from "@/lib/utils";

import { CredsTab } from "./_components/creds-tab";
import { credentialMatchesHost, sessionMatchesHost, tunnelMatchesHost } from "./_components/format";
import { SessionWorkbench } from "./_components/session-workbench";
import { type HostFilter, SessionsTab } from "./_components/sessions-tab";
import { TopologyGraph } from "./_components/topology-graph";
import { TunnelsTab } from "./_components/tunnels-tab";

const SESSIONS_POLL_MS = 10_000;

export default function IntranetPage() {
  const [topology, setTopology] = React.useState<IntranetTopology | null>(null);
  const [sessions, setSessions] = React.useState<ShellSession[]>([]);
  const [tunnels, setTunnels] = React.useState<TunnelInfo[]>([]);
  const [credentials, setCredentials] = React.useState<Credential[]>([]);
  const [loadingTopology, setLoadingTopology] = React.useState(true);
  const [loadingSessions, setLoadingSessions] = React.useState(true);
  const [loadingTunnels, setLoadingTunnels] = React.useState(true);
  const [loadingCreds, setLoadingCreds] = React.useState(true);

  const [tab, setTab] = React.useState("sessions");
  // 选中的拓扑节点：按节点 id 存，10s 轮询刷新后仍保持；节点消失则高亮自然消失。
  const [selectedNodeId, setSelectedNodeId] = React.useState<string | null>(null);
  const [workbenchSession, setWorkbenchSession] = React.useState<ShellSession | null>(null);

  // 桌面端（≥lg）左右分栏，窄屏上下堆叠。
  const isLg = useIsLg();
  const { defaultLayout, onLayoutChanged } = useDefaultLayout({
    id: "intranet-topology-ledger",
    onlySaveAfterUserInteractions: true,
  });

  // 任务过滤:"all" = 全局视图(后端不传 task_id);四个台账 + 拓扑共用同一选择。
  const [taskId, setTaskId] = React.useState("all");
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const taskParam = taskId === "all" ? undefined : taskId;

  React.useEffect(() => {
    api
      .tasks()
      .then((r) => setTasks(r.tasks))
      .catch(() => {
        /* 任务列表拉取失败不阻塞台账 */
      });
  }, []);

  const loadTopology = React.useCallback(() => {
    setLoadingTopology(true);
    api
      .intranetTopology(taskParam)
      .then(setTopology)
      .catch(() => {
        /* 保留上一次数据 */
      })
      .finally(() => setLoadingTopology(false));
  }, [taskParam]);

  // 会话列表 10s 轮询；签名相同则跳过 setState，避免打开工作台时无谓重渲染。
  const sigRef = React.useRef("");
  const loadSessions = React.useCallback(
    (initial = false) => {
      if (initial) setLoadingSessions(true);
      api
        .shellSessions(taskParam)
        .then((items) => {
          const sig = JSON.stringify(items);
          if (sig !== sigRef.current) {
            sigRef.current = sig;
            setSessions(items);
          }
        })
        .catch(() => {
          /* 保留上一次数据 */
        })
        .finally(() => initial && setLoadingSessions(false));
    },
    [taskParam],
  );

  const loadTunnels = React.useCallback(() => {
    setLoadingTunnels(true);
    api
      .tunnels(taskParam)
      .then(setTunnels)
      .catch(() => {
        /* 保留上一次数据 */
      })
      .finally(() => setLoadingTunnels(false));
  }, [taskParam]);

  const loadCreds = React.useCallback(() => {
    setLoadingCreds(true);
    api
      .credentials(taskParam)
      .then(setCredentials)
      .catch(() => {
        /* 保留上一次数据 */
      })
      .finally(() => setLoadingCreds(false));
  }, [taskParam]);

  React.useEffect(() => {
    loadTopology();
    loadTunnels();
    loadCreds();
    sigRef.current = ""; // 切换任务后强制刷新会话列表
    loadSessions(true);
    const timer = setInterval(() => loadSessions(), SESSIONS_POLL_MS);
    return () => clearInterval(timer);
  }, [loadTopology, loadTunnels, loadCreds, loadSessions]);

  const refreshAll = () => {
    loadTopology();
    loadTunnels();
    loadCreds();
    sigRef.current = "";
    loadSessions(true);
  };

  // 点节点 = 选中并按该主机过滤三个台账；点空白 = 复位。
  const onSelectNode = React.useCallback((nodeId: string | null) => {
    setSelectedNodeId(nodeId);
    if (nodeId) setTab("sessions");
  }, []);

  const clearSelection = () => setSelectedNodeId(null);

  // Esc 复位（不抢输入框焦点时才有意义：这里只在有选中时挂监听）。
  React.useEffect(() => {
    if (!selectedNodeId) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      setSelectedNodeId(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedNodeId]);

  const selectedNode = selectedNodeId ? (topology?.nodes.find((n) => n.id === selectedNodeId) ?? null) : null;
  // 节点 id 与 IP 双口径：host_asset_id 两种都可能（后端既有按资产 id 也有按 IP 的老数据）。
  const hostFilter: HostFilter | null = selectedNodeId ? { id: selectedNodeId, ip: selectedNode?.ip ?? "" } : null;
  const hostSessions = hostFilter
    ? sessions.filter((s) => sessionMatchesHost(s, hostFilter.id, hostFilter.ip))
    : sessions;
  const hostSessionIds = new Set(hostSessions.map((s) => s.id));
  const hostAliveSessions = hostSessions.filter((s) => s.status === "alive");
  const visibleTunnels = hostFilter
    ? tunnels.filter((t) => tunnelMatchesHost(t, hostFilter.id, hostFilter.ip, hostSessionIds))
    : tunnels;
  const visibleCreds = hostFilter
    ? credentials.filter((c) => credentialMatchesHost(c, hostFilter.id, hostFilter.ip))
    : credentials;

  // 选中主机条上的快捷入口：只开存活会话的工作台。
  const openHostWorkbench = () => {
    const first = hostAliveSessions[0];
    if (first) setWorkbenchSession(first);
  };

  // 轮询刷新后，工作台下那条会话可能已被删除/状态变化：同步最新记录。
  React.useEffect(() => {
    setWorkbenchSession((cur) => {
      if (!cur) return cur;
      return sessions.find((s) => s.id === cur.id) ?? cur;
    });
  }, [sessions]);

  const aliveSessions = sessions.filter((s) => s.status === "alive").length;
  // 隧道存活标记与态势总览同一口径（isTunnelAlive），台账不会比总览多算。
  const aliveTunnels = tunnels.filter((t) => isTunnelAlive(t.state)).length;

  const topologyPane = (
    <Card className={cn("overflow-hidden py-0", isLg && "flex min-h-0 flex-1 flex-col")}>
      <CardContent className={cn("p-0", isLg && "flex min-h-0 flex-1 flex-col")}>
        <div className={cn("w-full overflow-hidden rounded-lg", isLg ? "h-full" : "md:h-[42vh] md:min-h-64")}>
          <TopologyGraph
            data={topology}
            loading={loadingTopology}
            selectedNodeId={selectedNodeId}
            onRefresh={loadTopology}
            onSelectHost={onSelectNode}
          />
        </div>
      </CardContent>
    </Card>
  );

  const ledgerPane = (
    <Tabs value={tab} onValueChange={setTab} className="flex min-h-0 flex-1 flex-col gap-0">
      {selectedNodeId && (
        <section
          aria-label="选中主机"
          className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-md border bg-muted/40 px-2.5 py-1.5 text-xs"
        >
          <span className="text-muted-foreground inline-flex items-center gap-1.5">
            <CrosshairIcon className="size-3.5" />
            选中主机
          </span>
          <span className="font-mono">{selectedNode?.ip || selectedNodeId}</span>
          <span className="text-muted-foreground">网段 {selectedNode?.segment || "—"}</span>
          <span className="text-muted-foreground">
            存活会话 <span className="text-foreground tabular-nums">{hostAliveSessions.length}</span>
          </span>
          <Button
            variant="outline"
            size="sm"
            className="h-7 gap-1"
            disabled={hostAliveSessions.length === 0}
            title={hostAliveSessions.length === 0 ? "该主机暂无存活会话" : "打开该主机首个存活会话的工作台"}
            onClick={openHostWorkbench}
          >
            <TerminalIcon className="size-3.5" />
            打开工作台
          </Button>
          <Button variant="ghost" size="sm" className="text-muted-foreground h-7 gap-1" onClick={clearSelection}>
            <XIcon className="size-3.5" />
            清除
          </Button>
          <span className="text-muted-foreground/80">点拓扑空白或按 Esc 也可清除</span>
        </section>
      )}
      <TabsList className="w-fit">
        <TabsTrigger value="sessions">会话</TabsTrigger>
        <TabsTrigger value="tunnels">隧道</TabsTrigger>
        <TabsTrigger value="creds">凭据</TabsTrigger>
      </TabsList>
      <TabsContent value="sessions" className="flex min-h-0 flex-1 flex-col pt-2">
        <SessionsTab
          sessions={sessions}
          loading={loadingSessions}
          hostFilter={hostFilter}
          onClearHostFilter={clearSelection}
          onOpenWorkbench={setWorkbenchSession}
          onChanged={() => {
            sigRef.current = "";
            loadSessions(true);
            loadTopology();
          }}
        />
      </TabsContent>
      <TabsContent value="tunnels" className="flex min-h-0 flex-1 flex-col pt-2">
        <TunnelsTab
          tunnels={visibleTunnels}
          loading={loadingTunnels}
          filtered={hostFilter !== null}
          onRefresh={() => {
            loadTunnels();
            loadTopology();
          }}
        />
      </TabsContent>
      <TabsContent value="creds" className="flex min-h-0 flex-1 flex-col pt-2">
        {loadingCreds && credentials.length === 0 ? (
          <div className="py-12 text-center">
            <Loader2Icon className="mx-auto h-5 w-5 animate-spin text-muted-foreground" />
          </div>
        ) : (
          <CredsTab credentials={visibleCreds} loading={loadingCreds} filtered={hostFilter !== null} />
        )}
      </TabsContent>
    </Tabs>
  );

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <NetworkIcon className="h-5 w-5 text-muted-foreground" />
          <h1 className="text-xl font-semibold tracking-tight">内网作战</h1>
          <Badge variant="secondary" className="tabular-nums">
            会话 {aliveSessions}/{sessions.length}
          </Badge>
          <Badge variant="secondary" className="tabular-nums">
            隧道 {aliveTunnels}/{tunnels.length}
          </Badge>
          <Badge variant="secondary" className="tabular-nums">
            凭据 {credentials.length}
          </Badge>
        </div>
        <div className="flex items-center gap-2">
          {/* 任务过滤:照 findings 页下拉范式;选中值同时作用于拓扑与三台账(含 10s 轮询)。 */}
          <Select value={taskId} onValueChange={setTaskId}>
            <SelectTrigger size="sm" className="w-48">
              <SelectValue placeholder="任务" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">全部任务</SelectItem>
              {tasks.map((t) => {
                const id = String(t.id);
                const label = t.name || t.description || `任务 #${id}`;
                return (
                  <SelectItem key={id} value={id}>
                    <span className="max-w-[14rem] truncate" title={label}>
                      {label}
                    </span>
                  </SelectItem>
                );
              })}
            </SelectContent>
          </Select>
          <Button variant="outline" size="sm" className="h-8 gap-1" onClick={refreshAll}>
            <RefreshCwIcon className={cn("size-3.5", loadingTopology && "animate-spin")} />
            刷新
          </Button>
        </div>
      </div>

      {/* 桌面端左右分栏（拓扑左 / 台账右，可拖拽）；窄屏回到上下堆叠。 */}
      {isLg ? (
        <ResizablePanelGroup
          orientation="horizontal"
          defaultLayout={defaultLayout}
          onLayoutChanged={onLayoutChanged}
          className="min-h-0 flex-1 items-stretch"
        >
          <ResizablePanel id="topology" defaultSize="55%" minSize="28%" className="flex min-h-0 flex-col">
            {topologyPane}
          </ResizablePanel>
          <ResizableHandle withHandle aria-label="调整拓扑与台账宽度" className="mx-2 self-stretch" />
          <ResizablePanel id="ledger" defaultSize="45%" minSize="26%" className="flex min-h-0 flex-col">
            {ledgerPane}
          </ResizablePanel>
        </ResizablePanelGroup>
      ) : (
        <div className="flex min-h-0 flex-1 flex-col gap-3">
          {topologyPane}
          {ledgerPane}
        </div>
      )}

      <SessionWorkbench
        session={workbenchSession}
        onOpenChange={(o) => !o && setWorkbenchSession(null)}
        onDeleted={() => {
          sigRef.current = "";
          loadSessions(true);
          loadTopology();
        }}
      />
    </div>
  );
}
