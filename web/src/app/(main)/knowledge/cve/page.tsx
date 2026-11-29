"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { BugIcon, RefreshCwIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { TablePagination } from "@/components/table-pagination";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { CveStatus, CveSummary } from "@/lib/types";
import { cn } from "@/lib/utils";

const DEFAULT_PAGE_SIZE = 20;
const SEARCH_DEBOUNCE_MS = 300;
const SKELETON_ROWS = [0, 1, 2, 3, 4, 5];

const SEVERITY_OPTIONS: { value: string; label: string }[] = [
  { value: "all", label: "全部严重度" },
  { value: "critical", label: "严重" },
  { value: "high", label: "高危" },
  { value: "medium", label: "中危" },
  { value: "low", label: "低危" },
];

const CVE_STATUS_LABEL: Record<string, string> = {
  new: "待研判",
  triaged: "已研判",
  ignored: "已忽略",
};

// 分数徽标配色：严重=实心，其余按语义色描边，未评分走中性。
const SCORE_TONE: Record<string, string> = {
  critical: "border-critical bg-critical text-white",
  high: "border-danger/25 bg-danger/10 text-danger",
  medium: "border-warning/25 bg-warning/10 text-warning",
  low: "border-success/25 bg-success/10 text-success",
};

function fmtTime(ts: string) {
  if (!ts) return "从未";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString("zh-CN", { hour12: false });
}

function fmtDate(ts: string) {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleDateString("zh-CN");
}

function ScoreBadge({ score, severity }: { score: number; severity: string }) {
  if (!score) return <span className="text-muted-foreground text-xs">未评分</span>;
  return (
    <span
      className={cn(
        "inline-flex min-w-10 items-center justify-center rounded-md border px-1.5 py-0.5 font-mono text-xs tabular-nums",
        SCORE_TONE[severity] ?? "border-border text-muted-foreground",
      )}
      title={`CVSS ${score}`}
    >
      {score.toFixed(1)}
    </span>
  );
}

function ProductTags({ products }: { products: string[] }) {
  if (!products.length) return <span className="text-muted-foreground text-xs">—</span>;
  return (
    <div className="flex min-w-0 flex-wrap gap-1">
      {products.slice(0, 3).map((p) => (
        <Badge key={p} variant="outline" className="max-w-full font-mono font-normal">
          <span className="truncate">{p}</span>
        </Badge>
      ))}
      {products.length > 3 && <span className="self-center text-muted-foreground text-xs">+{products.length - 3}</span>}
    </div>
  );
}

export default function CveListPage() {
  const router = useRouter();
  const [search, setSearch] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [severity, setSeverity] = React.useState("all");
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(DEFAULT_PAGE_SIZE);

  const [items, setItems] = React.useState<CveSummary[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(true);
  const [loaded, setLoaded] = React.useState(false);
  const [error, setError] = React.useState("");

  const [status, setStatus] = React.useState<CveStatus | null>(null);
  const [statusError, setStatusError] = React.useState("");
  const [syncing, setSyncing] = React.useState(false);
  const [refreshKey, setRefreshKey] = React.useState(0);

  // 输入防抖 300ms 后才打到后端；筛选变化立即生效。
  React.useEffect(() => {
    const trimmed = search.trim();
    if (trimmed === query) return;
    const tid = setTimeout(() => {
      setQuery(trimmed);
      setPage(1);
    }, SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(tid);
  }, [search, query]);

  const loadStatus = React.useCallback(() => {
    api
      .cveStatus()
      .then((s) => {
        setStatus(s);
        setStatusError("");
      })
      .catch((e) => setStatusError(String((e as Error)?.message ?? e)));
  }, []);

  React.useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  React.useEffect(() => {
    // refreshKey 只用于重拉同一份查询，本身不参与请求参数。
    void refreshKey;
    let alive = true;
    setLoading(true);
    api
      .cveList({ q: query, severity, limit: pageSize, offset: (page - 1) * pageSize })
      .then((r) => {
        if (!alive) return;
        setItems(r.items);
        setTotal(r.total);
        setError("");
      })
      .catch((e) => {
        if (!alive) return;
        setItems([]);
        setTotal(0);
        setError(String((e as Error)?.message ?? e));
      })
      .finally(() => {
        if (!alive) return;
        setLoading(false);
        setLoaded(true);
      });
    return () => {
      alive = false;
    };
  }, [query, severity, page, pageSize, refreshKey]);

  // 筛选收窄后页码可能越界，回到最后一页。
  React.useEffect(() => {
    const lastPage = Math.max(1, Math.ceil(total / pageSize));
    if (page > lastPage) setPage(lastPage);
  }, [page, pageSize, total]);

  const sync = async () => {
    setSyncing(true);
    try {
      const r = await api.cveSync();
      if (r.error) toast.error(`同步部分失败：${r.error}`);
      else toast.success(`同步完成：抓取 ${r.fetched} 条，新增/更新 ${r.upserted} 条`);
      loadStatus();
      setRefreshKey((k) => k + 1);
    } catch (e) {
      toast.error(`同步失败：${(e as Error).message}`);
    } finally {
      setSyncing(false);
    }
  };

  const openDetail = (id: string) => router.push(`/knowledge/cve/detail?id=${encodeURIComponent(id)}`);

  const feeds = status?.feed_states ?? [];
  const hasFeedError = feeds.some((f) => f.error);
  const filtered = !!query || severity !== "all";

  let body: React.ReactNode;
  if (loading && !loaded) {
    body = (
      <div className="flex flex-col gap-2 p-4">
        {SKELETON_ROWS.map((n) => (
          <Skeleton key={n} className="h-10 w-full" />
        ))}
      </div>
    );
  } else if (error) {
    body = (
      <Empty className="border-0">
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <BugIcon />
          </EmptyMedia>
          <EmptyTitle>加载失败</EmptyTitle>
          <EmptyDescription>{error}</EmptyDescription>
        </EmptyHeader>
        <Button size="sm" variant="outline" onClick={() => setRefreshKey((k) => k + 1)}>
          重试
        </Button>
      </Empty>
    );
  } else if (!items.length) {
    body = (
      <Empty className="border-0">
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <SearchIcon />
          </EmptyMedia>
          <EmptyTitle>{filtered ? "没有匹配的 CVE" : "CVE 库还是空的"}</EmptyTitle>
          <EmptyDescription>
            {filtered ? "换个关键词或放宽严重度筛选试试。" : "点击上方「立即同步」从订阅源拉取漏洞情报。"}
          </EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  } else {
    body = (
      <>
        {/* 窄屏用卡片，md 以上用表格 */}
        <div className="flex flex-col divide-y divide-border md:hidden">
          {items.map((cve) => (
            <button
              key={cve.id}
              type="button"
              onClick={() => openDetail(cve.id)}
              className="flex min-w-0 flex-col gap-1.5 px-4 py-3 text-left hover:bg-muted/50"
            >
              <div className="flex min-w-0 items-center justify-between gap-2">
                <span className="truncate font-medium font-mono text-sm">{cve.id}</span>
                <ScoreBadge score={cve.cvss_score} severity={cve.cvss_severity} />
              </div>
              <p className="line-clamp-2 text-muted-foreground text-xs">{cve.description}</p>
              <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                {cve.cvss_severity && <StatusBadge domain="severity" value={cve.cvss_severity} />}
                <Badge variant="outline">{CVE_STATUS_LABEL[cve.status] ?? cve.status}</Badge>
                <span className="text-muted-foreground text-xs">{fmtDate(cve.published)}</span>
              </div>
              <ProductTags products={cve.products} />
            </button>
          ))}
        </div>

        <div className="hidden md:block">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-[168px]">CVE</TableHead>
                <TableHead className="w-[148px]">定级</TableHead>
                <TableHead>摘要</TableHead>
                <TableHead className="w-[220px]">受影响产品</TableHead>
                <TableHead className="w-[104px]">发布</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((cve) => (
                <TableRow
                  key={cve.id}
                  className="cursor-pointer"
                  onClick={() => openDetail(cve.id)}
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") openDetail(cve.id);
                  }}
                >
                  <TableCell className="font-medium font-mono text-sm">{cve.id}</TableCell>
                  <TableCell>
                    <div className="flex items-center gap-2">
                      <ScoreBadge score={cve.cvss_score} severity={cve.cvss_severity} />
                      {cve.cvss_severity ? (
                        <StatusBadge domain="severity" value={cve.cvss_severity} />
                      ) : (
                        <Badge variant="outline">{CVE_STATUS_LABEL[cve.status] ?? cve.status}</Badge>
                      )}
                    </div>
                  </TableCell>
                  <TableCell className="max-w-md">
                    <p className="line-clamp-2 text-muted-foreground">{cve.description}</p>
                  </TableCell>
                  <TableCell>
                    <ProductTags products={cve.products} />
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
                    {fmtDate(cve.published)}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>

        <TablePagination
          page={page}
          pageSize={pageSize}
          total={total}
          onPageChange={setPage}
          onPageSizeChange={(s) => {
            setPageSize(s);
            setPage(1);
          }}
        />
      </>
    );
  }

  let statusBody: React.ReactNode;
  if (statusError) {
    statusBody = <p className="text-danger text-xs">读取同步状态失败：{statusError}</p>;
  } else if (!status) {
    statusBody = <Skeleton className="h-10 w-full" />;
  } else if (!feeds.length) {
    statusBody = <p className="text-muted-foreground">暂无订阅源。</p>;
  } else {
    statusBody = (
      <div className="grid gap-x-6 gap-y-2 text-xs sm:grid-cols-2 xl:grid-cols-3">
        {feeds.map((feed) => (
          <div key={feed.feed} className="min-w-0 rounded-md border border-border/60 px-2.5 py-2">
            <div className="flex items-center justify-between gap-2">
              <span className="truncate font-medium">{feed.feed}</span>
              <span className="shrink-0 text-muted-foreground tabular-nums">{feed.rows} 行</span>
            </div>
            <div className="mt-1 text-muted-foreground">
              最近成功 {fmtTime(feed.last_ok_at)} · 上次尝试 {fmtTime(feed.last_attempt_at)}
            </div>
            {feed.error && <p className="mt-1 break-words text-danger">{feed.error}</p>}
          </div>
        ))}
      </div>
    );
  }

  return (
    <div className="flex min-w-0 flex-col gap-4 p-4 md:p-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h1 className="font-semibold text-xl tracking-tight">CVE 库</h1>
          <p className="text-muted-foreground text-sm">漏洞情报订阅与主机匹配（NVD / CISA KEV / GitHub Advisory）</p>
        </div>
        <span className="text-muted-foreground text-sm">
          共 <span className="tabular-nums">{total}</span> 条
        </span>
      </div>

      <Card className="gap-0 py-0">
        <CardHeader className="flex flex-wrap items-center justify-between gap-2 py-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            同步状态
            {status && !status.enabled && <Badge variant="outline">总开关已关闭</Badge>}
            {hasFeedError && <Badge variant="destructive">存在失败源</Badge>}
          </CardTitle>
          <Button size="sm" onClick={sync} disabled={syncing}>
            <RefreshCwIcon className={cn("size-3.5", syncing && "animate-spin")} />
            {syncing ? "同步中…" : "立即同步"}
          </Button>
        </CardHeader>
        <CardContent className="pb-3">{statusBody}</CardContent>
      </Card>

      <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
        <InputGroup className="min-w-0 sm:max-w-md">
          <InputGroupAddon>
            <SearchIcon className="size-4" />
          </InputGroupAddon>
          <InputGroupInput
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="搜索 CVE 编号、描述或产品"
            aria-label="搜索 CVE"
          />
        </InputGroup>
        <Select
          value={severity}
          onValueChange={(v) => {
            setSeverity(v);
            setPage(1);
          }}
        >
          <SelectTrigger size="sm" className="w-full sm:w-36">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {SEVERITY_OPTIONS.map((o) => (
              <SelectItem key={o.value} value={o.value}>
                {o.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      <Card className="min-w-0 gap-0 overflow-hidden py-0">{body}</Card>
    </div>
  );
}
