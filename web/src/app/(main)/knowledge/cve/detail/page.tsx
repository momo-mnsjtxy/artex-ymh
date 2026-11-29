"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, ArrowUpRightIcon, CrosshairIcon, ExternalLinkIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import type { CveDetail, CveSummary } from "@/lib/types";
import { cn } from "@/lib/utils";

const CVE_STATUS_LABEL: Record<string, string> = {
  new: "待研判",
  triaged: "已研判",
  ignored: "已忽略",
};

function fmtTime(ts: string) {
  if (!ts) return "—";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString("zh-CN", { hour12: false });
}

function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 border-border/60 border-b py-2 last:border-0">
      <span className="shrink-0 pt-0.5 text-muted-foreground text-xs">{label}</span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right text-sm">{children}</div>
    </div>
  );
}

// 主机匹配结果的紧凑行，点进对应 CVE。
function MatchedRow({ cve }: { cve: CveSummary }) {
  return (
    <Link
      href={`/knowledge/cve/detail?id=${encodeURIComponent(cve.id)}`}
      className="flex min-w-0 flex-col gap-1 rounded-md border border-border/60 px-3 py-2 hover:bg-muted/50"
    >
      <div className="flex min-w-0 items-center justify-between gap-2">
        <span className="truncate font-medium font-mono text-sm">{cve.id}</span>
        <span className="flex shrink-0 items-center gap-1.5">
          <span
            className={cn(
              "rounded-md border px-1.5 py-0.5 font-mono text-xs tabular-nums",
              cve.cvss_severity === "critical" && "border-critical bg-critical text-white",
              cve.cvss_severity === "high" && "border-danger/25 bg-danger/10 text-danger",
              cve.cvss_severity === "medium" && "border-warning/25 bg-warning/10 text-warning",
              cve.cvss_severity === "low" && "border-success/25 bg-success/10 text-success",
              !cve.cvss_severity && "border-border text-muted-foreground",
            )}
          >
            {cve.cvss_score ? cve.cvss_score.toFixed(1) : "—"}
          </span>
          {cve.cvss_severity && <StatusBadge domain="severity" value={cve.cvss_severity} />}
        </span>
      </div>
      <p className="line-clamp-2 text-muted-foreground text-xs">{cve.description}</p>
    </Link>
  );
}

function CveDetailInner() {
  const searchParams = useSearchParams();
  const id = (searchParams.get("id") ?? "").trim();

  const [cve, setCve] = React.useState<CveDetail | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [error, setError] = React.useState("");

  const [host, setHost] = React.useState("");
  const [matchHost, setMatchHost] = React.useState("");
  const [matches, setMatches] = React.useState<CveSummary[] | null>(null);
  const [matching, setMatching] = React.useState(false);

  React.useEffect(() => {
    if (!id) {
      setLoaded(true);
      return;
    }
    let alive = true;
    setLoaded(false);
    api
      .cve(id)
      .then((r) => {
        if (alive) setCve(r);
      })
      .catch((e) => {
        if (!alive) return;
        setCve(null);
        setError(String((e as Error)?.message ?? e));
      })
      .finally(() => {
        if (alive) setLoaded(true);
      });
    return () => {
      alive = false;
    };
  }, [id]);

  const runMatch = async () => {
    const needle = host.trim();
    if (!needle) return;
    setMatching(true);
    setMatchHost(needle);
    try {
      const items = await api.cveMatch(needle);
      setMatches(items);
      if (!items.length) toast.info(`${needle} 未命中已知 CVE`);
    } catch (e) {
      setMatches([]);
      toast.error(`匹配失败：${(e as Error).message}`);
    } finally {
      setMatching(false);
    }
  };

  if (!id) {
    return (
      <div className="p-4 md:p-6">
        <Card>
          <Empty className="border-0">
            <EmptyHeader>
              <EmptyTitle>缺少 CVE 编号</EmptyTitle>
              <EmptyDescription>
                从列表进入，或带上 <code>?id=CVE-2024-3094</code> 重试。
              </EmptyDescription>
            </EmptyHeader>
            <Button asChild size="sm" variant="outline">
              <Link href="/knowledge/cve">返回 CVE 库</Link>
            </Button>
          </Empty>
        </Card>
      </div>
    );
  }

  if (!loaded) {
    return (
      <div className="flex flex-col gap-4 p-4 md:p-6">
        <Skeleton className="h-8 w-56" />
        <Skeleton className="h-40 w-full" />
        <Skeleton className="h-24 w-full" />
      </div>
    );
  }

  if (!cve) {
    return (
      <div className="p-4 md:p-6">
        <Card>
          <Empty className="border-0">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <SearchIcon />
              </EmptyMedia>
              <EmptyTitle>未找到 {id}</EmptyTitle>
              <EmptyDescription>{error || "该 CVE 可能已从库中移除，或后端未收录。"}</EmptyDescription>
            </EmptyHeader>
            <Button asChild size="sm" variant="outline">
              <Link href="/knowledge/cve">返回 CVE 库</Link>
            </Button>
          </Empty>
        </Card>
      </div>
    );
  }

  return (
    <div className="flex min-w-0 flex-col gap-4 p-4 md:p-6">
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <Button asChild size="sm" variant="ghost">
          <Link href="/knowledge/cve">
            <ArrowLeftIcon className="size-3.5" /> 返回列表
          </Link>
        </Button>
        <span className="font-mono text-muted-foreground text-sm">{cve.id}</span>
      </div>

      <div className="flex min-w-0 flex-col gap-4 lg:flex-row lg:items-start">
        <div className="flex min-w-0 flex-1 flex-col gap-4">
          <Card>
            <CardHeader className="gap-2">
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                {cve.cvss_severity ? (
                  <StatusBadge domain="severity" value={cve.cvss_severity} />
                ) : (
                  <Badge variant="outline">未评分</Badge>
                )}
                <Badge variant="outline">{CVE_STATUS_LABEL[cve.status] ?? cve.status}</Badge>
                <span className="font-mono font-semibold text-2xl tabular-nums">{cve.cvss_score.toFixed(1)}</span>
                <span className="text-muted-foreground text-xs">CVSS 3.1</span>
              </div>
              <CardTitle className="font-mono text-lg">{cve.id}</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              <p className="whitespace-pre-wrap break-words text-sm leading-relaxed">{cve.description}</p>
              {cve.cvss_vector && (
                <div className="min-w-0 rounded-md bg-muted px-3 py-2">
                  <div className="text-muted-foreground text-xs">向量</div>
                  <code className="block break-all font-mono text-xs">{cve.cvss_vector}</code>
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-sm">受影响产品</CardTitle>
            </CardHeader>
            <CardContent>
              {cve.products.length ? (
                <div className="flex min-w-0 flex-wrap gap-1.5">
                  {cve.products.map((p) => (
                    <Badge key={p} variant="outline" className="max-w-full font-mono font-normal">
                      <span className="truncate">{p}</span>
                    </Badge>
                  ))}
                </div>
              ) : (
                <p className="text-muted-foreground text-sm">后端未给出受影响产品。</p>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-sm">参考链接</CardTitle>
            </CardHeader>
            <CardContent>
              {cve.references.length ? (
                <ul className="flex flex-col gap-2">
                  {cve.references.map((ref) => (
                    <li key={ref.url} className="flex min-w-0 items-start gap-2">
                      <ExternalLinkIcon className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
                      <a
                        href={ref.url}
                        target="_blank"
                        rel="noreferrer"
                        className="min-w-0 break-all text-primary text-sm underline-offset-4 hover:underline"
                      >
                        {ref.url}
                      </a>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-muted-foreground text-sm">无参考链接。</p>
              )}
            </CardContent>
          </Card>
        </div>

        <div className="flex min-w-0 flex-col gap-4 lg:w-80 lg:shrink-0">
          <Card>
            <CardHeader>
              <CardTitle className="text-sm">元信息</CardTitle>
            </CardHeader>
            <CardContent>
              <FieldRow label="发布时间">{fmtTime(cve.published)}</FieldRow>
              <FieldRow label="最近同步">{fmtTime(cve.synced_at)}</FieldRow>
              <FieldRow label="研判状态">{CVE_STATUS_LABEL[cve.status] ?? cve.status}</FieldRow>
              <FieldRow label="受影响产品数">
                <span className="tabular-nums">{cve.products.length}</span>
              </FieldRow>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="gap-1">
              <CardTitle className="flex items-center gap-1.5 text-sm">
                <CrosshairIcon className="size-3.5" /> 按主机匹配
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="flex items-center gap-2">
                <Input
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void runMatch();
                  }}
                  placeholder="主机名或 IP，如 nginx"
                  aria-label="按主机匹配"
                  className="min-w-0"
                />
                <Button size="sm" onClick={runMatch} disabled={matching || !host.trim()}>
                  {matching ? "匹配中…" : "匹配"}
                </Button>
              </div>
              {matches && (
                <div className="flex flex-col gap-2">
                  <p className="text-muted-foreground text-xs">
                    {matches.length ? `${matchHost} 命中 ${matches.length} 条` : `${matchHost} 未命中`}
                  </p>
                  {matches.map((m) => (
                    <MatchedRow key={m.id} cve={m} />
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          <Button asChild variant="outline" size="sm">
            <a href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`} target="_blank" rel="noreferrer">
              <ArrowUpRightIcon className="size-3.5" /> 在 NVD 查看
            </a>
          </Button>
        </div>
      </div>
    </div>
  );
}

// useSearchParams 需要 Suspense 边界。
export default function CveDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <CveDetailInner />
    </React.Suspense>
  );
}
