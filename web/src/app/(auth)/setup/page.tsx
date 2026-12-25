"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { AuthBrandPanel } from "@/app/(auth)/_components/auth-brand-panel";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ZhixuLogo } from "@/components/zhixu-logo";
import { APP_CONFIG } from "@/config/app-config";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

export default function SetupPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  // 查不到初始化状态时不能默认当成"未初始化"——那样会把初始化表单摆给一个
  // 其实已经设过密码的实例，用户照着填就会覆盖掉原密码。此时关闭入口。
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    if (process.env.NEXT_PUBLIC_MOCK === "1") {
      setChecking(false);
      return;
    }
    api
      .authStatus()
      .then(({ initialized }) => {
        if (initialized) router.replace("/login");
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "无法连接到后端服务");
        setUnavailable(true);
      })
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      setError("两次输入的密码不一致");
      return;
    }
    if (password.length < 8) {
      setError("密码长度至少 8 位");
      return;
    }
    setLoading(true);
    setError("");
    try {
      const { token } = await api.initPassword(password);
      auth.setToken(token);
      router.replace("/function/tasks");
    } catch (err) {
      setError(err instanceof Error ? err.message : "初始化失败");
    } finally {
      setLoading(false);
    }
  }

  if (checking) return null;

  return (
    <div className="flex min-h-dvh bg-background">
      <AuthBrandPanel />

      {/* Right panel */}
      <div className="flex w-full flex-1 flex-col items-center justify-center bg-card px-6 py-12 sm:px-10">
        <div className="w-full max-w-[400px] space-y-8">
          <div className="flex items-center justify-center gap-2.5 lg:hidden">
            <ZhixuLogo size={30} />
            <div className="flex items-baseline gap-1.5">
              <span className="font-bold text-xl tracking-[0.08em]">{APP_CONFIG.name}</span>
              <span className="font-semibold text-muted-foreground text-xs tracking-[0.16em]">{APP_CONFIG.enName}</span>
            </div>
          </div>

          <div className="space-y-2 text-left">
            <h2 className="font-semibold text-2xl tracking-tight">
              {unavailable ? "无法确认初始化状态" : "初始化管理员密码"}
            </h2>
            <p className="text-muted-foreground text-sm">
              {unavailable
                ? "后端或数据库暂时不可用。为避免覆盖实例上已有的密码，初始化入口已临时关闭——请恢复服务后重试。"
                : `首次使用 ${APP_CONFIG.displayName}，请为操作员账户设置登录密码（至少 8 位）`}
            </p>
          </div>
          {unavailable ? (
            <div className="flex flex-col gap-4">
              {error && <p className="text-center text-destructive text-sm">{error}</p>}
              <Button type="button" className="h-10 w-full" onClick={() => window.location.reload()}>
                重试
              </Button>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="flex flex-col gap-5">
              <div className="space-y-2">
                <Label htmlFor="password" className="font-medium text-foreground/85 text-xs">
                  新密码
                </Label>
                <Input
                  id="password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="至少 8 位"
                  autoFocus
                  autoComplete="new-password"
                  className="h-10"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="confirm" className="font-medium text-foreground/85 text-xs">
                  确认密码
                </Label>
                <Input
                  id="confirm"
                  type="password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  placeholder="再次输入密码"
                  autoComplete="new-password"
                  className="h-10"
                />
              </div>
              {error && <p className="text-destructive text-sm">{error}</p>}
              <Button type="submit" className="h-10 w-full font-medium" disabled={loading || !password || !confirm}>
                {loading ? "保存中..." : "设置密码并进入控制台"}
              </Button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
