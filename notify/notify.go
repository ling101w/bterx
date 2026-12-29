// Package notify 实现漏洞发现的 IM / 邮件推送渠道适配层。
//
// 分层：本包是**叶子包**，只依赖标准库。它不认识数据库、不认识 server。渠道配置
// 以 map[string]any 传入（对应 notification_channels.config 这一 JSONB 列），
// 待推送内容以 Message 传入。这样拆开的好处是：签名计算、UTF-8 截断、过滤匹配这些
// 真正容易出错的地方可以脱离 PostgreSQL 单测，宿主只需在 server 侧做编排。
//
// 并发约定：Channel 的实现必须**无状态**。同一个 Channel 实例会被多个渠道配置
// （甚至同一渠道的多个机器人实例）并发复用，所有凭据一律从 cfg 参数传入，
// 不允许把 webhook URL 之类的东西缓存进实现自身的字段。
package notify

// 渠道类型标识。取值同时是 notification_channels.kind 的合法集合，由 server 侧
// 白名单校验（与 findings.status 同理，不用 DB CHECK，方便后续加渠道）。
const (
	KindDingTalk = "dingtalk" // 钉钉自定义机器人
	KindFeishu   = "feishu"   // 飞书(含 Lark)自定义机器人
	KindWeCom    = "wecom"    // 企业微信群机器人
	KindWebhook  = "webhook"  // 通用 Webhook：自定义方法/头/JSON 模板
	KindTelegram = "telegram" // Telegram Bot API
	KindEmail    = "email"    // SMTP 邮件
)

// 事件类型，对应 notification_events.kind。
const (
	EventFindingCreated       = "finding_created"
	EventFindingStatusChanged = "finding_status_changed"
	EventApprovalPending      = "approval_pending"
	EventCoordinatorPaused    = "coordinator_paused"
	EventTaskCompleted        = "task_completed"
	EventTaskTimeout          = "task_timeout"
	EventProxyExhausted       = "proxy_exhausted"
	EventProxyDegraded        = "proxy_degraded"
	EventLLMRateLimited       = "llm_rate_limited"
	EventMonitorChange        = "monitor_change"
)

// IsOperationalEvent reports whether kind is a non-finding operational alert
// (human approval wait, coordinator failure pause, task terminal, proxy failure/
// timeout, LLM rate limit/quota trip, or continuous monitor change).
func IsOperationalEvent(kind string) bool {
	switch kind {
	case EventApprovalPending, EventCoordinatorPaused, EventTaskCompleted,
		EventTaskTimeout, EventProxyExhausted, EventProxyDegraded,
		EventLLMRateLimited, EventMonitorChange:
		return true
	default:
		return false
	}
}

// IsDefaultOperationalEvent reports whether kind is matched by default when a
// channel enables OnOperationalEvents without specifying an explicit EventKinds
// allowlist. EventApprovalPending is excluded by default to avoid spamming ops
// channels with high-frequency human-approval prompts; operators who still need
// approval alerts can opt in explicitly via Filter.EventKinds.
func IsDefaultOperationalEvent(kind string) bool {
	return IsOperationalEvent(kind) && kind != EventApprovalPending
}

// OperationalEventLabel returns a concise Chinese label for operational events.
func OperationalEventLabel(kind string) string {
	switch kind {
	case EventApprovalPending:
		return "⏳ 等待人工审批"
	case EventCoordinatorPaused:
		return "🛑 协调者失败暂停"
	case EventTaskCompleted:
		return "✅ 任务已完成"
	case EventTaskTimeout:
		return "⌛ 任务已超时"
	case EventProxyExhausted:
		return "⚠️ 代理池全部失效"
	case EventProxyDegraded:
		return "🌐 出口代理不可用"
	case EventLLMRateLimited:
		return "🚦 模型限流 / 额度熔断"
	case EventMonitorChange:
		return "🔔 持续监控发现变更"
	default:
		return kind
	}
}

// InitKind 是 config 里为空的 kind 的兜底值。
const InitKind = KindDingTalk

// severityRank 把漏洞级别映射成可比较的序数。未知级别返回 0，因此任何
// min_severity 设置都会把未知级别挡在外面——存疑时不推，避免误报刷屏。
var severityRank = map[string]int{
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

// SeverityRank 返回级别的序数；未知级别返回 0。
func SeverityRank(severity string) int { return severityRank[severity] }

// SeverityLabel 返回带 emoji 的中文级别名，用于消息标题与卡片配色。
// 未知级别原样回显，不臆造。
func SeverityLabel(severity string) string {
	switch severity {
	case "critical":
		return "🔴 严重"
	case "high":
		return "🟠 高危"
	case "medium":
		return "🟡 中危"
	case "low":
		return "🔵 低危"
	default:
		return severity
	}
}

// StatusLabel 把处置状态翻译成中文，用于状态变更消息。
func StatusLabel(status string) string {
	switch status {
	case "pending":
		return "待处理"
	case "in_progress":
		return "处理中"
	case "confirmed":
		return "已确认"
	case "resolved":
		return "已处理"
	case "fixed":
		return "已修复"
	case "false_positive":
		return "误报"
	case "ignored":
		return "忽略"
	case "duplicate":
		return "重复"
	case "risk_accepted":
		return "风险接受"
	default:
		return status
	}
}

// AtLeast 判断 severity 是否达到 min 门槛。min 为空表示不设门槛，一律通过。
// 注意未知 severity 的序数为 0，会被任何非空 min 拒掉（见 severityRank 注释）。
func AtLeast(severity, min string) bool {
	if min == "" {
		return true
	}
	return SeverityRank(severity) >= SeverityRank(min)
}
