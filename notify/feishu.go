package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// feishuChannel 实现飞书（含 Lark）自定义机器人，走交互式卡片（Card JSON 2.0）。
//
// 平台特性：
//   - 加签算法与钉钉**不同**，且极易写错，见 feishuSign 注释。
//   - 与钉钉一样把业务错误塞在 HTTP 200 的 body 里（code != 0）。
//   - Card JSON 2.0 支持 header 配色模板、text_tag_list 徽标、column_set 指标卡、
//     collapsible_panel 折叠面板与原生 button open_url 行为，信息密度高且不刷屏。
type feishuChannel struct{}

func (feishuChannel) Kind() string { return KindFeishu }

// 飞书自定义机器人约 5 次/秒，折合 100 次/分钟。
func (feishuChannel) DefaultRatePerMin() int { return 100 }

// Webhook 地址末段即机器人唯一标识，属凭据。
func (feishuChannel) SecretKeys() []string { return []string{"webhook", "secret"} }

// 同理：改 Webhook 地址必须对新地址重新表态签名密钥。
func (feishuChannel) DestinationKeys() []string { return []string{"webhook"} }

func (feishuChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("缺少 Webhook 地址")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("Webhook 地址无效: %w", err)
	}
	return nil
}

func (c feishuChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	card, kept := feishuCard(m)
	payload := map[string]any{
		"msg_type": "interactive",
		"card":     card,
	}
	// 加签参数与消息同层，且只在配置了 secret 时出现。
	if secret := cfgString(cfg, "secret"); secret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		payload["timestamp"] = ts
		payload["sign"] = feishuSign(ts, secret)
	}
	raw, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload)
	if err != nil {
		return 0, err
	}
	var res struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		// 部分版本的飞书 hook 用这套字段名，一并兼容。
		StatusCode    int    `json:"StatusCode"`
		StatusMessage string `json:"StatusMessage"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("解析飞书响应失败: %w (%s)", err, snippet(raw))
	}
	if res.Code != 0 {
		return 0, Permanent(fmt.Errorf("飞书返回错误 %d: %s", res.Code, res.Msg))
	}
	if res.StatusCode != 0 {
		return 0, Permanent(fmt.Errorf("飞书返回错误 %d: %s", res.StatusCode, res.StatusMessage))
	}
	return kept, nil
}

// feishuSign 按飞书官方规则计算签名。
//
// 这里特别容易踩坑：官方样例是
//
//	hmac.new(string_to_sign.encode(), digestmod=sha256)
//
// 也就是 **key = timestamp + "\n" + secret，message 为空**，而不是直觉上的
// 「key=secret, message=stringToSign」——那正是钉钉的算法。两边算法刚好反过来，
// 照着另一家的实现写必然签名校验失败（报 19021）。
func feishuSign(timestamp, secret string) string {
	stringToSign := timestamp + "\n" + secret
	mac := hmac.New(sha256.New, []byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// feishuSeverityTemplate 把漏洞级别映射到卡片 header 配色模板。
func feishuSeverityTemplate(severity string) string {
	switch severity {
	case "critical":
		return "red"
	case "high":
		return "orange"
	case "medium":
		return "yellow"
	case "low":
		return "blue"
	default:
		return "grey"
	}
}

// feishuSeverityTagColor 把漏洞级别映射到 Card 2.0 text_tag 徽标颜色。
func feishuSeverityTagColor(severity string) string {
	switch severity {
	case "critical":
		return "red"
	case "high":
		return "orange"
	case "medium":
		return "yellow"
	case "low":
		return "blue"
	default:
		return "neutral"
	}
}

// feishuSeverityShort 返回不带 emoji 的中文危级短标签，配合飞书原生彩色 text_tag 使用。
func feishuSeverityShort(severity string) string {
	switch severity {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	default:
		return "信息"
	}
}

// feishuMaxCardBytes 是卡片内容的保守上限。飞书 Card 2.0 体积上限约 30 KB，
// 预留头部/KPI/分组与 JSON 包装开销，避免整条被拒。
const (
	feishuMaxCardBytes          = 22000
	feishuReservedBytes         = 2400
	feishuPrimaryVisiblePerTask = 6
	feishuBatchTitleMaxRunes    = 62
	feishuSingleSummaryMaxRunes = 240
)

// BuildFeishuCard 导出卡片构造入口，便于预览与集成测试直接校验 Card JSON 2.0 载荷。
func BuildFeishuCard(m Message) (map[string]any, int) { return feishuCard(m) }

// feishuCard 构造飞书 Card JSON 2.0 交互式卡片，返回卡片与**实际写入的条目数**。
//
// kept 必须严格对应 m.Items[:kept]：调用方依赖前缀语义将前 kept 条标为已送达，
// 剩余条目留到下一批发送。因此分组与排序只在已选定的 m.Items[:kept] 内部进行。
func feishuCard(m Message) (map[string]any, int) {
	if m.Batch {
		return feishuBatchCard(m)
	}
	if len(m.Items) == 0 {
		return feishuEmptyCard(), 0
	}
	it := m.Items[0]
	if IsOperationalEvent(it.EventKind) {
		return feishuOperationalCard(it, m.HomeURL), 1
	}
	return feishuSingleFindingCard(it, m.HomeURL), 1
}

func feishuEmptyCard() map[string]any {
	return map[string]any{
		"schema": "2.0",
		"config": map[string]any{"wide_screen_mode": true, "update_multi": true},
		"header": map[string]any{
			"template": "grey",
			"title":    map[string]any{"tag": "plain_text", "content": "ZHIXU 漏洞通知"},
		},
		"body": map[string]any{
			"direction": "vertical",
			"padding":   "12px 12px 12px 12px",
			"elements":  []any{feishuMarkdown("暂无待展示的漏洞条目。")},
		},
	}
}

// feishuBatchCard 构造 Card JSON 2.0 漏洞汇总卡片：
//   - 顶栏按本批最高危级自动配色 + 副标题（时间窗/任务数）+ 右上角危级胶囊（最多 3 个）
//   - 顶部 4 列 KPI 概览卡（严重 / 高危 / 中危 / 低危或涉及任务数）
//   - 正文按任务分组 + 危级降序：严重/高危展开重点（每任务前 6 条直接展示、超出折进面板），
//     中危/低危统一收进可点击展开的折叠面板
//   - 底部主按钮（直达平台漏洞总览）+ 灰色页脚备注
func feishuBatchCard(m Message) (map[string]any, int) {
	if len(m.Items) == 0 {
		return feishuEmptyCard(), 0
	}
	kept := packItemCount(m.Items, feishuMaxCardBytes, feishuReservedBytes, "", byteSize, func(it Item, idx int) string {
		return feishuBatchLine(it, idx+1) + "\n"
	})
	selected := make([]Item, kept)
	copy(selected, m.Items[:kept])

	counts := map[string]int{}
	highestSev := ""
	highestRank := 0
	taskLabelOrder := []string{}
	taskLabelSeen := map[string]bool{}
	for _, it := range selected {
		counts[it.Severity]++
		if r := SeverityRank(it.Severity); r > highestRank {
			highestRank = r
			highestSev = it.Severity
		}
		if lbl := feishuTaskShortLabel(it); lbl != "" && !taskLabelSeen[lbl] {
			taskLabelSeen[lbl] = true
			taskLabelOrder = append(taskLabelOrder, lbl)
		}
	}

	title := fmt.Sprintf("ZHIXU 安全漏洞汇总 · 共 %d 条", len(m.Items))
	if kept < len(m.Items) {
		title = fmt.Sprintf("ZHIXU 安全漏洞汇总 · 本批 %d / %d 条", kept, len(m.Items))
	}

	var subParts []string
	if win := feishuWindowLabel(m.WindowMinutes); win != "" {
		subParts = append(subParts, win)
	}
	if len(taskLabelOrder) > 0 {
		shown := taskLabelOrder
		suffix := ""
		if len(shown) > 3 {
			suffix = fmt.Sprintf(" 等 %d 个任务", len(taskLabelOrder))
			shown = shown[:3]
		}
		subParts = append(subParts, fmt.Sprintf("涉及任务：%s%s", strings.Join(shown, " / "), suffix))
	}
	if extra := len(m.Items) - kept; extra > 0 {
		subParts = append(subParts, fmt.Sprintf("其余 %d 条将于下条续发", extra))
	}

	// Header 右上角彩色胶囊（Card 2.0 限制最多 3 个）。
	headerTags := make([]any, 0, 3)
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 && len(headerTags) < 3 {
			headerTags = append(headerTags, feishuHeaderTag(
				fmt.Sprintf("%s %d", feishuSeverityShort(sev), n),
				feishuSeverityTagColor(sev),
			))
		}
	}

	elements := make([]any, 0, 12)
	// 1. 顶部 4 列 KPI 概览卡
	fourthVal := counts["low"]
	fourthLabel := "低危"
	if fourthVal == 0 && len(taskLabelOrder) > 0 {
		fourthVal = len(taskLabelOrder)
		fourthLabel = "涉及任务"
	} else if fourthVal == 0 {
		fourthVal = kept
		fourthLabel = "本批展示"
	}
	elements = append(elements, feishuKPIRow([]feishuKPI{
		{Value: counts["critical"], Label: "严重", Color: "red"},
		{Value: counts["high"], Label: "高危", Color: "orange"},
		{Value: counts["medium"], Label: "中危", Color: "yellow"},
		{Value: fourthVal, Label: fourthLabel, Color: "blue"},
	}))
	elements = append(elements, feishuHR())

	// 2. 在已选定前缀内排序与分级分组
	sort.SliceStable(selected, func(i, j int) bool {
		ri, rj := SeverityRank(selected[i].Severity), SeverityRank(selected[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if selected[i].TaskID != selected[j].TaskID {
			return selected[i].TaskID < selected[j].TaskID
		}
		return selected[i].FindingID < selected[j].FindingID
	})

	var primary, secondary []Item
	for _, it := range selected {
		if SeverityRank(it.Severity) >= SeverityRank("high") {
			primary = append(primary, it)
		} else {
			secondary = append(secondary, it)
		}
	}
	// 若整批不含严重/高危，则将中/低危提升为主展示区，避免卡片打开一片空白。
	if len(primary) == 0 {
		primary = secondary
		secondary = nil
	}

	// 3. 主展示区（按任务分组）
	primaryGroups := feishuGroupByTask(primary)
	for gi, grp := range primaryGroups {
		headerLine := feishuTaskGroupHeading(grp)
		visibleCount := len(grp.Items)
		if visibleCount > feishuPrimaryVisiblePerTask {
			visibleCount = feishuPrimaryVisiblePerTask
		}
		var sb strings.Builder
		sb.WriteString(headerLine + "\n")
		for i := 0; i < visibleCount; i++ {
			sb.WriteString(feishuBatchItemMarkdown(grp.Items[i]) + "\n")
		}
		elements = append(elements, feishuMarkdown(strings.TrimRight(sb.String(), "\n")))

		if overflow := grp.Items[visibleCount:]; len(overflow) > 0 {
			var ob strings.Builder
			for _, it := range overflow {
				ob.WriteString(feishuBatchItemMarkdown(it) + "\n")
			}
			panelTitle := fmt.Sprintf("展开查看 **%s** 其余 %d 条重点漏洞", feishuEscape(grp.Label), len(overflow))
			elements = append(elements, feishuCollapsiblePanel(
				fmt.Sprintf("p_ov_%d", gi),
				panelTitle,
				[]any{feishuMarkdown(strings.TrimRight(ob.String(), "\n"))},
			))
		}
	}

	// 4. 次级漏洞（中危/低危）折叠面板
	if len(secondary) > 0 {
		secGroups := feishuGroupByTask(secondary)
		panelElems := make([]any, 0, len(secGroups))
		for _, grp := range secGroups {
			var sb strings.Builder
			sb.WriteString(feishuTaskGroupHeading(grp) + "\n")
			for _, it := range grp.Items {
				sb.WriteString(feishuBatchItemMarkdown(it) + "\n")
			}
			panelElems = append(panelElems, feishuMarkdown(strings.TrimRight(sb.String(), "\n")))
		}
		secCounts := map[string]int{}
		for _, it := range secondary {
			secCounts[it.Severity]++
		}
		var secLabelParts []string
		if n := secCounts["medium"]; n > 0 {
			secLabelParts = append(secLabelParts, fmt.Sprintf("中危 %d", n))
		}
		if n := secCounts["low"]; n > 0 {
			secLabelParts = append(secLabelParts, fmt.Sprintf("低危 %d", n))
		}
		if n := len(secondary) - secCounts["medium"] - secCounts["low"]; n > 0 {
			secLabelParts = append(secLabelParts, fmt.Sprintf("其他 %d", n))
		}
		panelTitle := fmt.Sprintf("**中低危漏洞明细**（%s · 点击展开）", strings.Join(secLabelParts, " · "))
		elements = append(elements, feishuCollapsiblePanel("p_secondary", panelTitle, panelElems))
	}

	// 5. 底部按钮与页脚
	elements = append(elements, feishuHR())
	if m.HomeURL != "" {
		elements = append(elements, feishuPrimaryButton("btn_home", "进入 ZHIXU 平台查看全部漏洞", m.HomeURL))
	}
	footerText := fmt.Sprintf("<font color='grey'>ZHIXU 自主安全评估平台 · 本批汇总 %d 条", kept)
	if extra := len(m.Items) - kept; extra > 0 {
		footerText += fmt.Sprintf("（其余 %d 条将在下一条消息继续）", extra)
	}
	footerText += "</font>"
	elements = append(elements, feishuNotation(footerText))

	header := map[string]any{
		"template": feishuSeverityTemplate(highestSev),
		"title":    map[string]any{"tag": "plain_text", "content": title},
	}
	if len(subParts) > 0 {
		header["subtitle"] = map[string]any{"tag": "plain_text", "content": strings.Join(subParts, " · ")}
	}
	if len(headerTags) > 0 {
		header["text_tag_list"] = headerTags
	}

	return map[string]any{
		"schema": "2.0",
		"config": map[string]any{"wide_screen_mode": true, "update_multi": true},
		"header": header,
		"body": map[string]any{
			"direction":        "vertical",
			"vertical_spacing": "10px",
			"padding":          "12px 12px 12px 12px",
			"elements":         elements,
		},
	}, kept
}

// feishuSingleFindingCard 构造单条漏洞实时推送卡片（Card JSON 2.0）。
func feishuSingleFindingCard(it Item, homeURL string) map[string]any {
	headerTags := []any{
		feishuHeaderTag(feishuSeverityShort(it.Severity), feishuSeverityTagColor(it.Severity)),
	}
	if it.IsStatusChange() {
		headerTags = append(headerTags, feishuHeaderTag("状态变更", "blue"))
	}

	var subParts []string
	if lbl := feishuTaskDisplayLabel(it); lbl != "" {
		subParts = append(subParts, lbl)
	}
	if it.FindingID > 0 {
		subParts = append(subParts, fmt.Sprintf("Finding #%d", it.FindingID))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		subParts = append(subParts, OneLine(it.VulnClass, 40))
	}

	elements := make([]any, 0, 8)
	// 元数据两列网格
	leftMeta := fmt.Sprintf("<font color='grey'>严重级别</font>\n<text_tag color='%s'>%s</text_tag>",
		feishuSeverityTagColor(it.Severity), feishuSeverityShort(it.Severity))
	if it.VulnClass != "" {
		leftMeta += "  **" + feishuText(it.VulnClass, 40) + "**"
	}
	rightMeta := "<font color='grey'>影响资产</font>\n"
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		rightMeta += feishuText(a, 100)
	} else {
		rightMeta += "<font color='grey'>未关联具体资产</font>"
	}
	elements = append(elements, feishuTwoCol(leftMeta, rightMeta))

	if it.IsStatusChange() {
		statusLine := fmt.Sprintf("<font color='grey'>状态流转</font>  %s → **%s**",
			feishuText(StatusLabel(it.FromStatus), 24), feishuText(StatusLabel(it.ToStatus), 24))
		elements = append(elements, feishuMarkdown(statusLine))
	}

	if it.Summary != "" {
		if s := feishuText(it.Summary, feishuSingleSummaryMaxRunes); s != "" {
			elements = append(elements, feishuHR())
			elements = append(elements, feishuMarkdown("<font color='grey'>漏洞摘要</font>\n"+s))
		}
	}

	if it.DetailURL != "" {
		elements = append(elements, feishuHR())
		elements = append(elements, feishuPrimaryButton("btn_detail", "查看漏洞详情", it.DetailURL))
	} else if homeURL != "" {
		elements = append(elements, feishuHR())
		elements = append(elements, feishuPrimaryButton("btn_home", "进入 ZHIXU 平台", homeURL))
	}
	elements = append(elements, feishuNotation("<font color='grey'>ZHIXU 实时漏洞推送</font>"))

	header := map[string]any{
		"template":      feishuSeverityTemplate(it.Severity),
		"title":         map[string]any{"tag": "plain_text", "content": OneLine(it.Title(), 80)},
		"text_tag_list": headerTags,
	}
	if len(subParts) > 0 {
		header["subtitle"] = map[string]any{"tag": "plain_text", "content": strings.Join(subParts, " · ")}
	}
	return map[string]any{
		"schema": "2.0",
		"config": map[string]any{"wide_screen_mode": true, "update_multi": true},
		"header": header,
		"body": map[string]any{
			"direction":        "vertical",
			"vertical_spacing": "10px",
			"padding":          "12px 12px 12px 12px",
			"elements":         elements,
		},
	}
}

// feishuOperationalCard 构造运维告警 / 人工审批卡片（Card JSON 2.0）。
func feishuOperationalCard(it Item, homeURL string) map[string]any {
	opLabel := OperationalEventLabel(it.EventKind)
	template := feishuSeverityTemplate(it.Severity)
	tagColor := feishuSeverityTagColor(it.Severity)
	btnLabel := "查看任务详情"
	switch it.EventKind {
	case EventApprovalPending:
		template = "orange"
		tagColor = "orange"
		btnLabel = "前往处理人工审批"
	case EventTaskCompleted:
		template = "green"
		tagColor = "green"
	case EventLLMRateLimited:
		if it.TaskID == 0 {
			btnLabel = "查看模型配置"
		}
	case EventProxyDegraded, EventProxyExhausted:
		if it.TaskID == 0 {
			btnLabel = "查看代理配置"
		}
	}

	elements := make([]any, 0, 6)
	left := fmt.Sprintf("<font color='grey'>告警类型</font>\n<text_tag color='%s'>%s</text_tag>", tagColor, feishuEscape(opLabel))
	taskLbl := feishuTaskDisplayLabel(it)
	if taskLbl == "" {
		taskLbl = "全局系统"
	}
	right := fmt.Sprintf("<font color='grey'>关联范围</font>\n**%s**", feishuEscape(taskLbl))
	elements = append(elements, feishuTwoCol(left, right))

	if it.Summary != "" {
		if s := feishuText(it.Summary, feishuSingleSummaryMaxRunes); s != "" {
			elements = append(elements, feishuHR())
			elements = append(elements, feishuMarkdown("<font color='grey'>事件详情</font>\n"+s))
		}
	}
	targetURL := it.DetailURL
	if targetURL == "" {
		targetURL = homeURL
	}
	if targetURL != "" {
		elements = append(elements, feishuHR())
		elements = append(elements, feishuPrimaryButton("btn_op", btnLabel, targetURL))
	}
	elements = append(elements, feishuNotation("<font color='grey'>ZHIXU 运维告警通知</font>"))

	header := map[string]any{
		"template": template,
		"title":    map[string]any{"tag": "plain_text", "content": OneLine(it.Title(), 80)},
		"subtitle": map[string]any{"tag": "plain_text", "content": fmt.Sprintf("%s · %s", opLabel, taskLbl)},
		"text_tag_list": []any{
			feishuHeaderTag(opLabel, tagColor),
		},
	}
	return map[string]any{
		"schema": "2.0",
		"config": map[string]any{"wide_screen_mode": true, "update_multi": true},
		"header": header,
		"body": map[string]any{
			"direction":        "vertical",
			"vertical_spacing": "10px",
			"padding":          "12px 12px 12px 12px",
			"elements":         elements,
		},
	}
}

// --- Card 2.0 布局与排版原语 ---

type feishuKPI struct {
	Value int
	Label string
	Color string
}

func feishuKPIRow(kpis []feishuKPI) map[string]any {
	cols := make([]any, 0, len(kpis))
	for _, k := range kpis {
		color := k.Color
		if k.Value == 0 {
			color = "grey"
		}
		md := fmt.Sprintf("<font color='%s'>**%d**</font>\n<font color='grey'>%s</font>", color, k.Value, k.Label)
		cols = append(cols, map[string]any{
			"tag":              "column",
			"width":            "weighted",
			"weight":           1,
			"vertical_align":   "center",
			"background_style": "grey",
			"padding":          "8px 6px 8px 6px",
			"elements": []any{map[string]any{
				"tag":        "markdown",
				"content":    md,
				"text_align": "center",
			}},
		})
	}
	return map[string]any{
		"tag":                "column_set",
		"flex_mode":          "stretch",
		"horizontal_spacing": "8px",
		"background_style":   "default",
		"columns":            cols,
	}
}

func feishuTwoCol(leftMD, rightMD string) map[string]any {
	return map[string]any{
		"tag":                "column_set",
		"flex_mode":          "bisect",
		"horizontal_spacing": "12px",
		"background_style":   "grey",
		"columns": []any{
			map[string]any{
				"tag":            "column",
				"width":          "weighted",
				"weight":         1,
				"vertical_align": "top",
				"padding":        "8px 10px 8px 10px",
				"elements":       []any{feishuMarkdown(leftMD)},
			},
			map[string]any{
				"tag":            "column",
				"width":          "weighted",
				"weight":         1,
				"vertical_align": "top",
				"padding":        "8px 10px 8px 10px",
				"elements":       []any{feishuMarkdown(rightMD)},
			},
		},
	}
}

func feishuCollapsiblePanel(elemID, titleMD string, elements []any) map[string]any {
	return map[string]any{
		"tag":              "collapsible_panel",
		"element_id":       elemID,
		"expanded":         false,
		"background_color": "grey",
		"border":           map[string]any{"color": "grey", "corner_radius": "6px"},
		"vertical_spacing": "8px",
		"padding":          "8px 10px 8px 10px",
		"header": map[string]any{
			"title": map[string]any{
				"tag":     "markdown",
				"content": titleMD,
			},
			"vertical_align": "center",
			"icon": map[string]any{
				"tag":   "standard_icon",
				"token": "down-small-ccm_outlined",
				"size":  "16px 16px",
			},
			"icon_position":       "right",
			"icon_expanded_angle": -180,
		},
		"elements": elements,
	}
}

func feishuHeaderTag(text, color string) map[string]any {
	return map[string]any{
		"tag":   "text_tag",
		"text":  map[string]any{"tag": "plain_text", "content": text},
		"color": color,
	}
}

func feishuMarkdown(content string) map[string]any {
	return map[string]any{"tag": "markdown", "content": content}
}

func feishuNotation(content string) map[string]any {
	return map[string]any{"tag": "markdown", "content": content, "text_size": "notation"}
}

func feishuHR() map[string]any {
	return map[string]any{"tag": "hr"}
}

func feishuPrimaryButton(elemID, label, url string) map[string]any {
	return map[string]any{
		"tag":        "button",
		"element_id": elemID,
		"type":       "primary_filled",
		"size":       "medium",
		"width":      "fill",
		"text":       map[string]any{"tag": "plain_text", "content": label},
		"behaviors": []any{map[string]any{
			"type":        "open_url",
			"default_url": url,
			"pc_url":      "",
			"ios_url":     "",
			"android_url": "",
		}},
	}
}

// --- 分组、格式化与安全转义 ---

type feishuTaskGroup struct {
	Key   string
	Label string
	Items []Item
}

func feishuGroupByTask(items []Item) []feishuTaskGroup {
	byKey := map[string]*feishuTaskGroup{}
	var order []string
	for _, it := range items {
		key := fmt.Sprintf("t:%d", it.TaskID)
		lbl := feishuTaskDisplayLabel(it)
		if lbl == "" {
			key = "t:other"
			lbl = "未归属任务"
		}
		g, ok := byKey[key]
		if !ok {
			g = &feishuTaskGroup{Key: key, Label: lbl}
			byKey[key] = g
			order = append(order, key)
		}
		g.Items = append(g.Items, it)
	}
	out := make([]feishuTaskGroup, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	// 优先把含严重漏洞最多、总数最多的任务排在前面。
	sort.SliceStable(out, func(i, j int) bool {
		ci, cj := feishuGroupWeight(out[i].Items), feishuGroupWeight(out[j].Items)
		if ci != cj {
			return ci > cj
		}
		return len(out[i].Items) > len(out[j].Items)
	})
	return out
}

func feishuGroupWeight(items []Item) int {
	w := 0
	for _, it := range items {
		switch it.Severity {
		case "critical":
			w += 1000
		case "high":
			w += 100
		case "medium":
			w += 10
		default:
			w += 1
		}
	}
	return w
}

func feishuTaskGroupHeading(grp feishuTaskGroup) string {
	counts := map[string]int{}
	for _, it := range grp.Items {
		counts[it.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", feishuSeverityShort(sev), n))
		}
	}
	return fmt.Sprintf("▸ **%s** <font color='grey'>（%s）</font>", feishuEscape(grp.Label), strings.Join(parts, " · "))
}

func feishuTaskShortLabel(it Item) string {
	if name := OneLine(it.TaskName, 24); name != "" {
		return name
	}
	if it.TaskID > 0 {
		return fmt.Sprintf("任务#%d", it.TaskID)
	}
	return ""
}

func feishuTaskDisplayLabel(it Item) string {
	name := OneLine(it.TaskName, 32)
	if name != "" && it.TaskID > 0 {
		return fmt.Sprintf("任务 #%d · %s", it.TaskID, name)
	}
	if name != "" {
		return name
	}
	if it.TaskID > 0 {
		return fmt.Sprintf("任务 #%d", it.TaskID)
	}
	return ""
}

func feishuWindowLabel(minutes int) string {
	if minutes <= 0 {
		return ""
	}
	if minutes == 1440 {
		return "近 24 小时"
	}
	if minutes > 1440 && minutes%1440 == 0 {
		return fmt.Sprintf("近 %d 天", minutes/1440)
	}
	if minutes >= 60 && minutes%60 == 0 {
		return fmt.Sprintf("近 %d 小时", minutes/60)
	}
	if minutes > 60 {
		return fmt.Sprintf("近 %d 小时 %d 分钟", minutes/60, minutes%60)
	}
	return fmt.Sprintf("近 %d 分钟", minutes)
}

// feishuEscape 在 markdownEscape 基础上额外转义 `<` 与 `>`，防止不可信文本注入
// 飞书 Card 2.0 内联标签（如 `<at id=all>`、`<font>`、`<text_tag>`）。
func feishuEscape(s string) string {
	s = markdownEscape(s)
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, `\>`, "&gt;")
	return s
}

func feishuText(s string, maxRunes int) string {
	return feishuEscape(OneLine(s, maxRunes))
}

func feishuBatchItemMarkdown(it Item) string {
	badge := fmt.Sprintf("<text_tag color='%s'>%s</text_tag>",
		feishuSeverityTagColor(it.Severity), feishuSeverityShort(it.Severity))
	title := feishuText(it.Title(), feishuBatchTitleMaxRunes)
	if it.DetailURL != "" {
		title = fmt.Sprintf("[%s](%s)", title, it.DetailURL)
	}
	line := badge + " " + title
	if a := assetLine(it.Assets, 2); a != "" {
		line += " <font color='grey'>· " + feishuText(a, 50) + "</font>"
	}
	return line
}

// feishuBatchLine 供 packItemCount 估算单条汇总行占用的字节预算。
func feishuBatchLine(it Item, _ int) string {
	return feishuBatchItemMarkdown(it)
}
