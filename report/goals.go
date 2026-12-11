package report

type GoalOutcome struct {
	ID    string `json:"id"`
	Text  string `json:"text"`
	State string `json:"state"`
}

type GoalSnapshot struct {
	Outcomes    []GoalOutcome
	TaskStatus  string
	ReadFailed  bool
	Interrupted bool
}

func (s *GoalSnapshot) incomplete() bool {
	if s.ReadFailed || s.Interrupted || s.TaskStatus != "done" || len(s.Outcomes) == 0 {
		return true
	}
	for _, goal := range s.Outcomes {
		if goal.State != "met" {
			return true
		}
	}
	return false
}

type goalSection struct {
	Title string    `json:"title"`
	Notes []string  `json:"notes"`
	Rows  []goalRow `json:"rows"`
}

type goalRow struct {
	Text    string `json:"text"`
	Outcome string `json:"outcome"`
}

func buildGoalOutcomes(locale string, snapshot *GoalSnapshot) *goalSection {
	if snapshot == nil {
		return nil
	}
	label := func(cn, tw, en string) string { return pick(locale, cn, tw, en) }
	section := &goalSection{
		Title: label("目标结果", "目標結果", "Goal outcomes"),
		Notes: []string{label(
			"以下是智能体记录的结果，不等同于独立确认。",
			"以下是代理程式記錄的結果，不等同於獨立確認。",
			"These are recorded agent outcomes, not independent confirmation.",
		)},
	}
	switch {
	case snapshot.ReadFailed:
		section.Notes = append(section.Notes, label(
			"无法获取目标结果，评估覆盖范围未知。",
			"無法取得目標結果，評估涵蓋範圍未知。",
			"Goal outcomes could not be read. Assessment coverage is unknown.",
		))
	case len(snapshot.Outcomes) == 0:
		section.Notes = append(section.Notes, label(
			"没有目标记录，评估覆盖范围未知。",
			"沒有目標記錄，評估涵蓋範圍未知。",
			"No goals were recorded. Assessment coverage is unknown.",
		))
	}
	if snapshot.Interrupted {
		section.Notes = append(section.Notes, label(
			"此任务包含受阻或已耗尽预算的工作，无法将其归于特定目标。",
			"此任務包含受阻或已耗盡預算的工作，無法將其歸於特定目標。",
			"This task has blocked or exhausted work. It is not attributed to a specific goal.",
		))
	}
	if snapshot.TaskStatus == "timeout" {
		section.Notes = append(section.Notes, label(
			"此任务已达到时间限制。", "此任務已達到時間限制。", "The task reached its time limit.",
		))
	}
	terminal := snapshot.TaskStatus == "done" || snapshot.TaskStatus == "failed" || snapshot.TaskStatus == "timeout"
	for _, goal := range snapshot.Outcomes {
		text := goal.Text
		if text == "" {
			text = label("无可用的目标描述", "無可用的目標描述", "Goal description unavailable")
		}
		outcome := label("结果未知", "結果未知", "Outcome unknown")
		switch {
		case goal.State == "met":
			outcome = label("智能体标记为已达成", "代理程式標記為已達成", "Marked met by agent")
		case goal.State == "open" && terminal:
			outcome = label("无定论 · 未标记为已达成", "無定論 · 未標記為已達成", "Inconclusive · goal not marked met")
		case goal.State == "open" && snapshot.TaskStatus != "":
			outcome = label("待处理", "待處理", "Open")
		}
		section.Rows = append(section.Rows, goalRow{Text: text, Outcome: outcome})
	}
	return section
}
