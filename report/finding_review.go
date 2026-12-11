package report

import (
	"fmt"

	"antifox/db"
)

func findingReviewSummary(locale string, history *db.FindingReviewHistory) string {
	if history == nil || len(history.Reviews) == 0 {
		return ""
	}
	review := history.Reviews[0]
	var verdict string
	switch {
	case review.EvidenceVersion != history.EvidenceVersion:
		verdict = pick(locale, "当前证据需要重新复核", "目前證據需要重新複核", "Needs review: the evidence version changed")
	case review.Verdict == "confirmed":
		verdict = pick(locale, "人工复核已确认", "人工複核已確認", "Reviewer confirmed")
	case review.Verdict == "not_confirmed":
		verdict = pick(locale, "未确认", "未確認", "Not confirmed by reviewer")
	case review.Verdict == "fix_confirmed":
		verdict = pick(locale, "修复已确认", "修復已確認", "Fix confirmed by reviewer")
	case review.Verdict == "fix_inconclusive":
		verdict = pick(locale, "修复复核无定论", "修復複核無定論", "Fix review inconclusive")
	}
	return fmt.Sprintf("%s — %s · %s · %s", verdict, review.Reviewer,
		review.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"), review.EvidenceVersion)
}

func findingFixStatus(locale string, history *db.FindingReviewHistory) string {
	if history == nil || len(history.Reviews) == 0 {
		return statusPending(locale)
	}
	review := history.Reviews[0]
	if review.Verdict != "fix_confirmed" && review.Verdict != "fix_inconclusive" {
		return statusPending(locale)
	}
	if review.EvidenceVersion != history.EvidenceVersion {
		return pick(locale, "修复证据需要重新复核", "修復證據需要重新複核", "Fix evidence needs review")
	}
	if review.Verdict == "fix_inconclusive" {
		return pick(locale, "修复复核无定论", "修復複核無定論", "Fix review inconclusive")
	}
	return pick(locale, "修复已确认", "修復已確認", "Fix confirmed")
}
