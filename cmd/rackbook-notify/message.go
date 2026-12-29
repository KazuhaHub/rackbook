package main

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/kazuhahub/rackbook/modsettings"
	"github.com/kazuhahub/rackbook/modules/rbclient"
)

type Digest struct {
	Subject string
	Body    string
}

// texts is the wording of one language. The language comes from the config
// (the local file or the console's module settings), never from a request.
type texts struct {
	prefix, sep       string // before a subject ("Rackbook: "); between its parts
	expired, expiring string
	subject           func(expired, expiring int) string
	expires           string
	daysLeft          string
	source            string
	manual            string
	link              string
	intro             string
	failedIntro       string
	failedSubject     func(n int) string
	failedRun         string
	// certificates that need attention, by state, and modules that stopped
	problemsIntro   string
	problemsSubject func(n int) string
	states          map[string]string
	staleIntro      string
	staleSubject    func(n int) string
	lastOK          string
	// the notice sent when the recipients change; the body takes the old and
	// new recipients and the modules page
	recipientsSubject string
	recipientsBody    string
}

var langs = map[string]texts{
	"en-US": {
		prefix:   "Rackbook: ",
		sep:      ", ",
		expired:  "EXPIRED",
		expiring: "EXPIRING",
		subject: func(a, b int) string {
			var parts []string
			if a > 0 {
				parts = append(parts, fmt.Sprintf("%d expired", a))
			}
			if b > 0 {
				parts = append(parts, fmt.Sprintf("%d expiring", b))
			}
			return strings.Join(parts, ", ")
		},
		expires:     "Expires",
		daysLeft:    "Days left",
		source:      "Source",
		manual:      "manual",
		link:        "Link",
		intro:       "These records crossed a reminder threshold:",
		failedIntro: "These module runs failed:",
		failedSubject: func(n int) string {
			if n == 1 {
				return "1 module run failed"
			}
			return fmt.Sprintf("%d module runs failed", n)
		},
		failedRun:     "failed",
		problemsIntro: "These certificates need attention:",
		problemsSubject: func(n int) string {
			if n == 1 {
				return "1 certificate needs attention"
			}
			return fmt.Sprintf("%d certificates need attention", n)
		},
		staleIntro: "These modules have not run successfully for 2 days:",
		staleSubject: func(n int) string {
			if n == 1 {
				return "1 module has stopped"
			}
			return fmt.Sprintf("%d modules have stopped", n)
		},
		lastOK: "Last success",
		states: map[string]string{
			"manual":              "The ledger differs from the certificate, and the module does not update this record yet",
			"read_failed":         "Could not be read; record unchanged",
			"not_served":          "Renewed, but an older certificate is still in use",
			"other_certificate":   "The address shows a different certificate (a CDN?)",
			"untrusted":           "The certificate is not trusted; record unchanged",
			"new_self_signed":     "New self-signed certificate; please confirm it",
			"names_differ":        "The names do not match the record",
			"no_names":            "The record has no names to compare",
			"self_signed_differs": "Self-signed does not match the record",
			"issuer_differs":      "Issued by a different organisation",
			"duplicate":           "The record %s already has this certificate",
			"not_yet_valid":       "Not valid yet",
			"record_missing":      "The record no longer exists",
			"other_source":        "Another module maintains this record",
			"write_refused":       "Rackbook refused the update",
		},
		recipientsSubject: "recipients changed",
		recipientsBody:    "The recipients of the expiry reminders changed.\n\nBefore: %s\nNow: %s\n\nIf you did not expect this, check the Modules page at %s.\n",
	},
	"zh-CN": {
		prefix:   "Rackbook：",
		sep:      "，",
		expired:  "已过期",
		expiring: "即将到期",
		subject: func(a, b int) string {
			var parts []string
			if a > 0 {
				parts = append(parts, fmt.Sprintf("%d 项已过期", a))
			}
			if b > 0 {
				parts = append(parts, fmt.Sprintf("%d 项即将到期", b))
			}
			return strings.Join(parts, "，")
		},
		expires:         "到期日",
		daysLeft:        "剩余天数",
		source:          "来源",
		manual:          "手动",
		link:            "链接",
		intro:           "以下记录已达到提醒阈值：",
		failedIntro:     "以下模块运行失败：",
		failedSubject:   func(n int) string { return fmt.Sprintf("%d 个模块运行失败", n) },
		failedRun:       "失败",
		problemsIntro:   "以下证书需要处理：",
		problemsSubject: func(n int) string { return fmt.Sprintf("%d 张证书需要处理", n) },
		staleIntro:      "以下模块已有两天没有成功运行：",
		staleSubject:    func(n int) string { return fmt.Sprintf("%d 个模块已停止运行", n) },
		lastOK:          "上次成功",
		states: map[string]string{
			"manual":              "台账与证书不一致，模块尚未接管此记录",
			"read_failed":         "读取失败，记录未改动",
			"not_served":          "已续期，但仍在使用旧证书",
			"other_certificate":   "该地址返回的是另一张证书（可能是 CDN）",
			"untrusted":           "证书不受信任，记录未改动",
			"new_self_signed":     "自签名证书已更换，请确认",
			"names_differ":        "域名与记录不符",
			"no_names":            "记录里没有可核对的域名",
			"self_signed_differs": "是否自签名与记录不符",
			"issuer_differs":      "签发机构与记录不符",
			"duplicate":           "记录 %s 已登记这张证书",
			"not_yet_valid":       "证书尚未生效",
			"record_missing":      "记录已不存在",
			"other_source":        "由其他模块维护",
			"write_refused":       "Rackbook 拒绝了更新",
		},
		recipientsSubject: "收件人已变更",
		recipientsBody:    "到期提醒的收件人已变更。\n\n原收件人：%s\n新收件人：%s\n\n如果这不是你预期的改动，请在 %s 的“模块”页面检查。\n",
	},
	"zh-TW": {
		prefix:   "Rackbook：",
		sep:      "，",
		expired:  "已過期",
		expiring: "即將到期",
		subject: func(a, b int) string {
			var parts []string
			if a > 0 {
				parts = append(parts, fmt.Sprintf("%d 筆已過期", a))
			}
			if b > 0 {
				parts = append(parts, fmt.Sprintf("%d 筆即將到期", b))
			}
			return strings.Join(parts, "，")
		},
		expires:         "到期日",
		daysLeft:        "剩餘天數",
		source:          "來源",
		manual:          "手動",
		link:            "連結",
		intro:           "以下紀錄已達到提醒門檻：",
		failedIntro:     "以下模組執行失敗：",
		failedSubject:   func(n int) string { return fmt.Sprintf("%d 個模組執行失敗", n) },
		failedRun:       "失敗",
		problemsIntro:   "以下憑證需要處理：",
		problemsSubject: func(n int) string { return fmt.Sprintf("%d 張憑證需要處理", n) },
		staleIntro:      "以下模組已有兩天沒有成功執行：",
		staleSubject:    func(n int) string { return fmt.Sprintf("%d 個模組已停止執行", n) },
		lastOK:          "上次成功",
		states: map[string]string{
			"manual":              "台帳與憑證不一致，模組尚未接管此紀錄",
			"read_failed":         "讀取失敗，紀錄未變更",
			"not_served":          "已續期，但仍在使用舊憑證",
			"other_certificate":   "該位址回傳的是另一張憑證（可能是 CDN）",
			"untrusted":           "憑證不受信任，紀錄未變更",
			"new_self_signed":     "自簽憑證已更換，請確認",
			"names_differ":        "網域名稱與紀錄不符",
			"no_names":            "紀錄裡沒有可核對的網域名稱",
			"self_signed_differs": "是否自簽與紀錄不符",
			"issuer_differs":      "簽發機構與紀錄不符",
			"duplicate":           "紀錄 %s 已登記這張憑證",
			"not_yet_valid":       "憑證尚未生效",
			"record_missing":      "紀錄已不存在",
			"other_source":        "由其他模組維護",
			"write_refused":       "Rackbook 拒絕了更新",
		},
		recipientsSubject: "收件者已變更",
		recipientsBody:    "到期提醒的收件者已變更。\n\n原收件者：%s\n新收件者：%s\n\n如果這不是你預期的變更，請到 %s 的「模組」頁面檢查。\n",
	},
}

// textsFor is the wording of a language (a tag or an alias); English when it
// is not one rackbook-notify writes in.
func textsFor(lang string) texts {
	if l, ok := modsettings.NotifyLanguage(lang); ok {
		return langs[l]
	}
	return langs["en-US"]
}

func itemLink(base string, it rbclient.Item) string {
	return strings.TrimRight(base, "/") + "/c/" + url.PathEscape(it.Collection) + "/" + url.PathEscape(it.ID)
}

func buildDigest(lang, baseURL string, due []rbclient.Item) Digest {
	return buildDigestWith(lang, baseURL, due, alerts{})
}

// stateText is what a problem state says; a state this program does not know
// is shown by its code.
func (t texts) stateText(p modsettings.ModuleProblem) string {
	s, ok := t.states[p.State]
	switch {
	case !ok:
		return p.State
	case p.State == modsettings.CertDuplicate:
		return fmt.Sprintf(s, p.Other)
	}
	return s
}

// buildDigestWith is the digest of the reminders that are due plus what there
// is to say about the modules since the last digest.
func buildDigestWith(lang, baseURL string, due []rbclient.Item, a alerts) Digest {
	t := textsFor(lang)
	var expired, expiring int
	var b strings.Builder
	if len(due) > 0 {
		b.WriteString(t.intro + "\n")
	}
	for _, it := range due {
		status := t.expiring
		if it.DaysLeft != nil && *it.DaysLeft < 0 {
			status = t.expired
			expired++
		} else {
			expiring++
		}
		label := it.Label
		if label == "" {
			label = it.ID
		}
		src := it.Source
		if src == "" {
			src = t.manual
		}
		days := 0
		if it.DaysLeft != nil {
			days = *it.DaysLeft
		}
		fmt.Fprintf(&b, "\n[%s] %s / %s\n", status, it.Collection, label)
		fmt.Fprintf(&b, "  %s: %s\n", t.expires, it.Expires)
		fmt.Fprintf(&b, "  %s: %d\n", t.daysLeft, days)
		fmt.Fprintf(&b, "  %s: %s\n", t.source, src)
		fmt.Fprintf(&b, "  %s: %s\n", t.link, itemLink(baseURL, it))
	}
	var parts []string
	if len(due) > 0 {
		parts = append(parts, t.subject(expired, expiring))
	}
	modulePage := func(name string) string {
		return strings.TrimRight(baseURL, "/") + "/modules/" + url.PathEscape(name)
	}
	// section starts a block of the body, after a blank line unless it is the first
	section := func(intro string) {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString(intro + "\n")
	}
	if len(a.failed) > 0 {
		section(t.failedIntro)
		for _, m := range a.failed {
			fmt.Fprintf(&b, "\n[%s] %s\n", t.failedRun, m.Name)
			if m.LastRun.Error != "" {
				fmt.Fprintf(&b, "  %s\n", m.LastRun.Error)
			}
			fmt.Fprintf(&b, "  %s\n", m.LastRun.Finished.UTC().Format("2006-01-02 15:04 UTC"))
			fmt.Fprintf(&b, "  %s: %s\n", t.link, strings.TrimRight(baseURL, "/")+"/modules")
		}
		parts = append(parts, t.failedSubject(len(a.failed)))
	}
	if len(a.problems) > 0 {
		section(t.problemsIntro)
		for _, p := range a.problems {
			fmt.Fprintf(&b, "\n%s\n  %s\n", p.Record, t.stateText(p.ModuleProblem))
			fmt.Fprintf(&b, "  %s: %s\n", t.link, modulePage(p.module))
		}
		parts = append(parts, t.problemsSubject(len(a.problems)))
	}
	if len(a.stale) > 0 {
		section(t.staleIntro)
		for _, m := range a.stale {
			fmt.Fprintf(&b, "\n%s\n  %s: %s\n", m.Name, t.lastOK, m.LastOK.UTC().Format("2006-01-02 15:04 UTC"))
			fmt.Fprintf(&b, "  %s: %s\n", t.link, modulePage(m.Name))
		}
		parts = append(parts, t.staleSubject(len(a.stale)))
	}
	subject := ""
	if len(parts) > 0 {
		subject = t.prefix + strings.Join(parts, t.sep)
	}
	return Digest{Subject: subject, Body: b.String()}
}
