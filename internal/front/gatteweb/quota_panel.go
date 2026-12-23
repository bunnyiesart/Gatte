package gatteweb

// The Quota section of the Users tab (design/adr/0071): a read-only table of
// each analyst's spend against the accounts the quota counts, one row per
// counter. It is a Tab-2 slice -- it self-registers a UsersSection
// (reg_quota_panel.go) and never touches the Users shell.
//
// It reads the counters through the operator client (QuotaUsage -> GET
// /v1/quota, served on the operator socket), the same read the CLI's
// `quota usage` uses. There is no write path here by design: a limit is a
// value in the config file, changed by a reviewed diff and a reload, not a
// form (design/adr/0030, 0057, 0071). The limits themselves live in the config
// and are read with `mcp-gateway quota list`; this section shows the counters
// and the limit each one is measured against when the counter carries it.

import (
	"html/template"
	"net/http"
	"strconv"

	"github.com/bunnyiesart/Gatte/pkg/adminapi"
)

type quotaPanelData struct {
	Base    string
	Loaded  bool
	Rows    []quotaRow
	Problem string
}

// quotaRow is one counter as the table shows it: the pointer fields of
// adminapi.QuotaUsage are flattened to strings here so the template renders a
// value, not a pointer, and an absent limit reads as a dash rather than zero.
type quotaRow struct {
	Analyst string
	Account string
	Window  string
	Used    int
	Limit   string
}

func (f *Front) quotaPanelFragment(r *http.Request) (template.HTML, error) {
	d := quotaPanelData{Base: f.kit.Base()}
	list, err := f.op.QuotaUsage(r.Context(), adminapi.QuotaQuery{})
	if err != nil {
		d.Problem = errText(err)
		return f.renderFragment("quota_panel", d)
	}
	d.Loaded = true
	for _, u := range list.Usage {
		row := quotaRow{
			Analyst: u.AnalystIdentity,
			Account: u.Account,
			Window:  showTime(u.WindowStart),
			Used:    u.Used,
			Limit:   "-",
		}
		if u.Limit != nil {
			row.Limit = strconv.Itoa(*u.Limit)
		}
		d.Rows = append(d.Rows, row)
	}
	return f.renderFragment("quota_panel", d)
}
