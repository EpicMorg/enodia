// SPDX-License-Identifier: AGPL-3.0-or-later

package render

import (
	"fmt"
	"html"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/EpicMorg/enodia/internal/cve"
)

// The two HTMLOptions.Assets values.
const (
	// AssetsInline is the default: today's fully offline single file,
	// inline CSS, no external resources of any kind — it works wherever
	// it ends up served, including a closed network with no path to a
	// CDN (D19).
	AssetsInline = "inline"
	// AssetsCDN loads Bootstrap and a Bootswatch theme from jsdelivr
	// instead. The browser opening the page needs internet access for it
	// to render correctly — the page says so visibly (D19), not just in
	// a CLI warning at export time.
	AssetsCDN = "cdn"
)

// bootswatchVersion pins the exact Bootstrap/Bootswatch release CDN mode
// loads. An unpinned "latest" could change (or break) every previously
// generated report's styling without enodia itself changing at all — the
// same reasoning as pinning any other CDN dependency. Bootswatch tags a
// release for every Bootstrap release it tracks, so the two version
// numbers are always identical — bootstrapVersion below is not a
// separate thing to keep in sync by hand, it's the same number.
const bootswatchVersion = "5.3.8"
const bootstrapVersion = bootswatchVersion

// ThemeNone and ThemeDefault are the two HTMLOptions.Theme values that
// are not a real Bootswatch theme name:
//
//   - ThemeNone loads no stylesheet at all — every table still carries its
//     Bootstrap classes and RowTone-driven contextual classes in the
//     markup, but nothing gives them a visual meaning unless the page is
//     embedded somewhere that already loads its own Bootstrap. There is
//     also nothing to fetch from a CDN in this mode, so the "needs
//     internet access" warning is skipped — it would be false.
//   - ThemeDefault is plain, unthemed Bootstrap. bootswatch.com's own site
//     lists "Default" first as if it were one more theme, but there is no
//     such folder in the actual bootswatch npm/CDN package (confirmed
//     live: every version tried 404s) — it's their site linking straight
//     to plain Bootstrap. ThemeDefault reproduces that by loading the
//     bootstrap package directly instead of bootswatch's.
const (
	ThemeNone    = "none"
	ThemeDefault = "default"
)

// bootswatchThemes is every real theme bootswatch.com offers as of
// bootswatchVersion — confirmed against the actual npm package contents,
// not the marketing site's list, which is what caused ThemeDefault to be
// missing here in an earlier version of this file. The generated page's
// own theme picker, and the client-side check that decides whether a
// viewer's stored localStorage value is still valid, both read this exact
// list — if Bootswatch renames, adds, or drops one, this needs updating
// too, or the two would drift apart.
var bootswatchThemes = []string{
	"brite", "cerulean", "cosmo", "cyborg", "darkly", "flatly",
	"journal", "litera", "lumen", "lux", "materia", "minty", "morph",
	"pulse", "quartz", "sandstone", "simplex", "sketchy", "slate", "solar",
	"spacelab", "superhero", "united", "vapor", "yeti", "zephyr",
}

func isValidTheme(name string) bool {
	if name == ThemeNone || name == ThemeDefault {
		return true
	}
	for _, t := range bootswatchThemes {
		if t == name {
			return true
		}
	}
	return false
}

// The three HTMLOptions.CDN values. Both mirrors carry the same content —
// cdnjs's own bootswatch listing is a mirror of the same npm package
// jsdelivr serves — so switching between them is purely about which one
// actually answers from wherever the report is opened, not a difference
// in what gets loaded.
const (
	// CDNAuto (the default, empty also means this) races cdnJSDelivr and
	// cdnCDNJS with a HEAD request each and uses whichever answers first,
	// so one CDN being unreachable or slow from a given network doesn't
	// take the whole page's styling down with it.
	CDNAuto     = "auto"
	cdnJSDelivr = "jsdelivr"
	cdnCDNJS    = "cdnjs"
)

func isValidCDN(name string) bool {
	switch name {
	case "", CDNAuto, cdnJSDelivr, cdnCDNJS:
		return true
	default:
		return false
	}
}

// HTMLOptions controls how HTML renders. The zero value (Assets "" and
// View "") is exactly the tool's original behaviour: fully offline, all
// four views stacked in one file.
type HTMLOptions struct {
	// Assets is AssetsInline (default when empty) or AssetsCDN.
	Assets string
	// View restricts the report to one view instead of all four stacked
	// sections. Empty means all four, as HTML always used to render.
	View View
	// Theme is ThemeNone, ThemeDefault, or a Bootswatch theme name,
	// meaningful only when Assets is AssetsCDN. Empty resolves to
	// ThemeDefault — and that resolved value is what the page's initial
	// stylesheet AND its localStorage-reset target both use, so an
	// operator's own configured default (settings.yaml's html.theme) is
	// what a corrupted or unrecognised stored choice resets to, never an
	// unrelated hardcoded name (D19).
	Theme string
	// CDN picks which CDN(s) serve Theme's stylesheet: "" / CDNAuto races
	// both and uses whichever answers first, "jsdelivr" or "cdnjs" pins
	// one explicitly (no race — a plain synchronous <link>, same as
	// before CDN racing existed). Meaningful only when Assets is
	// AssetsCDN and Theme is not ThemeNone.
	CDN string
}

// htmlViewSection pairs one View with the heading its section renders
// under; htmlSections is the fixed stacked order when no single View is
// requested.
type htmlViewSection struct {
	view  View
	title string
}

var htmlSections = []htmlViewSection{
	{ViewCompact, "Compact"},
	{ViewLifecycle, "Lifecycle"},
	{ViewDrift, "Drift"},
	{ViewFleet, "Fleet"},
}

func findHTMLSection(v View) (htmlViewSection, error) {
	for _, s := range htmlSections {
		if s.view == v {
			return s, nil
		}
	}
	return htmlViewSection{}, fmt.Errorf("unknown view %q", v)
}

// HTML writes one report file per opts. See HTMLOptions for what each field
// does; the zero value reproduces the tool's original single-file, fully
// offline, all-views report exactly.
func HTML(w io.Writer, r Report, opts HTMLOptions) error {
	sections := htmlSections
	if opts.View != "" {
		s, err := findHTMLSection(opts.View)
		if err != nil {
			return err
		}
		sections = []htmlViewSection{s}
	}

	switch opts.Assets {
	case "", AssetsInline:
		return htmlInline(w, r, sections)
	case AssetsCDN:
		return htmlCDN(w, r, sections, opts.Theme, opts.CDN)
	default:
		return fmt.Errorf("html assets %q is not %q or %q", opts.Assets, AssetsInline, AssetsCDN)
	}
}

// htmlInline is the original renderer: inline CSS, no external resources of
// any kind (D19).
func htmlInline(w io.Writer, r Report, sections []htmlViewSection) error {
	ew := &errWriter{w: w}

	ew.printf("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n")
	ew.printf("<link rel=\"icon\" type=\"image/png\" href=\"data:image/png;base64,%s\">\n", faviconPNGBase64)
	ew.printf("<title>enodia report</title>\n<style>%s</style>\n</head><body>\n", htmlCSS)
	ew.printf("<h1>enodia report</h1>\n")
	ew.printf("<p class=\"meta\">generated %s &middot; as of %s</p>\n",
		html.EscapeString(r.GeneratedAt.Format(time.RFC3339)),
		html.EscapeString(r.AsOf.Format(time.RFC3339)))

	for _, s := range sections {
		if viewHasCVEColumn(s.view) {
			writeCVESection(ew, s, r, false, "")
			continue
		}
		headers, rows, _, _ := viewRows(s.view, r) // s.view is always one of the known constants
		writeHTMLSection(ew, s.title, headers, rows, nil, "")
	}

	writeHTMLFooterInline(ew, r)
	ew.printf("</body></html>\n")
	return ew.err
}

// htmlCDN loads Bootstrap (or a Bootswatch theme of it) from a CDN instead
// of inline CSS, adds a theme picker backed by localStorage, and — unless
// Theme is ThemeNone, which loads nothing — a visible warning that the
// page needs internet access to render correctly.
func htmlCDN(w io.Writer, r Report, sections []htmlViewSection, theme, cdn string) error {
	if theme == "" {
		theme = ThemeDefault
	}
	if !isValidTheme(theme) {
		return fmt.Errorf("html theme %q is not %q, %q, or a known Bootswatch theme", theme, ThemeNone, ThemeDefault)
	}
	if !isValidCDN(cdn) {
		return fmt.Errorf("html cdn %q is not %q, %q, or %q", cdn, CDNAuto, cdnJSDelivr, cdnCDNJS)
	}

	ew := &errWriter{w: w}

	ew.printf("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n")
	// CDN mode already needs internet access to render at all, so the
	// favicon is a live link to enodia.sh rather than the base64 copy
	// inline mode carries — no point doubling the page size for an icon
	// this mode can just as easily fetch itself.
	ew.printf("<link rel=\"icon\" href=\"https://enodia.sh/favicon.ico\">\n")
	ew.printf("<link rel=\"apple-touch-icon\" href=\"https://enodia.sh/apple-touch-icon.png\">\n")
	ew.printf("<title>enodia report</title>\n")
	if theme == ThemeNone {
		ew.printf("<link id=\"enodia-theme-css\" rel=\"stylesheet\">\n")
	} else {
		// The race (when cdn is "" or CDNAuto) only runs once the script
		// below executes; this synchronous href is what a viewer with
		// JavaScript disabled sees, and what everyone sees for the
		// instant before the script runs — jsdelivr, not a random pick,
		// so the page never flashes between two different stylesheets on
		// a normal load.
		initialSource := cdn
		if initialSource == "" || initialSource == CDNAuto {
			initialSource = cdnJSDelivr
		}
		ew.printf("<link id=\"enodia-theme-css\" rel=\"stylesheet\" href=\"%s\">\n", themeCSSURL(theme, initialSource))
	}
	ew.printf("<style>%s</style>\n</head><body>\n", htmlCDNExtraCSS)
	ew.printf("<div class=\"container py-4\">\n")

	ew.printf("<div class=\"d-flex justify-content-between align-items-start flex-wrap gap-3 mb-3\">\n")
	ew.printf("<div>\n<h1 class=\"mb-1\">enodia report</h1>\n")
	ew.printf("<p class=\"text-body-secondary mb-0\">generated %s &middot; as of %s</p>\n</div>\n",
		html.EscapeString(r.GeneratedAt.Format(time.RFC3339)),
		html.EscapeString(r.AsOf.Format(time.RFC3339)))
	ew.printf("<div>\n<label for=\"enodia-theme-picker\" class=\"form-label mb-1 small\">Theme</label>\n")
	ew.printf("<select id=\"enodia-theme-picker\" class=\"form-select form-select-sm\">\n")
	for _, t := range pickerThemes() {
		selectedAttr := ""
		if t == theme {
			selectedAttr = " selected"
		}
		ew.printf("<option value=\"%s\"%s>%s</option>\n", t, selectedAttr, html.EscapeString(themeLabel(t)))
	}
	ew.printf("</select>\n</div>\n</div>\n")

	if theme != ThemeNone {
		ew.printf("<div class=\"alert alert-dismissible alert-warning\" role=\"alert\" data-dismiss-key=\"cdn-warning\">This report loads " +
			"Bootstrap and its theme from a CDN — it needs internet access in the browser to render " +
			"correctly. Generate with the default inline assets (<code>html.assets: inline</code>) for a " +
			"fully offline report, or <code>html.theme: none</code> for unstyled Bootstrap-class markup " +
			"with no CDN load at all." +
			"<button type=\"button\" class=\"btn-close\" data-bs-dismiss=\"alert\" aria-label=\"Close\"></button>" +
			"</div>\n")
	}

	for _, s := range sections {
		tableClass := "table table-striped table-hover table-sm align-middle"
		if viewHasCVEColumn(s.view) {
			writeCVESection(ew, s, r, true, tableClass)
			continue
		}
		headers, rows, tones, _ := viewRows(s.view, r)
		writeHTMLSection(ew, s.title, headers, rows, tones, tableClass)
	}

	writeHTMLFooterCDN(ew, r, theme != ThemeNone)
	ew.printf("</div>\n")
	ew.printf("<script>%s</script>\n", cdnModeScript(theme, cdn))
	ew.printf("</body></html>\n")
	return ew.err
}

// writeHTMLFooterInline and writeHTMLFooterCDN both credit the project and
// link back to it — requested alongside the CDN theming work. The CDN
// variant also credits Bootstrap/Bootswatch by name with a link to each
// project and a note that both are MIT licensed, since CDN mode is the one
// case where this report actually depends on their code at view time (see
// README.md's "Third-party assets"); creditBootstrap is false for
// ThemeNone, which loads neither.
func writeHTMLFooterInline(ew *errWriter, r Report) {
	ew.printf("<footer>\n<p>enodia &middot; <a href=\"https://github.com/EpicMorg/enodia\">"+
		"github.com/EpicMorg/enodia</a> &middot; <a href=\"https://enodia.sh\">enodia.sh</a> &middot; "+
		"<a href=\"https://docs.enodia.sh\">docs.enodia.sh</a> &middot; &copy; %d EpicMorg &middot; "+
		"AGPL-3.0-or-later</p>\n</footer>\n",
		r.GeneratedAt.Year())
}

func writeHTMLFooterCDN(ew *errWriter, r Report, creditBootstrap bool) {
	ew.printf("<footer class=\"mt-5 pt-3 border-top text-body-secondary small\">\n")
	ew.printf("<p class=\"mb-1\">enodia &middot; <a href=\"https://github.com/EpicMorg/enodia\">"+
		"github.com/EpicMorg/enodia</a> &middot; <a href=\"https://enodia.sh\">enodia.sh</a> &middot; "+
		"<a href=\"https://docs.enodia.sh\">docs.enodia.sh</a> &middot; &copy; %d EpicMorg &middot; "+
		"AGPL-3.0-or-later</p>\n",
		r.GeneratedAt.Year())
	if creditBootstrap {
		ew.printf("<p class=\"mb-0\">Styled with <a href=\"https://getbootstrap.com/\">Bootstrap</a> and " +
			"<a href=\"https://bootswatch.com/\">Bootswatch</a> (MIT License).</p>\n")
	}
	ew.printf("</footer>\n")
}

// pickerThemes is the theme <select>'s full option list: None and Default
// first (they're not part of bootswatchThemes — see ThemeNone/ThemeDefault
// — but belong in the same picker), then every real Bootswatch theme.
func pickerThemes() []string {
	out := make([]string, 0, len(bootswatchThemes)+2)
	out = append(out, ThemeNone, ThemeDefault)
	return append(out, bootswatchThemes...)
}

// themeCSSURL is theme's stylesheet URL from the named source ("jsdelivr"
// or "cdnjs" — any other value, including "", falls back to jsdelivr).
// ThemeDefault is served from the bootstrap package itself: bootswatch's
// package carries no such folder (confirmed live against jsdelivr's own
// package file listing for this exact pinned version).
func themeCSSURL(theme, source string) string {
	if theme == ThemeDefault {
		if source == cdnCDNJS {
			return fmt.Sprintf("https://cdnjs.cloudflare.com/ajax/libs/bootstrap/%s/css/bootstrap.min.css", bootstrapVersion)
		}
		return fmt.Sprintf("https://cdn.jsdelivr.net/npm/bootstrap@%s/dist/css/bootstrap.min.css", bootstrapVersion)
	}
	if source == cdnCDNJS {
		return fmt.Sprintf("https://cdnjs.cloudflare.com/ajax/libs/bootswatch/%s/%s/bootstrap.min.css", bootswatchVersion, theme)
	}
	return fmt.Sprintf("https://cdn.jsdelivr.net/npm/bootswatch@%s/dist/%s/bootstrap.min.css", bootswatchVersion, theme)
}

// themeLabel titlecases a theme slug for the picker's visible option text
// ("lumen" -> "Lumen", "none" -> "None"). Every value it's ever called
// with is plain ASCII lowercase, so a byte slice is safe here.
func themeLabel(theme string) string {
	if theme == "" {
		return theme
	}
	return strings.ToUpper(theme[:1]) + theme[1:]
}

// cdnModeScript is the only inline JS this report ever carries, and only
// in CDN mode. It does two unrelated things in one IIFE rather than two
// separate <script> tags, purely to keep the page down to one script
// block: (1) theme handling — reads a per-viewer theme choice back from
// localStorage, applies it, races cdn's two mirrors when cdn is "" or
// CDNAuto, and writes back any change the picker makes; (2) dismissing an
// alert on its close button click, and remembering that dismissal —
// Bootstrap's own Alert component needs bootstrap.bundle.min.js to even
// do the removal, and pulling in a JS bundle just for one button's click
// handler isn't worth it when a few lines of vanilla JS do the same thing.
//
// Any alert wanting this remembered-dismissal behavior carries a
// `data-dismiss-key="..."` attribute (currently just the CDN warning,
// key "cdn-warning") — keyed so a later second dismissible alert doesn't
// need its own copy of this script, and dismissing one never hides the
// other. The key is per viewer (localStorage), not per report: once
// dismissed, it stays dismissed across regenerated reports too, the same
// way the theme choice already does.
//
// bakedTheme is the theme this exact report was generated with — an
// unrecognised or corrupted stored value resets to that, not to a
// hardcoded theme unrelated to what the operator configured (D19). Only
// the theme choice is remembered per viewer; which CDN(s) serve it is an
// operator setting (settings.yaml's html.cdn), not something a picker in
// the page exposes.
func cdnModeScript(bakedTheme, cdn string) string {
	known := make([]string, 0, len(bootswatchThemes)+2)
	known = append(known, ThemeNone, ThemeDefault)
	known = append(known, bootswatchThemes...)
	knownJSON := "["
	for i, t := range known {
		if i > 0 {
			knownJSON += ","
		}
		knownJSON += fmt.Sprintf("%q", t)
	}
	knownJSON += "]"

	racing := "false"
	if cdn == "" || cdn == CDNAuto {
		racing = "true"
	}

	return fmt.Sprintf(`(function(){
var KNOWN = %s;
var BAKED = %q;
var RACE = %s;
var KEY = "enodia-theme";
var css = document.getElementById("enodia-theme-css");
var picker = document.getElementById("enodia-theme-picker");
function isKnown(t) { return KNOWN.indexOf(t) !== -1; }
function urlFor(theme, source) {
  if (theme === "default") {
    return source === "cdnjs"
      ? "https://cdnjs.cloudflare.com/ajax/libs/bootstrap/%s/css/bootstrap.min.css"
      : "https://cdn.jsdelivr.net/npm/bootstrap@%s/dist/css/bootstrap.min.css";
  }
  return source === "cdnjs"
    ? "https://cdnjs.cloudflare.com/ajax/libs/bootswatch/%s/" + theme + "/bootstrap.min.css"
    : "https://cdn.jsdelivr.net/npm/bootswatch@%s/dist/" + theme + "/bootstrap.min.css";
}
function apply(theme) {
  if (theme === "none") { css.removeAttribute("href"); }
  else { css.setAttribute("href", urlFor(theme, "jsdelivr")); }
  picker.value = theme;
  if (theme !== "none" && RACE && window.Promise && Promise.any && window.fetch) {
    var urls = [urlFor(theme, "jsdelivr"), urlFor(theme, "cdnjs")];
    Promise.any(urls.map(function(u) {
      return fetch(u, {method: "HEAD", mode: "cors"}).then(function(r) {
        if (!r.ok) { throw new Error("bad status"); }
        return u;
      });
    })).then(function(winner) {
      if (css.getAttribute("href") !== winner) { css.setAttribute("href", winner); }
    }).catch(function() { /* both mirrors failed; the jsdelivr href already applied stays */ });
  }
}
try {
  var stored = window.localStorage.getItem(KEY);
  if (stored && isKnown(stored)) {
    if (stored !== BAKED) { apply(stored); } else if (RACE) { apply(BAKED); }
  } else {
    if (stored) { window.localStorage.setItem(KEY, BAKED); }
    if (RACE) { apply(BAKED); }
  }
} catch (e) { /* localStorage unavailable (private mode, etc.) — the baked default already applies */ }
picker.addEventListener("change", function() {
  var theme = picker.value;
  if (!isKnown(theme)) { theme = BAKED; }
  apply(theme);
  try { window.localStorage.setItem(KEY, theme); } catch (e) {}
});
var DISMISS_PREFIX = "enodia-dismissed-";
try {
  var alerts = document.querySelectorAll('.alert[data-dismiss-key]');
  for (var i = 0; i < alerts.length; i++) {
    var key = alerts[i].getAttribute("data-dismiss-key");
    if (key && window.localStorage.getItem(DISMISS_PREFIX + key)) { alerts[i].remove(); }
  }
} catch (e) { /* localStorage unavailable — the alert just shows every time */ }
var closeButtons = document.querySelectorAll('.alert .btn-close[data-bs-dismiss="alert"]');
for (var i = 0; i < closeButtons.length; i++) {
  closeButtons[i].addEventListener("click", function(e) {
    var alertEl = e.currentTarget.closest(".alert");
    if (alertEl) {
      var key = alertEl.getAttribute("data-dismiss-key");
      if (key) { try { window.localStorage.setItem(DISMISS_PREFIX + key, "1"); } catch (e) {} }
      alertEl.remove();
    }
  });
}
})();`, knownJSON, bakedTheme, racing, bootstrapVersion, bootstrapVersion, bootswatchVersion, bootswatchVersion)
}

// toneClass maps a RowTone to the Bootstrap contextual table class that
// carries the same meaning in every Bootswatch theme: table-success/-info/
// -warning/-danger are part of Bootstrap's own standardised variable set,
// not something each theme redefines independently, so a chosen theme's
// red/yellow/green always come out looking like that theme's palette, not
// enodia's own guess at the colors. Only meaningful in CDN mode — inline
// mode never has Bootstrap loaded to interpret these classes at all.
func toneClass(t RowTone) string {
	switch t {
	case ToneGood:
		return "table-success"
	case ToneInfo:
		return "table-info"
	case ToneWarn:
		return "table-warning"
	case ToneBad:
		return "table-danger"
	default:
		return ""
	}
}

// viewHasCVEColumn reports whether v's rows end in a CVES column (see
// cveCount) — compact and drift, both built one row per Assessment in
// r.Assessments order, which is what lets writeCVESection map row i back
// to r.Assessments[i]'s findings.
func viewHasCVEColumn(v View) bool {
	return v == ViewCompact || v == ViewDrift
}

// writeCVESection renders a view whose last column is CVES — split out
// from the generic writeHTMLSection, which every other view still uses,
// because that one column needs live markup (an info link opening a
// per-row modal overlay), not a plain escaped text cell. useTones is
// false in inline mode (which has no Bootstrap table-* classes to give a
// RowTone visual meaning — see toneClass) and true in CDN mode, mirroring
// how every other section already decides whether to pass tones to
// writeHTMLSection.
//
// The modal itself is pure CSS (the :target pseudo-class), not
// JavaScript: TestHTMLIsSelfContained enforces that the default inline
// report never carries a single <script> tag at all (D19), and a CVE
// detail popup is not worth being the one exception to that. Each row
// with findings gets its own overlay block, emitted once after the table;
// anchors carry the view name, so compact's and drift's overlays for the
// same row never collide when all four sections render on one page.
func writeCVESection(ew *errWriter, s htmlViewSection, r Report, useTones bool, tableClass string) {
	headers, rows, tones, _ := viewRows(s.view, r) // s.view is always one of the known constants
	ew.printf("<section>\n<h2>%s</h2>\n", html.EscapeString(s.title))
	if len(rows) == 0 {
		ew.printf("<p class=\"empty\">no data</p>\n</section>\n")
		return
	}
	cvesCol := len(headers) - 1

	if tableClass != "" {
		ew.printf("<table class=\"%s\">\n<thead><tr>", tableClass)
	} else {
		ew.printf("<table>\n<thead><tr>")
	}
	for _, h := range headers {
		ew.printf("<th>%s</th>", html.EscapeString(h))
	}
	ew.printf("</tr></thead>\n<tbody>\n")
	var modals strings.Builder
	for i, row := range rows {
		rowClass := ""
		if useTones && i < len(tones) {
			rowClass = toneClass(tones[i])
		}
		if rowClass != "" {
			ew.printf("<tr class=\"%s\">", rowClass)
		} else {
			ew.printf("<tr>")
		}
		for col, cell := range row {
			if col == cvesCol {
				a := r.Assessments[i]
				if len(a.CVEs) == 0 && len(a.UncoveredPackages) == 0 {
					ew.printf("<td>-</td>")
					continue
				}
				anchor := fmt.Sprintf("enodia-cve-modal-%s-%d", s.view, i)
				ew.printf(
					`<td>%s <a href="#%s" class="enodia-cve-info" aria-haspopup="dialog" aria-label="CVE details for %s">&#9432;</a></td>`,
					cell, anchor, html.EscapeString(a.ID),
				)
				writeCVEModalOverlay(&modals, anchor, a.ID, a.CVEs, a.UncoveredPackages)
				continue
			}
			ew.printf("<td>%s</td>", html.EscapeString(cell))
		}
		ew.printf("</tr>\n")
	}
	ew.printf("</tbody>\n</table>\n")
	ew.printf("%s", modals.String())
	ew.printf("</section>\n")
}

// writeCVEModalOverlay appends one row's CVE detail modal to b: a
// fixed-position overlay (shown via the CSS :target pseudo-class when the
// page's URL fragment matches anchorID — see cveModalCSS) containing a
// Bootstrap-shaped modal-dialog/modal-content/... structure, styled fully
// by Bootstrap in CDN mode and by a small bare-bones equivalent in inline
// mode's own htmlCSS — one markup shape, two stylesheets, the same
// approach toneClass already uses for table rows.
//
// One line per CVE, not per Finding (see groupCVEs): each CVE ID links to
// nvd.nist.gov's detail page and its cve.org record, and every BDU
// advisory for it to bdu.fstec.ru's real per-entry page (confirmed live:
// BDU:2023-06364 -> /vul/2023-06364, see bduURL). A BDU advisory citing
// no CVE at all is its own line, linked by that BDU URL alone.
func writeCVEModalOverlay(b *strings.Builder, anchorID, rowID string, findings []cve.Finding, uncovered []cve.UncoveredPackage) {
	titleID := anchorID + "-title"
	// "modal" is what gives Bootstrap's own modal-dialog/modal-content
	// classes their look: Bootstrap 5.3 declares every --bs-modal-*
	// variable (background, width, padding, border) on .modal, so without
	// it the dialog rendered transparent and full-width in CDN mode
	// (reported with a screenshot). Its display:none loses to
	// .enodia-cve-modal-overlay:target on specificity, so :target still
	// decides visibility; inline mode has no .modal rule at all.
	fmt.Fprintf(b, `<div id="%s" class="modal enodia-cve-modal-overlay">`, anchorID)
	fmt.Fprintf(b, `<a href="#" class="enodia-cve-modal-backdrop" aria-label="Close" tabindex="-1"></a>`)
	fmt.Fprintf(b, `<div class="modal-dialog modal-xl modal-dialog-centered modal-dialog-scrollable" role="dialog" aria-modal="true" aria-labelledby="%s">`, titleID)
	fmt.Fprintf(b, `<div class="modal-content"><div class="modal-header">`)
	fmt.Fprintf(b, `<h5 class="modal-title" id="%s">CVEs — %s</h5>`, titleID, html.EscapeString(rowID))
	fmt.Fprintf(b, `<a href="#" class="btn-close" aria-label="Close"></a></div>`)
	fmt.Fprintf(b, `<div class="modal-body"><ul class="list-unstyled mb-0">`)
	for _, g := range groupCVEs(findings) {
		if g.pkg != nil {
			writePackageCVEGroup(b, g)
			continue
		}
		fmt.Fprintf(b, `<li class="mb-2"><div>`)
		var links []string
		for _, id := range g.cveIDs {
			links = append(links, externalLink("https://nvd.nist.gov/vuln/detail/"+id, id))
		}
		if len(g.cveIDs) > 0 {
			links = append(links, externalLink(cveOrgURL(g.cveIDs[0]), "CVE.org"))
		}
		for _, id := range g.bduIDs {
			if u := bduURL(id); u != "" {
				links = append(links, externalLink(u, id))
			} else {
				links = append(links, html.EscapeString(id))
			}
		}
		if len(links) == 0 {
			links = append(links, html.EscapeString(g.key))
		}
		b.WriteString(strings.Join(links, " &middot; "))
		if r := g.ratingBadges(); r != "" {
			fmt.Fprintf(b, " &mdash; %s", r)
		}
		if tag := strings.Join(nonEmpty(g.tags...), " &middot; "); tag != "" {
			fmt.Fprintf(b, ` <span class="text-body-secondary">(%s)</span>`, tag)
		}
		b.WriteString("</div>")
		if g.title != "" {
			fmt.Fprintf(b, `<div class="small text-body-secondary">%s</div>`, html.EscapeString(g.title))
		}
		b.WriteString("</li>")
	}
	b.WriteString(`</ul>`)
	writeUncoveredPackages(b, uncovered)
	b.WriteString(`</div></div></div></div>` + "\n")
}

// writeUncoveredPackages lists the packages the distribution's security
// data doesn't describe, after the CVEs of those it does.
func writeUncoveredPackages(b *strings.Builder, pkgs []cve.UncoveredPackage) {
	if len(pkgs) == 0 {
		return
	}
	fmt.Fprintf(b, `<details class="small mt-2"><summary>Not covered: %d third-party package(s), not checked for CVEs</summary><ul>`, len(pkgs))
	for _, p := range pkgs {
		fmt.Fprintf(b, `<li><strong>%s</strong> %s <span class="text-body-secondary">(%s)</span></li>`,
			html.EscapeString(p.Package), html.EscapeString(p.Version), html.EscapeString(p.Origin))
	}
	b.WriteString(`</ul></details>`)
}

// writePackageCVEGroup is one package-level group's line: the package,
// installed -> fixed version, a link to the advisory carrying that fix (or
// for Debian, the package's Security Tracker page), and its CVEs and every
// advisory folded into a <details> — plain text, not a link each: a
// kernel one update behind carries 1314 of them, and 1314 anchors per
// host would dominate a fleet report's size.
func writePackageCVEGroup(b *strings.Builder, g cveGroup) {
	f := g.pkg
	link := html.EscapeString(f.AdvisoryID)
	if f.AdvisoryURL != "" {
		text := f.AdvisoryID
		if f.Source == "debian" {
			text = "security-tracker"
		}
		link = externalLink(f.AdvisoryURL, text)
	}
	fmt.Fprintf(b, `<li class="mb-2"><div><strong>%s</strong> %s &rarr; %s &mdash; %s`,
		html.EscapeString(f.MatchedName), html.EscapeString(f.InstalledVersion), html.EscapeString(f.FixedVersion), link)
	if f.Severity != "" {
		fmt.Fprintf(b, " &mdash; %s", html.EscapeString(f.Severity))
	}
	if f.Subscription != "" {
		fmt.Fprintf(b, " &mdash; <strong>needs %s</strong>", html.EscapeString(f.Subscription))
		if f.FreeFixedVersion != "" {
			fmt.Fprintf(b, " (without it, %s fixes some)", html.EscapeString(f.FreeFixedVersion))
		}
	}
	fmt.Fprintf(b, ` <span class="text-body-secondary">(%s)</span></div>`, html.EscapeString(f.Source))
	fmt.Fprintf(b, `<details class="small text-body-secondary"><summary>%d CVE</summary>`, len(f.CVEIDs))
	if len(f.Advisories) > 0 {
		fmt.Fprintf(b, `<div>%s</div>`, html.EscapeString(strings.Join(f.Advisories, " ")))
	}
	fmt.Fprintf(b, `%s</details></li>`, html.EscapeString(strings.Join(f.CVEIDs, " ")))
}

// cveOrgURL is a CVE ID's record page on cve.org — the CNA-published
// record itself, which NVD's own page enriches (CPE ranges, CVSS) but can
// lag behind or disagree with. Confirmed live against CVE-2026-85706,
// whose cve.org record is published by GitLab as its own CNA.
func cveOrgURL(cveID string) string {
	return "https://www.cve.org/CVERecord?id=" + url.QueryEscape(cveID)
}

// nonEmpty returns its arguments, HTML-escaped, minus the empty ones.
func nonEmpty(parts ...string) []string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, html.EscapeString(p))
		}
	}
	return out
}

// bduURL returns a BDU advisory's real bdu.fstec.ru detail page, or ""
// when id doesn't have the expected "BDU:"-prefixed shape. The URL path
// is the identifier with that prefix stripped (confirmed live:
// BDU:2023-06364 -> /vul/2023-06364).
func bduURL(id string) string {
	rest, ok := strings.CutPrefix(id, "BDU:")
	if !ok || rest == "" {
		return ""
	}
	return "https://bdu.fstec.ru/vul/" + rest
}

func externalLink(href, text string) string {
	return fmt.Sprintf(`<a href="%s" target="_blank" rel="noopener noreferrer">%s</a>`, html.EscapeString(href), html.EscapeString(text))
}

// writeHTMLSection writes one view's table. tones may be nil (inline mode,
// which has no Bootstrap loaded to give table-* classes any meaning) or
// aligned one-to-one with rows.
func writeHTMLSection(ew *errWriter, title string, headers []string, rows [][]string, tones []RowTone, tableClass string) {
	ew.printf("<section>\n<h2>%s</h2>\n", html.EscapeString(title))
	if len(rows) == 0 {
		ew.printf("<p class=\"empty\">no data</p>\n</section>\n")
		return
	}

	if tableClass != "" {
		ew.printf("<table class=\"%s\">\n<thead><tr>", tableClass)
	} else {
		ew.printf("<table>\n<thead><tr>")
	}
	for _, h := range headers {
		ew.printf("<th>%s</th>", html.EscapeString(h))
	}
	ew.printf("</tr></thead>\n<tbody>\n")
	for i, row := range rows {
		rowClass := ""
		if i < len(tones) {
			rowClass = toneClass(tones[i])
		}
		if rowClass != "" {
			ew.printf("<tr class=\"%s\">", rowClass)
		} else {
			ew.printf("<tr>")
		}
		for _, cell := range row {
			ew.printf("<td>%s</td>", html.EscapeString(cell))
		}
		ew.printf("</tr>\n")
	}
	ew.printf("</tbody>\n</table>\n</section>\n")
}

const htmlCSS = `
:root { color-scheme: light dark; }
body { font-family: system-ui, sans-serif; margin: 2rem; line-height: 1.4; }
h1 { margin-bottom: 0.25rem; }
.meta { color: #666; margin-top: 0; }
section { margin-bottom: 2.5rem; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; padding: 0.35rem 0.75rem; border-bottom: 1px solid #ccc; }
th { border-bottom: 2px solid #888; }
.empty { color: #888; font-style: italic; }
footer { margin-top: 2rem; padding-top: 1rem; border-top: 1px solid #ccc; color: #666; font-size: 0.85em; }
.enodia-cve-info { text-decoration: none; font-size: 1.05em; padding: 0 0.2rem; }
.enodia-cve-modal-overlay { display: none; position: fixed; inset: 0; z-index: 1000; align-items: center; justify-content: center; }
.enodia-cve-modal-overlay:target { display: flex; }
.enodia-cve-modal-backdrop { position: absolute; inset: 0; background: rgba(0, 0, 0, 0.4); }
.enodia-cve-modal-overlay .modal-dialog { position: relative; z-index: 1; max-width: 71.25rem; width: 95vw; max-height: 85vh; margin: 0; }
.enodia-cve-modal-overlay .modal-content { display: flex; flex-direction: column; max-height: 85vh; background: Canvas; color: CanvasText; border: 1px solid #888; border-radius: 0.4rem; }
.enodia-cve-modal-overlay .modal-header { display: flex; justify-content: space-between; align-items: center; padding: 0.75rem 1rem; border-bottom: 1px solid #ccc; }
.enodia-cve-modal-overlay .modal-title { margin: 0; font-size: 1.1em; }
.enodia-cve-modal-overlay .modal-body { padding: 1rem; overflow-y: auto; }
.enodia-cve-modal-overlay .list-unstyled { list-style: none; padding-left: 0; margin: 0; }
.enodia-cve-modal-overlay .mb-2 { margin-bottom: 0.75rem; }
.enodia-cve-modal-overlay .small { font-size: 0.875em; }
.enodia-cve-modal-overlay .badge { display: inline-block; padding: 0.3em 0.55em; font-size: 0.75em; font-weight: 700; line-height: 1; border-radius: 0.375rem; vertical-align: 0.1em; }
.enodia-cve-modal-overlay .text-bg-danger { background: #dc3545; color: #fff; }
.enodia-cve-modal-overlay .text-bg-warning { background: #ffc107; color: #000; }
.enodia-cve-modal-overlay .text-bg-info { background: #0dcaf0; color: #000; }
.enodia-cve-modal-overlay .btn-close { text-decoration: none; font-size: 1.2em; line-height: 1; color: inherit; }
.enodia-cve-modal-overlay .btn-close::before { content: "\2715"; }
.enodia-cve-modal-overlay .text-body-secondary { color: #666; }
`

// htmlCDNExtraCSS is small styling Bootstrap/Bootswatch don't cover on
// their own — the section spacing and "no data" placeholder look enodia's
// own inline CSS already gets right. The CVE modal overlay's show/hide and
// backdrop are added here too: Bootstrap's own .modal-dialog/.modal-content
// classes style the box itself once :target reveals it (its
// .modal-dialog-centered rule needs .enodia-cve-modal-overlay's own fixed,
// full-viewport sizing below to compute against, the same way it would
// against Bootstrap's own .modal wrapper), but Bootstrap has nothing for
// the show/hide or the backdrop tint on a plain <div> outside its own JS.
const htmlCDNExtraCSS = `
section { margin-bottom: 2.5rem; }
.empty { font-style: italic; }
.enodia-cve-info { text-decoration: none; }
.enodia-cve-modal-overlay { display: none; position: fixed; inset: 0; z-index: 1055; }
.enodia-cve-modal-overlay:target { display: block; }
.enodia-cve-modal-backdrop { position: fixed; inset: 0; background: rgba(0, 0, 0, 0.5); }
`
