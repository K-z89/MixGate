package subserver

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"mixgate/internal/models"
	"mixgate/internal/wgconf"
)

type cardView struct {
	Index         int
	Label         string
	Kind          string
	KindLabel     string
	Category      string
	Filename      string
	Content       string
	ShareURI      string
	IsText        bool
	IsMultiline   bool
	DownloadURL   string
	DownloadLabel string
	DownloadI18n  string
	QR            template.HTML
	HasQR         bool
	OpenURL       template.URL
	OpenLabel     string
	IsRemote      bool
	RemoteName    string
	Badge         string
	Endpoint      string
}

type configGroupView struct {
	Key      string
	Title    string
	I18nKey  string
	Icon     template.HTML
	Count    int
	Expanded bool
	CopyText string
	Cards    []cardView
}

type pageView struct {
	Nonce          string
	Theme          string
	ThemeCSS       template.CSS
	BaseCSS        template.CSS
	BackdropHTML   template.HTML
	Script         template.JS
	BootScript     template.JS
	ForceLang      string
	ArcOffset      string
	ExpiryKind     string
	ExpiryText     string
	ExpiryI18N     string
	DaysN          string
	ConfigCount    int
	Launch         []osView
	Brand          string
	ClientName     string
	Status         string
	StatusLabel    string
	Announcement   string
	SupportURL     template.URL
	Serveable      bool
	OnHold         bool
	TotalLabel     string
	UsedLabel      string
	RemainLabel    string
	DaysLabel      string
	ExpiryLabel    string
	ExpiryUnix     int64
	Devices        int
	UsedPercent    string
	RingOffset     string
	BarHot         bool
	Unlimited      bool
	SubURL         string
	SubQR          template.HTML
	HasSubQR       bool
	Cards          []cardView
	ConfigGroups   []configGroupView
	AllConfigsText string
	Hub            []hubView
	DeepLinks      []AppLink
}

type hubView struct {
	Key   string
	Label string
	Apps  []AppLink
}

func FormatBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

var statusLabels = map[string]string{
	models.ClientStatusActive:   "Active",
	models.ClientStatusOnHold:   "On-Hold (Starts on first connect)",
	models.ClientStatusExpired:  "Expired",
	models.ClientStatusDepleted: "Traffic Depleted",
	models.ClientStatusDisabled: "Disabled",
}

func itemKind(item models.ExportedConfigItem) string {
	lowerFile := strings.ToLower(item.Filename)
	lowerURI := strings.ToLower(strings.TrimSpace(item.ShareURI))
	switch {
	case strings.HasPrefix(lowerURI, "tg://") || strings.HasPrefix(lowerURI, "https://t.me/proxy") || strings.HasPrefix(lowerURI, "http://t.me/proxy"):
		return "mtproto"
	case item.IsRemote:
		if item.RemoteProtocol != "" {
			return strings.ToLower(item.RemoteProtocol)
		}
		if lowerURI != "" {
			scheme := lowerURI[:strings.Index(lowerURI+":", ":")]
			if scheme == "ss" {
				return "shadowsocks"
			}
			return scheme
		}
		return "remote"
	case strings.HasSuffix(lowerFile, ".conf") || (strings.Contains(item.Content, "[Interface]") && strings.Contains(item.Content, "[Peer]")):
		if strings.EqualFold(item.Protocol, "amneziawg") || strings.Contains(lowerFile, "awg") || strings.Contains(strings.ToLower(item.Label), "amnezia") {
			return "amneziawg"
		}
		return "wireguard"
	case strings.HasSuffix(lowerFile, ".ovpn"):
		return "openvpn"
	case strings.HasSuffix(lowerFile, ".mobileconfig"):
		return "mobileconfig"
	case lowerURI != "":
		scheme := lowerURI[:strings.Index(lowerURI+":", ":")]
		if scheme == "ss" {
			return "shadowsocks"
		}
		return scheme
	case strings.Contains(lowerFile, "ikev2"):
		return "ikev2"
	case strings.Contains(lowerFile, "l2tp"):
		return "l2tp"
	default:
		if item.Protocol != "" {
			return strings.ToLower(item.Protocol)
		}
		return "config"
	}
}

func configCategory(item models.ExportedConfigItem, kind string) string {
	lowerURI := strings.ToLower(strings.TrimSpace(item.ShareURI))
	lowerKind := strings.ToLower(strings.TrimSpace(kind))
	lowerProto := strings.ToLower(strings.TrimSpace(item.Protocol))

	if strings.HasPrefix(lowerURI, "tg://") || strings.HasPrefix(lowerURI, "https://t.me/proxy") || strings.HasPrefix(lowerURI, "http://t.me/proxy") || lowerKind == "mtproto" || lowerProto == "mtproto" {
		return "mtproto"
	}
	if isWireGuardItem(item) || lowerKind == "wireguard" || lowerKind == "amneziawg" || lowerProto == "wireguard" || lowerProto == "amneziawg" || strings.HasPrefix(lowerURI, "wireguard://") || (strings.Contains(item.Content, "[Interface]") && strings.Contains(item.Content, "[Peer]")) {
		return "wireguard"
	}
	v2raySchemes := []string{"vless://", "vmess://", "trojan://", "ss://", "hy2://", "hysteria2://", "hysteria://", "tuic://"}
	for _, p := range v2raySchemes {
		if strings.HasPrefix(lowerURI, p) {
			return "v2ray"
		}
	}
	switch lowerKind {
	case "vless", "vmess", "trojan", "shadowsocks", "ss", "hy2", "hysteria2", "hysteria", "tuic":
		return "v2ray"
	}
	switch lowerProto {
	case "vless", "vmess", "trojan", "shadowsocks", "ss", "hy2", "hysteria2", "hysteria", "tuic":
		return "v2ray"
	}
	return "classic"
}

type categoryMeta struct {
	Key     string
	Title   string
	I18nKey string
	Icon    template.HTML
}

var categoryOrder = []categoryMeta{
	{
		Key:     "v2ray",
		Title:   "V2Ray / Xray",
		I18nKey: "cat.v2ray",
		Icon:    template.HTML(`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>`),
	},
	{
		Key:     "wireguard",
		Title:   "WireGuard",
		I18nKey: "cat.wireguard",
		Icon:    template.HTML(`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`),
	},
	{
		Key:     "mtproto",
		Title:   "Telegram Proxy (MTProto)",
		I18nKey: "cat.mtproto",
		Icon:    template.HTML(`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>`),
	},
	{
		Key:     "classic",
		Title:   "Classic / Other Protocols",
		I18nKey: "cat.classic",
		Icon:    template.HTML(`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>`),
	},
}

func joinGroupCopyText(key string, cards []cardView) string {
	parts := make([]string, 0, len(cards))
	multiline := key == "wireguard"
	for _, c := range cards {
		val := strings.TrimSpace(c.Content)
		if val == "" {
			val = strings.TrimSpace(c.ShareURI)
		}
		if val == "" {
			continue
		}
		if strings.Contains(val, "\n") {
			multiline = true
		}
		parts = append(parts, val)
	}
	if len(parts) == 0 {
		return ""
	}
	if multiline {
		return strings.Join(parts, "\n\n")
	}
	return strings.Join(parts, "\n")
}

func buildAllConfigsCopyText(cards []cardView) string {
	uriLines := make([]string, 0, len(cards))
	wgBlocks := make([]string, 0)
	otherBlocks := make([]string, 0)
	for _, c := range cards {
		uri := strings.TrimSpace(c.ShareURI)
		content := strings.TrimSpace(c.Content)
		if uri != "" && !strings.Contains(uri, "\n") && c.Category != "wireguard" {
			uriLines = append(uriLines, uri)
			continue
		}
		if c.Category == "wireguard" && content != "" {
			wgBlocks = append(wgBlocks, content)
			continue
		}
		if content != "" {
			otherBlocks = append(otherBlocks, content)
		}
	}
	if len(uriLines) > 0 {
		return strings.Join(uriLines, "\n")
	}
	if len(wgBlocks) > 0 {
		return strings.Join(wgBlocks, "\n\n")
	}
	return strings.Join(otherBlocks, "\n\n")
}

func kindLabel(kind string) string {
	switch kind {
	case "wireguard":
		return "WireGuard"
	case "amneziawg":
		return "AmneziaWG"
	case "openvpn":
		return "OpenVPN"
	case "mtproto":
		return "MTProto"
	case "ikev2":
		return "IKEv2"
	case "l2tp":
		return "L2TP/IPsec"
	case "mobileconfig":
		return "Apple Profile"
	default:
		return strings.ToUpper(kind)
	}
}

func newNonce() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		panic("crypto/rand unavailable")
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

func isSafeSupportURL(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "tg://")
}

func buildPageViewFromData(subURL string, client *models.Client, items []models.ExportedConfigItem, view ViewSettings) pageView {
	now := time.Now().UTC()
	status := client.Status(now)
	brand := view.BrandTitle
	if brand == "" {
		brand = "MixGate"
	}
	normTheme := NormalizeTheme(view.Theme)

	pv := pageView{
		Nonce:        newNonce(),
		Theme:        normTheme,
		ThemeCSS:     template.CSS(themeCSS(normTheme)),
		BaseCSS:      template.CSS(baseCSS),
		BackdropHTML: template.HTML(themeBackdropHTML(normTheme)),
		Script:       template.JS(pageJS),
		BootScript:   template.JS(bootJS),
		Brand:        brand,
		ClientName:   client.EmailOrName,
		Status:       status,
		StatusLabel:  statusLabels[status],
		Announcement: view.Announcement,
		Serveable:    serveable(status),
		OnHold:       status == models.ClientStatusOnHold,
		Devices:      client.MaxDevices,
		SubURL:       subURL,
	}
	if isSafeSupportURL(view.SupportURL) {
		pv.SupportURL = template.URL(view.SupportURL)
	}

	pv.Unlimited = client.TrafficLimitBytes <= 0
	pv.UsedLabel = FormatBytes(client.TrafficUsedBytes)
	pct := 0.0
	if pv.Unlimited {
		pv.TotalLabel = "Unlimited"
		pv.RemainLabel = "Unlimited"
		pv.UsedPercent = "0"
		pv.RingOffset = "283"
		pv.ArcOffset = "212"
	} else {
		pv.TotalLabel = FormatBytes(client.TrafficLimitBytes)
		pv.RemainLabel = FormatBytes(client.RemainingBytes())
		pct = float64(client.TrafficUsedBytes) / float64(client.TrafficLimitBytes) * 100
		if pct > 100 {
			pct = 100
		}
		if pct < 0 {
			pct = 0
		}
		pv.UsedPercent = fmt.Sprintf("%.1f", pct)
		offset := 283.0 * (1.0 - pct/100.0)
		pv.RingOffset = fmt.Sprintf("%.1f", offset)
		pv.ArcOffset = fmt.Sprintf("%.1f", 212.0*(1.0-pct/100.0))
		pv.BarHot = pct >= 90
	}

	days := client.RemainingDays(now)
	switch {
	case pv.OnHold && client.OnHoldDurationSec > 0:
		pv.DaysLabel = fmt.Sprintf("%d", days)
		pv.ExpiryLabel = "Starts on first connect"
	case days < 0:
		pv.DaysLabel = "Unlimited"
		pv.ExpiryLabel = "No expiry"
	default:
		pv.DaysLabel = fmt.Sprintf("%d", days)
		if client.ExpiryTime != nil {
			pv.ExpiryLabel = client.ExpiryTime.UTC().Format("2006-01-02 15:04 UTC")
			pv.ExpiryUnix = client.ExpiryTime.UTC().Unix()
		}
	}

	switch {
	case status == models.ClientStatusExpired || (client.ExpiryTime != nil && !pv.OnHold && !now.Before(*client.ExpiryTime)):
		pv.ExpiryKind, pv.ExpiryText, pv.ExpiryI18N = "expired", "Expired", "expired_now"
	case pv.OnHold && client.OnHoldDurationSec > 0:
		pv.ExpiryKind, pv.ExpiryText, pv.ExpiryI18N = "onhold", "Starts on first connect", "onhold.short"
	case days < 0:
		pv.ExpiryKind, pv.ExpiryText, pv.ExpiryI18N = "never", "Never expires", "never"
	case days == 1:
		pv.ExpiryKind, pv.ExpiryText, pv.ExpiryI18N, pv.DaysN = "days", "1 day left", "day_left", "1"
	default:
		pv.ExpiryKind, pv.ExpiryI18N, pv.DaysN = "days", "days_left", fmt.Sprintf("%d", days)
		pv.ExpiryText = fmt.Sprintf("%d days left", days)
	}

	if qr, ok := QRSVG(subURL); ok {
		pv.SubQR = qr
		pv.HasSubQR = true
	}

	var firstWGDownloadURL, firstAWGDownloadURL string
	if pv.Serveable {
		wgIndex := 0
		grouped := make(map[string][]cardView, len(categoryOrder))
		for i, item := range items {
			kind := itemKind(item)
			cat := configCategory(item, kind)
			card := cardView{
				Index:         i,
				Label:         item.Label,
				Kind:          kind,
				KindLabel:     kindLabel(kind),
				Category:      cat,
				Filename:      item.Filename,
				Content:       item.Content,
				ShareURI:      item.ShareURI,
				IsRemote:      item.IsRemote,
				RemoteName:    item.RemotePanelName,
				DownloadLabel: "Download",
				DownloadI18n:  "download",
			}
			switch {
			case isWireGuardItem(item):
				card.Filename = wgconf.Filename(item.Filename, strconv.FormatInt(client.ID, 10))
				dl := fmt.Sprintf("%s/wg/%d.conf", subURL, wgIndex)
				card.DownloadURL = dl
				card.Endpoint = wgEndpoint(item.Content)
				card.DownloadLabel = "Download .conf"
				card.DownloadI18n = "download_conf"
				card.IsMultiline = true
				if kind == "amneziawg" {
					if firstAWGDownloadURL == "" {
						firstAWGDownloadURL = dl
					}
				} else {
					if firstWGDownloadURL == "" {
						firstWGDownloadURL = dl
					}
				}
				wgIndex++
				if qr, ok := QRSVG(item.Content); ok {
					card.QR, card.HasQR = qr, true
				}
			case isOpenVPNItem(item):
				card.DownloadURL = subURL + "/ovpn"
				card.IsMultiline = strings.Contains(item.Content, "\n")
			case item.ShareURI != "":
				card.Content = item.ShareURI
				if qr, ok := QRSVG(item.ShareURI); ok {
					card.QR, card.HasQR = qr, true
				}
				if kind == "mtproto" {
					card.OpenURL = template.URL(item.ShareURI)
					card.OpenLabel = "Open in Telegram"
				}
			default:
				card.IsText = true
				card.IsMultiline = strings.Contains(item.Content, "\n")
				if strings.HasSuffix(strings.ToLower(item.Filename), ".mobileconfig") {
					card.IsText = false
					card.DownloadURL = fmt.Sprintf("%s/file/%d", subURL, i)
				}
			}
			card.Badge = protoBadge(kind, item.ShareURI)
			pv.Cards = append(pv.Cards, card)
			grouped[cat] = append(grouped[cat], card)
		}
		for _, meta := range categoryOrder {
			cards := grouped[meta.Key]
			if len(cards) == 0 {
				continue
			}
			pv.ConfigGroups = append(pv.ConfigGroups, configGroupView{
				Key:      meta.Key,
				Title:    meta.Title,
				I18nKey:  meta.I18nKey,
				Icon:     meta.Icon,
				Count:    len(cards),
				Expanded: len(pv.ConfigGroups) == 0,
				CopyText: joinGroupCopyText(meta.Key, cards),
				Cards:    cards,
			})
		}
		pv.AllConfigsText = buildAllConfigsCopyText(pv.Cards)
		pv.ConfigCount = len(pv.Cards)
	}

	name := url.PathEscape(client.EmailOrName)
	wgHref := firstWGDownloadURL
	if wgHref == "" {
		wgHref = "#download-apps"
	}
	awgHref := firstAWGDownloadURL
	if awgHref == "" {
		awgHref = wgHref
	}

	pv.DeepLinks = []AppLink{
		{Name: "V2rayNG", URL: template.URL("v2rayng://install-config?url=" + url.QueryEscape(subURL) + "#" + name)},
		{Name: "Streisand", URL: template.URL("streisand://import/" + subURL)},
		{Name: "Hiddify", URL: template.URL("hiddify://import/" + subURL + "#" + name)},
		{Name: "Happ", URL: template.URL("happ://add/" + subURL)},
		{Name: "V2Box", URL: template.URL("v2box://install-sub?url=" + url.QueryEscape(subURL) + "&name=" + name)},
		{Name: "Clash", URL: template.URL("clash://install-config?url=" + url.QueryEscape(subURL))},
		{Name: "WireGuard", URL: template.URL(wgHref)},
		{Name: "AmneziaWG", URL: template.URL(awgHref)},
	}

	pv.Launch = buildLaunchers(subURL, name, wgHref)
	for _, os := range DownloadHub() {
		pv.Hub = append(pv.Hub, hubView{Key: os.Key, Label: os.Label, Apps: os.Apps})
	}
	return pv
}

func (s *Server) buildPageView(r *http.Request, client *models.Client, view ViewSettings) pageView {
	base := BaseURL(r.Context(), s.store, s.cfg)
	subURL := base + "/sub/" + url.PathEscape(client.SubToken)
	var items []models.ExportedConfigItem
	if serveable(client.Status(time.Now().UTC())) {
		items = s.exportItems(r, client)
	}
	return buildPageViewFromData(subURL, client, items, view)
}

func renderBuiltinHTML(pv pageView) (string, error) {
	var buf bytes.Buffer
	if err := templateFor(pv.Theme).ExecuteTemplate(&buf, "doc", pv); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func (s *Server) renderPage(w http.ResponseWriter, r *http.Request, client *models.Client, view ViewSettings) {
	base := BaseURL(r.Context(), s.store, s.cfg)
	subURL := base + "/sub/" + url.PathEscape(client.SubToken)
	var items []models.ExportedConfigItem
	if serveable(client.Status(time.Now().UTC())) {
		items = s.exportItems(r, client)
	}

	if view.CustomTemplateEnabled && strings.TrimSpace(view.CustomTemplateHTML) != "" {
		lang := detectRequestLang(r)
		data := BuildCustomTemplateData(client, items, subURL, view, lang)
		nonce := newNonce()
		rendered, err := RenderCustomTemplateWithNonce(view.CustomTemplateHTML, data, nonce)
		if err == nil {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Security-Policy", CustomTemplateCSP(nonce))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(rendered))
			return
		}
	}

	pv := buildPageViewFromData(subURL, client, items, view)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", fmt.Sprintf(
		"default-src 'none'; style-src 'nonce-%s'; script-src 'nonce-%s'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
		pv.Nonce, pv.Nonce))
	w.WriteHeader(http.StatusOK)
	_ = templateFor(pv.Theme).ExecuteTemplate(w, "doc", pv)
}

func detectRequestLang(r *http.Request) string {
	if q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang"))); q == "fa" || q == "en" {
		return q
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Accept-Language")), "fa") {
		return "fa"
	}
	return "en"
}
