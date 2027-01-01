package subserver

import (
	"bytes"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
)

func NewTemplateNonce() string {
	return newNonce()
}

func CustomTemplateCSP(nonce string) string {
	return fmt.Sprintf("default-src 'self'; script-src 'none'; style-src 'self' 'nonce-%s' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; media-src 'self' data:; connect-src 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; prefetch-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", nonce)
}

func PreviewCustomTemplateCSP(nonce string) string {
	return fmt.Sprintf("default-src 'self'; script-src 'none'; style-src 'self' 'nonce-%s' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; media-src 'self' data:; connect-src 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; prefetch-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox", nonce)
}

func PreviewTemplateCSP(nonce string) string {
	return fmt.Sprintf("default-src 'self'; script-src 'self' 'nonce-%s'; style-src 'self' 'nonce-%s' 'unsafe-inline' https:; img-src 'self' data: https:; font-src 'self' data: https:; connect-src 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox allow-scripts", nonce, nonce)
}

var removedTemplateElements = map[string]bool{
	"script":           true,
	"iframe":           true,
	"object":           true,
	"embed":            true,
	"base":             true,
	"frame":            true,
	"frameset":         true,
	"applet":           true,
	"portal":           true,
	"fencedframe":      true,
	"animate":          true,
	"animatemotion":    true,
	"animatetransform": true,
	"animatecolor":     true,
	"set":              true,
	"mpath":            true,
	"discard":          true,
	"handler":          true,
	"listener":         true,
}

func normalizeTemplateURL(raw string) string {
	trimmed := strings.Trim(raw, " \t\r\n\f\v\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f")
	return strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(trimmed)
}

func templateURLScheme(raw string) string {
	normalized := normalizeTemplateURL(raw)
	for i, r := range normalized {
		if r == ':' {
			if i == 0 {
				return ""
			}
			return strings.ToLower(normalized[:i])
		}
		if i == 0 {
			if !unicode.IsLetter(r) {
				return ""
			}
			continue
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '+' && r != '-' && r != '.' {
			return ""
		}
	}
	return ""
}

func dangerousTemplateURL(raw string) bool {
	compact := strings.Map(func(r rune) rune {
		if r <= ' ' || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	lower := strings.ToLower(compact)
	return strings.HasPrefix(lower, "javascript:") ||
		strings.HasPrefix(lower, "vbscript:") ||
		strings.HasPrefix(lower, "file:") ||
		strings.HasPrefix(lower, "blob:") ||
		strings.HasPrefix(lower, "data:text/html") ||
		strings.HasPrefix(lower, "data:application/xhtml+xml") ||
		strings.HasPrefix(lower, "data:image/svg+xml")
}

func unsafeTemplateSubresourceURL(raw string, allowedDataPrefixes []string) bool {
	normalized := normalizeTemplateURL(raw)
	if normalized == "" {
		return true
	}
	if strings.HasPrefix(normalized, "//") || strings.HasPrefix(normalized, "/\\") || strings.HasPrefix(normalized, "\\/") || strings.HasPrefix(normalized, "\\\\") {
		return true
	}
	scheme := templateURLScheme(normalized)
	if scheme == "" {
		return false
	}
	if scheme != "data" {
		return true
	}
	rest := normalized[len(scheme)+1:]
	mediaType := rest
	if idx := strings.IndexAny(mediaType, ";,"); idx >= 0 {
		mediaType = mediaType[:idx]
	}
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	if mediaType == "" {
		mediaType = "text/plain"
	}
	for _, prefix := range allowedDataPrefixes {
		if strings.HasPrefix(mediaType, prefix) {
			return false
		}
	}
	return true
}

func sanitizeTemplateSrcset(raw string, allowedDataPrefixes []string) string {
	var kept []string
	i := 0
	for i < len(raw) {
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n' || raw[i] == '\f' || raw[i] == ',') {
			i++
		}
		if i >= len(raw) {
			break
		}
		start := i
		for i < len(raw) && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\r' && raw[i] != '\n' && raw[i] != '\f' {
			i++
		}
		candidateURL := raw[start:i]
		descriptors := ""
		if strings.HasSuffix(candidateURL, ",") && !strings.HasPrefix(strings.ToLower(candidateURL), "data:") {
			candidateURL = strings.TrimRight(candidateURL, ",")
		} else {
			descStart := i
			for i < len(raw) && raw[i] != ',' {
				i++
			}
			descriptors = strings.TrimSpace(raw[descStart:i])
			if i < len(raw) && raw[i] == ',' {
				i++
			}
		}
		if candidateURL == "" || unsafeTemplateSubresourceURL(candidateURL, allowedDataPrefixes) {
			continue
		}
		if descriptors != "" {
			kept = append(kept, candidateURL+" "+descriptors)
		} else {
			kept = append(kept, candidateURL)
		}
	}
	return strings.Join(kept, ", ")
}

func isCSSWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\f'
}

func isCSSHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func decodeCSSEscape(s string, i int) (rune, int) {
	if i+1 >= len(s) {
		return utf8.RuneError, len(s)
	}
	next := s[i+1]
	if next == '\n' || next == '\f' {
		return 0, i + 2
	}
	if next == '\r' {
		if i+2 < len(s) && s[i+2] == '\n' {
			return 0, i + 3
		}
		return 0, i + 2
	}
	if isCSSHex(next) {
		value := 0
		j := i + 1
		for j < len(s) && j < i+7 && isCSSHex(s[j]) {
			value *= 16
			switch {
			case s[j] >= '0' && s[j] <= '9':
				value += int(s[j] - '0')
			case s[j] >= 'a' && s[j] <= 'f':
				value += int(s[j]-'a') + 10
			default:
				value += int(s[j]-'A') + 10
			}
			j++
		}
		if j < len(s) && isCSSWhitespace(s[j]) {
			if s[j] == '\r' && j+1 < len(s) && s[j+1] == '\n' {
				j += 2
			} else {
				j++
			}
		}
		if value == 0 || value > unicode.MaxRune || (value >= 0xd800 && value <= 0xdfff) {
			return utf8.RuneError, j
		}
		return rune(value), j
	}
	r, size := utf8.DecodeRuneInString(s[i+1:])
	if r == utf8.RuneError && size == 0 {
		return r, len(s)
	}
	return r, i + 1 + size
}

func decodeCSSValue(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '\\' {
			r, next := decodeCSSEscape(s, i)
			if r != 0 {
				out.WriteRune(r)
			}
			i = next
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

func readCSSString(s string, i int) (string, int, bool) {
	if i >= len(s) || (s[i] != '"' && s[i] != '\'') {
		return "", i, false
	}
	quote := s[i]
	i++
	var out strings.Builder
	for i < len(s) {
		if s[i] == quote {
			return out.String(), i + 1, true
		}
		if s[i] == '\n' || s[i] == '\r' || s[i] == '\f' {
			return out.String(), i, false
		}
		if s[i] == '\\' {
			r, next := decodeCSSEscape(s, i)
			if r != 0 {
				out.WriteRune(r)
			}
			i = next
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String(), i, false
}

func skipCSSComment(s string, i int) (int, bool) {
	if i+1 >= len(s) || s[i] != '/' || s[i+1] != '*' {
		return i, false
	}
	end := strings.Index(s[i+2:], "*/")
	if end < 0 {
		return len(s), true
	}
	return i + 2 + end + 2, true
}

func skipCSSSpaceAndComments(s string, i int) int {
	for i < len(s) {
		if isCSSWhitespace(s[i]) {
			i++
			continue
		}
		if next, ok := skipCSSComment(s, i); ok {
			i = next
			continue
		}
		break
	}
	return i
}

func readCSSIdentifier(s string, i int) (string, int, bool) {
	if i >= len(s) {
		return "", i, false
	}
	var out strings.Builder
	first := true
	for i < len(s) {
		if s[i] == '\\' {
			r, next := decodeCSSEscape(s, i)
			if r == 0 {
				return "", i, false
			}
			out.WriteRune(r)
			i = next
			first = false
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		valid := unicode.IsLetter(r) || r == '_' || r >= 0x80 || r == '-'
		if !first {
			valid = valid || unicode.IsDigit(r)
		}
		if !valid {
			break
		}
		out.WriteRune(r)
		i += size
		first = false
	}
	if out.Len() == 0 || out.String() == "-" {
		return "", i, false
	}
	return out.String(), i, true
}

func cssOutsideStringText(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); {
		if next, ok := skipCSSComment(s, i); ok {
			out.WriteByte(' ')
			i = next
			continue
		}
		if s[i] == '"' || s[i] == '\'' {
			_, next, _ := readCSSString(s, i)
			out.WriteString("\"\"")
			i = next
			continue
		}
		if s[i] == '\\' {
			r, next := decodeCSSEscape(s, i)
			if r != 0 {
				out.WriteRune(r)
			}
			i = next
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

func extractCSSStrings(s string) []string {
	var values []string
	for i := 0; i < len(s); {
		if next, ok := skipCSSComment(s, i); ok {
			i = next
			continue
		}
		if s[i] == '"' || s[i] == '\'' {
			value, next, _ := readCSSString(s, i)
			values = append(values, value)
			i = next
			continue
		}
		if s[i] == '\\' {
			_, next := decodeCSSEscape(s, i)
			i = next
			continue
		}
		i++
	}
	return values
}

func findCSSClosingParen(s string, open int) int {
	depth := 0
	for i := open; i < len(s); {
		if next, ok := skipCSSComment(s, i); ok {
			i = next
			continue
		}
		if s[i] == '"' || s[i] == '\'' {
			_, next, _ := readCSSString(s, i)
			i = next
			continue
		}
		if s[i] == '\\' {
			_, next := decodeCSSEscape(s, i)
			i = next
			continue
		}
		if s[i] == '(' {
			depth++
		} else if s[i] == ')' {
			depth--
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return -1
}

var cssDataPrefixes = []string{"image/", "font/", "application/font", "application/x-font", "audio/", "video/"}

func cssHasExternalResource(s string) bool {
	for i := 0; i < len(s); {
		if next, ok := skipCSSComment(s, i); ok {
			i = next
			continue
		}
		if s[i] == '"' || s[i] == '\'' {
			_, next, _ := readCSSString(s, i)
			i = next
			continue
		}
		name, next, ok := readCSSIdentifier(s, i)
		if !ok {
			i++
			continue
		}
		lowerName := strings.ToLower(name)
		if next >= len(s) || s[next] != '(' {
			i = next
			continue
		}
		if lowerName == "url" {
			argStart := skipCSSSpaceAndComments(s, next+1)
			var value string
			var after int
			if argStart < len(s) && (s[argStart] == '"' || s[argStart] == '\'') {
				value, after, _ = readCSSString(s, argStart)
			} else {
				end := findCSSClosingParen(s, next)
				if end < 0 {
					return true
				}
				value = strings.TrimSpace(decodeCSSValue(s[argStart:end]))
				after = end + 1
			}
			if unsafeTemplateSubresourceURL(value, cssDataPrefixes) {
				return true
			}
			i = after
			continue
		}
		if lowerName == "image-set" || lowerName == "-webkit-image-set" || lowerName == "image" || lowerName == "cross-fade" {
			end := findCSSClosingParen(s, next)
			if end < 0 {
				return true
			}
			for _, value := range extractCSSStrings(s[next+1 : end]) {
				if unsafeTemplateSubresourceURL(value, cssDataPrefixes) && templateURLScheme(value) != "" || strings.HasPrefix(normalizeTemplateURL(value), "//") || strings.HasPrefix(normalizeTemplateURL(value), "\\\\") {
					return true
				}
			}
		}
		i = next + 1
	}
	return false
}

func cssHasDangerousLegacy(s string) bool {
	lower := strings.ToLower(cssOutsideStringText(s))
	return strings.Contains(lower, "expression(") ||
		strings.Contains(lower, "javascript:") ||
		strings.Contains(lower, "vbscript:") ||
		strings.Contains(lower, "-moz-binding")
}

type cssItem struct {
	prelude    string
	body       string
	hasBlock   bool
	terminator byte
}

func findCSSClosingBrace(s string, open int) int {
	depth := 0
	for i := open; i < len(s); {
		if next, ok := skipCSSComment(s, i); ok {
			i = next
			continue
		}
		if s[i] == '"' || s[i] == '\'' {
			_, next, ok := readCSSString(s, i)
			if !ok {
				return -1
			}
			i = next
			continue
		}
		if s[i] == '\\' {
			_, next := decodeCSSEscape(s, i)
			i = next
			continue
		}
		if s[i] == '{' {
			depth++
		} else if s[i] == '}' {
			depth--
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return -1
}

func parseCSSItems(s string) ([]cssItem, bool) {
	var items []cssItem
	start := 0
	parenDepth := 0
	bracketDepth := 0
	for i := 0; i < len(s); {
		if next, ok := skipCSSComment(s, i); ok {
			i = next
			continue
		}
		if s[i] == '"' || s[i] == '\'' {
			_, next, ok := readCSSString(s, i)
			if !ok {
				return nil, false
			}
			i = next
			continue
		}
		if s[i] == '\\' {
			_, next := decodeCSSEscape(s, i)
			i = next
			continue
		}
		switch s[i] {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		case ';':
			if parenDepth == 0 && bracketDepth == 0 {
				items = append(items, cssItem{prelude: s[start:i], terminator: ';'})
				start = i + 1
			}
		case '{':
			if parenDepth == 0 && bracketDepth == 0 {
				close := findCSSClosingBrace(s, i)
				if close < 0 {
					return nil, false
				}
				items = append(items, cssItem{prelude: s[start:i], body: s[i+1 : close], hasBlock: true})
				start = close + 1
				i = start
				continue
			}
		case '}':
			if parenDepth == 0 && bracketDepth == 0 {
				return nil, false
			}
		}
		i++
	}
	if start < len(s) {
		items = append(items, cssItem{prelude: s[start:]})
	}
	return items, true
}

func cssAtRuleName(prelude string) string {
	outside := strings.TrimSpace(cssOutsideStringText(prelude))
	if !strings.HasPrefix(outside, "@") {
		return ""
	}
	name, _, ok := readCSSIdentifier(outside, 1)
	if !ok {
		return ""
	}
	return strings.ToLower(name)
}

func sanitizeCSSItems(items []cssItem) string {
	var out strings.Builder
	for _, item := range items {
		trimmed := strings.TrimSpace(item.prelude)
		if trimmed == "" && !item.hasBlock {
			continue
		}
		atRule := cssAtRuleName(item.prelude)
		if atRule == "import" {
			continue
		}
		if atRule == "namespace" {
			external := cssHasExternalResource(item.prelude)
			if !external {
				for _, value := range extractCSSStrings(item.prelude) {
					if unsafeTemplateSubresourceURL(value, cssDataPrefixes) {
						external = true
						break
					}
				}
			}
			if external {
				continue
			}
		}
		if item.hasBlock {
			if cssHasDangerousLegacy(item.prelude) {
				continue
			}
			bodyItems, ok := parseCSSItems(item.body)
			if !ok {
				continue
			}
			out.WriteString(item.prelude)
			out.WriteByte('{')
			out.WriteString(sanitizeCSSItems(bodyItems))
			out.WriteByte('}')
			continue
		}
		if cssHasExternalResource(item.prelude) || cssHasDangerousLegacy(item.prelude) {
			continue
		}
		out.WriteString(item.prelude)
		if item.terminator == ';' {
			out.WriteByte(';')
		}
	}
	return out.String()
}

func sanitizeTemplateCSS(css string) string {
	items, ok := parseCSSItems(css)
	if !ok {
		return ""
	}
	return sanitizeCSSItems(items)
}

func templateAttrValue(attrs []html.Attribute, key string) string {
	for _, attr := range attrs {
		if strings.EqualFold(attr.Key, key) {
			return attr.Val
		}
	}
	return ""
}

func hasTemplateRelToken(attrs []html.Attribute, tokens ...string) bool {
	rel := strings.Fields(strings.ToLower(templateAttrValue(attrs, "rel")))
	for _, value := range rel {
		for _, token := range tokens {
			if value == token {
				return true
			}
		}
	}
	return false
}

func sanitizeTemplateAttributes(tag string, attrs []html.Attribute) []html.Attribute {
	imageData := []string{"image/"}
	mediaData := []string{"image/", "audio/", "video/"}
	kept := make([]html.Attribute, 0, len(attrs))
	for _, attr := range attrs {
		key := strings.ToLower(attr.Key)
		if strings.HasPrefix(key, "on") || key == "srcdoc" || key == "ping" || key == "manifest" || key == "formaction" || key == "referrerpolicy" || key == "nonce" {
			continue
		}
		switch key {
		case "srcset", "imagesrcset":
			attr.Val = sanitizeTemplateSrcset(attr.Val, imageData)
			if attr.Val == "" {
				continue
			}
		case "style":
			attr.Val = strings.TrimSpace(sanitizeTemplateCSS(attr.Val))
			if attr.Val == "" {
				continue
			}
		case "href", "xlink:href":
			if tag == "link" || tag == "image" || tag == "use" || tag == "feimage" {
				if unsafeTemplateSubresourceURL(attr.Val, imageData) {
					continue
				}
			} else if dangerousTemplateURL(attr.Val) {
				continue
			}
		case "src":
			allowed := mediaData
			if tag == "img" || tag == "input" {
				allowed = imageData
			} else if tag == "track" {
				allowed = []string{"text/vtt"}
			}
			if unsafeTemplateSubresourceURL(attr.Val, allowed) {
				continue
			}
		case "poster", "background", "lowsrc", "dynsrc":
			if unsafeTemplateSubresourceURL(attr.Val, imageData) {
				continue
			}
		case "data", "codebase", "archive", "classid", "code", "profile":
			if unsafeTemplateSubresourceURL(attr.Val, imageData) {
				continue
			}
		case "action":
			if dangerousTemplateURL(attr.Val) || unsafeTemplateSubresourceURL(attr.Val, nil) {
				continue
			}
		case "cite", "longdesc", "usemap":
			if dangerousTemplateURL(attr.Val) {
				continue
			}
		case "fill", "stroke", "clip-path", "mask", "filter", "marker", "marker-start", "marker-mid", "marker-end", "color-profile", "cursor", "shape-outside", "offset-path":
			if cssHasExternalResource(attr.Val) || cssHasDangerousLegacy(attr.Val) {
				continue
			}
		}
		kept = append(kept, attr)
	}
	return kept
}

func sanitizeTemplateNode(node *html.Node, nonce string) {
	for child := node.FirstChild; child != nil; {
		next := child.NextSibling
		if child.Type == html.ElementNode {
			tag := strings.ToLower(child.Data)
			if removedTemplateElements[tag] {
				node.RemoveChild(child)
				child = next
				continue
			}
			if tag == "meta" {
				name := strings.ToLower(strings.TrimSpace(templateAttrValue(child.Attr, "name")))
				property := strings.ToLower(strings.TrimSpace(templateAttrValue(child.Attr, "property")))
				itemprop := strings.ToLower(strings.TrimSpace(templateAttrValue(child.Attr, "itemprop")))
				equiv := strings.ToLower(strings.TrimSpace(templateAttrValue(child.Attr, "http-equiv")))
				metaKey := name + " " + property + " " + itemprop
				metaURL := (strings.Contains(metaKey, "image") || strings.Contains(metaKey, "video") || strings.Contains(metaKey, "audio") || strings.HasSuffix(strings.TrimSpace(metaKey), ":url") || strings.TrimSpace(metaKey) == "url") && unsafeTemplateSubresourceURL(templateAttrValue(child.Attr, "content"), []string{"image/"})
				if name == "referrer" || equiv == "refresh" || equiv == "content-security-policy" || equiv == "set-cookie" || metaURL {
					node.RemoveChild(child)
					child = next
					continue
				}
			}
			if tag == "link" {
				if hasTemplateRelToken(child.Attr, "preconnect", "dns-prefetch", "prefetch", "prerender") || unsafeTemplateSubresourceURL(templateAttrValue(child.Attr, "href"), []string{"image/"}) {
					node.RemoveChild(child)
					child = next
					continue
				}
			}
			if tag == "form" {
				wrapper := &html.Node{Type: html.ElementNode, Data: "div"}
				for child.FirstChild != nil {
					grandchild := child.FirstChild
					child.RemoveChild(grandchild)
					wrapper.AppendChild(grandchild)
				}
				sanitizeTemplateNode(wrapper, nonce)
				for wrapper.FirstChild != nil {
					grandchild := wrapper.FirstChild
					wrapper.RemoveChild(grandchild)
					node.InsertBefore(grandchild, child)
				}
				node.RemoveChild(child)
				child = next
				continue
			}
			child.Attr = sanitizeTemplateAttributes(tag, child.Attr)
			if tag == "style" {
				for textNode := child.FirstChild; textNode != nil; textNode = textNode.NextSibling {
					if textNode.Type == html.TextNode {
						textNode.Data = sanitizeTemplateCSS(textNode.Data)
					}
				}
				if nonce != "" {
					child.Attr = append(child.Attr, html.Attribute{Key: "nonce", Val: nonce})
				}
			}
		}
		sanitizeTemplateNode(child, nonce)
		child = next
	}
}

func SanitizeRenderedCustomTemplate(rendered string, nonce string) (string, error) {
	doc, err := html.Parse(strings.NewReader(rendered))
	if err != nil {
		return "", fmt.Errorf("parse rendered custom template: %w", err)
	}
	sanitizeTemplateNode(doc, nonce)
	var buf bytes.Buffer
	if err := html.Render(&buf, doc); err != nil {
		return "", fmt.Errorf("render sanitized custom template: %w", err)
	}
	out := buf.String()
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rendered)), "<!doctype") && !strings.HasPrefix(strings.ToLower(out), "<!doctype") {
		out = "<!doctype html>\n" + out
	}
	return out, nil
}
