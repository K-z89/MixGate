package subserver

import (
	"bytes"
	"fmt"
	"strings"

	"golang.org/x/net/html"
)

func NewTemplateNonce() string {
	return newNonce()
}

func CustomTemplateCSP(nonce string) string {
	return fmt.Sprintf("default-src 'self'; script-src 'none'; style-src 'self' 'nonce-%s' 'unsafe-inline' https:; img-src 'self' data: https:; font-src 'self' data: https:; connect-src 'self'; object-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", nonce)
}

func PreviewCustomTemplateCSP(nonce string) string {
	return fmt.Sprintf("default-src 'self'; script-src 'none'; style-src 'self' 'nonce-%s' 'unsafe-inline' https:; img-src 'self' data: https:; font-src 'self' data: https:; connect-src 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox", nonce)
}

func PreviewTemplateCSP(nonce string) string {
	return fmt.Sprintf("default-src 'self'; script-src 'self' 'nonce-%s'; style-src 'self' 'nonce-%s' 'unsafe-inline' https:; img-src 'self' data: https:; font-src 'self' data: https:; connect-src 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox allow-scripts", nonce, nonce)
}

var removedTemplateElements = map[string]bool{
	"script":   true,
	"iframe":   true,
	"object":   true,
	"embed":    true,
	"base":     true,
	"frame":    true,
	"frameset": true,
	"applet":   true,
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
				refresh := false
				for _, attr := range child.Attr {
					if strings.EqualFold(attr.Key, "http-equiv") && strings.EqualFold(strings.TrimSpace(attr.Val), "refresh") {
						refresh = true
					}
				}
				if refresh {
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
			kept := child.Attr[:0]
			for _, attr := range child.Attr {
				key := strings.ToLower(attr.Key)
				if strings.HasPrefix(key, "on") || key == "srcdoc" || key == "ping" || key == "manifest" || key == "formaction" {
					continue
				}
				if key == "nonce" {
					continue
				}
				switch key {
				case "href", "src", "action", "background", "poster", "data", "xlink:href", "cite", "longdesc", "usemap":
					if dangerousTemplateURL(attr.Val) {
						continue
					}
				case "style":
					lowerVal := strings.ToLower(attr.Val)
					if strings.Contains(lowerVal, "expression(") || strings.Contains(lowerVal, "javascript:") || strings.Contains(lowerVal, "-moz-binding") || strings.Contains(lowerVal, "vbscript:") {
						continue
					}
				}
				kept = append(kept, attr)
			}
			child.Attr = kept
			if tag == "style" && nonce != "" {
				child.Attr = append(child.Attr, html.Attribute{Key: "nonce", Val: nonce})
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
