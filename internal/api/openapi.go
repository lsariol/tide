package api

import (
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/lsariol/tide/internal/analytics"
)

// OpenAPI describes the API from the endpoint table and the Go response types, so it can't drift.
func OpenAPI(eps []endpoint) map[string]any {
	g := &schemaGen{defs: map[string]any{}}
	paths := map[string]any{}
	errRef := g.ref(reflect.TypeOf(ErrorBody{}))
	errorResp := func(desc string) map[string]any {
		return map[string]any{"description": desc, "content": map[string]any{"application/json": map[string]any{"schema": errRef}}}
	}
	paths["/healthz"] = map[string]any{"get": map[string]any{"summary": "Liveness, without a token", "security": []any{},
		"responses": map[string]any{"200": jsonResp("alive", g.ref(reflect.TypeOf(Health{})))}}}
	paths["/readyz"] = map[string]any{"get": map[string]any{"summary": "Database, schema and read readiness, without a token; sources don't affect it", "security": []any{},
		"responses": map[string]any{"200": jsonResp("ready", g.ref(reflect.TypeOf(Readiness{}))), "503": jsonResp("not ready", g.ref(reflect.TypeOf(Readiness{})))}}}
	for _, ep := range eps {
		var params []any
		for _, p := range ep.Params {
			params = append(params, map[string]any{"name": p, "in": "query", "required": false, "schema": paramSchema(p), "description": paramDoc[p]})
		}
		for _, m := range regexp.MustCompile(`\{(\w+)\}`).FindAllStringSubmatch(ep.Path, -1) {
			params = append(params, map[string]any{"name": m[1], "in": "path", "required": true, "schema": map[string]any{"type": "string"}})
		}
		var body any
		if ep.Path == "/v1/openapi.json" {
			body = map[string]any{"type": "object"}
		} else {
			env := g.envelope(reflect.TypeOf(ep.Response))
			body = env
		}
		op := map[string]any{
			"summary":    ep.Summary,
			"parameters": params,
			"responses": map[string]any{
				"200": jsonResp("OK; Cache-Control: no-store", body),
				"400": errorResp("invalid_parameter, unknown_parameter, invalid_range or invalid_cursor"),
				"401": errorResp("unauthorized: no token, or not a consumer's"),
				"403": errorResp("forbidden: the consumer lacks the scope"),
				"404": errorResp("not_found"),
				"429": errorResp("rate_limited: too many queries at once; Retry-After: 1"),
				"503": errorResp("unavailable or timeout: the database couldn't answer"),
			},
		}
		if ep.Scope != "" {
			op["x-scope"] = string(ep.Scope)
		}
		if ep.Range > 0 {
			op["x-default-range"] = ep.Range.String()
		}
		paths[ep.Path] = map[string]any{"get": op}
	}
	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{"title": "Tide API", "version": "2",
			"description": "Private, read-only analytics on the spark network. Ranges are half-open UTC [from, to). Null means unknown; zero means observed as none. Visitors are client addresses per 90-day window, not people. Requests count every client; page views, visitors and sessions count browser-like traffic, whose client doesn't declare automation. Edge figures are Cloudflare's sampled estimates, never added to origin counts."},
		"servers":    []any{map[string]any{"url": "http://tide:4040"}},
		"security":   []any{map[string]any{"bearer": []any{}}},
		"paths":      paths,
		"components": map[string]any{"schemas": g.defs, "securitySchemes": map[string]any{"bearer": map[string]any{"type": "http", "scheme": "bearer"}}},
	}
}

var paramDoc = map[string]string{
	"from": "RFC 3339 start, inclusive; defaults to to minus the endpoint's default range", "to": "RFC 3339 end, exclusive; defaults to now",
	"project": "stable project ID or alias", "service": "compose service", "host": "host name; /v1/hosts takes up to 100, separated by commas", "source": "blackbox, cloudflare_access or cloudflare_security",
	"event": "canonical event name", "action": "canonical action", "limit": "1 to 500, default 100", "cursor": "next_cursor from the previous page",
	"order": "asc or desc, default desc", "bucket": "hour (ranges up to 31 days), day or month", "kind": "http, auth, security or custom",
	"visitor": "visitor ID", "session": "session ID",
	"traffic":      "traffic class: browser, automated, other or unknown",
	"agent":        "agent ID from /v1/catalog",
	"category":     "agent category from /v1/catalog, or ai for ai_crawler, ai_search and ai_assistant",
	"verification": "verified, failed or unverified: what the agent's address said about its declared identity",
}

func paramSchema(p string) map[string]any {
	switch p {
	case "from", "to":
		return map[string]any{"type": "string", "format": "date-time"}
	case "limit":
		return map[string]any{"type": "integer", "minimum": 1, "maximum": MaxLimit}
	case "order":
		return map[string]any{"type": "string", "enum": []string{"asc", "desc"}}
	case "bucket":
		return map[string]any{"type": "string", "enum": []string{"hour", "day", "month"}}
	case "kind":
		return map[string]any{"type": "string", "enum": []string{"http", "auth", "security", "custom"}}
	case "traffic":
		return map[string]any{"type": "string", "enum": trafficValues}
	case "category":
		return map[string]any{"type": "string", "enum": categoryValues}
	case "verification":
		return map[string]any{"type": "string", "enum": []string{"verified", "failed", "unverified"}}
	}
	return map[string]any{"type": "string"}
}

func jsonResp(desc string, schema any) map[string]any {
	return map[string]any{"description": desc, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
}

type schemaGen struct{ defs map[string]any }

var timeType = reflect.TypeOf(time.Time{})

// envelope is the Envelope schema with its data typed.
func (g *schemaGen) envelope(data reflect.Type) map[string]any {
	return map[string]any{"type": "object", "required": []string{"schema_version", "data", "range", "coverage", "generated_at"},
		"properties": map[string]any{
			"schema_version": map[string]any{"type": "integer", "const": analytics.SchemaVersion},
			"data":           g.schema(data),
			"range":          map[string]any{"oneOf": []any{g.ref(reflect.TypeOf(analytics.Range{})), map[string]any{"type": "null"}}},
			"coverage":       g.ref(reflect.TypeOf(analytics.Coverage{})),
			"generated_at":   map[string]any{"type": "string", "format": "date-time"},
		}}
}

func name(t reflect.Type) string {
	n := t.Name()
	if i := strings.Index(n, "["); i >= 0 {
		inner := n[i+1 : len(n)-1]
		inner = inner[strings.LastIndex(inner, ".")+1:]
		n = n[:i] + "Of" + inner
	}
	return n
}

func (g *schemaGen) ref(t reflect.Type) map[string]any {
	n := name(t)
	if _, ok := g.defs[n]; !ok {
		g.defs[n] = nil
		g.defs[n] = g.object(t)
	}
	return map[string]any{"$ref": "#/components/schemas/" + n}
}

func (g *schemaGen) schema(t reflect.Type) map[string]any {
	switch {
	case t == nil:
		return map[string]any{}
	case t == timeType:
		return map[string]any{"type": "string", "format": "date-time"}
	}
	switch t.Kind() {
	case reflect.Pointer:
		inner := g.schema(t.Elem())
		return map[string]any{"oneOf": []any{inner, map[string]any{"type": "null"}}}
	case reflect.Struct:
		if t.Name() == "" {
			return g.object(t)
		}
		return g.ref(t)
	case reflect.Slice, reflect.Array:
		return map[string]any{"type": "array", "items": g.schema(t.Elem())}
	case reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": g.schema(t.Elem())}
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}
	}
	return map[string]any{}
}

func (g *schemaGen) object(t reflect.Type) map[string]any {
	props := map[string]any{}
	var required []string
	g.fields(t, props, &required)
	return map[string]any{"type": "object", "properties": props, "required": required}
}

func (g *schemaGen) fields(t reflect.Type, props map[string]any, required *[]string) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		n, opts, _ := strings.Cut(tag, ",")
		if f.Anonymous && n == "" {
			g.fields(f.Type, props, required)
			continue
		}
		if n == "" {
			n = f.Name
		}
		props[n] = g.schema(f.Type)
		// enum:"a|b" lists a string field's values, so consumers can switch on them.
		if values := f.Tag.Get("enum"); values != "" {
			target := props[n].(map[string]any)
			if f.Type.Kind() == reflect.Pointer {
				target = target["oneOf"].([]any)[0].(map[string]any)
			}
			target["enum"] = strings.Split(values, "|")
		}
		if !strings.Contains(opts, "omitempty") {
			*required = append(*required, n)
		}
	}
}
