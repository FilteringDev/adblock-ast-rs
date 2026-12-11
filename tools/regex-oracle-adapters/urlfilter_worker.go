package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/AdguardTeam/urlfilter/rules"
)

type request struct {
	Version  int            `json:"v"`
	ID       string         `json:"id"`
	Adapter  string         `json:"adapter"`
	Stage    string         `json:"stage"`
	Context  string         `json:"context"`
	Input    string         `json:"input"`
	Subjects []string       `json:"subjects"`
	Options  map[string]any `json:"options"`
}

type response struct {
	Version     int            `json:"v"`
	ID          string         `json:"id"`
	Observation map[string]any `json:"observation"`
}

func requestType(options map[string]any) rules.RequestType {
	value, _ := options["request_type"].(string)
	switch strings.ToLower(value) {
	case "document":
		return rules.TypeDocument
	case "subdocument":
		return rules.TypeSubdocument
	case "script":
		return rules.TypeScript
	case "stylesheet":
		return rules.TypeStylesheet
	case "image":
		return rules.TypeImage
	case "xmlhttprequest":
		return rules.TypeXmlhttprequest
	default:
		return rules.TypeOther
	}
}

func observe(req request) map[string]any {
	rule, err := rules.NewNetworkRule(req.Input, 1)
	if req.Stage == "recognize" {
		if err != nil {
			return map[string]any{
				"accepted": false,
				"reason":   "parse-rejected",
			}
		}
		return map[string]any{"accepted": true}
	}
	if req.Stage == "compile" {
		return map[string]any{
			"accepted": false,
			"reason":   "lazy-compile",
		}
	}
	if req.Stage == "translate" {
		return map[string]any{
			"accepted": false,
			"reason":   "engine-only",
		}
	}
	if req.Stage != "match" {
		panic("unsupported stage")
	}
	matches := make([]bool, len(req.Subjects))
	if err == nil {
		for i, subject := range req.Subjects {
			sourceURL, _ := req.Options["source_url"].(string)
			requestURL := subject
			if req.Context != "network-pattern" {
				requestURL, _ = req.Options["request_url"].(string)
			}
			filterRequest := rules.NewRequest(
				requestURL,
				sourceURL,
				requestType(req.Options),
			)
			matches[i] = rule.Match(filterRequest)
		}
	}
	return map[string]any{"matches": matches}
}

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 128*1024)
	encoder := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var req request
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			panic(err)
		}
		if req.Version != 1 || req.Adapter != "urlfilter" || req.ID == "" {
			panic("invalid adapter request envelope")
		}
		if err := encoder.Encode(response{
			Version:     1,
			ID:          req.ID,
			Observation: observe(req),
		}); err != nil {
			panic(err)
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
