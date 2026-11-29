package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const testToken = "s3cret"

// sandboxTransport sends requests the way they arrive from the sandbox:
// through a proxy that keeps the Host the sandbox dialed.
type sandboxTransport struct{ token string }

func (s sandboxTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Host = "host.docker.internal:1234"
	r.Header.Set("Authorization", "Bearer "+s.token)
	return http.DefaultTransport.RoundTrip(r)
}

func structured[T any](t *testing.T, res *mcp.CallToolResult) T {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool error: %s", toolText(res))
	}
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func toolText(res *mcp.CallToolResult) string {
	var parts []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			parts = append(parts, tc.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func TestServerOverHTTP(t *testing.T) {
	root := t.TempDir()
	writeScript(t, root+"/bin/hello", `echo "hello $*"`)
	mkdirs(t, root+"/proj", root+"/elsewhere")
	policyFile := root + "/policy.yaml"
	policy := `
path: [%q, /usr/bin, /bin]
env:
  SECRET_VALUE: hunter2
rules:
  - name: proj
    dirs: [%q]
    programs: [hello]
`
	writeFile(t, policyFile, fmt.Sprintf(policy, root+"/bin", root+"/proj"), 0o644)

	srv := httptest.NewServer(newHTTPHandler(newServer(policyFile, 1<<16, slog.New(slog.DiscardHandler)), testToken))
	t.Cleanup(srv.Close)
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "v0"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:   srv.URL,
		HTTPClient: &http.Client{Transport: sandboxTransport{testToken}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })

	callRun := func(t *testing.T, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "run", Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	t.Run("lists run and policy", func(t *testing.T) {
		res, err := session.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, tool := range res.Tools {
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{"policy", "run"}) {
			t.Fatalf("tools %v, want [policy run]", names)
		}
	})

	t.Run("run allowed", func(t *testing.T) {
		res := structured[Result](t, callRun(t, map[string]any{"program": "hello", "args": []string{"world"}, "dir": root + "/proj"}))
		if res.ExitCode != 0 || res.Output != "hello world\n" || res.Rule != "proj" {
			t.Fatalf("got %+v", res)
		}
	})

	t.Run("run denied", func(t *testing.T) {
		res := callRun(t, map[string]any{"program": "hello", "dir": root + "/elsewhere"})
		if !res.IsError || !strings.Contains(toolText(res), "no rule covers") {
			t.Fatalf("got error %v with %q, want a denial", res.IsError, toolText(res))
		}
	})

	t.Run("policy shows env names but not values", func(t *testing.T) {
		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "policy"})
		if err != nil {
			t.Fatal(err)
		}
		view := structured[policyView](t, res)
		if len(view.Rules) != 1 || view.Rules[0].Name != "proj" || !slices.Equal(view.Rules[0].Programs, []string{"hello"}) {
			t.Fatalf("rules %+v", view.Rules)
		}
		if !slices.Equal(view.Env, []string{"SECRET_VALUE"}) {
			t.Fatalf("env %v, want [SECRET_VALUE]", view.Env)
		}
		if raw, _ := json.Marshal(res); strings.Contains(string(raw)+toolText(res), "hunter2") {
			t.Fatal("policy result leaks an env value")
		}
	})

	t.Run("policy edits apply to the next call", func(t *testing.T) {
		writeFile(t, policyFile, fmt.Sprintf(policy, root+"/bin", root+"/elsewhere"), 0o644)
		if res := callRun(t, map[string]any{"program": "hello", "dir": root + "/elsewhere"}); res.IsError {
			t.Fatalf("denied after the policy allowed it: %s", toolText(res))
		}

		writeFile(t, policyFile, "rules: [", 0o644)
		if res := callRun(t, map[string]any{"program": "hello", "dir": root + "/elsewhere"}); !res.IsError {
			t.Fatal("an unreadable policy did not fail the call")
		}
	})
}

func TestHTTPRequiresToken(t *testing.T) {
	srv := httptest.NewServer(newHTTPHandler(mcp.NewServer(&mcp.Implementation{Name: "test"}, nil), testToken))
	t.Cleanup(srv.Close)

	for name, header := range map[string]string{"no token": "", "wrong token": "Bearer nope"} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			if header != "" {
				req.Header.Set("Authorization", header)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != "Bearer" {
				t.Fatalf("got %s with WWW-Authenticate %q", resp.Status, resp.Header.Get("WWW-Authenticate"))
			}
		})
	}
}
