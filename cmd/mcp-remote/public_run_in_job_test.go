package main

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// run_in_job is listed on the public pages apart from the tools every
// session gets, and each mention says the two things a reader must not
// miss: it is off by default, and an organization owner has to turn it on.
func TestPublicPagesListRunInJobAsOffByDefault(t *testing.T) {
	mux := newPublicTestMux()
	for path, mention := range map[string]*regexp.Regexp{
		"/":         regexp.MustCompile(`<p>[^<]*<code>run_in_job</code>[^\n]*</p>`),
		"/llms.txt": regexp.MustCompile(`(?m)^Off by default[^\n]*\n\n- run_in_job: [^\n]*$`),
	} {
		rec := get(t, mux, http.MethodGet, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d", path, rec.Code)
		}
		body := rec.Body.String()
		if n := strings.Count(body, "run_in_job"); n != 1 {
			t.Errorf("GET %s mentions run_in_job %d times, want once", path, n)
		}
		text := mention.FindString(body)
		if text == "" {
			t.Fatalf("GET %s does not list run_in_job", path)
		}
		for _, want := range []string{"Off by default", "organization owner has to turn it on", "OAuth sign-in", "API token cannot use it", "write access to the repository"} {
			if !strings.Contains(text, want) {
				t.Errorf("GET %s: the run_in_job entry does not say %q: %s", path, want, text)
			}
		}
		if strings.ContainsRune(text, rune(0x2014)) {
			t.Errorf("GET %s: the run_in_job entry has an em dash", path)
		}
	}
	// It is not in the list of tools every session gets.
	body := get(t, mux, http.MethodGet, "/").Body.String()
	if list := body[strings.Index(body, `<ul class="tools">`):]; strings.Contains(list[:strings.Index(list, "</ul>")], "run_in_job") {
		t.Error("the landing page lists run_in_job among the default tools")
	}
}
