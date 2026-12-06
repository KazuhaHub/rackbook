package accountview

import (
	"os"
	"regexp"
	"testing"
)

// Every code the sources answer with is listed in codes.go, so that the console has words for it (scripts/check-i18n.mts checks the words).
func TestEveryAnsweredCodeIsListed(t *testing.T) {
	listed := map[string]bool{}
	src, err := os.ReadFile("codes.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`= "([a-z_]+)"`).FindAllStringSubmatch(string(src), -1) {
		listed[m[1]] = true
	}
	// where a code is written: apiErr(status, "code", ...), Code: "code", r.Code = "code", the status table of resultFail, writeError(w, status, "code", ...)
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`apiErr\(http\.\w+, "([a-z_]+)"`),
		regexp.MustCompile(`\bCode: +"([a-z_]+)"`),
		regexp.MustCompile(`\.Code = "([a-z_]+)"`),
		regexp.MustCompile(`writeError\(w, http\.\w+, "([a-z_]+)"`),
		regexp.MustCompile(`"([a-z_]+)": +http\.Status\w+`),
	}
	files := []string{"../localauth/console.go", "../localauth/admin.go", "../api/accounts_console.go"}
	// codes the other layers of the same endpoints answer with, or that are not about accounts
	// (the codes of the CAPTCHA secret commands, which are the command line's)
	other := map[string]bool{"set_by_deployment": true, "bad_provider": true, "provider_needed": true, "bad_secret": true, "no_secrets": true, "not_found": true}
	seen := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, re := range patterns {
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				seen++
				if c := m[1]; !listed[c] && !other[c] {
					t.Errorf("%s answers with the code %q, which codes.go does not list", f, c)
				}
			}
		}
	}
	if seen < 30 {
		t.Fatalf("only %d code sites were found: the patterns of this test no longer match the sources", seen)
	}
	if len(listed) < 30 {
		t.Fatalf("%d codes listed", len(listed))
	}
}
