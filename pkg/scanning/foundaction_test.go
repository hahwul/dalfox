package scanning

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/hahwul/dalfox/v2/pkg/model"
)

func Test_foundAction(t *testing.T) {
	type args struct {
		options model.Options
		target  string
		query   string
		ptype   string
	}
	tests := []struct {
		name string
		args args
	}{
		{
			name: "Basic command substitution",
			args: args{
				options: model.Options{
					FoundAction:      "echo '@@target@@ @@query@@ @@type@@'",
					FoundActionShell: "sh",
				},
				target: "https://example.com",
				query:  "xss",
				ptype:  "reflected",
			},
		},
		{
			name: "Empty command",
			args: args{
				options: model.Options{
					FoundAction:      "",
					FoundActionShell: "sh",
				},
				target: "https://example.com",
				query:  "xss",
				ptype:  "stored",
			},
		},
		{
			name: "Multiple replacements of same variable",
			args: args{
				options: model.Options{
					FoundAction:      "echo '@@target@@ @@target@@ @@query@@ @@type@@'",
					FoundActionShell: "sh",
				},
				target: "https://example.com",
				query:  "xss",
				ptype:  "dom",
			},
		},
		{
			name: "Custom shell",
			args: args{
				options: model.Options{
					FoundAction:      "echo $0",
					FoundActionShell: "bash",
				},
				target: "https://example.com",
				query:  "xss",
				ptype:  "reflected",
			},
		},
		{
			name: "No variables in command",
			args: args{
				options: model.Options{
					FoundAction:      "echo 'test'",
					FoundActionShell: "sh",
				},
				target: "https://example.com",
				query:  "xss",
				ptype:  "stored",
			},
		},
	}

	// This is primarily a smoke test to ensure the function doesn't panic or error out
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// We can only test that the function executes without panicking
			// since it doesn't return any values and executes shell commands
			foundAction(tt.args.options, tt.args.target, tt.args.query, tt.args.ptype)
		})
	}
}

// A scanned URL can hold any shell syntax. It must reach the command unchanged,
// and never run, wherever the placeholder sits.
func Test_foundActionKeepsHostileURLLiteral(t *testing.T) {
	const query = "http://h/$(echo ran)/'$(echo ran)'/\"`echo ran`\"\\;echo ran #@@target@@?a=1&b=*  c"
	const target = "http://h/'\";echo ran"

	tests := []struct{ name, action, want string }{
		{"bare", `printf '%s|' @@query@@ @@type@@ > "$OUT"`, query + "|VULN|"},
		{"single quotes", `printf '%s|' '@@query@@' > "$OUT"`, query + "|"},
		{"double quotes", `printf '%s|' "@@query@@" > "$OUT"`, query + "|"},
		{"inside single quoted text", `printf '%s|' 'at "@@target@@": @@query@@.' > "$OUT"`, `at "` + target + `": ` + query + ".|"},
		{"inside double quoted text", `printf '%s|' "it's {\"text\":\"@@query@@\"}" > "$OUT"`, `it's {"text":"` + query + `"}|`},
		{"escaped quote before it", `printf '%s|' \"@@query@@\' > "$OUT"`, `"` + query + `'|`},
		{"from the environment", `printf '%s|' "$DALFOX_QUERY" "$DALFOX_TARGET" "$DALFOX_TYPE" > "$OUT"`, query + "|" + target + "|VULN|"},
	}
	for _, shell := range []string{"sh", "bash", "zsh", "fish"} {
		if _, err := exec.LookPath(shell); err != nil {
			continue
		}
		for _, tt := range tests {
			t.Run(shell+"/"+tt.name, func(t *testing.T) {
				out := filepath.Join(t.TempDir(), "out")
				t.Setenv("OUT", out)
				foundAction(model.Options{FoundAction: tt.action, FoundActionShell: shell}, target, query, "VULN")
				got, err := os.ReadFile(out)
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != tt.want {
					t.Errorf("%s\n got %q\nwant %q", expandFoundAction(tt.action), got, tt.want)
				}
			})
		}
	}
}
