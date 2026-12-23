package scanning

import (
	"os"
	"os/exec"
	"strings"

	"github.com/hahwul/dalfox/v2/internal/printing"
	"github.com/hahwul/dalfox/v2/pkg/model"
)

// foundActionVars pairs each placeholder with the environment variable that
// carries its value.
var foundActionVars = []struct{ placeholder, env string }{
	{"@@query@@", "DALFOX_QUERY"},
	{"@@target@@", "DALFOX_TARGET"},
	{"@@type@@", "DALFOX_TYPE"},
}

// expandFoundAction turns each placeholder into a quoted reference to its
// environment variable. A scanned URL can hold any shell syntax, and this way
// the shell never parses it. Surrounding quotes are closed and reopened, so a
// placeholder works bare, in '...' and in "...". If the quote tracking is wrong
// for some command, the output looks odd but the value still does not run.
func expandFoundAction(action string) string {
	var out strings.Builder
	quote := ""
next:
	for i := 0; i < len(action); {
		for _, v := range foundActionVars {
			if strings.HasPrefix(action[i:], v.placeholder) {
				out.WriteString(quote + `"$` + v.env + `"` + quote)
				i += len(v.placeholder)
				continue next
			}
		}
		n := 1
		switch c := action[i : i+1]; {
		case c == `\` && quote != "'" && i+1 < len(action):
			n = 2
		case c == quote:
			quote = ""
		case quote == "" && (c == `"` || c == "'"):
			quote = c
		}
		out.WriteString(action[i : i+n])
		i += n
	}
	return out.String()
}

// foundAction is after command function.
func foundAction(options model.Options, target, query, ptype string) {
	cmd := exec.Command(options.FoundActionShell, "-c", expandFoundAction(options.FoundAction))
	cmd.Env = append(os.Environ(),
		"DALFOX_QUERY="+query,
		"DALFOX_TARGET="+target,
		"DALFOX_TYPE="+ptype,
	)
	err := cmd.Run()
	if err != nil {
		printing.DalLog("ERROR", "execution error from found-action", options)
	}
}
