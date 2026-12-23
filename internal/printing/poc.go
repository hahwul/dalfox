package printing

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"strings"

	"github.com/hahwul/dalfox/v2/pkg/model"
)

// LogPoC logs the PoC details and adds request/response data if configured.
func LogPoC(poc *model.PoC, resbody string, req *http.Request, options model.Options, show bool, level string, message string) {
	DalLog(level, message, options)
	DalLog("CODE", poc.Evidence, options)
	if options.OutputRequest {
		reqDump, err := httputil.DumpRequestOut(req, true)
		if err == nil {
			poc.RawHTTPRequest = string(reqDump)
			DalLog("CODE", "\n"+string(reqDump), options)
		}
	}
	if options.OutputResponse {
		poc.RawHTTPResponse = resbody
		DalLog("CODE", string(resbody), options)
	}
	if show {
		if options.Format == "json" {
			pocj, _ := json.Marshal(poc)
			DalLog("PRINT", string(pocj)+",", options)
		} else if options.Format == "jsonl" {
			pocj, _ := json.Marshal(poc)
			DalLog("PRINT", string(pocj), options)
		} else {
			pocs := "[" + poc.Type + "][" + poc.Method + "][" + poc.InjectType + "] " + poc.Data
			DalLog("PRINT", pocs, options)
		}
	}
}

// shellQuote writes s as one shell argument. The URL and the body can hold text
// chosen by the scanned site, and single quotes turn off every expansion. A
// backslash goes outside them, because fish reads it as an escape inside.
func shellQuote(s string) string {
	return "'" + strings.NewReplacer("'", `'\''`, `\`, `'\\'`).Replace(s) + "'"
}

// curlCommand starts a curl PoC. -g keeps curl from expanding {} and [] in the
// URL into several requests.
func curlCommand(url string) string {
	if strings.ContainsAny(url, "{}[]") {
		return "curl -g -i -k"
	}
	return "curl -i -k"
}

// MakePoC is making poc codes
func MakePoC(poc string, req *http.Request, options model.Options) string {
	if options.PoCType == "http-request" {
		requestDump, err := httputil.DumpRequestOut(req, true)
		if err == nil {
			return "HTTP RAW REQUEST\n" + string(requestDump)
		}
	}

	if req.Body != nil {
		body, err := req.GetBody()
		if err == nil {
			reqBody, err := io.ReadAll(body)
			if err == nil {
				if string(reqBody) != "" {
					switch options.PoCType {
					case "curl":
						// --data-raw, because -d reads a file when the body starts with "@".
						return curlCommand(poc) + " -X " + shellQuote(req.Method) + " " + shellQuote(poc) + " --data-raw " + shellQuote(string(reqBody))
					case "httpie":
						// The body goes through stdin: as an argument, httpie would
						// read a field name that starts with "-" as an option.
						contentType := req.Header.Get("Content-Type")
						if contentType == "" {
							contentType = "application/x-www-form-urlencoded"
						}
						return "printf '%s' " + shellQuote(string(reqBody)) + " | http " + shellQuote(req.Method) + " " + shellQuote(poc) + " " + shellQuote("Content-Type:"+contentType) + " --verify=false"
					default:
						return poc + " -d " + string(reqBody)
					}
				}
			}
		}
	} else {
		switch options.PoCType {
		case "curl":
			return curlCommand(poc) + " " + shellQuote(poc)
		case "httpie":
			return "http " + shellQuote(poc) + " --verify=false"
		default:
			return poc
		}
	}
	return poc
}
