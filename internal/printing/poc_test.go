package printing

import (
	"io"
	"io/ioutil"
	"net/http"
	"os/exec"
	"strings"
	"testing"

	"github.com/hahwul/dalfox/v2/pkg/model"
)

func TestMakePoC(t *testing.T) {
	type args struct {
		poc     string
		req     *http.Request
		options model.Options
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "HTTP RAW REQUEST",
			args: args{
				poc: "http://example.com",
				req: func() *http.Request {
					req, _ := http.NewRequest(http.MethodGet, "http://example.com", nil)
					return req
				}(),
				options: model.Options{
					PoCType: "http-request",
				},
			},
			want: "HTTP RAW REQUEST\nGET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Go-http-client/1.1\r\nAccept-Encoding: gzip\r\n\r\n",
		},
		{
			name: "curl with body",
			args: args{
				poc: "http://example.com",
				req: func() *http.Request {
					body := ioutil.NopCloser(strings.NewReader("test body"))
					req, _ := http.NewRequest(http.MethodPost, "http://example.com", body)
					req.GetBody = func() (io.ReadCloser, error) {
						return ioutil.NopCloser(strings.NewReader("test body")), nil
					}
					return req
				}(),
				options: model.Options{
					PoCType: "curl",
				},
			},
			want: "curl -i -k -X 'POST' 'http://example.com' --data-raw 'test body'",
		},
		{
			name: "httpie with body",
			args: args{
				poc: "http://example.com",
				req: func() *http.Request {
					body := ioutil.NopCloser(strings.NewReader("test body"))
					req, _ := http.NewRequest(http.MethodPost, "http://example.com", body)
					req.GetBody = func() (io.ReadCloser, error) {
						return ioutil.NopCloser(strings.NewReader("test body")), nil
					}
					return req
				}(),
				options: model.Options{
					PoCType: "httpie",
				},
			},
			want: "printf '%s' 'test body' | http 'POST' 'http://example.com' 'Content-Type:application/x-www-form-urlencoded' --verify=false",
		},
		{
			name: "curl without body",
			args: args{
				poc: "http://example.com",
				req: func() *http.Request {
					req, _ := http.NewRequest(http.MethodGet, "http://example.com", nil)
					return req
				}(),
				options: model.Options{
					PoCType: "curl",
				},
			},
			want: "curl -i -k 'http://example.com'",
		},
		{
			name: "httpie without body",
			args: args{
				poc: "http://example.com",
				req: func() *http.Request {
					req, _ := http.NewRequest(http.MethodGet, "http://example.com", nil)
					return req
				}(),
				options: model.Options{
					PoCType: "httpie",
				},
			},
			want: "http 'http://example.com' --verify=false",
		},
		{
			name: "default without body",
			args: args{
				poc: "http://example.com",
				req: func() *http.Request {
					req, _ := http.NewRequest(http.MethodGet, "http://example.com", nil)
					return req
				}(),
				options: model.Options{
					PoCType: "default",
				},
			},
			want: "http://example.com",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := MakePoC(tt.args.poc, tt.args.req, tt.args.options); got != tt.want {
				t.Errorf("MakePoC() = %v, want %v", got, tt.want)
			}
		})
	}
}

// The scanned site can choose parts of the URL and the body. Let a real shell
// split the command and check that each of them stays one literal argument.
func TestMakePoCKeepsHostileTextLiteral(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("needs a POSIX shell")
	}
	// Stand-ins that print what they were given, one item per line.
	const stubs = `show() { for a in "$@"; do printf '<%s>\n' "$a"; done; }
curl() { show "$@"; }
http() { show "$@"; if [ "$1" = POST ]; then printf '<stdin:%s>\n' "$(cat)"; fi; }
`
	const target = "http://h/$(echo${IFS}ran)/`echo ran`/a'b\\c;echo ran?a=1&b=[1-3]"
	const body = "-oout=$(echo ran)&q=`echo ran`'\\\"!;x"
	const form = "Content-Type:application/x-www-form-urlencoded"

	tests := []struct {
		name, pocType, body string
		want                []string
	}{
		{"curl", "curl", "", []string{"-g", "-i", "-k", target}},
		{"curl with body", "curl", body, []string{"-g", "-i", "-k", "-X", "POST", target, "--data-raw", body}},
		{"httpie", "httpie", "", []string{target, "--verify=false"}},
		{"httpie with body", "httpie", body, []string{"POST", target, form, "--verify=false", "stdin:" + body}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodGet, "http://h/", nil)
			if tt.body != "" {
				req, _ = http.NewRequest(http.MethodPost, "http://h/", strings.NewReader(tt.body))
			}
			command := MakePoC(target, req, model.Options{PoCType: tt.pocType})
			out, err := exec.Command(sh, "-c", stubs+command).CombinedOutput()
			if err != nil {
				t.Fatalf("%s: %v\n%s", command, err, out)
			}
			want := "<" + strings.Join(tt.want, ">\n<") + ">\n"
			if string(out) != want {
				t.Errorf("%s\n got %q\nwant %q", command, out, want)
			}
		})
	}
}
