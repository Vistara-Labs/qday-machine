// Package discover finds the network endpoints a project depends on by
// reading its manifests, lockfiles, Dockerfiles and git remotes. It reads no
// secrets files (.env and friends) and makes no network calls.
package discover

import (
	"bufio"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Vistara-Labs/qday-machine/internal/scan"
)

// MaxDepth bounds the directory walk below the project root.
const MaxDepth = 4

const maxFileBytes = 8 << 20

var skipDirs = map[string]bool{
	"node_modules": true, "vendor": true, ".git": true, "dist": true, "build": true,
	"target": true, ".venv": true, "venv": true, "env": true, "__pycache__": true,
	".next": true, ".terraform": true, ".tox": true, ".cache": true, "Pods": true,
}

// Ecosystem defaults: a manifest means the package manager will talk to its
// registry.
var ecosystem = map[string][]string{
	"package.json":             {"registry.npmjs.org"},
	"requirements.txt":         {"pypi.org", "files.pythonhosted.org"},
	"pyproject.toml":           {"pypi.org", "files.pythonhosted.org"},
	"Pipfile":                  {"pypi.org", "files.pythonhosted.org"},
	"setup.py":                 {"pypi.org", "files.pythonhosted.org"},
	"go.mod":                   {"proxy.golang.org", "sum.golang.org"},
	"Cargo.toml":               {"index.crates.io", "static.crates.io"},
	"Gemfile":                  {"rubygems.org"},
	"pom.xml":                  {"repo.maven.apache.org"},
	"build.gradle":             {"repo.maven.apache.org", "plugins.gradle.org"},
	"build.gradle.kts":         {"repo.maven.apache.org", "plugins.gradle.org"},
	"composer.json":            {"repo.packagist.org"},
	"mix.exs":                  {"hex.pm"},
	"pubspec.yaml":             {"pub.dev"},
	"Package.swift":            {"github.com"},
	"packages.config":          {"api.nuget.org"},
	"Directory.Packages.props": {"api.nuget.org"},
}

// Files whose https:// URLs name registries or download hosts.
var urlFiles = map[string]bool{
	"package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true, "npm-shrinkwrap.json": true,
	".npmrc": true, ".yarnrc": true, ".yarnrc.yml": true, "bun.lock": true,
	"poetry.lock": true, "Pipfile.lock": true, "uv.lock": true, "pip.conf": true,
	"requirements.txt": true, "Cargo.lock": true, "Gemfile.lock": true, ".terraform.lock.hcl": true,
	"go.mod": true, "settings.gradle": true, "settings.gradle.kts": true,
}

// SDK packages and the API host they call by default. Only exact public
// defaults; per-tenant hosts (e.g. <project>.supabase.co) are not guessed.
var sdkNPM = map[string]string{
	"stripe": "api.stripe.com", "openai": "api.openai.com", "@anthropic-ai/sdk": "api.anthropic.com",
	"twilio": "api.twilio.com", "@sendgrid/mail": "api.sendgrid.com", "resend": "api.resend.com",
	"posthog-node": "us.i.posthog.com", "posthog-js": "us.i.posthog.com", "mixpanel": "api.mixpanel.com",
	"@segment/analytics-node": "api.segment.io", "@slack/web-api": "slack.com", "@linear/sdk": "api.linear.app",
	"@notionhq/client": "api.notion.com", "@google/generative-ai": "generativelanguage.googleapis.com",
	"@google/genai": "generativelanguage.googleapis.com", "groq-sdk": "api.groq.com",
	"@mistralai/mistralai": "api.mistral.ai", "cohere-ai": "api.cohere.ai", "replicate": "api.replicate.com",
	"plaid": "production.plaid.com", "aws-sdk": "sts.amazonaws.com", "@vercel/sdk": "api.vercel.com",
	"@launchdarkly/node-server-sdk": "app.launchdarkly.com", "@datadog/datadog-api-client": "api.datadoghq.com",
	"@huggingface/inference": "huggingface.co", "@paddle/paddle-node-sdk": "api.paddle.com",
	"postmark": "api.postmarkapp.com", "mailgun.js": "api.mailgun.net", "@hubspot/api-client": "api.hubapi.com",
	"intercom-client": "api.intercom.io", "dropbox": "api.dropboxapi.com", "@figma/rest-api-spec": "api.figma.com",
}

var sdkNPMPrefix = map[string]string{
	"@sentry/": "sentry.io", "@aws-sdk/": "sts.amazonaws.com", "@clerk/": "api.clerk.com",
	"@octokit/": "api.github.com", "@paypal/": "api.paypal.com", "@workos-inc/": "api.workos.com",
}

var sdkPy = map[string]string{
	"stripe": "api.stripe.com", "openai": "api.openai.com", "anthropic": "api.anthropic.com",
	"twilio": "api.twilio.com", "sendgrid": "api.sendgrid.com", "resend": "api.resend.com",
	"posthog": "us.i.posthog.com", "sentry-sdk": "sentry.io", "mixpanel": "api.mixpanel.com",
	"slack-sdk": "slack.com", "google-generativeai": "generativelanguage.googleapis.com",
	"google-genai": "generativelanguage.googleapis.com", "groq": "api.groq.com", "mistralai": "api.mistral.ai",
	"cohere": "api.cohere.ai", "replicate": "api.replicate.com", "plaid-python": "production.plaid.com",
	"boto3": "sts.amazonaws.com", "botocore": "sts.amazonaws.com", "pygithub": "api.github.com",
	"huggingface-hub": "huggingface.co", "transformers": "huggingface.co", "notion-client": "api.notion.com",
	"linear-sdk": "api.linear.app", "datadog-api-client": "api.datadoghq.com", "postmarker": "api.postmarkapp.com",
}

var sdkGo = map[string]string{
	"github.com/stripe/stripe-go": "api.stripe.com", "github.com/anthropics/anthropic-sdk-go": "api.anthropic.com",
	"github.com/openai/openai-go": "api.openai.com", "github.com/sashabaranov/go-openai": "api.openai.com",
	"github.com/aws/aws-sdk-go": "sts.amazonaws.com", "github.com/aws/aws-sdk-go-v2": "sts.amazonaws.com",
	"github.com/google/go-github": "api.github.com", "github.com/getsentry/sentry-go": "sentry.io",
	"github.com/slack-go/slack": "slack.com", "github.com/twilio/twilio-go": "api.twilio.com",
	"google.golang.org/genai": "generativelanguage.googleapis.com", "github.com/posthog/posthog-go": "us.i.posthog.com",
}

var (
	urlRe       = regexp.MustCompile(`https://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(:[0-9]{1,5})?[/"'\s]`)
	fromRe      = regexp.MustCompile(`(?i)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)`)
	imageRe     = regexp.MustCompile(`^\s*image:\s*["']?([^"'\s#]+)`)
	pyNameRe    = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)
	pyQuotedRe  = regexp.MustCompile(`["']([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=~!;@ ]|["'])`)
	goRequireRe = regexp.MustCompile(`^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]{2,}/[^\s]+)\s+v`)
)

// secretish files are never opened.
func secretish(name string) bool {
	n := strings.ToLower(name)
	return n == ".env" || strings.HasPrefix(n, ".env.") || strings.HasSuffix(n, ".pem") ||
		strings.HasSuffix(n, ".key") || strings.Contains(n, "secret") || strings.Contains(n, "credential") ||
		n == ".netrc" || n == "id_rsa" || n == "id_ed25519"
}

type found struct {
	targets map[string]*scan.Target
	root    string
}

func (f *found) add(t scan.Target, source string) {
	if t.Host == "" || isLocal(t.Host) {
		return
	}
	key := t.Protocol + "|" + t.Label()
	cur, ok := f.targets[key]
	if !ok {
		c := t
		c.Sources = nil
		cur = &c
		f.targets[key] = cur
	}
	for _, s := range cur.Sources {
		if s == source {
			return
		}
	}
	cur.Sources = append(cur.Sources, source)
}

func (f *found) host(h, source string) {
	f.add(scan.Target{Host: strings.ToLower(h), Port: 443, Protocol: "tls"}, source)
}

func isLocal(h string) bool {
	h = strings.ToLower(h)
	return h == "localhost" || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".internal") || strings.HasSuffix(h, ".test") || strings.HasSuffix(h, ".example") ||
		h == "example.com" || strings.HasSuffix(h, ".example.com") || strings.HasPrefix(h, "127.") ||
		strings.HasPrefix(h, "10.") || strings.HasPrefix(h, "172.16.") || strings.HasPrefix(h, "192.168.") || h == "0.0.0.0"
}

// Project returns the targets a project at root depends on, sorted, each with
// the files that named it.
func Project(root string) ([]scan.Target, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	f := &found{targets: map[string]*scan.Target{}, root: abs}
	f.gitRemotes(filepath.Join(abs, ".git", "config"))
	err = filepath.WalkDir(abs, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(abs, path)
		if d.IsDir() {
			if path != abs && (skipDirs[d.Name()] || strings.Count(rel, string(os.PathSeparator)) >= MaxDepth) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || secretish(d.Name()) {
			return nil
		}
		f.file(path, rel, d.Name())
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]scan.Target, 0, len(f.targets))
	for _, t := range f.targets {
		sort.Strings(t.Sources)
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label() < out[j].Label() })
	return out, nil
}

func (f *found) file(path, rel, name string) {
	isDocker := name == "Dockerfile" || strings.HasPrefix(name, "Dockerfile.") || strings.HasSuffix(name, ".Dockerfile") || strings.HasSuffix(name, ".dockerfile")
	isCompose := (strings.HasPrefix(name, "docker-compose") || strings.HasPrefix(name, "compose")) && (strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml"))
	isReq := strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt")
	hosts, eco := ecosystem[name]
	if isReq {
		hosts, eco = ecosystem["requirements.txt"], true
	}
	if !eco && !urlFiles[name] && !isDocker && !isCompose && !isReq {
		return
	}
	st, err := os.Stat(path)
	if err != nil || st.Size() > maxFileBytes {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	text := string(b)
	for _, h := range hosts {
		f.host(h, rel)
	}
	if urlFiles[name] || isReq {
		for _, m := range urlRe.FindAllStringSubmatch(text+"\n", -1) {
			f.host(m[1], rel)
		}
	}
	switch {
	case name == "package.json":
		f.npmDeps(b, rel)
	case isReq, name == "pyproject.toml", name == "Pipfile", name == "setup.py":
		f.pyDeps(text, rel)
	case name == "go.mod":
		f.goDeps(text, rel)
	case isDocker:
		f.images(text, fromRe, rel)
	case isCompose:
		f.images(text, imageRe, rel)
	}
}

func (f *found) npmDeps(b []byte, rel string) {
	var pkg map[string]json.RawMessage
	if json.Unmarshal(b, &pkg) != nil {
		return
	}
	for _, field := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		var deps map[string]string
		if json.Unmarshal(pkg[field], &deps) != nil {
			continue
		}
		for name := range deps {
			if h, ok := sdkNPM[name]; ok {
				f.host(h, rel+" ("+name+")")
				continue
			}
			for p, h := range sdkNPMPrefix {
				if strings.HasPrefix(name, p) {
					f.host(h, rel+" ("+name+")")
					break
				}
			}
		}
	}
}

func normPy(n string) string {
	return strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(n))
}

func (f *found) pyDeps(text, rel string) {
	names := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "#") || strings.HasPrefix(t, "-") {
			continue
		}
		if m := pyNameRe.FindStringSubmatch(line); m != nil {
			names[normPy(m[1])] = true
		}
		for _, m := range pyQuotedRe.FindAllStringSubmatch(line, -1) {
			names[normPy(m[1])] = true
		}
	}
	for n := range names {
		if h, ok := sdkPy[n]; ok {
			f.host(h, rel+" ("+n+")")
		}
	}
}

func (f *found) goDeps(text, rel string) {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		m := goRequireRe.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		mod := m[1]
		for prefix, h := range sdkGo {
			if mod == prefix || strings.HasPrefix(mod, prefix+"/") {
				f.host(h, rel+" ("+prefix+")")
			}
		}
	}
}

// images maps container image references to the registry hosts a pull uses.
func (f *found) images(text string, re *regexp.Regexp, rel string) {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		m := re.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		ref := m[1]
		if strings.Contains(ref, "$") || strings.EqualFold(ref, "scratch") {
			continue
		}
		first, _, hasSlash := strings.Cut(ref, "/")
		if hasSlash && (strings.Contains(first, ".") || strings.Contains(first, ":")) && first != "localhost" {
			h := first
			if i := strings.IndexByte(h, ':'); i >= 0 {
				h = h[:i]
			}
			f.host(h, rel)
			continue
		}
		// Docker Hub: registry, auth and the blob CDN.
		for _, h := range []string{"registry-1.docker.io", "auth.docker.io", "production.cloudflare.docker.com"} {
			f.host(h, rel)
		}
	}
}

func (f *found) gitRemotes(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != "url" {
			continue
		}
		if t, err := scan.ParseTarget(strings.TrimSpace(v)); err == nil {
			f.add(t, ".git/config")
		}
	}
}
