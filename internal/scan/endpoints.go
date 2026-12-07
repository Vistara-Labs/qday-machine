package scan

// DevEndpoints is the default `qday scan` list: public HTTPS endpoints that
// developer tools, CI, package managers, cloud SDKs and common SaaS APIs talk
// to. It is a list of hostnames to handshake with, nothing more. Add to it by
// pull request; pass your own with `qday scan host ...` or `--hosts file`.
var DevEndpoints = []string{
	"github.com", "api.github.com", "codeload.github.com", "gitlab.com", "bitbucket.org", "codeberg.org",
	"dev.azure.com", "ssh.dev.azure.com", "app.terraform.io", "circleci.com", "buildkite.com", "codecov.io",
	"sonarcloud.io", "api.snyk.io",
	"registry.npmjs.org", "registry.yarnpkg.com", "plugins.gradle.org", "services.gradle.org",
	"pypi.org", "files.pythonhosted.org", "repo1.maven.org", "repo.maven.apache.org", "proxy.golang.org",
	"crates.io", "index.crates.io", "static.crates.io", "rubygems.org", "api.nuget.org", "repo.packagist.org",
	"hex.pm", "pub.dev",
	"registry-1.docker.io", "auth.docker.io", "public.ecr.aws", "gcr.io", "ghcr.io", "quay.io",
	"registry.k8s.io", "mcr.microsoft.com", "production.cloudflare.docker.com",
	"sts.amazonaws.com", "s3.amazonaws.com", "ec2.us-east-1.amazonaws.com", "kms.us-east-1.amazonaws.com",
	"iam.amazonaws.com", "dynamodb.us-east-1.amazonaws.com", "secretsmanager.us-east-1.amazonaws.com",
	"lambda.us-east-1.amazonaws.com", "email.us-east-1.amazonaws.com",
	"storage.googleapis.com", "compute.googleapis.com", "cloudkms.googleapis.com", "oauth2.googleapis.com",
	"accounts.google.com",
	"management.azure.com", "graph.microsoft.com", "login.microsoftonline.com",
	"api.cloudflare.com", "api.digitalocean.com", "api.linode.com", "api.hetzner.cloud",
	"api.vercel.com", "api.netlify.com", "api.render.com", "api.heroku.com", "railway.app",
	"api.supabase.com", "api.neon.tech", "cloud.mongodb.com", "firebase.googleapis.com", "api.fly.io",
	"api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "api.mistral.ai",
	"api.cohere.ai", "api.groq.com", "api.together.xyz", "api.replicate.com", "openrouter.ai",
	"huggingface.co", "cdn-lfs.hf.co",
	"api.paypal.com", "connect.squareup.com", "api.braintreegateway.com", "api.paddle.com",
	"api.lemonsqueezy.com", "api.wise.com", "api.coinbase.com", "api.stripe.com", "production.plaid.com",
	"api.twilio.com", "api.resend.com", "discord.com", "api.telegram.org", "graph.facebook.com",
	"api.sendgrid.com", "api.postmarkapp.com", "slack.com", "hooks.slack.com", "api.mailgun.net",
	"api.datadoghq.com", "sentry.io", "api.newrelic.com", "grafana.com", "app.launchdarkly.com",
	"api.mixpanel.com", "us.i.posthog.com", "api.segment.io", "api2.amplitude.com", "events.pagerduty.com",
	"api.honeycomb.io",
	"appleid.apple.com", "auth0.com", "okta.com", "api.clerk.com", "api.workos.com", "auth.atlassian.com",
	"cognito-idp.us-east-1.amazonaws.com",
	"api.atlassian.com", "api.linear.app", "api.notion.com", "api.figma.com", "api.zoom.us",
	"api.dropboxapi.com", "api.box.com", "api.hubapi.com", "api.intercom.io",
	"cursor.com", "api2.cursor.sh", "api.githubcopilot.com",
	"archive.ubuntu.com", "deb.debian.org",
}

// GitSSHEndpoints are git hosting SSH endpoints (`qday scan --git`).
var GitSSHEndpoints = []Target{
	{Host: "github.com", Port: 22, Protocol: "ssh"},
	{Host: "gitlab.com", Port: 22, Protocol: "ssh"},
	{Host: "bitbucket.org", Port: 22, Protocol: "ssh"},
	{Host: "codeberg.org", Port: 22, Protocol: "ssh"},
	{Host: "git.sr.ht", Port: 22, Protocol: "ssh"},
	{Host: "ssh.dev.azure.com", Port: 22, Protocol: "ssh"},
	{Host: "vs-ssh.visualstudio.com", Port: 22, Protocol: "ssh"},
}

// MaxConcurrency is the ceiling for handshake probes.
const MaxConcurrency = 32
