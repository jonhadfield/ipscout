package registry

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/jonhadfield/ipscout/constants"
	"github.com/jonhadfield/ipscout/providers"
	"github.com/jonhadfield/ipscout/providers/abuseipdb"
	"github.com/jonhadfield/ipscout/providers/ahrefs"
	"github.com/jonhadfield/ipscout/providers/airvpn"
	"github.com/jonhadfield/ipscout/providers/akamai"
	"github.com/jonhadfield/ipscout/providers/alibaba"
	"github.com/jonhadfield/ipscout/providers/amazonbot"
	"github.com/jonhadfield/ipscout/providers/annotated"
	"github.com/jonhadfield/ipscout/providers/anthropic"
	"github.com/jonhadfield/ipscout/providers/applebot"
	"github.com/jonhadfield/ipscout/providers/asndrop"
	"github.com/jonhadfield/ipscout/providers/atlassian"
	"github.com/jonhadfield/ipscout/providers/aws"
	"github.com/jonhadfield/ipscout/providers/azure"
	"github.com/jonhadfield/ipscout/providers/azurewaf"
	"github.com/jonhadfield/ipscout/providers/betterstack"
	"github.com/jonhadfield/ipscout/providers/binarydefense"
	"github.com/jonhadfield/ipscout/providers/bingbot"
	"github.com/jonhadfield/ipscout/providers/blocklistde"
	"github.com/jonhadfield/ipscout/providers/bunny"
	"github.com/jonhadfield/ipscout/providers/cachefly"
	"github.com/jonhadfield/ipscout/providers/ccbot"
	"github.com/jonhadfield/ipscout/providers/cdn77"
	"github.com/jonhadfield/ipscout/providers/checkly"
	"github.com/jonhadfield/ipscout/providers/cinsscore"
	"github.com/jonhadfield/ipscout/providers/circleci"
	"github.com/jonhadfield/ipscout/providers/cloudflare"
	"github.com/jonhadfield/ipscout/providers/contabo"
	"github.com/jonhadfield/ipscout/providers/criminalip"
	"github.com/jonhadfield/ipscout/providers/cymru"
	"github.com/jonhadfield/ipscout/providers/datadog"
	"github.com/jonhadfield/ipscout/providers/detectify"
	"github.com/jonhadfield/ipscout/providers/digitalocean"
	"github.com/jonhadfield/ipscout/providers/dshield"
	"github.com/jonhadfield/ipscout/providers/duckduckbot"
	"github.com/jonhadfield/ipscout/providers/emergingthreats"
	"github.com/jonhadfield/ipscout/providers/fastly"
	"github.com/jonhadfield/ipscout/providers/feodo"
	"github.com/jonhadfield/ipscout/providers/flyio"
	"github.com/jonhadfield/ipscout/providers/gcore"
	"github.com/jonhadfield/ipscout/providers/gcp"
	"github.com/jonhadfield/ipscout/providers/github"
	"github.com/jonhadfield/ipscout/providers/gitlab"
	"github.com/jonhadfield/ipscout/providers/google"
	"github.com/jonhadfield/ipscout/providers/googlebot"
	"github.com/jonhadfield/ipscout/providers/googlesc"
	"github.com/jonhadfield/ipscout/providers/googleuta"
	"github.com/jonhadfield/ipscout/providers/googleutf"
	"github.com/jonhadfield/ipscout/providers/googleutfg"
	"github.com/jonhadfield/ipscout/providers/grafana"
	"github.com/jonhadfield/ipscout/providers/greensnow"
	"github.com/jonhadfield/ipscout/providers/hetrixtools"
	"github.com/jonhadfield/ipscout/providers/hetzner"
	"github.com/jonhadfield/ipscout/providers/huawei"
	"github.com/jonhadfield/ipscout/providers/ibmcloud"
	"github.com/jonhadfield/ipscout/providers/icloudpr"
	"github.com/jonhadfield/ipscout/providers/imperva"
	"github.com/jonhadfield/ipscout/providers/intercom"
	"github.com/jonhadfield/ipscout/providers/internetdb"
	"github.com/jonhadfield/ipscout/providers/intruder"
	"github.com/jonhadfield/ipscout/providers/invicti"
	"github.com/jonhadfield/ipscout/providers/ip2location"
	"github.com/jonhadfield/ipscout/providers/ipapi"
	"github.com/jonhadfield/ipscout/providers/ipapicom"
	"github.com/jonhadfield/ipscout/providers/ipqs"
	"github.com/jonhadfield/ipscout/providers/ipsum"
	"github.com/jonhadfield/ipscout/providers/iptoasn"
	"github.com/jonhadfield/ipscout/providers/ipurl"
	"github.com/jonhadfield/ipscout/providers/ivpn"
	"github.com/jonhadfield/ipscout/providers/leaseweb"
	"github.com/jonhadfield/ipscout/providers/linode"
	"github.com/jonhadfield/ipscout/providers/m247"
	"github.com/jonhadfield/ipscout/providers/m365"
	"github.com/jonhadfield/ipscout/providers/mullvad"
	"github.com/jonhadfield/ipscout/providers/newrelic"
	"github.com/jonhadfield/ipscout/providers/nodeping"
	"github.com/jonhadfield/ipscout/providers/oci"
	"github.com/jonhadfield/ipscout/providers/ohdear"
	"github.com/jonhadfield/ipscout/providers/okta"
	"github.com/jonhadfield/ipscout/providers/onetrust"
	"github.com/jonhadfield/ipscout/providers/openai"
	"github.com/jonhadfield/ipscout/providers/ovh"
	"github.com/jonhadfield/ipscout/providers/perplexitybot"
	"github.com/jonhadfield/ipscout/providers/pingdom"
	"github.com/jonhadfield/ipscout/providers/ptr"
	"github.com/jonhadfield/ipscout/providers/qualys"
	"github.com/jonhadfield/ipscout/providers/quiccloud"
	"github.com/jonhadfield/ipscout/providers/rapid7"
	"github.com/jonhadfield/ipscout/providers/render"
	"github.com/jonhadfield/ipscout/providers/salesforce"
	"github.com/jonhadfield/ipscout/providers/scaleway"
	"github.com/jonhadfield/ipscout/providers/sentry"
	"github.com/jonhadfield/ipscout/providers/shodan"
	"github.com/jonhadfield/ipscout/providers/site24x7"
	"github.com/jonhadfield/ipscout/providers/spamhaus"
	"github.com/jonhadfield/ipscout/providers/statuscake"
	"github.com/jonhadfield/ipscout/providers/stopforumspam"
	"github.com/jonhadfield/ipscout/providers/stripe"
	"github.com/jonhadfield/ipscout/providers/surfshark"
	"github.com/jonhadfield/ipscout/providers/telegram"
	"github.com/jonhadfield/ipscout/providers/tenable"
	"github.com/jonhadfield/ipscout/providers/tencent"
	"github.com/jonhadfield/ipscout/providers/threatfox"
	"github.com/jonhadfield/ipscout/providers/tor"
	"github.com/jonhadfield/ipscout/providers/updown"
	"github.com/jonhadfield/ipscout/providers/uptimerobot"
	"github.com/jonhadfield/ipscout/providers/uptrends"
	"github.com/jonhadfield/ipscout/providers/virustotal"
	"github.com/jonhadfield/ipscout/providers/vultr"
	"github.com/jonhadfield/ipscout/providers/x4bnet"
	"github.com/jonhadfield/ipscout/providers/xpanse"
	"github.com/jonhadfield/ipscout/providers/zoom"
	"github.com/jonhadfield/ipscout/providers/zscaler"
	"github.com/jonhadfield/ipscout/session"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

// yamlIndent is the indentation used when rewriting the config file, matching
// the shipped default config.
const yamlIndent = 2

// Entry describes a provider and how to instantiate it.
type Entry struct {
	Name string
	// DisplayName is the human-friendly name shown in `ipscout config`.
	DisplayName    string
	Enabled        func(sess session.Session) *bool
	APIKey         func(sess session.Session) string
	NewClient      func(sess session.Session) (providers.ProviderClient, error)
	SupportsRating bool
	// DefaultEnabled marks providers that require no configuration (no API
	// key, paths, URLs or resource IDs) and are therefore enabled by default
	// when absent from the user's config file.
	DefaultEnabled bool
	// KeyEnv names the environment variable holding the provider's API key.
	// It is empty for providers that need no key.
	KeyEnv string
	// SignupURL is where a user can get an API key for a keyed provider.
	SignupURL string
}

// configFile is a user config file parsed as a YAML node tree, so it can be
// rewritten with comments and ordering preserved.
type configFile struct {
	path string
	perm os.FileMode
	doc  yaml.Node
	// root is the top-level mapping, or nil when the file has none
	root *yaml.Node
}

func readConfigFile(configPath string) (*configFile, error) {
	info, err := os.Stat(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to stat config file: %w", err)
	}

	data, err := os.ReadFile(configPath) // #nosec G304 -- path is the app's own config file
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	cf := &configFile{path: configPath, perm: info.Mode().Perm()}

	if err = yaml.Unmarshal(data, &cf.doc); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}

	if cf.doc.Kind == yaml.DocumentNode && len(cf.doc.Content) > 0 && cf.doc.Content[0].Kind == yaml.MappingNode {
		cf.root = cf.doc.Content[0]
	}

	return cf, nil
}

// section returns the mapping held under key in the top-level mapping,
// creating it, or replacing an empty (null) value, as needed.
func (cf *configFile) section(key string) *yaml.Node {
	var node *yaml.Node

	for i := 0; i < len(cf.root.Content)-1; i += 2 {
		if cf.root.Content[i].Value == key {
			node = cf.root.Content[i+1]

			break
		}
	}

	if node == nil {
		node = &yaml.Node{Kind: yaml.MappingNode}
		cf.root.Content = append(cf.root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Value: key},
			node)
	}

	// an empty section parses as a null scalar
	if node.Kind != yaml.MappingNode {
		node.Kind = yaml.MappingNode
		node.Tag = ""
		node.Value = ""
		node.Content = nil
	}

	return node
}

func (cf *configFile) write() error {
	var buf bytes.Buffer

	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(yamlIndent)

	if err := enc.Encode(&cf.doc); err != nil {
		return fmt.Errorf("failed to encode config file: %w", err)
	}

	if err := enc.Close(); err != nil {
		return fmt.Errorf("failed to encode config file: %w", err)
	}

	if err := os.WriteFile(cf.path, buf.Bytes(), cf.perm); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	return nil
}

// mappingValue returns the value node for key in mapping m, matching keys
// case-insensitively, or nil if absent.
func mappingValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i < len(m.Content)-1; i += 2 {
		if strings.EqualFold(m.Content[i].Value, key) {
			return m.Content[i+1]
		}
	}

	return nil
}

// EnsureDefaultProvidersInConfig adds an enabled=true entry to the config file
// at configPath for every no-config provider missing from its providers
// section, so existing users see newly added providers in their config as
// enabled. Comments and ordering of existing entries are preserved. It returns
// true if the file was updated.
func EnsureDefaultProvidersInConfig(configPath string) (bool, error) {
	cf, err := readConfigFile(configPath)
	if err != nil {
		return false, err
	}

	if cf.root == nil {
		return false, nil
	}

	providersNode := cf.section("providers")

	existing := make(map[string]bool)
	for i := 0; i < len(providersNode.Content)-1; i += 2 {
		existing[strings.ToLower(providersNode.Content[i].Value)] = true
	}

	var changed bool

	for _, e := range All() {
		// config keys are lowercase by convention; some ProviderName
		// constants (e.g. M247) are not
		name := strings.ToLower(e.Name)
		if !e.DefaultEnabled || existing[name] {
			continue
		}

		providersNode.Content = append(providersNode.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Value: name},
			&yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Value: "enabled"},
				{Kind: yaml.ScalarNode, Value: "true"},
			}})

		changed = true
	}

	if !changed {
		return false, nil
	}

	if err = cf.write(); err != nil {
		return false, err
	}

	return true, nil
}

// ConfigVersion is the config file schema version this build writes to
// global.config_version. Version 1 marks a config whose keyed providers have
// been checked for missing API keys. Version 2 repeats that check after
// ThreatFox started requiring an abuse.ch Auth-Key.
const ConfigVersion = 2

// DisableKeylessProvidersInConfig is a one-time migration for config files
// written before global.config_version existed. It sets enabled=false on
// every provider that needs an API key but has none, in either the config
// file or the environment (read via getenv), then records config_version so
// later runs leave the user's settings alone: a keyed provider the user
// enables afterwards without a key is reported as an error instead. It
// returns the display names of the providers it disabled.
func DisableKeylessProvidersInConfig(configPath string, getenv func(string) string) ([]string, error) {
	cf, err := readConfigFile(configPath)
	if err != nil {
		return nil, err
	}

	if cf.root == nil {
		return nil, nil
	}

	global := cf.section("global")

	if v := mappingValue(global, "config_version"); v != nil {
		var version int
		if v.Decode(&version) == nil && version >= ConfigVersion {
			return nil, nil
		}
	}

	providersNode := cf.section("providers")

	var disabled []string

	for _, e := range All() {
		if e.KeyEnv == "" || getenv(e.KeyEnv) != "" {
			continue
		}

		prov := mappingValue(providersNode, e.Name)
		if prov == nil || prov.Kind != yaml.MappingNode {
			continue
		}

		if key := mappingValue(prov, "api_key"); key != nil && key.Value != "" {
			continue
		}

		enabledNode := mappingValue(prov, "enabled")
		if enabledNode == nil {
			continue
		}

		var enabled bool
		if enabledNode.Decode(&enabled) != nil || !enabled {
			continue
		}

		enabledNode.Value = "false"
		enabledNode.Tag = ""
		enabledNode.Style = 0

		disabled = append(disabled, e.DisplayName)
	}

	if v := mappingValue(global, "config_version"); v != nil {
		v.Value = strconv.Itoa(ConfigVersion)
		v.Tag = ""
	} else {
		global.Content = append(global.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Value: "config_version"},
			&yaml.Node{Kind: yaml.ScalarNode, Value: strconv.Itoa(ConfigVersion)})
	}

	if err = cf.write(); err != nil {
		return nil, err
	}

	return disabled, nil
}

// Lookup returns the entry for the named provider.
func Lookup(name string) (Entry, bool) {
	for _, e := range All() {
		if e.Name == name {
			return e, true
		}
	}

	return Entry{}, false
}

// APIKeyRejectedMessage describes a provider refusing its API key, naming
// where the key is set when the provider is a known keyed one.
func APIKeyRejectedMessage(name string) string {
	e, ok := Lookup(name)
	if !ok || e.KeyEnv == "" {
		return fmt.Sprintf(constants.MsgAPIKeyRejectedFmt, name)
	}

	return fmt.Sprintf(constants.MsgAPIKeyRejectedEnvFmt, e.DisplayName, e.KeyEnv)
}

// EnabledWithoutKey returns the keyed providers that are enabled in sess but
// have no API key, and so cannot run.
func EnabledWithoutKey(sess session.Session) []Entry {
	var missing []Entry

	for _, e := range All() {
		if e.KeyEnv == "" {
			continue
		}

		if enabled := e.Enabled(sess); enabled != nil && *enabled && e.APIKey(sess) == "" {
			missing = append(missing, e)
		}
	}

	return missing
}

// Unconfigured returns the keyed providers that cannot run in sess, either
// because they are disabled or because they have no API key, in All() order.
func Unconfigured(sess session.Session) []Entry {
	var unconfigured []Entry

	for _, e := range All() {
		if e.KeyEnv == "" {
			continue
		}

		if enabled := e.Enabled(sess); enabled == nil || !*enabled || e.APIKey(sess) == "" {
			unconfigured = append(unconfigured, e)
		}
	}

	return unconfigured
}

// SetEnabledDefaults registers an enabled=true default for every provider that
// requires no configuration, so providers added after a user's config file was
// written are still enabled rather than silently skipped. Explicit config
// values always take precedence over these defaults.
func SetEnabledDefaults(v *viper.Viper) {
	for _, e := range All() {
		if e.DefaultEnabled {
			v.SetDefault("providers."+strings.ToLower(e.Name)+".enabled", true)
		}
	}
}

// All returns the full list of known provider registrations.
// This is the single source of truth — process and rate both call this.
func All() []Entry {
	return []Entry{
		{Name: abuseipdb.ProviderName, DisplayName: "AbuseIPDB", Enabled: func(s session.Session) *bool { return s.Providers.AbuseIPDB.Enabled }, APIKey: func(s session.Session) string { return s.Providers.AbuseIPDB.APIKey }, NewClient: abuseipdb.NewClient, SupportsRating: true, KeyEnv: "ABUSEIPDB_API_KEY", SignupURL: "https://www.abuseipdb.com/register"},
		{Name: alibaba.ProviderName, DisplayName: "Alibaba", Enabled: func(s session.Session) *bool { return s.Providers.Alibaba.Enabled }, APIKey: noKey, NewClient: alibaba.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: annotated.ProviderName, DisplayName: "Annotated", Enabled: func(s session.Session) *bool { return s.Providers.Annotated.Enabled }, APIKey: noKey, NewClient: annotated.NewProviderClient, SupportsRating: true},
		{Name: aws.ProviderName, DisplayName: "AWS", Enabled: func(s session.Session) *bool { return s.Providers.AWS.Enabled }, APIKey: noKey, NewClient: aws.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: azure.ProviderName, DisplayName: "Azure", Enabled: func(s session.Session) *bool { return s.Providers.Azure.Enabled }, APIKey: noKey, NewClient: azure.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: azurewaf.ProviderName, DisplayName: "Azure WAF", Enabled: func(s session.Session) *bool { return s.Providers.AzureWAF.Enabled }, APIKey: noKey, NewClient: azurewaf.NewProviderClient, SupportsRating: false},
		{Name: bingbot.ProviderName, DisplayName: "Bingbot", Enabled: func(s session.Session) *bool { return s.Providers.Bingbot.Enabled }, APIKey: noKey, NewClient: bingbot.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: criminalip.ProviderName, DisplayName: "CriminalIP", Enabled: func(s session.Session) *bool { return s.Providers.CriminalIP.Enabled }, APIKey: func(s session.Session) string { return s.Providers.CriminalIP.APIKey }, NewClient: criminalip.NewProviderClient, SupportsRating: true, KeyEnv: "CRIMINAL_IP_API_KEY", SignupURL: "https://www.criminalip.io/"},
		{Name: digitalocean.ProviderName, DisplayName: "DigitalOcean", Enabled: func(s session.Session) *bool { return s.Providers.DigitalOcean.Enabled }, APIKey: noKey, NewClient: digitalocean.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: gcp.ProviderName, DisplayName: "GCP", Enabled: func(s session.Session) *bool { return s.Providers.GCP.Enabled }, APIKey: noKey, NewClient: gcp.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: google.ProviderName, DisplayName: "Google", Enabled: func(s session.Session) *bool { return s.Providers.Google.Enabled }, APIKey: noKey, NewClient: google.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: googlebot.ProviderName, DisplayName: "Googlebot", Enabled: func(s session.Session) *bool { return s.Providers.Googlebot.Enabled }, APIKey: noKey, NewClient: googlebot.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: googlesc.ProviderName, DisplayName: "Google Special-case Crawlers", Enabled: func(s session.Session) *bool { return s.Providers.GoogleSC.Enabled }, APIKey: noKey, NewClient: googlesc.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: hetzner.ProviderName, DisplayName: "Hetzner", Enabled: func(s session.Session) *bool { return s.Providers.Hetzner.Enabled }, APIKey: noKey, NewClient: hetzner.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: ipapi.ProviderName, DisplayName: "IPAPI", Enabled: func(s session.Session) *bool { return s.Providers.IPAPI.Enabled }, APIKey: func(s session.Session) string { return s.Providers.IPAPI.APIKey }, NewClient: ipapi.NewProviderClient, SupportsRating: true, KeyEnv: "IPAPI_API_KEY", SignupURL: "https://ipapi.co/pricing/"},
		{Name: ip2location.ProviderName, DisplayName: "IP2Location.io", Enabled: func(s session.Session) *bool { return s.Providers.IP2Location.Enabled }, APIKey: noKey, NewClient: ip2location.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: ipapicom.ProviderName, DisplayName: "ip-api.com", Enabled: func(s session.Session) *bool { return s.Providers.IPAPICom.Enabled }, APIKey: noKey, NewClient: ipapicom.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: internetdb.ProviderName, DisplayName: "InternetDB", Enabled: func(s session.Session) *bool { return s.Providers.InternetDB.Enabled }, APIKey: noKey, NewClient: internetdb.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: ipqs.ProviderName, DisplayName: "IPQualityScore", Enabled: func(s session.Session) *bool { return s.Providers.IPQS.Enabled }, APIKey: func(s session.Session) string { return s.Providers.IPQS.APIKey }, NewClient: ipqs.NewProviderClient, SupportsRating: true, KeyEnv: "IPQS_API_KEY", SignupURL: "https://www.ipqualityscore.com/create-account"},
		{Name: iptoasn.ProviderName, DisplayName: "IPtoASN", Enabled: func(s session.Session) *bool { return s.Providers.IPToASN.Enabled }, APIKey: noKey, NewClient: iptoasn.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: ipurl.ProviderName, DisplayName: "IPURL", Enabled: func(s session.Session) *bool { return s.Providers.IPURL.Enabled }, APIKey: noKey, NewClient: ipurl.NewProviderClient, SupportsRating: true},
		{Name: icloudpr.ProviderName, DisplayName: "iCloud Private Relay", Enabled: func(s session.Session) *bool { return s.Providers.ICloudPR.Enabled }, APIKey: noKey, NewClient: icloudpr.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: linode.ProviderName, DisplayName: "Linode", Enabled: func(s session.Session) *bool { return s.Providers.Linode.Enabled }, APIKey: noKey, NewClient: linode.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: m247.ProviderName, DisplayName: "M247", Enabled: func(s session.Session) *bool { return s.Providers.M247.Enabled }, APIKey: noKey, NewClient: m247.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: openai.ProviderName, DisplayName: "OpenAI", Enabled: func(s session.Session) *bool { return s.Providers.OpenAI.Enabled }, APIKey: noKey, NewClient: openai.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: ovh.ProviderName, DisplayName: "OVH", Enabled: func(s session.Session) *bool { return s.Providers.OVH.Enabled }, APIKey: noKey, NewClient: ovh.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: scaleway.ProviderName, DisplayName: "Scaleway", Enabled: func(s session.Session) *bool { return s.Providers.Scaleway.Enabled }, APIKey: noKey, NewClient: scaleway.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: ptr.ProviderName, DisplayName: "PTR", Enabled: func(s session.Session) *bool { return s.Providers.PTR.Enabled }, APIKey: noKey, NewClient: ptr.NewProviderClient, SupportsRating: false, DefaultEnabled: true},
		{Name: shodan.ProviderName, DisplayName: "Shodan", Enabled: func(s session.Session) *bool { return s.Providers.Shodan.Enabled }, APIKey: func(s session.Session) string { return s.Providers.Shodan.APIKey }, NewClient: shodan.NewProviderClient, SupportsRating: true, KeyEnv: "SHODAN_API_KEY", SignupURL: "https://account.shodan.io/register"},
		{Name: virustotal.ProviderName, DisplayName: "VirusTotal", Enabled: func(s session.Session) *bool { return s.Providers.VirusTotal.Enabled }, APIKey: func(s session.Session) string { return s.Providers.VirusTotal.APIKey }, NewClient: virustotal.NewProviderClient, SupportsRating: true, KeyEnv: "VIRUSTOTAL_API_KEY", SignupURL: "https://www.virustotal.com/gui/join-us"},
		{Name: vultr.ProviderName, DisplayName: "Vultr", Enabled: func(s session.Session) *bool { return s.Providers.Vultr.Enabled }, APIKey: noKey, NewClient: vultr.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: zscaler.ProviderName, DisplayName: "Zscaler", Enabled: func(s session.Session) *bool { return s.Providers.Zscaler.Enabled }, APIKey: noKey, NewClient: zscaler.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: ahrefs.ProviderName, DisplayName: "AhrefsBot", Enabled: func(s session.Session) *bool { return s.Providers.Ahrefs.Enabled }, APIKey: noKey, NewClient: ahrefs.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: akamai.ProviderName, DisplayName: "Akamai", Enabled: func(s session.Session) *bool { return s.Providers.Akamai.Enabled }, APIKey: noKey, NewClient: akamai.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: applebot.ProviderName, DisplayName: "Applebot", Enabled: func(s session.Session) *bool { return s.Providers.Applebot.Enabled }, APIKey: noKey, NewClient: applebot.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: atlassian.ProviderName, DisplayName: "Atlassian", Enabled: func(s session.Session) *bool { return s.Providers.Atlassian.Enabled }, APIKey: noKey, NewClient: atlassian.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: bunny.ProviderName, DisplayName: "Bunny CDN", Enabled: func(s session.Session) *bool { return s.Providers.Bunny.Enabled }, APIKey: noKey, NewClient: bunny.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: cdn77.ProviderName, DisplayName: "CDN77", Enabled: func(s session.Session) *bool { return s.Providers.CDN77.Enabled }, APIKey: noKey, NewClient: cdn77.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: cloudflare.ProviderName, DisplayName: "Cloudflare", Enabled: func(s session.Session) *bool { return s.Providers.Cloudflare.Enabled }, APIKey: noKey, NewClient: cloudflare.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: contabo.ProviderName, DisplayName: "Contabo", Enabled: func(s session.Session) *bool { return s.Providers.Contabo.Enabled }, APIKey: noKey, NewClient: contabo.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: datadog.ProviderName, DisplayName: "Datadog", Enabled: func(s session.Session) *bool { return s.Providers.Datadog.Enabled }, APIKey: noKey, NewClient: datadog.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: duckduckbot.ProviderName, DisplayName: "DuckDuckBot", Enabled: func(s session.Session) *bool { return s.Providers.DuckDuckBot.Enabled }, APIKey: noKey, NewClient: duckduckbot.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: fastly.ProviderName, DisplayName: "Fastly", Enabled: func(s session.Session) *bool { return s.Providers.Fastly.Enabled }, APIKey: noKey, NewClient: fastly.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: flyio.ProviderName, DisplayName: "Fly.io", Enabled: func(s session.Session) *bool { return s.Providers.Flyio.Enabled }, APIKey: noKey, NewClient: flyio.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: github.ProviderName, DisplayName: "GitHub", Enabled: func(s session.Session) *bool { return s.Providers.GitHub.Enabled }, APIKey: noKey, NewClient: github.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: googleutf.ProviderName, DisplayName: "Google User-triggered Fetchers", Enabled: func(s session.Session) *bool { return s.Providers.GoogleUTF.Enabled }, APIKey: noKey, NewClient: googleutf.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: googleuta.ProviderName, DisplayName: "Google User-triggered Agents", Enabled: func(s session.Session) *bool { return s.Providers.GoogleUTA.Enabled }, APIKey: noKey, NewClient: googleuta.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: googleutfg.ProviderName, DisplayName: "Google User-triggered Fetchers (Google)", Enabled: func(s session.Session) *bool { return s.Providers.GoogleUTFG.Enabled }, APIKey: noKey, NewClient: googleutfg.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: ibmcloud.ProviderName, DisplayName: "IBM Cloud", Enabled: func(s session.Session) *bool { return s.Providers.IBMCloud.Enabled }, APIKey: noKey, NewClient: ibmcloud.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: imperva.ProviderName, DisplayName: "Imperva", Enabled: func(s session.Session) *bool { return s.Providers.Imperva.Enabled }, APIKey: noKey, NewClient: imperva.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: leaseweb.ProviderName, DisplayName: "Leaseweb", Enabled: func(s session.Session) *bool { return s.Providers.Leaseweb.Enabled }, APIKey: noKey, NewClient: leaseweb.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: oci.ProviderName, DisplayName: "Oracle Cloud (OCI)", Enabled: func(s session.Session) *bool { return s.Providers.OCI.Enabled }, APIKey: noKey, NewClient: oci.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: perplexitybot.ProviderName, DisplayName: "PerplexityBot", Enabled: func(s session.Session) *bool { return s.Providers.PerplexityBot.Enabled }, APIKey: noKey, NewClient: perplexitybot.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: render.ProviderName, DisplayName: "Render", Enabled: func(s session.Session) *bool { return s.Providers.Render.Enabled }, APIKey: noKey, NewClient: render.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: stripe.ProviderName, DisplayName: "Stripe", Enabled: func(s session.Session) *bool { return s.Providers.Stripe.Enabled }, APIKey: noKey, NewClient: stripe.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: cymru.ProviderName, DisplayName: "Team Cymru Bogons", Enabled: func(s session.Session) *bool { return s.Providers.Cymru.Enabled }, APIKey: noKey, NewClient: cymru.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: greensnow.ProviderName, DisplayName: "GreenSnow", Enabled: func(s session.Session) *bool { return s.Providers.GreenSnow.Enabled }, APIKey: noKey, NewClient: greensnow.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: betterstack.ProviderName, DisplayName: "Better Stack", Enabled: func(s session.Session) *bool { return s.Providers.BetterStack.Enabled }, APIKey: noKey, NewClient: betterstack.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: checkly.ProviderName, DisplayName: "Checkly", Enabled: func(s session.Session) *bool { return s.Providers.Checkly.Enabled }, APIKey: noKey, NewClient: checkly.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: feodo.ProviderName, DisplayName: "Feodo Tracker", Enabled: func(s session.Session) *bool { return s.Providers.Feodo.Enabled }, APIKey: noKey, NewClient: feodo.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: tor.ProviderName, DisplayName: "Tor Exit Node", Enabled: func(s session.Session) *bool { return s.Providers.Tor.Enabled }, APIKey: noKey, NewClient: tor.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: m365.ProviderName, DisplayName: "Microsoft 365", Enabled: func(s session.Session) *bool { return s.Providers.M365.Enabled }, APIKey: noKey, NewClient: m365.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: okta.ProviderName, DisplayName: "Okta", Enabled: func(s session.Session) *bool { return s.Providers.Okta.Enabled }, APIKey: noKey, NewClient: okta.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: grafana.ProviderName, DisplayName: "Grafana", Enabled: func(s session.Session) *bool { return s.Providers.Grafana.Enabled }, APIKey: noKey, NewClient: grafana.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: sentry.ProviderName, DisplayName: "Sentry", Enabled: func(s session.Session) *bool { return s.Providers.Sentry.Enabled }, APIKey: noKey, NewClient: sentry.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: site24x7.ProviderName, DisplayName: "Site24x7", Enabled: func(s session.Session) *bool { return s.Providers.Site24x7.Enabled }, APIKey: noKey, NewClient: site24x7.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: updown.ProviderName, DisplayName: "updown.io", Enabled: func(s session.Session) *bool { return s.Providers.Updown.Enabled }, APIKey: noKey, NewClient: updown.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: uptrends.ProviderName, DisplayName: "Uptrends", Enabled: func(s session.Session) *bool { return s.Providers.Uptrends.Enabled }, APIKey: noKey, NewClient: uptrends.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: detectify.ProviderName, DisplayName: "Detectify", Enabled: func(s session.Session) *bool { return s.Providers.Detectify.Enabled }, APIKey: noKey, NewClient: detectify.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: onetrust.ProviderName, DisplayName: "OneTrust", Enabled: func(s session.Session) *bool { return s.Providers.OneTrust.Enabled }, APIKey: noKey, NewClient: onetrust.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: tenable.ProviderName, DisplayName: "Tenable", Enabled: func(s session.Session) *bool { return s.Providers.Tenable.Enabled }, APIKey: noKey, NewClient: tenable.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: gcore.ProviderName, DisplayName: "Gcore", Enabled: func(s session.Session) *bool { return s.Providers.Gcore.Enabled }, APIKey: noKey, NewClient: gcore.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: newrelic.ProviderName, DisplayName: "New Relic", Enabled: func(s session.Session) *bool { return s.Providers.NewRelic.Enabled }, APIKey: noKey, NewClient: newrelic.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: pingdom.ProviderName, DisplayName: "Pingdom", Enabled: func(s session.Session) *bool { return s.Providers.Pingdom.Enabled }, APIKey: noKey, NewClient: pingdom.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: statuscake.ProviderName, DisplayName: "StatusCake", Enabled: func(s session.Session) *bool { return s.Providers.StatusCake.Enabled }, APIKey: noKey, NewClient: statuscake.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: zoom.ProviderName, DisplayName: "Zoom", Enabled: func(s session.Session) *bool { return s.Providers.Zoom.Enabled }, APIKey: noKey, NewClient: zoom.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: tencent.ProviderName, DisplayName: "Tencent Cloud", Enabled: func(s session.Session) *bool { return s.Providers.Tencent.Enabled }, APIKey: noKey, NewClient: tencent.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: anthropic.ProviderName, DisplayName: "Anthropic", Enabled: func(s session.Session) *bool { return s.Providers.Anthropic.Enabled }, APIKey: noKey, NewClient: anthropic.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: blocklistde.ProviderName, DisplayName: "Blocklist.de", Enabled: func(s session.Session) *bool { return s.Providers.BlocklistDE.Enabled }, APIKey: noKey, NewClient: blocklistde.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: cinsscore.ProviderName, DisplayName: "CINS Army List", Enabled: func(s session.Session) *bool { return s.Providers.CINSScore.Enabled }, APIKey: noKey, NewClient: cinsscore.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: dshield.ProviderName, DisplayName: "DShield", Enabled: func(s session.Session) *bool { return s.Providers.DShield.Enabled }, APIKey: noKey, NewClient: dshield.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: emergingthreats.ProviderName, DisplayName: "Emerging Threats", Enabled: func(s session.Session) *bool { return s.Providers.EmergingThreats.Enabled }, APIKey: noKey, NewClient: emergingthreats.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: spamhaus.ProviderName, DisplayName: "Spamhaus DROP", Enabled: func(s session.Session) *bool { return s.Providers.Spamhaus.Enabled }, APIKey: noKey, NewClient: spamhaus.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: uptimerobot.ProviderName, DisplayName: "UptimeRobot", Enabled: func(s session.Session) *bool { return s.Providers.UptimeRobot.Enabled }, APIKey: noKey, NewClient: uptimerobot.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: amazonbot.ProviderName, DisplayName: "Amazonbot", Enabled: func(s session.Session) *bool { return s.Providers.Amazonbot.Enabled }, APIKey: noKey, NewClient: amazonbot.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: cachefly.ProviderName, DisplayName: "CacheFly", Enabled: func(s session.Session) *bool { return s.Providers.CacheFly.Enabled }, APIKey: noKey, NewClient: cachefly.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: ccbot.ProviderName, DisplayName: "CCBot", Enabled: func(s session.Session) *bool { return s.Providers.CCBot.Enabled }, APIKey: noKey, NewClient: ccbot.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: gitlab.ProviderName, DisplayName: "GitLab", Enabled: func(s session.Session) *bool { return s.Providers.GitLab.Enabled }, APIKey: noKey, NewClient: gitlab.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: huawei.ProviderName, DisplayName: "Huawei Cloud", Enabled: func(s session.Session) *bool { return s.Providers.Huawei.Enabled }, APIKey: noKey, NewClient: huawei.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: intercom.ProviderName, DisplayName: "Intercom", Enabled: func(s session.Session) *bool { return s.Providers.Intercom.Enabled }, APIKey: noKey, NewClient: intercom.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: mullvad.ProviderName, DisplayName: "Mullvad", Enabled: func(s session.Session) *bool { return s.Providers.Mullvad.Enabled }, APIKey: noKey, NewClient: mullvad.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: hetrixtools.ProviderName, DisplayName: "HetrixTools", Enabled: func(s session.Session) *bool { return s.Providers.HetrixTools.Enabled }, APIKey: noKey, NewClient: hetrixtools.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: nodeping.ProviderName, DisplayName: "NodePing", Enabled: func(s session.Session) *bool { return s.Providers.NodePing.Enabled }, APIKey: noKey, NewClient: nodeping.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: qualys.ProviderName, DisplayName: "Qualys", Enabled: func(s session.Session) *bool { return s.Providers.Qualys.Enabled }, APIKey: noKey, NewClient: qualys.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: ohdear.ProviderName, DisplayName: "Oh Dear", Enabled: func(s session.Session) *bool { return s.Providers.OhDear.Enabled }, APIKey: noKey, NewClient: ohdear.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: rapid7.ProviderName, DisplayName: "Rapid7", Enabled: func(s session.Session) *bool { return s.Providers.Rapid7.Enabled }, APIKey: noKey, NewClient: rapid7.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: intruder.ProviderName, DisplayName: "Intruder", Enabled: func(s session.Session) *bool { return s.Providers.Intruder.Enabled }, APIKey: noKey, NewClient: intruder.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: invicti.ProviderName, DisplayName: "Invicti", Enabled: func(s session.Session) *bool { return s.Providers.Invicti.Enabled }, APIKey: noKey, NewClient: invicti.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: xpanse.ProviderName, DisplayName: "Cortex Xpanse", Enabled: func(s session.Session) *bool { return s.Providers.Xpanse.Enabled }, APIKey: noKey, NewClient: xpanse.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: airvpn.ProviderName, DisplayName: "AirVPN", Enabled: func(s session.Session) *bool { return s.Providers.AirVPN.Enabled }, APIKey: noKey, NewClient: airvpn.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: asndrop.ProviderName, DisplayName: "ASN-DROP", Enabled: func(s session.Session) *bool { return s.Providers.ASNDrop.Enabled }, APIKey: noKey, NewClient: asndrop.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: ivpn.ProviderName, DisplayName: "IVPN", Enabled: func(s session.Session) *bool { return s.Providers.IVPN.Enabled }, APIKey: noKey, NewClient: ivpn.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: surfshark.ProviderName, DisplayName: "Surfshark", Enabled: func(s session.Session) *bool { return s.Providers.Surfshark.Enabled }, APIKey: noKey, NewClient: surfshark.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: quiccloud.ProviderName, DisplayName: "QUIC.cloud", Enabled: func(s session.Session) *bool { return s.Providers.QuicCloud.Enabled }, APIKey: noKey, NewClient: quiccloud.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: stopforumspam.ProviderName, DisplayName: "StopForumSpam", Enabled: func(s session.Session) *bool { return s.Providers.StopForumSpam.Enabled }, APIKey: noKey, NewClient: stopforumspam.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: binarydefense.ProviderName, DisplayName: "Binary Defense", Enabled: func(s session.Session) *bool { return s.Providers.BinaryDefense.Enabled }, APIKey: noKey, NewClient: binarydefense.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: telegram.ProviderName, DisplayName: "Telegram", Enabled: func(s session.Session) *bool { return s.Providers.Telegram.Enabled }, APIKey: noKey, NewClient: telegram.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: ipsum.ProviderName, DisplayName: "IPsum", Enabled: func(s session.Session) *bool { return s.Providers.IPsum.Enabled }, APIKey: noKey, NewClient: ipsum.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: x4bnet.ProviderName, DisplayName: "X4BNet", Enabled: func(s session.Session) *bool { return s.Providers.X4BNet.Enabled }, APIKey: noKey, NewClient: x4bnet.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: circleci.ProviderName, DisplayName: "CircleCI", Enabled: func(s session.Session) *bool { return s.Providers.CircleCI.Enabled }, APIKey: noKey, NewClient: circleci.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
		{Name: threatfox.ProviderName, DisplayName: "ThreatFox", Enabled: func(s session.Session) *bool { return s.Providers.ThreatFox.Enabled }, APIKey: func(s session.Session) string { return s.Providers.ThreatFox.APIKey }, NewClient: threatfox.NewProviderClient, SupportsRating: true, KeyEnv: "THREATFOX_API_KEY", SignupURL: "https://auth.abuse.ch/"},
		{Name: salesforce.ProviderName, DisplayName: "Salesforce", Enabled: func(s session.Session) *bool { return s.Providers.Salesforce.Enabled }, APIKey: noKey, NewClient: salesforce.NewProviderClient, SupportsRating: true, DefaultEnabled: true},
	}
}

func noKey(_ session.Session) string { return "" }
