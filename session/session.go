package session

import (
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dgraph-io/badger/v4"
	"github.com/hashicorp/go-retryablehttp"
	"gopkg.in/yaml.v3"
)

const (
	DefaultMaxReports      = 5
	DefaultConfigFileName  = "config.yaml"
	defaultDIRPermissions  = 0o700
	defaultFilePermissions = 0o600
	cacheDirName           = "cache"
)

//go:embed config.yaml
var DefaultConfig string

type Stats struct {
	Mu                  sync.Mutex
	InitialiseDuration  map[string]time.Duration
	InitialiseUsedCache map[string]bool
	FindHostDuration    map[string]time.Duration
	FindHostUsedCache   map[string]bool
	CreateTableDuration map[string]time.Duration
}

func CreateStats() *Stats {
	return &Stats{
		InitialiseDuration:  make(map[string]time.Duration),
		InitialiseUsedCache: make(map[string]bool),
		FindHostDuration:    make(map[string]time.Duration),
		FindHostUsedCache:   make(map[string]bool),
		CreateTableDuration: make(map[string]time.Duration),
	}
}

type Messages struct {
	Mu      sync.Mutex
	Info    []string
	Warning []string
	Error   []string
	// Tip holds suggestions, such as adding API keys, shown after results
	Tip []string
}

func (m *Messages) AddInfo(msg string) {
	m.Mu.Lock()
	defer m.Mu.Unlock()

	m.Info = append(m.Info, msg)
}

func (m *Messages) AddWarn(msg string) {
	m.Mu.Lock()

	defer m.Mu.Unlock()

	m.Warning = append(m.Warning, msg)
}

func (m *Messages) AddError(msg string) {
	m.Mu.Lock()

	defer m.Mu.Unlock()

	m.Error = append(m.Error, msg)
}

// ErrorCount returns how many errors have been recorded, for a caller that
// wants the ones added after a point in time.
func (m *Messages) ErrorCount() int {
	m.Mu.Lock()
	defer m.Mu.Unlock()

	return len(m.Error)
}

// ErrorsSince returns the errors recorded after the first n, so a caller can
// show what one piece of work reported.
func (m *Messages) ErrorsSince(n int) []string {
	m.Mu.Lock()
	defer m.Mu.Unlock()

	if n >= len(m.Error) {
		return nil
	}

	return slices.Clone(m.Error[n:])
}

func (m *Messages) AddTip(msg string) {
	m.Mu.Lock()

	defer m.Mu.Unlock()

	m.Tip = append(m.Tip, msg)
}

func New() *Session {
	return &Session{
		Stats:    CreateStats(),
		Messages: &Messages{},
	}
}

func (c *Session) Validate() error {
	switch {
	case c.Logger == nil:
		return ErrLoggerNotSet
	case c.Stats == nil:
		return ErrStatsNotSet
	case c.Cache == nil:
		return ErrCacheNotSet
	}

	return nil
}

type RatingConfig struct {
	ConfigPath   string `mapstructure:"config-path"`
	UseAI        bool   `mapstructure:"use-ai"`
	OpenAIAPIKey string `mapstructure:"openai-api-key"`
}

type Config struct {
	Global GlobalConfig `mapstructure:"global"`
	Rating RatingConfig `mapstructure:"rating"`
}

type GlobalConfig struct {
	LogLevel            string `mapstructure:"log-level"`
	Output              string `mapstructure:"output"`
	HomeDir             string
	IndentSpaces        int      `mapstructure:"indent-spaces"`
	Ports               []string `mapstructure:"ports"`
	MaxValueChars       int32    `mapstructure:"max-value-chars"`
	MaxAge              string   `mapstructure:"max-age"`
	MaxReports          int      `mapstructure:"max-reports"`
	DisableCache        bool     `mapstructure:"disable-cache"`
	Style               string   `mapstructure:"style"`
	InitialiseCacheOnly bool
	FilterProviders     []string `mapstructure:"filter-providers"`
	// DisableTips hides tips, such as suggesting API keys after a lookup
	// that few providers returned data for.
	DisableTips bool `mapstructure:"disable_tips"`
}

type Session struct {
	App struct {
		Version string
		SemVer  string
	}
	Logger   *slog.Logger
	Stats    *Stats
	Target   *os.File
	Output   string
	Messages *Messages
	Cache    *badger.DB
	Config   Config

	HTTPClient   *retryablehttp.Client
	Host         netip.Addr
	Providers    Providers `mapstructure:"providers"`
	HideProgress bool      `mapstructure:"hide-progress"`

	UseTestData bool
}

type Providers struct {
	AbuseIPDB struct {
		APIKey         string
		Enabled        *bool  `mapstructure:"enabled"`
		ResultCacheTTL int64  `mapstructure:"result_cache_ttl"`
		MaxAge         int    `mapstructure:"max-age"`
		OutputPriority *int32 `mapstructure:"output_priority"`
	} `mapstructure:"abuseipdb"`
	Alibaba struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"alibaba"`
	Annotated struct {
		Enabled          *bool    `mapstructure:"enabled"`
		DocumentCacheTTL int64    `mapstructure:"document_cache_ttl"`
		Paths            []string `mapstructure:"paths"`
		OutputPriority   *int32   `mapstructure:"output_priority"`
	} `mapstructure:"annotated"`
	AWS struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"aws"`
	Azure struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"azure"`
	AzureWAF struct {
		Enabled          *bool    `mapstructure:"enabled"`
		ResourceIDs      []string `mapstructure:"resource_ids"`
		DocumentCacheTTL int64    `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32   `mapstructure:"output_priority"`
	} `mapstructure:"azurewaf"`
	Bingbot struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"bingbot"`
	CriminalIP struct {
		APIKey         string
		ResultCacheTTL int64  `mapstructure:"result_cache_ttl"`
		Enabled        *bool  `mapstructure:"enabled"`
		OutputPriority *int32 `mapstructure:"output_priority"`
	} `mapstructure:"criminalip"`
	DigitalOcean struct {
		Enabled          *bool `mapstructure:"enabled"`
		DocumentCacheTTL int64 `mapstructure:"document_cache_ttl"`
		URL              string
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"digitalocean"`
	GCP struct {
		Enabled          *bool `mapstructure:"enabled"`
		DocumentCacheTTL int64 `mapstructure:"document_cache_ttl"`
		URL              string
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"gcp"`
	Google struct {
		Enabled          *bool `mapstructure:"enabled"`
		DocumentCacheTTL int64 `mapstructure:"document_cache_ttl"`
		URL              string
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"google"`
	Googlebot struct {
		Enabled          *bool `mapstructure:"enabled"`
		DocumentCacheTTL int64 `mapstructure:"document_cache_ttl"`
		URL              string
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"googlebot"`
	GoogleSC struct {
		Enabled          *bool `mapstructure:"enabled"`
		DocumentCacheTTL int64 `mapstructure:"document_cache_ttl"`
		URL              string
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"googlesc"`
	Hetzner struct {
		Enabled          *bool `mapstructure:"enabled"`
		DocumentCacheTTL int64 `mapstructure:"document_cache_ttl"`
		URL              string
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"hetzner"`
	Huawei struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"huawei"`
	ICloudPR struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"icloudpr"`
	IPAPI struct {
		APIKey         string
		Enabled        *bool  `mapstructure:"enabled"`
		ResultCacheTTL int64  `mapstructure:"result_cache_ttl"`
		OutputPriority *int32 `mapstructure:"output_priority"`
	} `mapstructure:"ipapi"`
	IPAPICom struct {
		Enabled        *bool  `mapstructure:"enabled"`
		ResultCacheTTL int64  `mapstructure:"result_cache_ttl"`
		OutputPriority *int32 `mapstructure:"output_priority"`
	} `mapstructure:"ipapicom"`
	IP2Location struct {
		Enabled        *bool  `mapstructure:"enabled"`
		APIKey         string `mapstructure:"api_key"`
		OutputPriority *int32 `mapstructure:"output_priority"`
		ResultCacheTTL int64  `mapstructure:"result_cache_ttl"`
	} `mapstructure:"ip2location"`
	InternetDB struct {
		Enabled        *bool  `mapstructure:"enabled"`
		ResultCacheTTL int64  `mapstructure:"result_cache_ttl"`
		OutputPriority *int32 `mapstructure:"output_priority"`
	} `mapstructure:"internetdb"`
	IPToASN struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"iptoasn"`
	IPQS struct {
		APIKey         string
		Enabled        *bool  `mapstructure:"enabled"`
		ResultCacheTTL int64  `mapstructure:"result_cache_ttl"`
		OutputPriority *int32 `mapstructure:"output_priority"`
	} `mapstructure:"ipqs"`
	IPURL struct {
		Enabled          *bool    `mapstructure:"enabled"`
		DocumentCacheTTL int64    `mapstructure:"document_cache_ttl"`
		URLs             []string `mapstructure:"urls"`
		OutputPriority   *int32   `mapstructure:"output_priority"`
	} `mapstructure:"ipurl"`
	Linode struct {
		Enabled          *bool `mapstructure:"enabled"`
		DocumentCacheTTL int64 `mapstructure:"document_cache_ttl"`
		URL              string
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"linode"`
	M247 struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"m247"`
	AirVPN struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"airvpn"`
	IVPN struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"ivpn"`
	Surfshark struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"surfshark"`
	QuicCloud struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"quiccloud"`
	StopForumSpam struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"stopforumspam"`
	BinaryDefense struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"binarydefense"`
	Telegram struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"telegram"`
	IPsum struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"ipsum"`
	X4BNet struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"x4bnet"`
	CircleCI struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"circleci"`
	ThreatFox struct {
		Enabled          *bool  `mapstructure:"enabled"`
		APIKey           string `mapstructure:"api_key"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"threatfox"`
	ASNDrop struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"asndrop"`
	HetrixTools struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"hetrixtools"`
	NodePing struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"nodeping"`
	Qualys struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"qualys"`
	OhDear struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"ohdear"`
	Rapid7 struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"rapid7"`
	Intruder struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"intruder"`
	Invicti struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"invicti"`
	Xpanse struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"xpanse"`
	Mullvad struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"mullvad"`
	OVH struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"ovh"`
	OpenAI struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		GPTBotURL        string `mapstructure:"gptbot_url"`
		SearchBotURL     string `mapstructure:"searchbot_url"`
		ChatGPTUserURL   string `mapstructure:"chatgpt_user_url"`
		AdsBotURL        string `mapstructure:"adsbot_url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"openai"`
	Scaleway struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"scaleway"`
	Salesforce struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"salesforce"`
	Shodan struct {
		APIKey         string
		ResultCacheTTL int64  `mapstructure:"result_cache_ttl"`
		Enabled        *bool  `mapstructure:"enabled"`
		OutputPriority *int32 `mapstructure:"output_priority"`
	} `mapstructure:"shodan"`
	PTR struct {
		Enabled        *bool    `mapstructure:"enabled"`
		ResultCacheTTL int64    `mapstructure:"result_cache_ttl"`
		Nameservers    []string `mapstructure:"nameservers"`
		OutputPriority *int32   `mapstructure:"output_priority"`
	} `mapstructure:"ptr"`
	VirusTotal struct {
		APIKey         string
		ResultCacheTTL int64  `mapstructure:"result_cache_ttl"`
		ShowProviders  *bool  `mapstructure:"show_providers"`
		ShowUnrated    *bool  `mapstructure:"show_unrated"`
		ShowHarmless   *bool  `mapstructure:"show_harmless"`
		ShowClean      *bool  `mapstructure:"show_clean"`
		Enabled        *bool  `mapstructure:"enabled"`
		OutputPriority *int32 `mapstructure:"output_priority"`
	} `mapstructure:"virustotal"`
	Vultr struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"vultr"`
	Zscaler struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		URL              string `mapstructure:"url"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"zscaler"`
	Ahrefs struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"ahrefs"`
	Applebot struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"applebot"`
	Amazonbot struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"amazonbot"`
	CCBot struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"ccbot"`
	Akamai struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"akamai"`
	Atlassian struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"atlassian"`
	Cloudflare struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"cloudflare"`
	DuckDuckBot struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"duckduckbot"`
	PerplexityBot struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"perplexitybot"`
	Fastly struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"fastly"`
	GitHub struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"github"`
	GitLab struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"gitlab"`
	GoogleUTF struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"googleutf"`
	GoogleUTA struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"googleuta"`
	GoogleUTFG struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"googleutfg"`
	OCI struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"oci"`
	Bunny struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"bunny"`
	CacheFly struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"cachefly"`
	CDN77 struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"cdn77"`
	Contabo struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"contabo"`
	Datadog struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"datadog"`
	Flyio struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"flyio"`
	IBMCloud struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"ibmcloud"`
	Imperva struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"imperva"`
	Intercom struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"intercom"`
	Leaseweb struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"leaseweb"`
	Render struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"render"`
	Stripe struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"stripe"`
	Tencent struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"tencent"`
	Anthropic struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"anthropic"`
	BlocklistDE struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"blocklistde"`
	CINSScore struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"cinsscore"`
	DShield struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"dshield"`
	EmergingThreats struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"emergingthreats"`
	Spamhaus struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"spamhaus"`
	UptimeRobot struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"uptimerobot"`
	Cymru struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"cymru"`
	GreenSnow struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"greensnow"`
	BetterStack struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"betterstack"`
	Checkly struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"checkly"`
	Feodo struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"feodo"`
	Tor struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"tor"`
	M365 struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"m365"`
	Okta struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"okta"`
	Grafana struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"grafana"`
	Sentry struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"sentry"`
	Site24x7 struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"site24x7"`
	Updown struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"updown"`
	Uptrends struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"uptrends"`
	Detectify struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"detectify"`
	OneTrust struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"onetrust"`
	Tenable struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"tenable"`
	Gcore struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"gcore"`
	NewRelic struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"newrelic"`
	Pingdom struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"pingdom"`
	StatusCake struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"statuscake"`
	Zoom struct {
		Enabled          *bool  `mapstructure:"enabled"`
		DocumentCacheTTL int64  `mapstructure:"document_cache_ttl"`
		OutputPriority   *int32 `mapstructure:"output_priority"`
	} `mapstructure:"zoom"`
}

func unmarshalConfig(data []byte) (*Session, error) {
	var conf Session
	if err := yaml.Unmarshal(data, &conf); err != nil {
		return nil, fmt.Errorf("failed to unmarshal session: %w", err)
	}

	return &conf, nil
}

// CreateDefaultConfigIfMissing creates a default session configuration file if it does not exist
// and returns true if it was created, or false if it already exists
func CreateDefaultConfigIfMissing(path string) (bool, error) {
	if path == "" {
		return false, errors.New("session path not specified")
	}

	// check if session already exists
	_, err := os.Stat(filepath.Join(path, DefaultConfigFileName))

	switch {
	case err == nil:
		return false, nil
	case os.IsNotExist(err):
		// check default session is valid
		if _, err = unmarshalConfig([]byte(DefaultConfig)); err != nil {
			return false, fmt.Errorf("default session invalid: %w", err)
		}

		// create dir specified in path argument if missing
		if _, err = os.Stat(path); os.IsNotExist(err) {
			if err = os.MkdirAll(path, defaultDIRPermissions); err != nil {
				return false, fmt.Errorf("failed to create session directory: %w", err)
			}
		}

		if err = os.WriteFile(filepath.Join(path, DefaultConfigFileName), []byte(DefaultConfig), defaultFilePermissions); err != nil {
			return false, fmt.Errorf("failed to write default session: %w", err)
		}
	default:
		return false, fmt.Errorf("failed to stat session directory: %w", err)
	}

	return true, nil
}

// CreateConfigPathStructure creates all the necessary paths under session root if they don't exist
// and returns an error if it fails to create the directory, or the session root does not exist
func CreateConfigPathStructure(configRoot string) error {
	// check session root exists
	_, err := os.Stat(configRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("session root does not exist: %w", err)
		}
	}

	for _, dir := range []string{cacheDirName} {
		_, err = os.Stat(filepath.Join(configRoot, dir))
		if err != nil {
			if os.IsNotExist(err) {
				mErr := os.MkdirAll(filepath.Join(configRoot, dir), defaultDIRPermissions)
				if mErr != nil {
					return fmt.Errorf("failed to create %s directory: %w", dir, mErr)
				}
			} else {
				return fmt.Errorf("failed to stat %s directory: %w", dir, err)
			}
		}
	}

	return nil
}

// GetConfigRoot returns the root path for the app's session directory
// if root is specified, it will use that, otherwise it will use the user's home directory
// HomePlaceholder is the token the shipped default config uses to stand in for
// the user's home directory. The config file is written on first run, before
// the home directory is known to it, so paths are stored with the placeholder
// and expanded when read.
const HomePlaceholder = "<home>"

// ExpandHome replaces the home directory placeholder in path with homeDir. A
// path without the placeholder, and any path given when homeDir is unknown, is
// returned unchanged.
func ExpandHome(path, homeDir string) string {
	if path == "" || homeDir == "" {
		return path
	}

	if !strings.Contains(path, HomePlaceholder) {
		return path
	}

	return filepath.Clean(strings.ReplaceAll(path, HomePlaceholder, homeDir))
}

func GetConfigRoot(root string, homeDir string, appName string) string {
	// if root specified then use that
	if root != "" {
		return filepath.Join(root, ".config", appName)
	}

	// otherwise, use the user's home directory
	return filepath.Join(homeDir, ".config", appName)
}
