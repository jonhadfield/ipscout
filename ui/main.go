package ui

import (
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	c "github.com/jonhadfield/ipscout/constants"
	"github.com/jonhadfield/ipscout/helpers"

	"github.com/jonhadfield/ipscout/session"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// UI Layout Constants
const (
	// Grid dimensions
	GridRows          = 4
	GridColumns       = 2
	ProvidersColWidth = 18

	// Grid row indices
	TopBarRow  = 0
	HeaderRow  = 1
	ContentRow = 2
	FooterRow  = 3

	// Grid column indices
	ProvidersCol = 0
	ResultsCol   = 1

	// Provider list indices
	PTRProviderIndex = 0

	// File permissions
	LogFilePerms = 0o666

	// UI Messages
	PressEnterMsg   = "Press enter to load"
	PlaceholderText = "  Enter IP address or FQDN/hostname"
	FooterText      = "(i) input | (p) providers | (←) back to providers | (→) focus results | (q) quit | Ctrl+C confirm quit"
	ProvidersHeader = "Providers"
	ResultsHeader   = "Results"
	LogFileName     = "app.log"

	// Icon alternation
	emojiDocument = "📄"
	emojiGlobe    = "🌐"      // Globe icon
	emojiInvader  = "👾"      // Network icon
	emojiLaptop   = "💻"      // Shield icon
	emojiCloud    = "\u2601" // Cloud icon

	// Loading spinner
	LoadingMsg = "Loading provider data..."
)

const (
	providerAnnotated       = "annotated"
	providerPTR             = "ptr"
	providerShodan          = "shodan"
	providerIPAPI           = "ipapi"
	providerIPAPICom        = "ipapicom"
	providerIP2Location     = "ip2location"
	providerInternetDB      = "internetdb"
	providerIPToASN         = "iptoasn"
	providerIPURL           = "ipurl"
	providerGooglebot       = "googlebot"
	providerHetzner         = "hetzner"
	providerIPQS            = "ipqs"
	providerAbuseIPDB       = "abuseipdb"
	providerAlibaba         = "alibaba"
	providerVirusTotal      = "virustotal"
	providerAWS             = "aws"
	providerAzure           = "azure"
	providerAzureWAF        = "azurewaf"
	providerBingbot         = "bingbot"
	providerCriminalIP      = "criminalip"
	providerDigitalOcean    = "digitalocean"
	providerGCP             = "gcp"
	providerGoogle          = "google"
	providerGoogleSC        = "googlesc"
	providerICloudPR        = "icloudpr"
	providerLinode          = "linode"
	providerM247            = "m247"
	providerOpenAI          = "openai"
	providerOVH             = "ovh"
	providerScaleway        = "scaleway"
	providerVultr           = "vultr"
	providerZscaler         = "zscaler"
	providerAkamai          = "akamai"
	providerCloudflare      = "cloudflare"
	providerFastly          = "fastly"
	providerGitHub          = "github"
	providerGoogleUTF       = "googleutf"
	providerGoogleUTA       = "googleuta"
	providerGoogleUTFG      = "googleutfg"
	providerOCI             = "oci"
	providerAhrefs          = "ahrefs"
	providerApplebot        = "applebot"
	providerDuckDuckBot     = "duckduckbot"
	providerPerplexity      = "perplexitybot"
	providerAnthropic       = "anthropic"
	providerBlocklistDE     = "blocklistde"
	providerCINSScore       = "cinsscore"
	providerDShield         = "dshield"
	providerEmergingThreats = "emergingthreats"
	providerSpamhaus        = "spamhaus"
	providerUptimeRobot     = "uptimerobot"
	providerAtlassian       = "atlassian"
	providerBunny           = "bunny"
	providerCDN77           = "cdn77"
	providerContabo         = "contabo"
	providerDatadog         = "datadog"
	providerFlyio           = "flyio"
	providerIBMCloud        = "ibmcloud"
	providerImperva         = "imperva"
	providerLeaseweb        = "leaseweb"
	providerRender          = "render"
	providerStripe          = "stripe"
	providerTencent         = "tencent"
	providerCymru           = "cymru"
	providerGreenSnow       = "greensnow"
	providerBetterStack     = "betterstack"
	providerCheckly         = "checkly"
	providerFeodo           = "feodo"
	providerTor             = "tor"
	providerM365            = "m365"
	providerOkta            = "okta"
	providerGrafana         = "grafana"
	providerSentry          = "sentry"
	providerSite24x7        = "site24x7"
	providerUpdown          = "updown"
	providerUptrends        = "uptrends"
	providerDetectify       = "detectify"
	providerOneTrust        = "onetrust"
	providerTenable         = "tenable"
	providerGcore           = "gcore"
	providerNewRelic        = "newrelic"
	providerPingdom         = "pingdom"
	providerStatusCake      = "statuscake"
	providerZoom            = "zoom"
	providerAmazonbot       = "amazonbot"
	providerCacheFly        = "cachefly"
	providerCCBot           = "ccbot"
	providerGitLab          = "gitlab"
	providerHuawei          = "huawei"
	providerIntercom        = "intercom"
	providerASNDrop         = "asndrop"
	providerAirVPN          = "airvpn"
	providerIVPN            = "ivpn"
	providerSurfshark       = "surfshark"
	providerQuicCloud       = "quiccloud"
	providerStopForumSpam   = "stopforumspam"
	providerBinaryDefense   = "binarydefense"
	providerTelegram        = "telegram"
	providerIPsum           = "ipsum"
	providerX4BNet          = "x4bnet"
	providerCircleCI        = "circleci"
	providerThreatFox       = "threatfox"
	providerHetrixTools     = "hetrixtools"
	providerNodePing        = "nodeping"
	providerQualys          = "qualys"
	providerOhDear          = "ohdear"
	providerRapid7          = "rapid7"
	providerIntruder        = "intruder"
	providerInvicti         = "invicti"
	providerXpanse          = "xpanse"
	providerMullvad         = "mullvad"
	providerSalesforce      = "salesforce"
)

var providerIcons = map[string]string{
	providerAnnotated:       emojiDocument,
	providerPTR:             emojiGlobe,
	providerShodan:          emojiInvader,
	providerIPAPI:           emojiGlobe,
	providerIPAPICom:        emojiGlobe,
	providerIP2Location:     emojiGlobe,
	providerInternetDB:      emojiInvader,
	providerIPToASN:         emojiGlobe,
	providerIPURL:           emojiGlobe,
	providerGooglebot:       emojiInvader,
	providerHetzner:         emojiCloud,
	providerIPQS:            emojiInvader,
	providerAbuseIPDB:       emojiInvader,
	providerAlibaba:         emojiCloud,
	providerVirusTotal:      emojiInvader,
	providerAWS:             emojiCloud,
	providerAzure:           emojiCloud,
	providerAzureWAF:        emojiCloud,
	providerBingbot:         emojiInvader,
	providerCriminalIP:      emojiInvader,
	providerDigitalOcean:    emojiLaptop,
	providerGCP:             emojiCloud,
	providerGoogle:          emojiLaptop,
	providerGoogleSC:        emojiLaptop,
	providerICloudPR:        emojiLaptop,
	providerLinode:          emojiCloud,
	providerM247:            emojiCloud,
	providerOpenAI:          emojiInvader,
	providerOVH:             emojiCloud,
	providerScaleway:        emojiCloud,
	providerVultr:           emojiCloud,
	providerZscaler:         emojiCloud,
	providerAkamai:          emojiCloud,
	providerCloudflare:      emojiCloud,
	providerFastly:          emojiCloud,
	providerGitHub:          emojiLaptop,
	providerGoogleUTF:       emojiInvader,
	providerGoogleUTA:       emojiInvader,
	providerGoogleUTFG:      emojiInvader,
	providerOCI:             emojiCloud,
	providerAhrefs:          emojiInvader,
	providerApplebot:        emojiInvader,
	providerDuckDuckBot:     emojiInvader,
	providerPerplexity:      emojiInvader,
	providerAnthropic:       emojiInvader,
	providerBlocklistDE:     emojiInvader,
	providerCymru:           emojiInvader,
	providerGreenSnow:       emojiInvader,
	providerBetterStack:     emojiCloud,
	providerCheckly:         emojiCloud,
	providerFeodo:           emojiInvader,
	providerTor:             emojiInvader,
	providerM365:            emojiCloud,
	providerOkta:            emojiCloud,
	providerGrafana:         emojiCloud,
	providerSentry:          emojiCloud,
	providerSite24x7:        emojiCloud,
	providerUpdown:          emojiCloud,
	providerUptrends:        emojiCloud,
	providerDetectify:       emojiInvader,
	providerOneTrust:        emojiInvader,
	providerTenable:         emojiInvader,
	providerGcore:           emojiCloud,
	providerNewRelic:        emojiCloud,
	providerPingdom:         emojiCloud,
	providerStatusCake:      emojiCloud,
	providerZoom:            emojiLaptop,
	providerAmazonbot:       emojiInvader,
	providerCacheFly:        emojiCloud,
	providerCCBot:           emojiInvader,
	providerGitLab:          emojiLaptop,
	providerHuawei:          emojiCloud,
	providerIntercom:        emojiLaptop,
	providerASNDrop:         emojiInvader,
	providerAirVPN:          emojiInvader,
	providerIVPN:            emojiInvader,
	providerSurfshark:       emojiInvader,
	providerQuicCloud:       emojiCloud,
	providerStopForumSpam:   emojiInvader,
	providerBinaryDefense:   emojiInvader,
	providerTelegram:        emojiLaptop,
	providerIPsum:           emojiInvader,
	providerX4BNet:          emojiInvader,
	providerCircleCI:        emojiLaptop,
	providerThreatFox:       emojiInvader,
	providerHetrixTools:     emojiCloud,
	providerNodePing:        emojiCloud,
	providerQualys:          emojiInvader,
	providerOhDear:          emojiCloud,
	providerRapid7:          emojiInvader,
	providerIntruder:        emojiInvader,
	providerInvicti:         emojiInvader,
	providerXpanse:          emojiInvader,
	providerMullvad:         emojiGlobe,
	providerSalesforce:      emojiLaptop,
	providerCINSScore:       emojiInvader,
	providerDShield:         emojiInvader,
	providerEmergingThreats: emojiInvader,
	providerSpamhaus:        emojiInvader,
	providerUptimeRobot:     emojiCloud,
	providerAtlassian:       emojiLaptop,
	providerBunny:           emojiCloud,
	providerCDN77:           emojiCloud,
	providerContabo:         emojiCloud,
	providerDatadog:         emojiLaptop,
	providerFlyio:           emojiCloud,
	providerIBMCloud:        emojiCloud,
	providerImperva:         emojiCloud,
	providerLeaseweb:        emojiCloud,
	providerRender:          emojiCloud,
	providerStripe:          emojiLaptop,
	providerTencent:         emojiCloud,
}

type providerResult struct {
	text  string
	table *tview.Table
}

type providerFunc func(string, *session.Session) providerResult

// isNoDataResult checks if the result indicates no data was found
func isNoDataResult(result providerResult) bool {
	// Check text-based results first - these are usually errors
	if result.table == nil {
		text := result.text
		// Check for exact matches
		if text == ErrMsgNoDataFound ||
			text == ErrMsgNoDataAvailable ||
			text == ErrMsgServiceError ||
			text == ErrMsgConnectionFailed ||
			text == ErrMsgInvalidDataFormat ||
			text == ErrMsgProviderNotConfigured ||
			text == ErrMsgAuthenticationRequired ||
			text == ErrMsgServiceTemporarilyUnavailable ||
			text == ErrMsgInvalidIPAddress ||
			text == ErrMsgAPIKeyRejected ||
			text == ErrMsgFailureReported {
			return true
		}

		// Check for provider-prefixed "no data" messages (e.g., "annotated: No data found")
		if strings.Contains(text, ": "+ErrMsgNoDataFound) ||
			strings.Contains(text, ": "+ErrMsgNoDataAvailable) ||
			strings.Contains(text, ": "+ErrMsgServiceError) ||
			strings.Contains(text, ": "+ErrMsgConnectionFailed) ||
			strings.Contains(text, ": "+ErrMsgProviderNotConfigured) ||
			strings.Contains(text, ": "+ErrMsgAuthenticationRequired) ||
			strings.Contains(text, ": "+ErrMsgServiceTemporarilyUnavailable) ||
			strings.Contains(text, ": "+ErrMsgInvalidIPAddress) {
			return true
		}

		return false
	}

	// For table results, use simpler logic
	const minRowsWithData = 2

	table := result.table
	if table.GetRowCount() < minRowsWithData {
		return true // Only header row means no data
	}

	// Check for specific "no data" patterns in table cells
	for row := 1; row < table.GetRowCount(); row++ {
		for col := 0; col < table.GetColumnCount(); col++ { //nolint:intrange // Maintain compatibility
			cell := table.GetCell(row, col)
			if cell != nil {
				cellText := cell.Text
				// Look for explicit "no data" patterns
				if strings.Contains(cellText, "No ") &&
					(strings.Contains(cellText, "prefix found") ||
						strings.Contains(cellText, "network found") ||
						strings.Contains(cellText, "records found") ||
						strings.Contains(cellText, "URL prefixes found") ||
						strings.Contains(cellText, "data available")) {
					return true
				}
			}
		}
	}

	return false // Table has actual data
}

// createLoadingSpinner creates an animated loading spinner
func createLoadingSpinner(app *tview.Application, text string) (*tview.TextView, chan bool) {
	const spinnerIntervalMs = 120

	spinnerChars := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

	spinnerView := tview.NewTextView()
	spinnerView.SetBackgroundColor(tcell.ColorBlack)
	spinnerView.SetTextColor(tcell.ColorLightCyan)
	spinnerView.SetTextAlign(tview.AlignCenter)
	spinnerView.SetBorder(false)
	spinnerView.SetDynamicColors(true)

	// Set initial text
	spinnerView.SetText(fmt.Sprintf("[lightcyan]%s %s[-]", spinnerChars[0], text))

	stopChan := make(chan bool, 1)

	go func() {
		index := 0
		ticker := time.NewTicker(spinnerIntervalMs * time.Millisecond)

		defer ticker.Stop()

		for {
			select {
			case <-stopChan:
				return
			case <-ticker.C:
				currentIndex := index

				app.QueueUpdateDraw(func() {
					spinnerView.SetText(fmt.Sprintf("[lightcyan]%s %s[-]",
						spinnerChars[currentIndex], text))
				})

				index = (index + 1) % len(spinnerChars)
			}
		}
	}()

	return spinnerView, stopChan
}

// addActiveIndicatorToTable adds the ▶ arrow to the table header
func addActiveIndicatorToTable(table *tview.Table, providerName string) {
	if table == nil {
		return
	}

	// Get the current header cell
	headerCell := table.GetCell(0, 0)
	if headerCell == nil {
		return
	}

	currentText := headerCell.Text
	// Only add arrow if it's not already there
	if !strings.HasPrefix(currentText, " ▶") {
		newText := strings.Replace(currentText, " "+strings.ToUpper(providerName), " ▶ "+strings.ToUpper(providerName), 1)
		// Handle special cases
		switch providerName {
		case providerIPAPI:
			newText = strings.Replace(currentText, " IPAPI", " ▶ IPAPI", 1)
		case providerIPAPICom:
			newText = strings.Replace(currentText, " ip-api.com", " ▶ ip-api.com", 1)
		case providerIP2Location:
			newText = strings.Replace(currentText, " IP2Location.io", " ▶ IP2Location.io", 1)
		case providerInternetDB:
			newText = strings.Replace(currentText, " InternetDB", " ▶ InternetDB", 1)
		case providerIPToASN:
			newText = strings.Replace(currentText, " IPtoASN", " ▶ IPtoASN", 1)
		case providerIPURL:
			newText = strings.Replace(currentText, " IP URL", " ▶ IP URL", 1)
		case providerGooglebot:
			newText = strings.Replace(currentText, " GOOGLEBOT", " ▶ GOOGLEBOT", 1)
		case providerHetzner:
			newText = strings.Replace(currentText, " HETZNER", " ▶ HETZNER", 1)
		case providerIPQS:
			newText = strings.Replace(currentText, " IPQS", " ▶ IPQS", 1)
		case providerAbuseIPDB:
			newText = strings.Replace(currentText, " ABUSEIPDB", " ▶ ABUSEIPDB", 1)
		case providerAnnotated:
			newText = strings.Replace(currentText, " Annotated", " ▶ Annotated", 1)
		case providerAlibaba:
			newText = strings.Replace(currentText, " Alibaba", " ▶ Alibaba", 1)
		case providerVirusTotal:
			newText = strings.Replace(currentText, " VIRUSTOTAL", " ▶ VIRUSTOTAL", 1)
		case providerAWS:
			newText = strings.Replace(currentText, " AWS", " ▶ AWS", 1)
		case providerAzure:
			newText = strings.Replace(currentText, " Azure", " ▶ Azure", 1)
		case providerAzureWAF:
			newText = strings.Replace(currentText, " Azure WAF", " ▶ Azure WAF", 1)
		case providerBingbot:
			newText = strings.Replace(currentText, " Bingbot", " ▶ Bingbot", 1)
		case providerGCP:
			newText = strings.Replace(currentText, " GCP", " ▶ GCP", 1)
		case providerDigitalOcean:
			newText = strings.Replace(currentText, " DigitalOcean", " ▶ DigitalOcean", 1)
		case providerCriminalIP:
			newText = strings.Replace(currentText, " CriminalIP", " ▶ CriminalIP", 1)
		case providerGoogle:
			newText = strings.Replace(currentText, " Google", " ▶ Google", 1)
		case providerGoogleSC:
			newText = strings.Replace(currentText, " Google Special Crawler", " ▶ Google Special Crawler", 1)
		case providerICloudPR:
			newText = strings.Replace(currentText, " iCloud Private Relay", " ▶ iCloud Private Relay", 1)
		case providerLinode:
			newText = strings.Replace(currentText, " Linode", " ▶ Linode", 1)
		case providerScaleway:
			newText = strings.Replace(currentText, " Scaleway", " ▶ Scaleway", 1)
		case providerVultr:
			newText = strings.Replace(currentText, " Vultr", " ▶ Vultr", 1)
		case providerZscaler:
			newText = strings.Replace(currentText, " Zscaler", " ▶ Zscaler", 1)
		case providerAkamai:
			newText = strings.Replace(currentText, " Akamai", " ▶ Akamai", 1)
		case providerCloudflare:
			newText = strings.Replace(currentText, " Cloudflare", " ▶ Cloudflare", 1)
		case providerFastly:
			newText = strings.Replace(currentText, " Fastly", " ▶ Fastly", 1)
		case providerGitHub:
			newText = strings.Replace(currentText, " GitHub", " ▶ GitHub", 1)
		case providerGoogleUTF:
			newText = strings.Replace(currentText, " Google User-triggered Fetchers", " ▶ Google User-triggered Fetchers", 1)
		case providerGoogleUTA:
			newText = strings.Replace(currentText, " Google User-triggered Agents", " ▶ Google User-triggered Agents", 1)
		case providerGoogleUTFG:
			newText = strings.Replace(currentText, " Google User-triggered Fetchers (Google)", " ▶ Google User-triggered Fetchers (Google)", 1)
		case providerOCI:
			newText = strings.Replace(currentText, " Oracle Cloud (OCI)", " ▶ Oracle Cloud (OCI)", 1)
		case providerAhrefs:
			newText = strings.Replace(currentText, " AhrefsBot", " ▶ AhrefsBot", 1)
		case providerApplebot:
			newText = strings.Replace(currentText, " Applebot", " ▶ Applebot", 1)
		case providerDuckDuckBot:
			newText = strings.Replace(currentText, " DuckDuckBot", " ▶ DuckDuckBot", 1)
		case providerPerplexity:
			newText = strings.Replace(currentText, " PerplexityBot", " ▶ PerplexityBot", 1)
		case providerAnthropic:
			newText = strings.Replace(currentText, " Anthropic", " ▶ Anthropic", 1)
		case providerBlocklistDE:
			newText = strings.Replace(currentText, " Blocklist.de", " ▶ Blocklist.de", 1)
		case providerCymru:
			newText = strings.Replace(currentText, " Team Cymru Bogons", " ▶ Team Cymru Bogons", 1)
		case providerGreenSnow:
			newText = strings.Replace(currentText, " GreenSnow", " ▶ GreenSnow", 1)
		case providerBetterStack:
			newText = strings.Replace(currentText, " Better Stack", " ▶ Better Stack", 1)
		case providerCheckly:
			newText = strings.Replace(currentText, " Checkly", " ▶ Checkly", 1)
		case providerFeodo:
			newText = strings.Replace(currentText, " Feodo Tracker", " ▶ Feodo Tracker", 1)
		case providerTor:
			newText = strings.Replace(currentText, " Tor Exit Node", " ▶ Tor Exit Node", 1)
		case providerM365:
			newText = strings.Replace(currentText, " Microsoft 365", " ▶ Microsoft 365", 1)
		case providerOkta:
			newText = strings.Replace(currentText, " Okta", " ▶ Okta", 1)
		case providerGrafana:
			newText = strings.Replace(currentText, " Grafana", " ▶ Grafana", 1)
		case providerSentry:
			newText = strings.Replace(currentText, " Sentry", " ▶ Sentry", 1)
		case providerSite24x7:
			newText = strings.Replace(currentText, " Site24x7", " ▶ Site24x7", 1)
		case providerUpdown:
			newText = strings.Replace(currentText, " updown.io", " ▶ updown.io", 1)
		case providerUptrends:
			newText = strings.Replace(currentText, " Uptrends", " ▶ Uptrends", 1)
		case providerDetectify:
			newText = strings.Replace(currentText, " Detectify", " ▶ Detectify", 1)
		case providerOneTrust:
			newText = strings.Replace(currentText, " OneTrust", " ▶ OneTrust", 1)
		case providerTenable:
			newText = strings.Replace(currentText, " Tenable", " ▶ Tenable", 1)
		case providerGcore:
			newText = strings.Replace(currentText, " Gcore", " ▶ Gcore", 1)
		case providerNewRelic:
			newText = strings.Replace(currentText, " New Relic", " ▶ New Relic", 1)
		case providerPingdom:
			newText = strings.Replace(currentText, " Pingdom", " ▶ Pingdom", 1)
		case providerStatusCake:
			newText = strings.Replace(currentText, " StatusCake", " ▶ StatusCake", 1)
		case providerZoom:
			newText = strings.Replace(currentText, " Zoom", " ▶ Zoom", 1)
		case providerAmazonbot:
			newText = strings.Replace(currentText, " Amazonbot", " ▶ Amazonbot", 1)
		case providerCacheFly:
			newText = strings.Replace(currentText, " CacheFly", " ▶ CacheFly", 1)
		case providerCCBot:
			newText = strings.Replace(currentText, " CCBot", " ▶ CCBot", 1)
		case providerGitLab:
			newText = strings.Replace(currentText, " GitLab", " ▶ GitLab", 1)
		case providerHuawei:
			newText = strings.Replace(currentText, " Huawei Cloud", " ▶ Huawei Cloud", 1)
		case providerIntercom:
			newText = strings.Replace(currentText, " Intercom", " ▶ Intercom", 1)
		case providerASNDrop:
			newText = strings.Replace(currentText, " ASN-DROP", " ▶ ASN-DROP", 1)
		case providerAirVPN:
			newText = strings.Replace(currentText, " AirVPN", " ▶ AirVPN", 1)
		case providerIVPN:
			newText = strings.Replace(currentText, " IVPN", " ▶ IVPN", 1)
		case providerSurfshark:
			newText = strings.Replace(currentText, " Surfshark", " ▶ Surfshark", 1)
		case providerQuicCloud:
			newText = strings.Replace(currentText, " QUIC.cloud", " ▶ QUIC.cloud", 1)
		case providerStopForumSpam:
			newText = strings.Replace(currentText, " StopForumSpam", " ▶ StopForumSpam", 1)
		case providerBinaryDefense:
			newText = strings.Replace(currentText, " Binary Defense", " ▶ Binary Defense", 1)
		case providerTelegram:
			newText = strings.Replace(currentText, " Telegram", " ▶ Telegram", 1)
		case providerIPsum:
			newText = strings.Replace(currentText, " IPsum", " ▶ IPsum", 1)
		case providerX4BNet:
			newText = strings.Replace(currentText, " X4BNet", " ▶ X4BNet", 1)
		case providerCircleCI:
			newText = strings.Replace(currentText, " CircleCI", " ▶ CircleCI", 1)
		case providerThreatFox:
			newText = strings.Replace(currentText, " ThreatFox", " ▶ ThreatFox", 1)
		case providerHetrixTools:
			newText = strings.Replace(currentText, " HetrixTools", " ▶ HetrixTools", 1)
		case providerNodePing:
			newText = strings.Replace(currentText, " NodePing", " ▶ NodePing", 1)
		case providerQualys:
			newText = strings.Replace(currentText, " Qualys", " ▶ Qualys", 1)
		case providerOhDear:
			newText = strings.Replace(currentText, " Oh Dear", " ▶ Oh Dear", 1)
		case providerRapid7:
			newText = strings.Replace(currentText, " Rapid7", " ▶ Rapid7", 1)
		case providerIntruder:
			newText = strings.Replace(currentText, " Intruder", " ▶ Intruder", 1)
		case providerInvicti:
			newText = strings.Replace(currentText, " Invicti", " ▶ Invicti", 1)
		case providerXpanse:
			newText = strings.Replace(currentText, " Cortex Xpanse", " ▶ Cortex Xpanse", 1)
		case providerMullvad:
			newText = strings.Replace(currentText, " Mullvad", " ▶ Mullvad", 1)
		case providerSalesforce:
			newText = strings.Replace(currentText, " Salesforce", " ▶ Salesforce", 1)
		case providerCINSScore:
			newText = strings.Replace(currentText, " CINS Army List", " ▶ CINS Army List", 1)
		case providerDShield:
			newText = strings.Replace(currentText, " DShield", " ▶ DShield", 1)
		case providerEmergingThreats:
			newText = strings.Replace(currentText, " Emerging Threats", " ▶ Emerging Threats", 1)
		case providerSpamhaus:
			newText = strings.Replace(currentText, " Spamhaus DROP", " ▶ Spamhaus DROP", 1)
		case providerUptimeRobot:
			newText = strings.Replace(currentText, " UptimeRobot", " ▶ UptimeRobot", 1)
		case providerAtlassian:
			newText = strings.Replace(currentText, " Atlassian", " ▶ Atlassian", 1)
		case providerBunny:
			newText = strings.Replace(currentText, " Bunny CDN", " ▶ Bunny CDN", 1)
		case providerCDN77:
			newText = strings.Replace(currentText, " CDN77", " ▶ CDN77", 1)
		case providerContabo:
			newText = strings.Replace(currentText, " Contabo", " ▶ Contabo", 1)
		case providerDatadog:
			newText = strings.Replace(currentText, " Datadog", " ▶ Datadog", 1)
		case providerFlyio:
			newText = strings.Replace(currentText, " Fly.io", " ▶ Fly.io", 1)
		case providerIBMCloud:
			newText = strings.Replace(currentText, " IBM Cloud", " ▶ IBM Cloud", 1)
		case providerImperva:
			newText = strings.Replace(currentText, " Imperva", " ▶ Imperva", 1)
		case providerLeaseweb:
			newText = strings.Replace(currentText, " Leaseweb", " ▶ Leaseweb", 1)
		case providerRender:
			newText = strings.Replace(currentText, " Render", " ▶ Render", 1)
		case providerStripe:
			newText = strings.Replace(currentText, " Stripe", " ▶ Stripe", 1)
		case providerTencent:
			newText = strings.Replace(currentText, " Tencent Cloud", " ▶ Tencent Cloud", 1)
		}

		headerCell.SetText(newText)
	}
}

func OpenUI(logLevel string) error {
	// Setup logging to app.log
	logFile, err := os.OpenFile(LogFileName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, LogFilePerms)
	if err != nil {
		return fmt.Errorf("failed to open log file: %w", err)
	}

	defer func() {
		if err := logFile.Close(); err != nil {
			slog.Error("Failed to close log file", "error", err)
		}
	}()

	sess, err = initConfig(logLevel)
	if err != nil {
		slog.Error("Failed to initialise session", "error", err)

		return fmt.Errorf("failed to initialise session: %w", err)
	}

	// sess.Logger.
	// session.Init()
	// sess := session.Session{}

	logger := slog.New(slog.NewTextHandler(logFile, &slog.HandlerOptions{
		Level: ProgramLevel,
	}))
	slog.SetDefault(logger)

	slog.Info(c.AppNameSC + " " + helpers.SemVer + " starting")

	app := tview.NewApplication().EnableMouse(true)

	// Set k9s-inspired dark theme
	tview.Styles.PrimitiveBackgroundColor = tcell.ColorBlack
	tview.Styles.ContrastBackgroundColor = tcell.ColorSteelBlue
	tview.Styles.MoreContrastBackgroundColor = tcell.ColorLightCyan
	tview.Styles.BorderColor = tcell.ColorSteelBlue
	tview.Styles.TitleColor = tcell.ColorLightCyan
	tview.Styles.GraphicsColor = tcell.ColorWhite
	tview.Styles.PrimaryTextColor = tcell.ColorWhite
	tview.Styles.SecondaryTextColor = tcell.ColorDarkGray
	tview.Styles.TertiaryTextColor = tcell.ColorLightCyan
	tview.Styles.InverseTextColor = tcell.ColorBlack
	tview.Styles.ContrastSecondaryTextColor = tcell.ColorDarkGray

	title := tview.NewTextView()
	title.SetText(c.AppNameSC + " " + helpers.SemVer)
	title.SetTextAlign(tview.AlignCenter)
	title.SetTextColor(tcell.ColorWhite)
	title.SetBackgroundColor(tcell.ColorBlack)
	// processor, err := New(sess)
	// if err != nil {
	// 	slog.Error("Failed to initialize processor", "error", err)
	// 	panic(fmt.Sprintf("Failed to initialize processor: %v", err))
	// }
	providerFuncs := map[string]providerFunc{
		providerAnnotated:       fetchAnnotated,
		providerPTR:             fetchPTR,
		providerShodan:          fetchShodan,
		providerIPAPI:           fetchIPAPI,
		providerIPAPICom:        fetchIPAPICom,
		providerIP2Location:     fetchIP2Location,
		providerInternetDB:      fetchInternetDB,
		providerIPToASN:         fetchIPToASN,
		providerIPURL:           fetchIPURL,
		providerGooglebot:       fetchGooglebot,
		providerHetzner:         fetchHetzner,
		providerIPQS:            fetchIPQS,
		providerAbuseIPDB:       fetchAbuseIPDB,
		providerAlibaba:         fetchAlibaba,
		providerVirusTotal:      fetchVirusTotal,
		providerAWS:             fetchAWS,
		providerAzure:           fetchAzure,
		providerAzureWAF:        fetchAzureWAF,
		providerBingbot:         fetchBingbot,
		providerCriminalIP:      fetchCriminalIP,
		providerDigitalOcean:    fetchDigitalOcean,
		providerGCP:             fetchGCP,
		providerGoogle:          fetchGoogle,
		providerGoogleSC:        fetchGoogleSC,
		providerICloudPR:        fetchICloudPR,
		providerLinode:          fetchLinode,
		providerM247:            fetchM247,
		providerOpenAI:          fetchOpenAI,
		providerOVH:             fetchOVH,
		providerScaleway:        fetchScaleway,
		providerVultr:           fetchVultr,
		providerZscaler:         fetchZscaler,
		providerAkamai:          fetchAkamai,
		providerCloudflare:      fetchCloudflare,
		providerFastly:          fetchFastly,
		providerGitHub:          fetchGitHub,
		providerGoogleUTF:       fetchGoogleUTF,
		providerGoogleUTA:       fetchGoogleUTA,
		providerGoogleUTFG:      fetchGoogleUTFG,
		providerOCI:             fetchOCI,
		providerAhrefs:          fetchAhrefs,
		providerApplebot:        fetchApplebot,
		providerDuckDuckBot:     fetchDuckDuckBot,
		providerPerplexity:      fetchPerplexityBot,
		providerAnthropic:       fetchAnthropic,
		providerBlocklistDE:     fetchBlocklistDE,
		providerCymru:           fetchCymru,
		providerGreenSnow:       fetchGreenSnow,
		providerBetterStack:     fetchBetterStack,
		providerCheckly:         fetchCheckly,
		providerFeodo:           fetchFeodo,
		providerTor:             fetchTor,
		providerM365:            fetchM365,
		providerOkta:            fetchOkta,
		providerGrafana:         fetchGrafana,
		providerSentry:          fetchSentry,
		providerSite24x7:        fetchSite24x7,
		providerUpdown:          fetchUpdown,
		providerUptrends:        fetchUptrends,
		providerDetectify:       fetchDetectify,
		providerOneTrust:        fetchOneTrust,
		providerTenable:         fetchTenable,
		providerGcore:           fetchGcore,
		providerNewRelic:        fetchNewRelic,
		providerPingdom:         fetchPingdom,
		providerStatusCake:      fetchStatusCake,
		providerZoom:            fetchZoom,
		providerAmazonbot:       fetchAmazonbot,
		providerCacheFly:        fetchCacheFly,
		providerCCBot:           fetchCCBot,
		providerGitLab:          fetchGitLab,
		providerHuawei:          fetchHuawei,
		providerIntercom:        fetchIntercom,
		providerASNDrop:         fetchASNDrop,
		providerAirVPN:          fetchAirVPN,
		providerIVPN:            fetchIVPN,
		providerSurfshark:       fetchSurfshark,
		providerQuicCloud:       fetchQuicCloud,
		providerStopForumSpam:   fetchStopForumSpam,
		providerBinaryDefense:   fetchBinaryDefense,
		providerTelegram:        fetchTelegram,
		providerIPsum:           fetchIPsum,
		providerX4BNet:          fetchX4BNet,
		providerCircleCI:        fetchCircleCI,
		providerThreatFox:       fetchThreatFox,
		providerHetrixTools:     fetchHetrixTools,
		providerNodePing:        fetchNodePing,
		providerQualys:          fetchQualys,
		providerOhDear:          fetchOhDear,
		providerRapid7:          fetchRapid7,
		providerIntruder:        fetchIntruder,
		providerInvicti:         fetchInvicti,
		providerXpanse:          fetchXpanse,
		providerMullvad:         fetchMullvad,
		providerSalesforce:      fetchSalesforce,
		providerCINSScore:       fetchCINSScore,
		providerDShield:         fetchDShield,
		providerEmergingThreats: fetchEmergingThreats,
		providerSpamhaus:        fetchSpamhaus,
		providerUptimeRobot:     fetchUptimeRobot,
		providerAtlassian:       fetchAtlassian,
		providerBunny:           fetchBunny,
		providerCDN77:           fetchCDN77,
		providerContabo:         fetchContabo,
		providerDatadog:         fetchDatadog,
		providerFlyio:           fetchFlyio,
		providerIBMCloud:        fetchIBMCloud,
		providerImperva:         fetchImperva,
		providerLeaseweb:        fetchLeaseweb,
		providerRender:          fetchRender,
		providerStripe:          fetchStripe,
		providerTencent:         fetchTencent,
	}
	// azurewaf is deliberately absent: it needs Azure resource IDs and
	// credentials to return anything, so it is driven from the CLI only. Its
	// icon, fetch and active-indicator entries are kept so it can be listed
	// here without further wiring.
	providers := []string{providerPTR, providerAnnotated, providerShodan, providerInternetDB, providerIPAPI, providerIPAPICom, providerIP2Location, providerIPToASN, providerIPURL, providerGooglebot, providerHetzner, providerIPQS, providerAbuseIPDB, providerAlibaba, providerVirusTotal, providerAWS, providerAzure, providerBingbot, providerContabo, providerCriminalIP, providerDigitalOcean, providerFlyio, providerGCP, providerGoogle, providerGoogleSC, providerIBMCloud, providerICloudPR, providerLeaseweb, providerLinode, providerM247, providerOpenAI, providerOVH, providerRender, providerScaleway, providerTencent, providerVultr, providerZscaler, providerAkamai, providerAtlassian, providerBunny, providerCDN77, providerCloudflare, providerDatadog, providerFastly, providerGitHub, providerGoogleUTF, providerGoogleUTA, providerGoogleUTFG, providerImperva, providerOCI, providerStripe, providerAhrefs, providerApplebot, providerDuckDuckBot, providerPerplexity, providerAnthropic, providerBlocklistDE, providerCymru, providerGreenSnow, providerBetterStack, providerCheckly, providerGcore, providerNewRelic, providerPingdom, providerStatusCake, providerZoom, providerCINSScore, providerDShield, providerEmergingThreats, providerSpamhaus, providerUptimeRobot, providerFeodo, providerTor, providerM365, providerOkta, providerGrafana, providerSentry, providerSite24x7, providerUpdown, providerUptrends, providerDetectify, providerOneTrust, providerTenable, providerAmazonbot, providerCacheFly, providerCCBot, providerGitLab, providerHuawei, providerIntercom, providerMullvad, providerHetrixTools, providerNodePing, providerQualys, providerOhDear, providerRapid7, providerIntruder, providerInvicti, providerXpanse, providerSalesforce, providerASNDrop, providerAirVPN, providerIVPN, providerSurfshark, providerQuicCloud, providerStopForumSpam, providerBinaryDefense, providerTelegram, providerIPsum, providerX4BNet, providerCircleCI, providerThreatFox}

	providerInfo := make(map[string]providerResult)
	input := tview.NewInputField()
	input.SetPlaceholder(PlaceholderText)
	input.SetFieldBackgroundColor(tcell.ColorBlack)
	input.SetFieldTextColor(tcell.ColorWhite)
	input.SetPlaceholderTextColor(tcell.ColorWhite)
	input.SetBackgroundColor(tcell.ColorBlack)

	// Add input capture to ensure space prefix when typing starts
	input.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		// If the field is empty and user starts typing, add a space
		if input.GetText() == "" && event.Key() != tcell.KeyEnter && event.Key() != tcell.KeyEscape && event.Rune() != 0 {
			input.SetText(" ")
		}

		return event
	})

	textBox := tview.NewTextView()
	textBox.SetBorder(false)
	textBox.SetBackgroundColor(tcell.ColorBlack)
	textBox.SetTextColor(tcell.ColorWhite)
	textBox.SetScrollable(true)
	textBox.SetWrap(true)

	// Create a flex container for results that can switch between text and table
	resultsContainer := tview.NewFlex()
	resultsContainer.SetDirection(tview.FlexRow)
	resultsContainer.SetBackgroundColor(tcell.ColorBlack)

	var currentIP string

	var currentProvider string

	// Track provider data status: true = has data, false = no data, nil = not queried
	providerDataStatus := make(map[string]*bool)

	var providerDataStatusMutex sync.RWMutex

	// Declare fetchAndShow variable first, define it later after updateProviderList
	var fetchAndShow func(string, string)

	var loadAllProviders func(string)

	// showMessages replaces the lookup messages shown in the footer; it is
	// defined once the footer exists and must be called on the UI goroutine
	var showMessages func([]string)

	providerList := tview.NewList()
	providerList.SetBorder(false)
	providerList.SetBackgroundColor(tcell.ColorBlack)
	providerList.SetMainTextColor(tcell.ColorWhite)
	providerList.SetSelectedTextColor(tcell.ColorBlack)
	providerList.SetSelectedBackgroundColor(tcell.ColorLightCyan)
	providerList.SetHighlightFullLine(true)
	// Enable style tags for color markup in provider names
	providerList.SetUseStyleTags(true, false)
	// Add selection prefix
	providerList.SetSelectedFunc(func(index int, mainText string, secondaryText string, shortcut rune) {
		// This will be called when enter is pressed, handled by individual item callbacks
	})

	// Store the current display order for proper index lookup
	var currentProviderOrder []string

	// getProviderIndex returns the index of the provider in the current display order
	getProviderIndex := func(providerName string, providers []string) int {
		// Use currentProviderOrder if available (after reordering), otherwise fallback to original order
		searchList := currentProviderOrder
		if len(searchList) == 0 {
			searchList = providers
		}

		for i, p := range searchList {
			if p == providerName {
				return i
			}
		}

		return 0 // Default to first provider if not found
	}

	// Function to update provider list with arrow indicator and data status colors
	updateProviderList := func(activeProvider string) {
		providerList.Clear()

		// Separate providers into successful and failed groups, maintaining original order within groups
		var successfulProviders []string

		var failedProviders []string

		providerDataStatusMutex.RLock()

		for _, p := range providers {
			dataStatus := providerDataStatus[p]
			if dataStatus != nil && !*dataStatus {
				// Provider was queried but has no data - add to failed list
				failedProviders = append(failedProviders, p)
			} else {
				// Provider has data or hasn't been queried yet - add to successful list
				successfulProviders = append(successfulProviders, p)
			}
		}

		providerDataStatusMutex.RUnlock()

		// Combine lists: successful first, then failed
		orderedProviders := successfulProviders
		orderedProviders = append(orderedProviders, failedProviders...)

		// Store the current display order for index lookup
		currentProviderOrder = make([]string, len(orderedProviders))
		copy(currentProviderOrder, orderedProviders)

		for _, p := range orderedProviders {
			var prefix string
			if p == activeProvider {
				prefix = "▶ " // Arrow for active provider
			} else {
				prefix = "  "
			}

			// Check provider data status and adjust display with color markup
			var displayName string

			providerDataStatusMutex.RLock()

			dataStatus := providerDataStatus[p]

			providerDataStatusMutex.RUnlock()

			if dataStatus != nil && !*dataStatus {
				// Provider was queried but has no data - use grey text with tview color markup
				displayName = fmt.Sprintf("[gray]%s%s %s[-]", prefix, providerIcons[p], p)
			} else {
				// Provider has data or hasn't been queried yet - normal white
				displayName = fmt.Sprintf("%s%s %s", prefix, providerIcons[p], p)
			}

			providerList.AddItem(displayName, "", 0, func(pname string) func() {
				return func() {
					if currentIP != "" {
						slog.Info("Provider selected", "provider", pname, "ip", currentIP)
						fetchAndShow(pname, currentIP)
					} else {
						slog.Error("Provider selected but no IP available", "provider", pname)

						if pname != providerPTR {
							textBox.SetText(PressEnterMsg)
						}
					}
				}
			}(p))
		}
	}

	// Function to load all providers sequentially to avoid cache lock issues
	loadAllProviders = func(ip string) {
		slog.Info("Loading all providers sequentially", "ip", ip)

		// Parse host once for all providers
		host, err := helpers.ParseHost(ip)
		if err != nil {
			slog.Error("Failed to parse host for loading", "ip", ip, "error", err)
			app.QueueUpdateDraw(func() {
				resultsContainer.Clear()
				textBox.SetText("Failed to parse host")
				resultsContainer.AddItem(textBox, 0, 1, true)
			})

			return
		}

		var (
			failed   []string
			rejected []string
			withData int
		)

		// providers that explain a failure themselves, such as criminal ip
		// naming an exceeded quota, add it to the session's messages
		errorsBefore := sess.Messages.ErrorCount()

		// Load each provider sequentially to avoid cache lock contention
		for _, providerName := range providers {
			fn, ok := providerFuncs[providerName]
			if !ok {
				// Provider function not found
				hasData := false

				providerDataStatusMutex.Lock()

				providerDataStatus[providerName] = &hasData
				providerInfo[providerName] = providerResult{text: "Provider not available"}

				providerDataStatusMutex.Unlock()

				continue
			}

			// Create a session copy for this provider
			sessCopy := *sess
			sessCopy.Host = host
			result := fn(ip, &sessCopy)

			// Store result in thread-safe manner
			providerDataStatusMutex.Lock()

			providerInfo[providerName] = result

			hasData := !isNoDataResult(result)

			providerDataStatus[providerName] = &hasData

			providerDataStatusMutex.Unlock()

			if hasData {
				withData++
			}

			switch {
			case isKeyRejectedResult(result):
				rejected = append(rejected, providerName)
			case isFailedResult(result):
				failed = append(failed, providerName)
			}

			// Update the provider list after each provider loads
			app.QueueUpdateDraw(func() {
				updateProviderList(currentProvider)
			})
		}

		msgs := lookupMessages(sess.Messages.ErrorsSince(errorsBefore), rejected, failed, tuiSignupTip(sess, withData))

		app.QueueUpdateDraw(func() {
			showMessages(msgs)
		})

		// After all providers are loaded, show the first one with data or PTR as fallback
		app.QueueUpdateDraw(func() {
			if currentProvider == "" {
				providerDataStatusMutex.RLock()

				for _, p := range providers {
					if status := providerDataStatus[p]; status != nil && *status {
						providerDataStatusMutex.RUnlock()

						currentProvider = p
						fetchAndShow(p, ip)

						return
					}
				}

				providerDataStatusMutex.RUnlock()
				// Fallback to PTR
				currentProvider = providerPTR

				fetchAndShow(providerPTR, ip)
			}
		})

		slog.Info("Finished loading all providers")
	}

	// Helper function to handle provider not found error
	handleProviderError := func(providerName string) {
		errMsg := "Provider not available"

		slog.Error("Unknown provider requested", "provider", providerName, "ip", currentIP)
		textBox.SetText(errMsg)
		resultsContainer.Clear()
		resultsContainer.AddItem(textBox, 0, 1, true)
		// Switch focus back to provider list since this is an error and maintain selection
		providerIndex := getProviderIndex(providerName, providers)
		providerList.SetCurrentItem(providerIndex)
		app.SetFocus(providerList)
	}

	// Helper function to handle text results
	handleTextResult := func(result providerResult, providerName string) {
		textBox.SetText(result.text)
		resultsContainer.AddItem(textBox, 0, 1, true)

		// If no data was found, switch focus back to provider list and maintain selection
		if isNoDataResult(result) {
			providerIndex := getProviderIndex(providerName, providers)
			providerList.SetCurrentItem(providerIndex)
			app.SetFocus(providerList)
		} else {
			app.SetFocus(textBox)
		}
	}

	// Now define fetchAndShow function
	fetchAndShow = func(providerName, ip string) {
		slog.Info("Fetching data", "ip", ip, "provider", providerName)

		fn, ok := providerFuncs[providerName]
		if !ok {
			handleProviderError(providerName)

			return
		}

		if ip == "" {
			slog.Error("Empty IP provided for fetchAndShow", "provider", providerName)

			return
		}

		// Check if we already have cached data for this provider
		providerDataStatusMutex.RLock()

		if cachedResult, exists := providerInfo[providerName]; exists {
			providerDataStatusMutex.RUnlock()

			// Update current provider and refresh provider list with arrow
			currentProvider = providerName
			updateProviderList(currentProvider)

			// Clear the results container
			resultsContainer.Clear()

			// Show cached result
			if cachedResult.table != nil {
				// Add active indicator since this table will receive focus
				addActiveIndicatorToTable(cachedResult.table, providerName)
				resultsContainer.AddItem(cachedResult.table, 0, 1, true)
				app.SetFocus(cachedResult.table)
			} else {
				handleTextResult(cachedResult, providerName)
			}

			return
		}

		providerDataStatusMutex.RUnlock()

		result := fn(ip, sess)

		// Store result in thread-safe manner
		providerDataStatusMutex.Lock()

		providerInfo[providerName] = result
		// Track whether this provider has data or not
		hasData := !isNoDataResult(result)
		providerDataStatus[providerName] = &hasData

		providerDataStatusMutex.Unlock()

		// Update current provider and refresh provider list with arrow
		currentProvider = providerName
		updateProviderList(currentProvider)

		// Clear the results container
		resultsContainer.Clear()

		// Show either table or text based on result type and handle focus
		if result.table != nil {
			// Add active indicator since this table will receive focus
			addActiveIndicatorToTable(result.table, providerName)
			resultsContainer.AddItem(result.table, 0, 1, true)
			app.SetFocus(result.table)
		} else {
			handleTextResult(result, providerName)
		}
	}

	// Initialize provider list without any active provider
	updateProviderList("")
	// Set PTR (first provider) as the default selection
	providerList.SetCurrentItem(PTRProviderIndex)
	providerList.SetSelectedFocusOnly(true)
	// Reduce spacing between items by showing main text only
	providerList.ShowSecondaryText(false)

	// Add selection change handler to show "Press enter to load" for non-PTR providers
	providerList.SetChangedFunc(func(index int, mainText string, secondaryText string, shortcut rune) {
		if currentIP == "" && index > PTRProviderIndex { // Not PTR and no IP entered
			textBox.SetText(PressEnterMsg)
		}
	})

	input.SetDoneFunc(func(key tcell.Key) {
		if key == tcell.KeyEnter {
			inputText := strings.TrimSpace(input.GetText())
			if inputText == "" {
				slog.Error("Empty input entered by user")

				return
			}

			slog.Info("User entered input", "input", inputText)

			// Validate and resolve the input (IP address or hostname) - keep it simple and synchronous for now
			resolvedAddr, err := helpers.ParseHost(inputText)
			if err != nil {
				slog.Error("Failed to resolve input", "input", inputText, "error", err)

				// Show error in results pane
				textBox.SetText("Invalid input: Please enter a valid IP address or hostname/FQDN")
				resultsContainer.Clear()
				resultsContainer.AddItem(textBox, 0, 1, true)

				// Reset input to placeholder
				input.SetText("")

				currentIP = ""
				currentProvider = ""

				// Reset provider data status
				providerDataStatus = make(map[string]*bool)

				showMessages(nil)

				updateProviderList("") // Clear arrow indicators

				// Keep focus on input for user to try again
				app.SetFocus(input)

				return
			}

			// Use the resolved IP address (works for both IPs and hostnames)
			currentIP = resolvedAddr.String()

			// Reset provider data status for new IP
			providerDataStatus = make(map[string]*bool)

			// clear the previous lookup's messages
			showMessages(nil)

			if len(providers) > 0 {
				// Show animated loading spinner
				spinner, stopSpinner := createLoadingSpinner(app, LoadingMsg)

				resultsContainer.Clear()
				resultsContainer.AddItem(spinner, 0, 1, false)

				slog.Info("Provider list", "providers", providers)
				// Load all providers in background to avoid blocking UI
				go func() {
					loadAllProviders(currentIP)

					stopSpinner <- true

					slog.Info("Finished loading all providers")
				}()
			} else {
				slog.Error("No providers available")
			}

			app.SetFocus(providerList)
		}
	})

	// Create section headers
	providersHeader := tview.NewTextView()
	providersHeader.SetText(ProvidersHeader)
	providersHeader.SetTextColor(tcell.ColorPurple)
	providersHeader.SetBackgroundColor(tcell.ColorBlack)
	providersHeader.SetTextAlign(tview.AlignCenter)

	resultsHeader := tview.NewTextView()
	resultsHeader.SetText(ResultsHeader)
	resultsHeader.SetTextColor(tcell.ColorPurple)
	resultsHeader.SetBackgroundColor(tcell.ColorBlack)
	resultsHeader.SetTextAlign(tview.AlignCenter)

	grid := tview.NewGrid()
	grid.SetRows(1, 1, 0, 1)
	grid.SetColumns(ProvidersColWidth, 0)
	grid.SetBorders(true)
	grid.SetBordersColor(tcell.ColorSteelBlue)
	grid.SetBackgroundColor(tcell.ColorBlack)

	grid.AddItem(title, TopBarRow, ProvidersCol, 1, 1, 0, 0, false)
	grid.AddItem(input, TopBarRow, ResultsCol, 1, 1, 0, 0, true)
	grid.AddItem(providersHeader, HeaderRow, ProvidersCol, 1, 1, 0, 0, false)
	grid.AddItem(resultsHeader, HeaderRow, ResultsCol, 1, 1, 0, 0, false)
	grid.AddItem(providerList, ContentRow, ProvidersCol, 1, 1, 0, 0, false)
	grid.AddItem(resultsContainer, ContentRow, ResultsCol, 1, 1, 0, 0, false)

	footer := tview.NewTextView()
	footer.SetDynamicColors(true)
	footer.SetTextAlign(tview.AlignCenter)
	footer.SetBackgroundColor(tcell.ColorBlack)
	footer.SetTextColor(tcell.ColorDarkGray)
	footer.SetWordWrap(true)
	grid.AddItem(footer, FooterRow, ProvidersCol, 1, GridColumns, 0, 0, false)

	// config errors and warnings stay for the session; lookup messages are
	// replaced by each lookup
	startup := startupMessages(sess.Messages)

	var footerMsgs []string

	showMessages = func(lookup []string) {
		footerMsgs = append(slices.Clone(startup), lookup...)
		footer.SetText(footerContent(footerMsgs))
	}

	showMessages(nil)

	// size the footer to its messages at the current screen width
	app.SetBeforeDrawFunc(func(screen tcell.Screen) bool {
		width, _ := screen.Size()
		grid.SetRows(1, 1, 0, footerHeight(footerMsgs, width))

		return false
	})

	pages := tview.NewPages()
	pages.AddPage("main", grid, true, true)

	quitModal := tview.NewModal()
	quitModal.SetText("🚪Do you want to quit? (Y/N)")
	quitModal.SetTextColor(tcell.ColorWhite)
	quitModal.SetBackgroundColor(tcell.ColorBlack)
	quitModal.AddButtons([]string{"Yes", "No"})
	quitModal.SetButtonBackgroundColor(tcell.ColorSteelBlue)
	quitModal.SetButtonTextColor(tcell.ColorWhite)

	quitModal.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		switch event.Rune() {
		case 'y', 'Y':
			slog.Info("User confirmed quit via keyboard (Y)")

			app.Stop()

			return nil
		case 'n', 'N':
			slog.Info("User cancelled quit via keyboard (N)")
			pages.HidePage("quit")

			app.SetFocus(grid)

			return nil
		}

		return event
	})

	quitModal.SetDoneFunc(func(buttonIndex int, buttonLabel string) {
		if buttonIndex == 0 {
			slog.Info("User confirmed quit via modal")
			app.Stop()
		} else {
			slog.Info("User cancelled quit via modal")
			pages.HidePage("quit")
			app.SetFocus(grid)
		}
	})

	pages.AddPage("quit", quitModal, true, false)

	app.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		// Always allow Ctrl+C regardless of focus
		if event.Key() == tcell.KeyCtrlC {
			slog.Info("User pressed Ctrl+C, showing quit confirmation")
			pages.ShowPage("quit")

			app.SetFocus(quitModal)

			return nil
		}

		// Only handle navigation keys when input field is NOT focused
		if app.GetFocus() != input {
			switch event.Rune() {
			case 'q', 'Q':
				slog.Info("User quit application with 'q' key")

				app.Stop()

				return nil
			case 'i':
				input.SetText(" ")

				currentIP = ""
				currentProvider = ""

				// Reset provider data status
				providerDataStatus = make(map[string]*bool)

				showMessages(nil)

				updateProviderList("") // Clear arrow indicators

				resultsContainer.Clear()

				app.SetFocus(input)

				return nil
			case 'p':
				// Return to the last selected provider if we have one
				if currentProvider != "" {
					providerIndex := getProviderIndex(currentProvider, providers)
					providerList.SetCurrentItem(providerIndex)
				}

				app.SetFocus(providerList)

				return nil
			}

			// Handle arrow keys
			switch event.Key() { //nolint:exhaustive // Only handle specific keys we care about
			case tcell.KeyLeft:
				// Return to the last selected provider if we have one
				if currentProvider != "" {
					providerIndex := getProviderIndex(currentProvider, providers)
					providerList.SetCurrentItem(providerIndex)
				}

				app.SetFocus(providerList)

				return nil
			default:
			}
		}

		return event
	})

	currentIP = strings.TrimSpace(input.GetText())
	if len(providers) > 0 && currentIP != "" {
		fetchAndShow(providers[0], currentIP)
	}

	if err = app.SetRoot(pages, true).Run(); err != nil {
		slog.Error("Application error", "error", err)

		return fmt.Errorf("failed to run application: %w", err)
	}

	slog.Info(c.AppNameSC + " " + helpers.SemVer + " shutdown complete")

	return nil
}
