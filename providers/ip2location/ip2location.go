package ip2location

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jonhadfield/ipscout/cache"
	"github.com/jonhadfield/ipscout/constants"
	"github.com/jonhadfield/ipscout/helpers"
	"github.com/jonhadfield/ipscout/providers"
	"github.com/jonhadfield/ipscout/session"
)

const (
	ProviderName = "ip2location"
	ResultTTL    = 1 * time.Hour
	apiDomain    = "https://api.ip2location.io/"

	highThreatCountryScore   = 9
	mediumThreatCountryScore = 7
)

type Client struct {
	session.Session
}

func NewProviderClient(c session.Session) (providers.ProviderClient, error) {
	c.Logger.Debug("creating ip2location client")

	tc := Client{
		c,
	}

	return &tc, nil
}

func (c *Client) Enabled() bool {
	if c.UseTestData || (c.Providers.IP2Location.Enabled != nil && *c.Providers.IP2Location.Enabled) {
		return true
	}

	return false
}

func (c *Client) Priority() *int32 {
	return c.Providers.IP2Location.OutputPriority
}

func (c *Client) GetConfig() *session.Session {
	return &c.Session
}

func (c *Client) ExtractThreatIndicators(findRes []byte) (*providers.ThreatIndicators, error) {
	var doc HostSearchResult

	if err := json.Unmarshal(findRes, &doc); err != nil {
		return nil, fmt.Errorf(constants.ErrUnmarshalFindResultFmt, err)
	}

	return &providers.ThreatIndicators{
		Provider: ProviderName,
		Indicators: map[string]string{
			"CountryCode": doc.CountryCode,
			"Proxy":       strconv.FormatBool(doc.IsProxy),
		},
	}, nil
}

func (c *Client) RateHostData(findRes []byte, ratingConfigJSON []byte) (providers.RateResult, error) {
	var ratingConfig providers.RatingConfig
	if err := json.Unmarshal(ratingConfigJSON, &ratingConfig); err != nil {
		return providers.RateResult{}, fmt.Errorf(constants.ErrUnmarshalRatingConfigFmt, err)
	}

	var doc HostSearchResult

	if err := json.Unmarshal(findRes, &doc); err != nil {
		return providers.RateResult{}, fmt.Errorf(constants.ErrUnmarshalFindResultFmt, err)
	}

	var rateResult providers.RateResult

	switch {
	case doc.CountryCode == "":
	case slices.Contains(ratingConfig.Global.HighThreatCountryCodes, doc.CountryCode):
		rateResult.Detected = true
		rateResult.Score = highThreatCountryScore
		rateResult.Reasons = append(rateResult.Reasons, "High Threat Country: "+doc.CountryCode)
	case slices.Contains(ratingConfig.Global.MediumThreatCountryCodes, doc.CountryCode):
		rateResult.Detected = true
		rateResult.Score = mediumThreatCountryScore
		rateResult.Reasons = append(rateResult.Reasons, "Medium Threat Country: "+doc.CountryCode)
	}

	return rateResult, nil
}

func (c *Client) Initialise() error {
	if c.Cache == nil {
		return session.ErrCacheNotSet
	}

	defer helpers.TrackDuration(&c.Stats.Mu, c.Stats.InitialiseDuration, ProviderName)()

	c.Logger.Debug("initialising ip2location client")

	return nil
}

func (c *Client) FindHost() ([]byte, error) {
	defer helpers.TrackDuration(&c.Stats.Mu, c.Stats.FindHostDuration, ProviderName)()

	result, err := fetchData(c.Session)
	if err != nil {
		return nil, err
	}

	c.Logger.Debug("ip2location host match data", "size", len(result.Raw))

	return result.Raw, nil
}

func (c *Client) CreateTable(data []byte) (*table.Writer, error) {
	defer helpers.TrackDuration(&c.Stats.Mu, c.Stats.CreateTableDuration, ProviderName)()

	if data == nil {
		return nil, nil
	}

	var doc HostSearchResult
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("error unmarshalling ip2location data: %w", err)
	}

	if doc.Error != nil || (doc.CountryCode == "" && doc.CountryName == "") {
		return nil, nil
	}

	tw := table.NewWriter()
	tw.AppendRow(table.Row{providers.PadRight("Country", providers.Column1MinWidth), providers.DashIfEmpty(doc.CountryName)})
	tw.AppendRow(table.Row{"Country Code", providers.DashIfEmpty(doc.CountryCode)})
	tw.AppendRow(table.Row{"Region", providers.DashIfEmpty(doc.RegionName)})
	tw.AppendRow(table.Row{"City", providers.DashIfEmpty(doc.CityName)})
	tw.AppendRow(table.Row{"Postal", providers.DashIfEmpty(doc.ZipCode)})
	tw.AppendRow(table.Row{"UTC Offset", providers.DashIfEmpty(doc.TimeZone)})
	tw.AppendRow(table.Row{"ASN", providers.DashIfEmpty(doc.ASN)})
	tw.AppendRow(table.Row{"AS", providers.DashIfEmpty(doc.AS)})
	tw.AppendRow(table.Row{"Proxy", yesNo(doc.IsProxy)})

	tw.SetColumnConfigs([]table.ColumnConfig{
		{Number: providers.DataColumnNo, AutoMerge: true, WidthMax: providers.WideColumnMaxWidth, WidthMin: providers.WideColumnMinWidth},
		{Number: 1, AutoMerge: true},
	})

	tw.SetAutoIndex(false)
	tw.SetTitle("IP2LOCATION.IO | Host: %s", c.Host.String())

	if c.UseTestData && doc.IP != "" {
		tw.SetTitle("IP2LOCATION.IO | Host: %s", doc.IP)
	}

	c.Logger.Debug("ip2location table created", "host", c.Host.String())

	return &tw, nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}

	return "no"
}

type apiError struct {
	ErrorCode    int    `json:"error_code"`
	ErrorMessage string `json:"error_message"`
}

type HostSearchResult struct {
	Raw         json.RawMessage `json:"raw,omitempty"`
	IP          string          `json:"ip"`
	CountryCode string          `json:"country_code"`
	CountryName string          `json:"country_name"`
	RegionName  string          `json:"region_name"`
	CityName    string          `json:"city_name"`
	Latitude    float64         `json:"latitude"`
	Longitude   float64         `json:"longitude"`
	ZipCode     string          `json:"zip_code"`
	TimeZone    string          `json:"time_zone"`
	ASN         string          `json:"asn"`
	AS          string          `json:"as"`
	IsProxy     bool            `json:"is_proxy"`
	Error       *apiError       `json:"error,omitempty"`
}

func loadResponse(c session.Session) (*HostSearchResult, error) {
	u, err := url.Parse(apiDomain)
	if err != nil {
		return nil, fmt.Errorf("error parsing ip2location url: %w", err)
	}

	q := u.Query()
	q.Set("ip", c.Host.String())

	if key := strings.TrimSpace(c.Providers.IP2Location.APIKey); key != "" {
		q.Set("key", key)
	}

	u.RawQuery = q.Encode()

	req, err := retryablehttp.NewRequest("GET", u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("error creating ip2location request: %w", err)
	}

	req.Header.Set("User-Agent", providers.DefaultUA)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("error sending ip2location request: %w", err)
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ip2location returned unexpected status: %d", resp.StatusCode)
	}

	var res HostSearchResult

	if err = json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, fmt.Errorf("error decoding ip2location response: %w", err)
	}

	if res.Error != nil {
		return nil, fmt.Errorf("ip2location lookup failed (%d): %s", res.Error.ErrorCode, res.Error.ErrorMessage)
	}

	if res.CountryCode == "" || res.CountryCode == "-" {
		return nil, fmt.Errorf("%s: no geolocation data: %w", ProviderName, providers.ErrNoMatchFound)
	}

	raw, err := json.Marshal(res)
	if err != nil {
		return nil, fmt.Errorf("error marshalling ip2location response: %w", err)
	}

	res.Raw = raw

	return &res, nil
}

func loadResultsFile(path string) (*HostSearchResult, error) {
	jf, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("error opening ip2location file: %w", err)
	}

	defer jf.Close()

	var res HostSearchResult

	if err = json.NewDecoder(jf).Decode(&res); err != nil {
		return nil, fmt.Errorf("error decoding ip2location file: %w", err)
	}

	return &res, nil
}

func loadTestData(l *slog.Logger) (*HostSearchResult, error) {
	resultsFile, err := helpers.PrefixProjectRoot("providers/ip2location/testdata/ip2location_8_8_8_8_report.json")
	if err != nil {
		return nil, fmt.Errorf("error getting ip2location test data file path: %w", err)
	}

	tdf, err := loadResultsFile(resultsFile)
	if err != nil {
		return nil, err
	}

	raw, err := json.Marshal(tdf)
	if err != nil {
		return nil, fmt.Errorf("error marshalling ip2location test data: %w", err)
	}

	tdf.Raw = raw

	l.Info("ip2location match returned from test data", "host", tdf.IP)

	return tdf, nil
}

func fetchData(c session.Session) (*HostSearchResult, error) {
	if c.UseTestData {
		result, err := loadTestData(c.Logger)
		if err != nil {
			return nil, fmt.Errorf("error loading ip2location test data: %w", err)
		}

		return result, nil
	}

	cacheKey := providers.CacheProviderPrefix + ProviderName + "_" + strings.ReplaceAll(c.Host.String(), ".", "_")

	if item, err := cache.Read(c.Logger, c.Cache, cacheKey); err == nil && item != nil && len(item.Value) > 0 {
		var result HostSearchResult

		if err = json.Unmarshal(item.Value, &result); err != nil {
			return nil, fmt.Errorf("error unmarshalling cached ip2location response: %w", err)
		}

		c.Logger.Debug("ip2location response found in cache", "host", c.Host.String())

		result.Raw = item.Value

		c.Stats.Mu.Lock()
		c.Stats.FindHostUsedCache[ProviderName] = true
		c.Stats.Mu.Unlock()

		return &result, nil
	}

	result, err := loadResponse(c)
	if err != nil {
		if errors.Is(err, providers.ErrNoMatchFound) {
			return nil, err
		}

		return nil, fmt.Errorf("loading ip2location api response: %w", err)
	}

	resultTTL := ResultTTL
	if c.Providers.IP2Location.ResultCacheTTL != 0 {
		resultTTL = time.Minute * time.Duration(c.Providers.IP2Location.ResultCacheTTL)
	}

	c.Logger.Debug("caching ip2location response", "duration", resultTTL.String())

	if err = cache.UpsertWithTTL(c.Logger, c.Cache, cache.Item{
		AppVersion: c.App.SemVer,
		Key:        cacheKey,
		Value:      result.Raw,
		Created:    time.Now(),
	}, resultTTL); err != nil {
		return nil, fmt.Errorf("error caching ip2location response: %w", err)
	}

	return result, nil
}
