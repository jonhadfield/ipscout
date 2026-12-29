package ui

import (
	"testing"

	"github.com/jonhadfield/ipscout/providers/ip2location"
	"github.com/stretchr/testify/require"
)

func TestCreateIP2LocationTable(t *testing.T) {
	result := &ip2location.HostSearchResult{
		CountryCode: "US",
		CountryName: "United States of America",
		RegionName:  "California",
		CityName:    "Mountain View",
		ZipCode:     "94043",
		TimeZone:    "-08:00",
		ASN:         "15169",
		AS:          "Google LLC",
	}

	table := createIP2LocationTable(testIPExample, result, false)

	require.NotNil(t, table)
	require.Equal(t, " IP2Location.io | Host: "+testIPExample, table.GetCell(0, 0).Text)
	require.Equal(t, " Country", table.GetCell(1, 0).Text)
	require.Equal(t, "United States of America", table.GetCell(1, 1).Text)
	require.Equal(t, " City", table.GetCell(4, 0).Text)
	require.Equal(t, "Mountain View", table.GetCell(4, 1).Text)
	require.Equal(t, " AS", table.GetCell(8, 0).Text)
	require.Equal(t, "Google LLC", table.GetCell(8, 1).Text)
	// the proxy flag always renders
	require.Equal(t, " Proxy", table.GetCell(9, 0).Text)
	require.Equal(t, "no", table.GetCell(9, 1).Text)
}

func TestCreateIP2LocationTableActiveState(t *testing.T) {
	table := createIP2LocationTable(testIPExample, &ip2location.HostSearchResult{IsProxy: true}, true)

	require.Equal(t, " ▶ IP2Location.io | Host: "+testIPExample, table.GetCell(0, 0).Text)
	require.Equal(t, " Proxy", table.GetCell(1, 0).Text)
	require.Equal(t, "yes", table.GetCell(1, 1).Text)
}
