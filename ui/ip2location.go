package ui

import (
	"encoding/json"
	"log/slog"

	"github.com/gdamore/tcell/v2"
	"github.com/jonhadfield/ipscout/helpers"
	"github.com/jonhadfield/ipscout/providers/ip2location"
	"github.com/jonhadfield/ipscout/session"
	"github.com/rivo/tview"
)

func fetchIP2Location(ip string, sess *session.Session) providerResult {
	slog.Debug("Fetching data from IP2Location.io", "ip", ip)

	var err error

	sess.Host, err = helpers.ParseHost(ip)
	if err != nil {
		slog.Error("Error parsing host for IP2Location.io", "ip", ip, "error", err)

		return providerResult{text: simplifyError(err, ip2location.ProviderName, ip)}
	}

	processor := New(sess)
	sess.Logger.Debug("processor.Run ip2location")

	res, err := processor.Run(ip2location.ProviderName)
	if err != nil {
		slog.Error("Error fetching data from IP2Location.io", "ip", ip, "error", err)

		return providerResult{text: simplifyError(err, ip2location.ProviderName, ip)}
	}

	slog.Debug("fetched data from IP2Location.io", "ip", ip)

	var result ip2location.HostSearchResult
	if err := json.Unmarshal([]byte(res), &result); err != nil {
		slog.Error("Failed to parse IP2Location.io JSON", "error", err)

		return providerResult{text: simplifyError(err, ip2location.ProviderName, ip)}
	}

	table := createIP2LocationTable(ip, &result, false)

	return providerResult{table: table}
}

func createIP2LocationTable(ip string, result *ip2location.HostSearchResult, isActive bool) *tview.Table {
	table := tview.NewTable()
	table.SetBorder(false)
	table.SetBackgroundColor(tcell.ColorBlack)

	row := 0

	headerText := " IP2Location.io | Host: " + ip
	if isActive {
		headerText = " ▶ IP2Location.io | Host: " + ip
	}

	table.SetCell(row, 0, tview.NewTableCell(headerText).
		SetTextColor(tcell.ColorLightCyan).
		SetSelectable(false))

	row++

	rows := []struct{ label, value string }{
		{" Country", result.CountryName},
		{" Country Code", result.CountryCode},
		{" Region", result.RegionName},
		{" City", result.CityName},
		{" Postal", result.ZipCode},
		{" UTC Offset", result.TimeZone},
		{" ASN", result.ASN},
		{" AS", result.AS},
	}

	for _, r := range rows {
		if r.value == "" || r.value == "-" {
			continue
		}

		table.SetCell(row, 0, tview.NewTableCell(r.label).
			SetTextColor(tcell.ColorWhite).
			SetSelectable(false))
		table.SetCell(row, 1, tview.NewTableCell(r.value).
			SetTextColor(tcell.ColorWhite).
			SetSelectable(false))

		row++
	}

	value, colour := "no", tcell.ColorWhite
	if result.IsProxy {
		value, colour = "yes", tcell.ColorYellow
	}

	table.SetCell(row, 0, tview.NewTableCell(" Proxy").
		SetTextColor(tcell.ColorWhite).
		SetSelectable(false))
	table.SetCell(row, 1, tview.NewTableCell(value).
		SetTextColor(colour).
		SetSelectable(false))

	return table
}
