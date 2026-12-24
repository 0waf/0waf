package api

import (
	"context"
	"net/http"
	"time"

	"github.com/0waf/0waf/internal/logd"
)

const (
	eventStatsSource = "stored_waf_events"
	eventStatsNotice = "Derived from events stored in the WAF event database; not total NGINX traffic. Use Prometheus /__waf/metrics for full traffic."
)

var eventStatsQueryParams = map[string]bool{
	"from":   true,
	"to":     true,
	"bucket": true,
}

type eventStatsResponse struct {
	From         string                     `json:"from"`
	To           string                     `json:"to"`
	Bucket       string                     `json:"bucket"`
	MetricSource string                     `json:"metric_source"`
	Notice       string                     `json:"notice"`
	TotalEvents  int64                      `json:"total_events"`
	Blocked      int64                      `json:"blocked"`
	Observed     int64                      `json:"observed"`
	Allowed      int64                      `json:"allowed"`
	WouldBlock   int64                      `json:"would_block"`
	Previous     eventStatsPreviousResponse `json:"previous"`
	BySite       []eventSiteStatsResponse   `json:"by_site"`
	ByStage      []eventStatsCountResponse  `json:"by_stage"`
	ByFamily     []eventStatsCountResponse  `json:"by_family"`
	TopRules     []eventStatsCountResponse  `json:"top_rules"`
	Buckets      []eventStatsBucketResponse `json:"buckets"`
}

type eventStatsPreviousResponse struct {
	From        string `json:"from"`
	To          string `json:"to"`
	TotalEvents int64  `json:"total_events"`
	Blocked     int64  `json:"blocked"`
	Observed    int64  `json:"observed"`
	Allowed     int64  `json:"allowed"`
	WouldBlock  int64  `json:"would_block"`
}

type eventSiteStatsResponse struct {
	Key        string `json:"key"`
	Total      int64  `json:"total"`
	Blocked    int64  `json:"blocked"`
	Observed   int64  `json:"observed"`
	Allowed    int64  `json:"allowed"`
	WouldBlock int64  `json:"would_block"`
}

type eventStatsCountResponse struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

type eventStatsBucketResponse struct {
	Start      string `json:"start"`
	Total      int64  `json:"total"`
	Blocked    int64  `json:"blocked"`
	Observed   int64  `json:"observed"`
	Allowed    int64  `json:"allowed"`
	WouldBlock int64  `json:"would_block"`
}

func (a *API) handleEventsStats(w http.ResponseWriter, r *http.Request) {
	a.handleEventStatsList(w, r, "")
}

func (a *API) handleSiteEventsStats(w http.ResponseWriter, r *http.Request) {
	a.handleEventStatsList(w, r, r.PathValue("site_id"))
}

func (a *API) handleEventStatsList(w http.ResponseWriter, r *http.Request, siteID string) {
	query, err := parseEventStatsQuery(r, siteID)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return
	}
	a.serveEventStats(w, r, query)
}

func (a *API) serveEventStats(
	w http.ResponseWriter,
	r *http.Request,
	query logd.EventStatsQuery,
) {
	normalized, err := logd.NormalizeEventStatsQuery(query, a.now())
	if err != nil {
		a.writeEventError(w, r, err)
		return
	}
	stats, err := a.queryEventStats(r.Context(), normalized)
	if err != nil {
		a.writeEventError(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, eventStatsResponseFrom(stats))
}

func (a *API) queryEventStats(
	ctx context.Context,
	query logd.EventStatsQuery,
) (logd.EventStats, error) {
	return eventReaderRetry(
		a,
		ctx,
		invalidEventQueryError,
		func(reader *logd.EventReader) (logd.EventStats, error) {
			return reader.QueryEventStatsNormalized(ctx, query)
		},
	)
}

func eventStatsResponseFrom(stats logd.EventStats) eventStatsResponse {
	response := eventStatsResponse{
		From:         stats.Query.From.UTC().Format(time.RFC3339Nano),
		To:           stats.Query.To.UTC().Format(time.RFC3339Nano),
		Bucket:       stats.Query.Bucket,
		MetricSource: eventStatsSource,
		Notice:       eventStatsNotice,
		TotalEvents:  stats.TotalEvents,
		Blocked:      stats.Blocked,
		Observed:     stats.Observed,
		Allowed:      stats.Allowed,
		WouldBlock:   stats.WouldBlock,
		Previous: eventStatsPreviousResponse{
			From:        stats.Previous.From.UTC().Format(time.RFC3339Nano),
			To:          stats.Previous.To.UTC().Format(time.RFC3339Nano),
			TotalEvents: stats.Previous.TotalEvents,
			Blocked:     stats.Previous.Blocked,
			Observed:    stats.Previous.Observed,
			Allowed:     stats.Previous.Allowed,
			WouldBlock:  stats.Previous.WouldBlock,
		},
		BySite:   eventSiteStatsResponses(stats.BySite),
		ByStage:  eventStatsCountsResponse(stats.ByStage),
		ByFamily: eventStatsCountsResponse(stats.ByFamily),
		TopRules: eventStatsCountsResponse(stats.TopRules),
		Buckets:  make([]eventStatsBucketResponse, 0, len(stats.Buckets)),
	}
	for _, bucket := range stats.Buckets {
		response.Buckets = append(response.Buckets, eventStatsBucketResponse{
			Start:      bucket.Start.UTC().Format(time.RFC3339),
			Total:      bucket.Total,
			Blocked:    bucket.Blocked,
			Observed:   bucket.Observed,
			Allowed:    bucket.Allowed,
			WouldBlock: bucket.WouldBlock,
		})
	}
	return response
}

func eventSiteStatsResponses(counts []logd.EventSiteCount) []eventSiteStatsResponse {
	response := make([]eventSiteStatsResponse, 0, len(counts))
	for _, count := range counts {
		response = append(response, eventSiteStatsResponse{
			Key:        count.SiteID,
			Total:      count.Total,
			Blocked:    count.Blocked,
			Observed:   count.Observed,
			Allowed:    count.Allowed,
			WouldBlock: count.WouldBlock,
		})
	}
	return response
}

func eventStatsCountsResponse(counts []logd.EventCount) []eventStatsCountResponse {
	response := make([]eventStatsCountResponse, 0, len(counts))
	for _, count := range counts {
		response = append(response, eventStatsCountResponse{
			Key:   count.Key,
			Count: count.Count,
		})
	}
	return response
}

func parseEventStatsQuery(r *http.Request, siteID string) (logd.EventStatsQuery, error) {
	values, err := parseQueryValues(r.URL.RawQuery, eventStatsQueryParams, true)
	if err != nil {
		return logd.EventStatsQuery{}, err
	}

	query := logd.EventStatsQuery{SiteID: siteID}
	from, to, err := parseQueryTimeRange(values)
	if err != nil {
		return logd.EventStatsQuery{}, err
	}
	query.From, query.To = from, to
	if value, ok := values["bucket"]; ok {
		query.Bucket = value[0]
	}
	return query, nil
}
